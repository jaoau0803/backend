package middleware

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/perfect-panel/server/internal/auth/usersession"
	"github.com/perfect-panel/server/internal/config"
	"github.com/perfect-panel/server/internal/infra/requestctx"
	"github.com/perfect-panel/server/internal/module/identity/entity/user"
	"github.com/perfect-panel/server/pkg/xerr"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

type deviceErrorAccounts struct {
	sessionAccounts
	deviceErr error
}

func (a deviceErrorAccounts) FindDeviceForAuth(ctx context.Context, id int64) (*user.Device, error) {
	if a.deviceErr != nil {
		return nil, a.deviceErr
	}
	return a.sessionAccounts.FindDeviceForAuth(ctx, id)
}

func TestAuthMiddlewareReturnsInternalErrorOnSessionStoreUnavailable(t *testing.T) {
	t.Run("nil redis client", func(t *testing.T) {
		deps := AuthDeps{
			JWT:      config.JwtAuth{AccessSecret: sessionTestSecret},
			Redis:    nil,
			Accounts: sessionAccounts{},
		}
		if _, err := AuthenticateRequest(context.Background(), deps, "any-token"); xerr.CodeOf(err) != xerr.ERROR {
			t.Fatalf("AuthenticateRequest() code = %d (%v), want %d", xerr.CodeOf(err), err, xerr.ERROR)
		}

		engine := server.Default()
		downstreamRan := false
		engine.GET("/protected", AuthMiddleware(deps), func(_ context.Context, c *app.RequestContext) {
			downstreamRan = true
			c.String(http.StatusOK, "ok")
		})
		c := requestContext(engine, http.MethodGet, "/protected")
		c.Request.Header.Set("Authorization", "any-token")
		engine.ServeHTTP(context.Background(), c)

		if downstreamRan {
			t.Fatal("downstream handler ran despite unavailable session store")
		}
		assertErrorEnvelope(t, c.Response.Body(), xerr.ERROR, "Internal Server Error")
	})

	t.Run("redis transport error during session validation", func(t *testing.T) {
		rdb := miniredis.RunT(t)
		client := redis.NewClient(&redis.Options{Addr: rdb.Addr(), MaxRetries: -1})
		t.Cleanup(func() { _ = client.Close() })

		signed := sessionToken(t, client, usersession.Grant{UserID: 7, LoginType: "device", DeviceID: 9})
		deps := AuthDeps{
			JWT:   config.JwtAuth{AccessSecret: sessionTestSecret},
			Redis: client,
			Accounts: sessionAccounts{devices: map[int64]*user.Device{
				9: {Id: 9, UserId: 7, Enabled: true},
			}},
		}

		rdb.SetError("ERR redis unavailable")
		if _, err := AuthenticateRequest(context.Background(), deps, signed); xerr.CodeOf(err) != xerr.ERROR {
			t.Fatalf("AuthenticateRequest() code = %d (%v), want %d", xerr.CodeOf(err), err, xerr.ERROR)
		}

		engine := server.Default()
		downstreamRan := false
		engine.GET("/protected", AuthMiddleware(deps), func(_ context.Context, c *app.RequestContext) {
			downstreamRan = true
			c.String(http.StatusOK, "ok")
		})
		c := requestContext(engine, http.MethodGet, "/protected")
		c.Request.Header.Set("Authorization", signed)
		engine.ServeHTTP(context.Background(), c)

		if downstreamRan {
			t.Fatal("downstream handler ran despite redis transport failure")
		}
		assertErrorEnvelope(t, c.Response.Body(), xerr.ERROR, "Internal Server Error")
	})
}

func TestAuthMiddlewareIsolatesFindDeviceForAuthErrors(t *testing.T) {
	t.Run("transient DB error returns DatabaseQueryError", func(t *testing.T) {
		rdb := miniredis.RunT(t)
		client := redis.NewClient(&redis.Options{Addr: rdb.Addr(), MaxRetries: -1})
		t.Cleanup(func() { _ = client.Close() })

		signed := sessionToken(t, client, usersession.Grant{UserID: 7, LoginType: "device", DeviceID: 9})
		deps := AuthDeps{
			JWT:   config.JwtAuth{AccessSecret: sessionTestSecret},
			Redis: client,
			Accounts: deviceErrorAccounts{
				deviceErr: errors.New("db connection reset"),
			},
		}

		if _, err := AuthenticateRequest(context.Background(), deps, signed); xerr.CodeOf(err) != xerr.DatabaseQueryError {
			t.Fatalf("AuthenticateRequest() code = %d (%v), want %d", xerr.CodeOf(err), err, xerr.DatabaseQueryError)
		}

		engine := server.Default()
		downstreamRan := false
		engine.GET("/protected", AuthMiddleware(deps), func(_ context.Context, c *app.RequestContext) {
			downstreamRan = true
			c.String(http.StatusOK, "ok")
		})
		c := requestContext(engine, http.MethodGet, "/protected")
		c.Request.Header.Set("Authorization", signed)
		engine.ServeHTTP(context.Background(), c)

		if downstreamRan {
			t.Fatal("downstream handler ran despite device lookup DB error")
		}
		assertErrorEnvelope(t, c.Response.Body(), xerr.DatabaseQueryError, "Database query error")
	})

	t.Run("record not found returns InvalidAccess", func(t *testing.T) {
		rdb := miniredis.RunT(t)
		client := redis.NewClient(&redis.Options{Addr: rdb.Addr(), MaxRetries: -1})
		t.Cleanup(func() { _ = client.Close() })

		signed := sessionToken(t, client, usersession.Grant{UserID: 7, LoginType: "device", DeviceID: 9})
		deps := AuthDeps{
			JWT:   config.JwtAuth{AccessSecret: sessionTestSecret},
			Redis: client,
			Accounts: deviceErrorAccounts{
				deviceErr: fmt.Errorf("device lookup: %w", gorm.ErrRecordNotFound),
			},
		}

		if _, err := AuthenticateRequest(context.Background(), deps, signed); xerr.CodeOf(err) != xerr.InvalidAccess {
			t.Fatalf("AuthenticateRequest() code = %d (%v), want %d", xerr.CodeOf(err), err, xerr.InvalidAccess)
		}

		engine := server.Default()
		engine.GET("/protected", AuthMiddleware(deps), func(_ context.Context, c *app.RequestContext) {
			c.String(http.StatusOK, "ok")
		})
		c := requestContext(engine, http.MethodGet, "/protected")
		c.Request.Header.Set("Authorization", signed)
		engine.ServeHTTP(context.Background(), c)

		assertErrorEnvelope(t, c.Response.Body(), xerr.InvalidAccess, "Invalid access")
	})

	t.Run("revoked or empty device epoch returns InvalidAccess", func(t *testing.T) {
		rdb := miniredis.RunT(t)
		client := redis.NewClient(&redis.Options{Addr: rdb.Addr(), MaxRetries: -1})
		t.Cleanup(func() { _ = client.Close() })

		signed := sessionToken(t, client, usersession.Grant{UserID: 7, LoginType: "device", DeviceID: 9})
		deps := AuthDeps{
			JWT:   config.JwtAuth{AccessSecret: sessionTestSecret},
			Redis: client,
			Accounts: sessionAccounts{devices: map[int64]*user.Device{
				9: {Id: 9, UserId: 7, Enabled: true},
			}},
		}

		if err := client.Set(context.Background(), "auth:device_epoch:9", "", 0).Err(); err != nil {
			t.Fatal(err)
		}
		if _, err := AuthenticateRequest(context.Background(), deps, signed); xerr.CodeOf(err) != xerr.InvalidAccess {
			t.Fatalf("empty generation: code = %d (%v), want %d", xerr.CodeOf(err), err, xerr.InvalidAccess)
		}

		rdb.Del("auth:device_epoch:9")
		if _, err := AuthenticateRequest(context.Background(), deps, signed); xerr.CodeOf(err) != xerr.InvalidAccess {
			t.Fatalf("missing generation: code = %d (%v), want %d", xerr.CodeOf(err), err, xerr.InvalidAccess)
		}
	})
}

func TestAuthenticateRequestPropagatesDeviceID(t *testing.T) {
	rdb := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: rdb.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })

	deps := AuthDeps{
		JWT:   config.JwtAuth{AccessSecret: sessionTestSecret},
		Redis: client,
		Accounts: sessionAccounts{
			devices: map[int64]*user.Device{
				9: {Id: 9, UserId: 7, Enabled: true},
			},
		},
	}

	deviceSigned := sessionToken(t, client, usersession.Grant{UserID: 7, LoginType: "device", DeviceID: 9})
	deviceCtx, err := AuthenticateRequest(context.Background(), deps, deviceSigned)
	if err != nil {
		t.Fatalf("AuthenticateRequest(device) error = %v", err)
	}
	if got, ok := deviceCtx.Value(requestctx.CtxKeyDeviceID).(int64); !ok || got != 9 {
		t.Fatalf("CtxKeyDeviceID = (%v, %v), want (9, true)", got, ok)
	}

	webSigned := sessionToken(t, client, usersession.Grant{UserID: 7, LoginType: "email"})
	webCtx, err := AuthenticateRequest(context.Background(), deps, webSigned)
	if err != nil {
		t.Fatalf("AuthenticateRequest(web) error = %v", err)
	}
	if got, ok := webCtx.Value(requestctx.CtxKeyDeviceID).(int64); ok {
		t.Fatalf("expected CtxKeyDeviceID omitted for web session, got %d", got)
	}
}
