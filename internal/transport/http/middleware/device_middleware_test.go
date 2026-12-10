package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/perfect-panel/server/internal/auth/deviceauth"
	appconfig "github.com/perfect-panel/server/internal/config"
	"github.com/perfect-panel/server/pkg/xerr"
	"github.com/redis/go-redis/v9"
)

func makeSignedDeviceBody(t *testing.T, secret, method, path, payload string) []byte {
	t.Helper()
	data, timestamp, err := deviceauth.Encrypt([]byte(payload), secret)
	if err != nil {
		t.Fatalf("encrypt body: %v", err)
	}
	envelope := deviceauth.Envelope{
		Data: data,
		Time: timestamp,
		Sign: deviceauth.Sign(secret, method, path, "body", data, timestamp),
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return raw
}

func TestDeviceMiddlewareReturnsInternalErrorOnReplayStoreFailure(t *testing.T) {
	const (
		path   = "/v1/public/user/subscribe/manifest"
		secret = "device-middleware-test-secret"
	)

	t.Run("redis SetNX transport error returns ERROR instead of InvalidCiphertext", func(t *testing.T) {
		rdb := miniredis.RunT(t)
		client := redis.NewClient(&redis.Options{Addr: rdb.Addr(), MaxRetries: -1})
		t.Cleanup(func() { _ = client.Close() })
		rdb.SetError("ERR redis unavailable")

		engine := server.Default()
		downstreamRan := false
		engine.POST(path, DeviceMiddleware(func() appconfig.DeviceConfig {
			return appconfig.DeviceConfig{Enable: true, EnableSecurity: true, SecuritySecret: secret}
		}, client), func(_ context.Context, c *app.RequestContext) {
			downstreamRan = true
			c.JSON(http.StatusOK, map[string]any{"code": xerr.SUCCESS, "data": map[string]string{"ok": "true"}})
		})

		c := requestContext(engine, http.MethodPost, path)
		c.Request.Header.Set("Login-Type", "device")
		c.Request.SetBody(makeSignedDeviceBody(t, secret, http.MethodPost, path, `{"user_subscribe_id":1,"schema_version":1}`))
		engine.ServeHTTP(context.Background(), c)

		if downstreamRan {
			t.Fatal("downstream handler ran despite replay store transport error")
		}
		assertErrorEnvelope(t, c.Response.Body(), xerr.ERROR, "Internal Server Error")
	})

	t.Run("nil replay store returns ERROR instead of InvalidCiphertext", func(t *testing.T) {
		engine := server.Default()
		downstreamRan := false
		engine.POST(path, DeviceMiddleware(func() appconfig.DeviceConfig {
			return appconfig.DeviceConfig{Enable: true, EnableSecurity: true, SecuritySecret: secret}
		}, nil), func(_ context.Context, c *app.RequestContext) {
			downstreamRan = true
			c.JSON(http.StatusOK, map[string]any{"code": xerr.SUCCESS, "data": map[string]string{"ok": "true"}})
		})

		c := requestContext(engine, http.MethodPost, path)
		c.Request.Header.Set("Login-Type", "device")
		c.Request.SetBody(makeSignedDeviceBody(t, secret, http.MethodPost, path, `{"user_subscribe_id":1,"schema_version":1}`))
		engine.ServeHTTP(context.Background(), c)

		if downstreamRan {
			t.Fatal("downstream handler ran despite nil replay store")
		}
		assertErrorEnvelope(t, c.Response.Body(), xerr.ERROR, "Internal Server Error")
	})

	t.Run("typed-nil redis client returns ERROR instead of panicking or InvalidCiphertext", func(t *testing.T) {
		var typedNil *redis.Client
		engine := server.Default()
		downstreamRan := false
		engine.POST(path, DeviceMiddleware(func() appconfig.DeviceConfig {
			return appconfig.DeviceConfig{Enable: true, EnableSecurity: true, SecuritySecret: secret}
		}, typedNil), func(_ context.Context, c *app.RequestContext) {
			downstreamRan = true
			c.JSON(http.StatusOK, map[string]any{"code": xerr.SUCCESS, "data": map[string]string{"ok": "true"}})
		})

		c := requestContext(engine, http.MethodPost, path)
		c.Request.Header.Set("Login-Type", "device")
		c.Request.SetBody(makeSignedDeviceBody(t, secret, http.MethodPost, path, `{"user_subscribe_id":1,"schema_version":1}`))
		engine.ServeHTTP(context.Background(), c)

		if downstreamRan {
			t.Fatal("downstream handler ran despite typed-nil replay store")
		}
		assertErrorEnvelope(t, c.Response.Body(), xerr.ERROR, "Internal Server Error")
	})

	t.Run("invalid envelope and replay still return InvalidCiphertext", func(t *testing.T) {
		engine := server.Default()
		calls := 0
		engine.POST(path, DeviceMiddleware(func() appconfig.DeviceConfig {
			return appconfig.DeviceConfig{Enable: true, EnableSecurity: true, SecuritySecret: secret}
		}, deviceReplayClient(t)), func(_ context.Context, c *app.RequestContext) {
			calls++
			c.JSON(http.StatusOK, map[string]any{"code": xerr.SUCCESS, "data": map[string]string{"ok": "true"}})
		})

		// Bad ciphertext -> InvalidCiphertext (40006)
		badCtx := requestContext(engine, http.MethodPost, path)
		badCtx.Request.Header.Set("Login-Type", "device")
		badCtx.Request.SetBodyString(`{"data":"bad","time":"bad","sign":"bad"}`)
		engine.ServeHTTP(context.Background(), badCtx)
		assertErrorEnvelope(t, badCtx.Response.Body(), xerr.InvalidCiphertext, "Invalid ciphertext")

		// Valid request succeeds, replay returns InvalidCiphertext (40006)
		body := makeSignedDeviceBody(t, secret, http.MethodPost, path, `{"user_subscribe_id":1,"schema_version":1}`)
		okCtx := requestContext(engine, http.MethodPost, path)
		okCtx.Request.Header.Set("Login-Type", "device")
		okCtx.Request.SetBody(body)
		engine.ServeHTTP(context.Background(), okCtx)
		if calls != 1 {
			t.Fatalf("first valid request calls = %d, want 1", calls)
		}

		replayCtx := requestContext(engine, http.MethodPost, path)
		replayCtx.Request.Header.Set("Login-Type", "device")
		replayCtx.Request.SetBody(body)
		engine.ServeHTTP(context.Background(), replayCtx)
		if calls != 1 {
			t.Fatalf("replayed request calls = %d, want 1", calls)
		}
		assertErrorEnvelope(t, replayCtx.Response.Body(), xerr.InvalidCiphertext, "Invalid ciphertext")
	})
}
