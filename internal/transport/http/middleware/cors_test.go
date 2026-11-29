package middleware

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/app/server"
	"github.com/perfect-panel/server/pkg/logger/logtest"
)

// corsRequest sends method with origin through the CORS middleware built
// for allowed and returns the response.
func corsRequest(t *testing.T, allowed []string, method, origin string) (*app.RequestContext, bool) {
	t.Helper()
	engine := server.Default()
	reached := false
	engine.GET("/v1/common/heartbeat", NewCorsMiddleware(allowed), func(_ context.Context, c *app.RequestContext) {
		reached = true
		c.String(http.StatusOK, "ok")
	})
	engine.OPTIONS("/v1/common/heartbeat", NewCorsMiddleware(allowed), func(_ context.Context, c *app.RequestContext) {
		reached = true
	})
	c := requestContext(engine, method, "/v1/common/heartbeat")
	if origin != "" {
		c.Request.Header.Set("Origin", origin)
	}
	engine.ServeHTTP(context.Background(), c)
	return c, reached
}

// Without an allowlist the middleware reflects any Origin with credentials,
// as it always did, and a request without an Origin gets the wildcard.
func TestCorsWithoutAnAllowlistReflectsTheOrigin(t *testing.T) {
	c, reached := corsRequest(t, nil, http.MethodGet, "https://anything.example")
	if !reached || c.Response.StatusCode() != http.StatusOK {
		t.Fatalf("handler reached = %v, status = %d", reached, c.Response.StatusCode())
	}
	if got := string(c.Response.Header.Peek("Access-Control-Allow-Origin")); got != "https://anything.example" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want the origin reflected", got)
	}
	if got := string(c.Response.Header.Peek("Access-Control-Allow-Credentials")); got != "true" {
		t.Fatalf("Access-Control-Allow-Credentials = %q, want true", got)
	}
	c, _ = corsRequest(t, nil, http.MethodGet, "")
	if got := string(c.Response.Header.Peek("Access-Control-Allow-Origin")); got != "*" {
		t.Fatalf("Access-Control-Allow-Origin without an Origin = %q, want *", got)
	}
	if got := string(c.Response.Header.Peek("Access-Control-Allow-Credentials")); got != "" {
		t.Fatalf("Access-Control-Allow-Credentials without an Origin = %q, want empty", got)
	}
}

// With an allowlist only an origin on it, compared exactly whatever its
// case or trailing slash, is admitted, with credentials; any other origin
// gets no CORS headers, so the browser withholds the response from the
// page, while the request itself is still served. The answer varies by
// Origin, so caches are told.
func TestCorsWithAnAllowlistAdmitsOnlyListedOrigins(t *testing.T) {
	allowed := []string{"https://Panel.Example/", "http://localhost:3000"}
	for name, tc := range map[string]struct {
		origin  string
		allowed bool
	}{
		"listed":                    {"https://panel.example", true},
		"listed with port":          {"http://localhost:3000", true},
		"listed, different case":    {"https://PANEL.example", true},
		"subdomain not listed":      {"https://app.panel.example", false},
		"other scheme not listed":   {"http://panel.example", false},
		"other port not listed":     {"http://localhost:3001", false},
		"attacker origin":           {"https://evil.example", false},
		"attacker suffix lookalike": {"https://panel.example.evil.example", false},
		"null origin":               {"null", false},
	} {
		t.Run(name, func(t *testing.T) {
			c, reached := corsRequest(t, allowed, http.MethodGet, tc.origin)
			if !reached || c.Response.StatusCode() != http.StatusOK {
				t.Fatalf("handler reached = %v, status = %d; the request is served either way", reached, c.Response.StatusCode())
			}
			acao := string(c.Response.Header.Peek("Access-Control-Allow-Origin"))
			credentials := string(c.Response.Header.Peek("Access-Control-Allow-Credentials"))
			if tc.allowed && (acao != tc.origin || credentials != "true") {
				t.Fatalf("allowed origin got ACAO %q, credentials %q", acao, credentials)
			}
			if !tc.allowed && (acao != "" || credentials != "" || len(c.Response.Header.Peek("Access-Control-Allow-Methods")) != 0) {
				t.Fatalf("refused origin got ACAO %q, credentials %q", acao, credentials)
			}
			if got := string(c.Response.Header.Peek("Vary")); got != "Origin" {
				t.Fatalf("Vary = %q, want Origin", got)
			}
		})
	}
}

// A preflight is answered with 204 and never reaches the handler, for an
// admitted and for a refused origin alike; only the admitted one gets the
// CORS headers.
func TestCorsPreflightIsAnsweredWithoutTheHandler(t *testing.T) {
	for _, origin := range []string{"https://panel.example", "https://evil.example"} {
		c, reached := corsRequest(t, []string{"https://panel.example"}, http.MethodOptions, origin)
		if reached || c.Response.StatusCode() != http.StatusNoContent {
			t.Fatalf("%s: handler reached = %v, status = %d", origin, reached, c.Response.StatusCode())
		}
		acao := string(c.Response.Header.Peek("Access-Control-Allow-Origin"))
		admitted := origin == "https://panel.example"
		if admitted != (acao == origin) {
			t.Fatalf("%s: Access-Control-Allow-Origin = %q", origin, acao)
		}
		if !admitted {
			continue
		}
		methods := string(c.Response.Header.Peek("Access-Control-Allow-Methods"))
		if !strings.Contains(methods, "PATCH") || strings.Contains(methods, "UPDATE") {
			t.Fatalf("Access-Control-Allow-Methods = %q, want PATCH and no UPDATE", methods)
		}
		allowHeaders := string(c.Response.Header.Peek("Access-Control-Allow-Headers"))
		for _, want := range []string{"Idempotency-Key", "Last-Event-ID", "Login-Type"} {
			if !strings.Contains(allowHeaders, want) {
				t.Fatalf("Access-Control-Allow-Headers = %q, missing %q", allowHeaders, want)
			}
		}
		exposeHeaders := string(c.Response.Header.Peek("Access-Control-Expose-Headers"))
		if !strings.Contains(exposeHeaders, "X-Request-Id") {
			t.Fatalf("Access-Control-Expose-Headers = %q, missing X-Request-Id", exposeHeaders)
		}
	}
}

func TestCorsLogsRejectedOriginsWithRouteTemplate(t *testing.T) {
	logs := logtest.NewCollector(t)

	engine := server.Default()
	engine.Use(NewCorsMiddleware([]string{"https://panel.example"}))
	engine.GET("/v1/common/heartbeat", func(_ context.Context, c *app.RequestContext) {
		c.String(http.StatusOK, "ok")
	})

	// Matched route logs the route template.
	matched := requestContext(engine, http.MethodGet, "/v1/common/heartbeat")
	matched.Request.Header.Set("Origin", "https://evil.example")
	engine.ServeHTTP(context.Background(), matched)
	if matched.Response.StatusCode() != http.StatusOK {
		t.Fatalf("matched status = %d, want 200", matched.Response.StatusCode())
	}
	got := logs.String()
	for _, want := range []string{"cors origin rejected", `"origin":"https://evil.example"`, `"route":"/v1/common/heartbeat"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("matched rejection log missing %q: %s", want, got)
		}
	}

	// Unmatched OPTIONS preflight falls back to "<unmatched>" and omits the raw URL.
	logs.Reset()
	preflight := requestContext(engine, http.MethodOptions, "/v1/private/secret?token=should-not-log")
	preflight.Request.Header.Set("Origin", "https://attacker.example")
	engine.ServeHTTP(context.Background(), preflight)
	if preflight.Response.StatusCode() != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", preflight.Response.StatusCode())
	}
	got = logs.String()
	for _, want := range []string{"cors origin rejected", `"origin":"https://attacker.example"`, `"route":"<unmatched>"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("preflight rejection log missing %q: %s", want, got)
		}
	}
	if strings.Contains(got, "should-not-log") || strings.Contains(got, "/v1/private/secret") {
		t.Fatalf("preflight rejection log leaked raw URL: %s", got)
	}

	// Allowed origins and requests without Origin do not emit rejection logs.
	logs.Reset()
	allowed := requestContext(engine, http.MethodGet, "/v1/common/heartbeat")
	allowed.Request.Header.Set("Origin", "https://panel.example")
	engine.ServeHTTP(context.Background(), allowed)

	noOrigin := requestContext(engine, http.MethodGet, "/v1/common/heartbeat")
	engine.ServeHTTP(context.Background(), noOrigin)
	if got := logs.String(); strings.Contains(got, "cors origin rejected") {
		t.Fatalf("unexpected rejection log for allowed/empty origin: %s", got)
	}
}
