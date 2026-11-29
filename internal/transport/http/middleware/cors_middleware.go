package middleware

import (
	"context"
	"strings"

	"github.com/cloudwego/hertz/pkg/app"
	"github.com/cloudwego/hertz/pkg/protocol/consts"
	"github.com/perfect-panel/server/pkg/logger"
)

// CorsMiddleware is the permissive CORS policy: it reflects any Origin and
// allows credentials, as the API always did. Deployments that configure
// AllowedOrigins get NewCorsMiddleware instead.
func CorsMiddleware(c context.Context, ctx *app.RequestContext) {
	permissiveCors(c, ctx)
}

var permissiveCors = NewCorsMiddleware(nil)

// NewCorsMiddleware answers CORS for the browser origins in allowedOrigins,
// each as scheme://host[:port] and compared exactly (case-insensitively): a
// matching Origin is allowed with credentials, any other gets no CORS
// headers, so the browser refuses it the response. An empty list keeps the
// permissive default of reflecting whatever Origin the request carries,
// which is safe only while the API carries no cookie or ambient credential.
// Preflights are answered with 204 either way.
func NewCorsMiddleware(allowedOrigins []string) app.HandlerFunc {
	allowed := make(map[string]bool, len(allowedOrigins))
	for _, origin := range allowedOrigins {
		if origin = normalizeOrigin(origin); origin != "" {
			allowed[origin] = true
		}
	}
	return func(c context.Context, ctx *app.RequestContext) {
		origin := string(ctx.GetHeader("Origin"))
		switch {
		case len(allowed) > 0:
			if allowed[normalizeOrigin(origin)] {
				allowOrigin(ctx, origin, true)
			} else if origin != "" {
				route := ctx.FullPath()
				if route == "" {
					// Do not log the raw URL: unmatched paths are caller-controlled.
					route = "<unmatched>"
				}
				logger.WithContext(c).Infow(
					"cors origin rejected",
					logger.Field("origin", origin),
					logger.Field("route", route),
				)
			}
			// The answer depends on the Origin, so a shared cache must not
			// serve one origin's answer to another.
			ctx.Header("Vary", "Origin")
		case origin != "":
			allowOrigin(ctx, origin, true)
		default:
			allowOrigin(ctx, "*", false)
		}
		if string(ctx.Method()) == consts.MethodOptions {
			ctx.AbortWithStatus(consts.StatusNoContent)
			return
		}

		ctx.Next(c)
	}
}

// allowOrigin writes the CORS headers admitting origin, enabling credentials
// only when allowCredentials is true and origin is concrete (not "*").
func allowOrigin(ctx *app.RequestContext, origin string, allowCredentials bool) {
	ctx.Header("Access-Control-Allow-Origin", origin)
	ctx.Header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
	ctx.Header("Access-Control-Allow-Headers", "Content-Type, Origin, X-CSRF-Token, Authorization, AccessToken, Token, Range, Idempotency-Key, Last-Event-ID, Login-Type")
	ctx.Header("Access-Control-Expose-Headers", "Content-Length, Access-Control-Allow-Origin, Access-Control-Allow-Headers, X-Request-Id")
	if allowCredentials && origin != "*" {
		ctx.Header("Access-Control-Allow-Credentials", "true")
	}
	ctx.Header("Access-Control-Max-Age", "172800")
}

// normalizeOrigin lowercases an origin and drops surrounding space and a
// trailing slash, so a configured "https://Panel.Example/" matches the
// browser's "https://panel.example".
func normalizeOrigin(origin string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(origin)), "/")
}
