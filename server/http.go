// Package server wires Core's single HTTP server: the control-plane endpoints
// (/_core/*), the docs (Scalar UI + merged OpenAPI), the embedded gateway
// dashboard (/dashboard), /health, /plugins, /metrics, the auth + tenant-header
// middleware chain, and the catch-all dispatcher that proxies everything else
// to plugins.
package server

import (
	"context"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/appversion"
	"github.com/msrsiddik/apicorex/internal/auth"
	"github.com/msrsiddik/apicorex/internal/bodylimit"
	"github.com/msrsiddik/apicorex/internal/clientaddr"
	"github.com/msrsiddik/apicorex/internal/controlplane"
	"github.com/msrsiddik/apicorex/internal/dispatcher"
	"github.com/msrsiddik/apicorex/internal/floodguard"
	"github.com/msrsiddik/apicorex/internal/middleware"
	"github.com/msrsiddik/apicorex/internal/openapi"
	"github.com/msrsiddik/apicorex/internal/registry"
	"github.com/msrsiddik/apicorex/internal/secheaders"
	ginopenapi "github.com/oaswrap/spec/adapter/ginopenapi"
	"github.com/oaswrap/spec/option"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// HTTPServer is Core's HTTP server (data plane + control plane + docs).
type HTTPServer struct {
	engine  *gin.Engine
	addr    string
	httpSrv *http.Server
}

// NewHTTP builds the configured server: it mounts the control plane, core
// endpoints, docs, and the middleware chain, and sets the dispatcher as the
// catch-all handler. introspector may be nil to disable auth (dev only).
func NewHTTP(
	reg *registry.Registry,
	disp *dispatcher.Dispatcher,
	injector *openapi.Injector,
	introspector *auth.Introspector,
	domainResolver *auth.DomainResolver,
	cpHandlers *controlplane.Handlers,
	dashboardHandler gin.HandlerFunc,
	addr string,
	cors *middleware.CORSPolicy,
	sec *secheaders.Headers,
	cspReports *secheaders.Reports,
	addrs *clientaddr.Resolver,
	flood *floodguard.Guard,
	versions *appversion.Gate,
) *HTTPServer {
	gin.SetMode(gin.ReleaseMode)
	engine := gin.New()
	engine.Use(gin.Recovery())

	// Who is calling, read once from what Core's own proxies wrote (see
	// internal/clientaddr) — first, so the dashboard login's limit and every
	// audit line see the same address. c.ClientIP() reports the socket.
	clientaddr.Engine(engine)
	if addrs == nil {
		addrs = &clientaddr.Resolver{}
	}
	engine.Use(addrs.Resolve())
	// Core's own endpoints, before any of them is mounted; what is proxied has
	// its limit further down, once the caller is known.
	//
	// The body is buffered, not streamed (it is not a file upload), so the
	// limit is also how much memory one unauthenticated connection can hold
	// here until the read deadline. Every own request is small JSON or none —
	// registration sends only {base_url, api_key} and Core then pulls the
	// manifest from the plugin itself, the CSP report self-limits to 16 KB,
	// the admin and config writes are a handful of fields. So the limit is
	// the small Anonymous one (256 KB). It used to be bodylimit.Own (8 MB) on
	// the mistaken belief that registration carried the OpenAPI document;
	// that let 40 connections to /health or /_core/csp-report hold ~320 MB of
	// a 512 MB container (reviewer's TestZZOwnBody), reachable without signing
	// in and before the flood guard.
	ownBody := bodylimit.Middleware(func(*gin.Context) bodylimit.Limit { return bodylimit.Anonymous })
	engine.Use(func(c *gin.Context) {
		if coreOwnPath(c.Request.URL.Path) {
			ownBody(c)
		}
	})
	if flood == nil {
		flood = floodguard.New(floodguard.Defaults)
	}
	cpHandlers.SetFloodGuard(flood)

	// Security headers on everything Core serves, its own pages included, and
	// the request's CSP nonce (see internal/secheaders).
	if sec == nil {
		sec = secheaders.New(secheaders.Settings{CSPMode: secheaders.ModeReport, HSTS: secheaders.DefaultHSTS})
	}
	if cspReports == nil {
		cspReports = secheaders.NewReports()
	}
	engine.Use(sec.Middleware())
	engine.POST(secheaders.ReportPath, cspReports.Handler)

	// CORS first — browser preflight (OPTIONS) must get CORS headers, not 401.
	// Allowed origins: CORS_ALLOWED_ORIGINS plus the dashboard's list; none
	// means no cross-origin browser access.
	if cors == nil {
		cors = middleware.NewCORSPolicy(nil)
	}
	engine.Use(middleware.CORS(cors))

	// control plane: plugins register/heartbeat/deregister here
	cpHandlers.Mount(engine)

	// disable built-in docs/spec endpoints — we serve our own merged spec + Scalar UI
	r := ginopenapi.NewRouter(engine,
		option.WithTitle("ApiCoreX"),
		option.WithVersion("1.0.0"),
		option.WithDisableDocs(),
		option.WithSecurity("bearerAuth", option.SecurityHTTPBearer("Bearer")),
		// Require it globally so Scalar's "Authorize" button applies to every
		// operation (Core's own + every merged plugin spec), not just ones that
		// happen to declare per-operation security.
		option.WithGlobalSecurity("bearerAuth"),
	)

	// Prometheus metrics — no auth
	engine.GET("/metrics", gin.WrapH(promhttp.Handler()))

	// health — no auth
	r.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	}).With(option.Summary("Health check"), option.Tags("core"))

	// registered plugins list — no auth
	r.GET("/plugins", func(c *gin.Context) {
		entries := reg.List()
		out := make([]gin.H, 0, len(entries))
		for _, e := range entries {
			ps := disp.ProtectionStatus(e.Info.PluginID)
			out = append(out, gin.H{
				"plugin_id":       e.Info.PluginID,
				"plugin_name":     e.Info.PluginName,
				"version":         e.Info.Version,
				"base_url":        e.Info.BaseURL,
				"status":          e.Info.Status,
				"alive":           e.Alive,
				"registered_at":   e.RegisteredAt,
				"last_heartbeat":  e.LastHeartbeat,
				"routes":          e.Manifest.Routes,
				"circuit_state":   ps.CircuitState,
				"bulkhead_active": ps.BulkheadActive,
				"bulkhead_max":    ps.BulkheadMax,
				"rate_tokens":     ps.RateTokens,
				"rate_burst":      ps.RateBurst,
			})
		}
		c.JSON(http.StatusOK, out)
	}).With(option.Summary("List registered plugins"), option.Tags("core"))

	// merged OpenAPI spec — Core base spec + all registered plugin specs.
	// Gated on the dashboard session cookie (see RequireDashboardSession): the
	// spec exposes every plugin's routes and schemas, so it shouldn't be public.
	engine.GET("/docs/openapi.json", cpHandlers.RequireDashboardSession, func(c *gin.Context) {
		base, err := r.MarshalJSON()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "spec generation failed"})
			return
		}
		merged := injector.MergedSpec(base)
		c.Data(http.StatusOK, "application/json", merged)
	})

	// Scalar UI — reads from /docs/openapi.json which includes all plugin routes.
	// Same session-cookie gate; log in via /dashboard first.
	engine.GET("/docs", cpHandlers.RequireDashboardSession, func(c *gin.Context) {
		c.Data(http.StatusOK, "text/html; charset=utf-8", secheaders.AddNonce(scalarHTML("ApiCoreX", "/docs/openapi.json"), secheaders.Nonce(c)))
	})

	engine.GET(scalarPath, serveScalar)

	// gateway dashboard — embedded Next.js SPA. The static assets are public;
	// the SPA itself gates on APICOREX_SECRET via its own login screen, and
	// its write actions are session-token gated (see controlplane admin routes).
	// Every screen is under /dashboard/ (see admin/app/page.tsx).
	if dashboardHandler != nil {
		engine.GET("/dashboard/*filepath", dashboardHandler)
		// The plugins screen's old address, kept so a bookmark still lands.
		engine.GET("/plugin", func(c *gin.Context) {
			c.Redirect(http.StatusMovedPermanently, "/dashboard/plugin")
		})
	}

	// strip any client-supplied X-ApiCoreX-* headers (anti-spoofing) on every request
	engine.Use(middleware.StripSpoofedHeaders())
	// The path as the client asked for it, before any host rewrite below: an
	// account's DPoP proof names it.
	engine.Use(middleware.KeepRequestPath())
	// The plugin learns the nonce for its <script> tags from this (signed) header.
	engine.Use(secheaders.PassNonce())
	// …and the caller's address and network, signed like the rest.
	engine.Use(clientaddr.PassHeaders())

	// auth middleware (device-token bearer, for proxied plugin routes) — skip
	// core endpoints, control plane, and plugin public routes. /docs is skipped
	// here too since it isn't part of the proxied API; it has its own
	// dashboard-session-cookie gate registered above (RequireDashboardSession).
	//
	// A public route still gets OptionalAuth, not a bare skip: a
	// server-rendered plugin UI (e.g. a login page and the dashboard behind it)
	// commonly shares one public path prefix, because the plugin has no other
	// way to serve the unauthenticated login page itself. Skipping auth
	// entirely there would leave the authenticated pages on that same prefix
	// with no identity to inject tenant headers from — permanently logged out
	// despite a valid session cookie. OptionalAuth resolves one if present
	// without rejecting the request when it isn't.
	// Both host-based path rewrites run before the public/auth split below, so a
	// request that only resolves via Host is classified correctly by the time
	// IsPublic looks at its path — and after StripSpoofedHeaders above, so the
	// header productHostRewrite sets cannot be one the client sent.
	//
	// Product hosts first: the mapping is a local lookup, while a custom domain
	// costs a call to Identity, and a host cannot be both.
	productHosts, err := parseProductHosts(os.Getenv("PRODUCT_HOSTS"))
	if err != nil {
		// Refusing to start beats starting with a hostname that answers 404 for
		// a reason nothing reports.
		log.Fatalf("[http] PRODUCT_HOSTS: %v", err)
	}
	if len(productHosts) > 0 {
		log.Printf("[http] product hosts: %s", strings.Join(productHostNames(productHosts), ", "))
	}
	engine.Use(productHostRewrite(disp, productHosts))
	engine.Use(resolveCustomDomain(disp, domainResolver))

	// Where to send a browser that is not signed in. Empty keeps the JSON 401
	// every unauthenticated request gets today, so a deployment that sets
	// nothing is unaffected — and one that sets it stops handing people
	// {"error":"missing authorization header"} where a login form belongs.
	//
	// A path on this origin, not a URL: Core redirecting to another host is
	// something a crafted link could abuse, and there is no reason for it.
	authMiddleware := middleware.AuthWithLogin(introspector, os.Getenv("LOGIN_URL"))
	optionalAuthMiddleware := middleware.OptionalAuth(introspector)
	// Requests per address, checked before auth so a refused address costs
	// no introspection call, charged after it: anonymous ones always, ones
	// with a credential only when it was refused (see internal/floodguard). Core's own endpoints are left alone:
	// plugins heartbeat from one address, and the dashboard login has its own
	// limit.
	engine.Use(flood.Middleware(middleware.HasCredential, coreOwnPath))
	// An app older than the oldest version still served is told to update
	// before auth runs: its sign-in may be the very thing that broke, and a
	// 401 would send it round a loop instead. See internal/appversion.
	if versions != nil {
		engine.Use(versions.Middleware(appVersionExempt))
	}
	engine.Use(func(c *gin.Context) {
		p := c.Request.URL.Path
		if coreOwnPath(p) {
			c.Next()
			return
		}
		// Before auth: whoever asks for a plugin that is restarting is not
		// told anything about their session.
		if disp.Away(c.Request.Method, p) {
			disp.RefuseAway(c)
			return
		}
		if disp.IsPublic(c.Request.Method, p) {
			optionalAuthMiddleware(c)
			return
		}
		authMiddleware(c)
	})

	// After the split, not before: a session-scoped custom domain is refused
	// when its tenant disagrees with the caller's, and there is no caller to
	// compare against until auth has run. See requireHostTenant.
	engine.Use(requireHostTenant())

	// Last: a request that is refused above never has its body read.
	engine.Use(bodylimit.Middleware(bodyLimitFor))

	engine.NoRoute(disp.Dispatch)

	log.Printf("[http] configured with Scalar UI at /docs")

	return &HTTPServer{
		engine: engine,
		addr:   addr,
		httpSrv: &http.Server{
			Addr:    addr,
			Handler: engine,
			// A caller that never finishes its headers holds a connection for
			// nothing. The body has its own time (internal/bodylimit), and an
			// answer has none: a download or an event stream runs on.
			ReadHeaderTimeout: 10 * time.Second,
			// Longer than the proxies in front keep an idle connection (Caddy
			// two minutes, cloudflared 90 seconds), so that they close it and
			// never send a request into one closing here.
			IdleTimeout: 3 * time.Minute,
		},
	}
}

// Start runs the server until it is shut down (blocking).
func (s *HTTPServer) Start(_ context.Context) error {
	log.Printf("[http] listening on %s", s.addr)
	if err := s.httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// Shutdown gracefully stops the server.
func (s *HTTPServer) Shutdown(ctx context.Context) error {
	return s.httpSrv.Shutdown(ctx)
}

// bodyLimitFor picks the limit for a request on its way to a plugin.
func bodyLimitFor(c *gin.Context) bodylimit.Limit {
	id := middleware.IdentityFrom(c)
	switch {
	case id == nil:
		return bodylimit.Anonymous
	case !bodylimit.IsUpload(c.Request):
		return bodylimit.SignedIn
	case id.UserType == middleware.UserTypePlatformAdmin:
		return bodylimit.Operator
	}
	return bodylimit.Upload
}

// coreOwnPath is a path Core answers itself rather than proxying.
func coreOwnPath(p string) bool {
	return p == "/health" || p == "/plugins" || p == "/plugin" || p == "/metrics" ||
		strings.HasPrefix(p, "/docs") || strings.HasPrefix(p, "/_core") || strings.HasPrefix(p, "/dashboard")
}

// appVersionExempt is a path an app too old to serve may still reach: Core's
// own, and Identity's /app/versions/:app, which tells it what to update to.
func appVersionExempt(p string) bool {
	return coreOwnPath(p) || strings.HasPrefix(p, "/app/versions/")
}
