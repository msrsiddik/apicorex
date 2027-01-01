// Package dispatcher is the gateway data plane. It matches each incoming HTTP
// request to the plugin that owns the route, applies the protection layers
// (firewall, rate limit, bulkhead, circuit breaker), injects verified tenant
// context as headers, and streams the request to the plugin via an
// httputil.ReverseProxy. WebSocket upgrades are proxied by connection hijacking.
package dispatcher

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/msrsiddik/apicorex/internal/auth"
	"github.com/msrsiddik/apicorex/internal/bodylimit"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/headersig"
	"github.com/msrsiddik/apicorex/internal/manifest"
	"github.com/msrsiddik/apicorex/internal/middleware"
	"github.com/msrsiddik/apicorex/internal/protection"
	"github.com/msrsiddik/apicorex/internal/refusal"
	"github.com/msrsiddik/apicorex/internal/registry"
	"github.com/msrsiddik/apicorex/internal/secheaders"
	"github.com/msrsiddik/apicorex/internal/tracing"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

type routeEntry struct {
	pluginID   string
	pluginName string
	method     string // "*" = any
	pattern    string // e.g. "/auth/login", "/billing/*"
	public     bool
	// accounts: a student's or guardian's account may call it.
	accounts   bool
	permission string // required permission; "" = any authenticated
}

// Dispatcher routes HTTP requests to registered plugins and proxies them with
// streaming support. It holds an in-memory route table plus a per-plugin rate
// limiter, and shares a circuit breaker and bulkhead across all plugins. A
// Dispatcher is safe for concurrent use.
type Dispatcher struct {
	wait time.Duration // in line for room at a plugin; bulkheadWait but in tests
	reg  *registry.Registry
	cb   *protection.CircuitBreaker
	bh   *protection.Bulkhead

	transport *http.Transport

	mu       sync.RWMutex
	routes   []routeEntry
	pluginRL map[string]*protection.RateLimiter
	// tenantRL holds one RateLimiter per plugin for the per-tenant sub-limit
	// (keyed by tenant ID inside it, via TenantRatePerSec/TenantRateBurst).
	// Only plugins with a configured tenant rate get an entry — nil means
	// "no per-tenant sub-limit for this plugin", the pre-Phase-4 behavior.
	tenantRL map[string]*protection.RateLimiter
	// instances is every registered plugin instance by ID, with the limits it
	// runs under, so a request reads its timeout without asking the store.
	instances map[string]instance
	// away is who left and is expected back, by its old ID (see away.go).
	away        map[string]away
	expectUntil time.Time
	now         func() time.Time

	// limits resolves a plugin's limits by name: from cfg until
	// SetLimitsSource points it at the store.
	limits LimitsSource

	// signer signs the injected headers of every proxied request; nil
	// signs nothing (see SetHeaderSigner).
	signer *headersig.Holder

	// forgetUser is what HeaderForgetUser asks for; nil does nothing.
	forgetUser func(userID string)
}

// HeaderForgetUser on a plugin's answer names a person whose login just
// changed (closed, or a role taken away): Core drops what it remembers of
// their sessions before the answer goes out. It is not passed on. All a
// plugin can do with it is make Core ask Identity again.
const HeaderForgetUser = "X-ApiCoreX-Forget-User"

// SetForgetUser sets what HeaderForgetUser does.
func (d *Dispatcher) SetForgetUser(f func(userID string)) { d.forgetUser = f }

// SetHeaderSigner makes every proxied request carry Core's signature over
// its X-ApiCoreX-* headers, from whatever signer h holds at the time.
func (d *Dispatcher) SetHeaderSigner(h *headersig.Holder) { d.signer = h }

// LimitsSource resolves a plugin's protection limits by name. ownRate reports
// that its rate is its own rather than inherited: a public plugin without one
// runs at a tenth of the inherited rate.
type LimitsSource func(pluginName string) (limits config.Limits, ownRate bool)

type instance struct {
	name, pluginType string
	limits           config.Limits
	// rate and burst are what its limiters were built with, after the public
	// scaling, so a refresh can tell whether they need rebuilding.
	rate, burst, tenantRate, tenantBurst float64
}

func configSource(cfg config.Config) LimitsSource {
	return func(name string) (config.Limits, bool) {
		_, own := cfg.Plugins[name]
		return cfg.For(name), own
	}
}

// New builds a Dispatcher. reg supplies plugin targets, cb and bh are the shared
// circuit breaker and bulkhead, and cfg provides each plugin's limits until
// SetLimitsSource replaces it.
func New(reg *registry.Registry, cb *protection.CircuitBreaker, bh *protection.Bulkhead, cfg config.Config) *Dispatcher {
	return &Dispatcher{
		reg:       reg,
		cb:        cb,
		bh:        bh,
		pluginRL:  make(map[string]*protection.RateLimiter),
		tenantRL:  make(map[string]*protection.RateLimiter),
		instances: make(map[string]instance),
		away:      make(map[string]away),
		now:       time.Now,
		limits:    configSource(cfg),
		wait:      bulkheadWait,
		transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   20,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
		},
	}
}

// ProxyFor builds a streaming reverse proxy targeting the plugin base URL.
// Passed to the registry so each plugin entry carries its own proxy.
func (d *Dispatcher) ProxyFor(target *url.URL) *httputil.ReverseProxy {
	proxy := &httputil.ReverseProxy{
		Transport:     d.transport,
		FlushInterval: -1, // flush immediately — SSE / streaming
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.Host = target.Host
			// path is left as-is — plugins serve the same paths Core routes
		},
		// CORS is Core's alone (middleware.CORS, from the allowlist). A plugin
		// answering with its own Access-Control-* headers would add a second
		// Allow-Origin — or, alone, open the plugin's routes to any site.
		// The browser security headers likewise (secheaders), apart from a
		// plugin's own Content-Security-Policy, which only narrows Core's.
		ModifyResponse: func(resp *http.Response) error {
			stripCORSHeaders(resp.Header)
			secheaders.StripPluginHeaders(resp.Header)
			if id := resp.Header.Get(HeaderForgetUser); id != "" && d.forgetUser != nil {
				d.forgetUser(id)
			}
			resp.Header.Del(HeaderForgetUser)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if rec, ok := w.(*statusRecorder); ok {
				rec.noAnswer = err
			}
			// The caller's body was cut off (see bodylimit): nothing the plugin
			// did, so nothing the breaker should count.
			if cut := bodylimit.CutOff(r.Context()); cut != nil {
				if rec, ok := w.(*statusRecorder); ok {
					rec.noAnswer, rec.callerCut = nil, true
				}
				bodylimit.Refuse(w, r, nonceOf(w), cut.Status)
				return
			}
			if errors.Is(context.Cause(r.Context()), errUpstreamTimeout) {
				log.Printf("[proxy] %s %s: %v", r.Method, routeOf(w), errUpstreamTimeout)
				refusal.Write(w, r, nonceOf(w), http.StatusGatewayTimeout, 0, gin.H{"error": "plugin did not answer in time"}, refusal.Slow)
				return
			}
			log.Printf("[proxy] error proxying %s %s: %v", r.Method, routeOf(w), err)
			why := refusal.Broken
			if op := (*net.OpError)(nil); errors.As(err, &op) && op.Op == "dial" {
				why = refusal.Down // never connected, so nothing was sent
			}
			refusal.Write(w, r, nonceOf(w), http.StatusBadGateway, 0, gin.H{"error": "plugin unavailable"}, why)
		},
	}
	return proxy
}

// SetLimitsSource makes src the source of every plugin's limits, from the
// next registration or refresh on. Call it before plugins register.
func (d *Dispatcher) SetLimitsSource(src LimitsSource) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.limits = src
}

// AddRoutes registers a plugin's routes in the dispatch table and sets up its
// rate limiters, bulkhead and breaker from its limits. Calling it again for
// the same pluginID replaces the plugin's existing routes. pluginType
// ("internal" or "public") selects the default rate when the plugin has no
// rate of its own.
func (d *Dispatcher) AddRoutes(pluginID, pluginName, pluginType string, routes []manifest.Route) {
	// Resolved before taking the lock: the source may read the store, and
	// every request takes this lock to match its route.
	d.mu.RLock()
	src := d.limits
	d.mu.RUnlock()
	limits, ownRate := src(pluginName)

	d.mu.Lock()
	defer d.mu.Unlock()
	d.removeRoutes(pluginID)
	d.returned(pluginName)
	for _, r := range routes {
		d.routes = append(d.routes, routeEntry{
			pluginID:   pluginID,
			pluginName: pluginName,
			method:     strings.ToUpper(r.Method),
			pattern:    r.Path,
			public:     r.Public,
			accounts:   r.Accounts,
			permission: r.Permission,
		})
	}
	// A registration starts afresh: new buckets, whatever was there before.
	delete(d.instances, pluginID)
	d.applyLimits(pluginID, instance{name: pluginName, pluginType: pluginType}, limits, ownRate)
}

// RefreshLimits re-resolves pluginName's limits and applies them to every
// registered instance of it, for the next request. In-flight requests keep
// the bulkhead slot they hold; a breaker keeps its state; a rate limiter is
// rebuilt only if its rate or burst changed, so saving a timeout does not
// hand every caller a fresh burst.
func (d *Dispatcher) RefreshLimits(pluginName string) {
	d.mu.RLock()
	src := d.limits
	d.mu.RUnlock()
	limits, ownRate := src(pluginName)

	d.mu.Lock()
	defer d.mu.Unlock()
	for id, inst := range d.instances {
		if inst.name == pluginName {
			d.applyLimits(id, inst, limits, ownRate)
		}
	}
}

// RefreshAllLimits is RefreshLimits for every registered plugin — after a
// change to the default every plugin inherits from.
func (d *Dispatcher) RefreshAllLimits() {
	for _, name := range d.instanceNames() {
		d.RefreshLimits(name)
	}
}

func (d *Dispatcher) instanceNames() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	seen := map[string]bool{}
	var names []string
	for _, inst := range d.instances {
		if !seen[inst.name] {
			seen[inst.name] = true
			names = append(names, inst.name)
		}
	}
	return names
}

// RunningLimits is what pluginName's instances run under now, after the
// public scaling, for the dashboard. ok is false when none is registered.
func (d *Dispatcher) RunningLimits(pluginName string) (limits config.Limits, ok bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, inst := range d.instances {
		if inst.name == pluginName {
			l := inst.limits
			l.RatePerSec, l.RateBurst = inst.rate, inst.burst
			l.TenantRatePerSec, l.TenantRateBurst = inst.tenantRate, inst.tenantBurst
			return l, true
		}
	}
	return config.Limits{}, false
}

// applyLimits sets pluginID's limiters, bulkhead limit and breaker settings.
// prev is the instance as it was, with zero rates when it is new. Called with
// d.mu held.
func (d *Dispatcher) applyLimits(pluginID string, prev instance, limits config.Limits, ownRate bool) {
	inst := instance{name: prev.name, pluginType: prev.pluginType, limits: limits}
	inst.rate, inst.burst = limits.RatePerSec, limits.RateBurst
	inst.tenantRate, inst.tenantBurst = limits.TenantRatePerSec, limits.TenantRateBurst
	// "public" plugins default to 1/10th rate unless given a rate of their
	// own, and the per-tenant sub-limit scales with it, so it never exceeds
	// the budget it is meant to divide.
	if prev.pluginType == "public" && !ownRate {
		inst.rate, inst.burst = inst.rate/10, inst.burst/10
		inst.tenantRate, inst.tenantBurst = inst.tenantRate/10, inst.tenantBurst/10
	}
	// A bucket holding less than one token never lets a request through.
	inst.burst = max(inst.burst, 1)
	if inst.tenantRate > 0 {
		inst.tenantBurst = max(inst.tenantBurst, 1)
	}

	if d.pluginRL[pluginID] == nil || inst.rate != prev.rate || inst.burst != prev.burst {
		d.pluginRL[pluginID] = protection.NewRateLimiter(inst.rate, inst.burst)
	}
	// Per-tenant sub-limit is opt-in (tenant_rate_per_sec).
	if inst.tenantRate > 0 {
		if d.tenantRL[pluginID] == nil || inst.tenantRate != prev.tenantRate || inst.tenantBurst != prev.tenantBurst {
			d.tenantRL[pluginID] = protection.NewRateLimiter(inst.tenantRate, inst.tenantBurst)
		}
	} else {
		delete(d.tenantRL, pluginID)
	}
	d.bh.Configure(pluginID, limits.BulkheadMax)
	d.cb.Configure(pluginID, limits.CBThreshold, limits.CBResetTimeout)
	d.instances[pluginID] = inst
}

// ProtectionStatus is a per-plugin snapshot of the protection layers'
// current state, for the gateway dashboard.
type ProtectionStatus struct {
	CircuitState   string  `json:"circuit_state"`
	BulkheadActive int     `json:"bulkhead_active"`
	BulkheadMax    int     `json:"bulkhead_max"`
	RateTokens     float64 `json:"rate_tokens"`
	RateBurst      float64 `json:"rate_burst"`
}

// ProtectionStatus returns the current circuit breaker, bulkhead, and rate
// limiter state for a plugin.
func (d *Dispatcher) ProtectionStatus(pluginID string) ProtectionStatus {
	d.mu.RLock()
	rl := d.pluginRL[pluginID]
	d.mu.RUnlock()

	ps := ProtectionStatus{
		CircuitState:   d.cb.State(pluginID),
		BulkheadActive: d.bh.Active(pluginID),
		BulkheadMax:    d.bh.MaxFor(pluginID),
	}
	if rl != nil {
		ps.RateTokens = rl.Tokens(pluginID)
		ps.RateBurst = rl.Burst()
	}
	return ps
}

// ResetCircuitBreaker manually closes a plugin's circuit breaker — an operator
// action from the gateway dashboard.
func (d *Dispatcher) ResetCircuitBreaker(pluginID string) {
	d.cb.Reset(pluginID)
}

// RunTenantLimiterSweep periodically evicts idle tenant entries from every
// plugin's per-tenant rate limiter, so a gateway that's been up for a long
// time doesn't accumulate an ever-growing map of tenants that stopped being
// active. Intended to run as a goroutine for the process lifetime; returns
// when ctx is done.
func (d *Dispatcher) RunTenantLimiterSweep(ctx context.Context, interval, maxIdle time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.mu.RLock()
			limiters := make([]*protection.RateLimiter, 0, len(d.tenantRL))
			for _, rl := range d.tenantRL {
				limiters = append(limiters, rl)
			}
			d.mu.RUnlock()
			for _, rl := range limiters {
				rl.EvictIdle(maxIdle)
			}
		}
	}
}

// RemoveRoutes drops all routes and the rate limiter for a plugin that is not
// coming back. One that is only stopping leaves (Leave).
func (d *Dispatcher) RemoveRoutes(pluginID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.removeRoutes(pluginID)
	delete(d.away, pluginID)
	d.dropState(pluginID)
}

// dropState forgets a plugin's limiters and limits; d.mu held.
func (d *Dispatcher) dropState(pluginID string) {
	delete(d.pluginRL, pluginID)
	delete(d.tenantRL, pluginID)
	delete(d.instances, pluginID)
	d.bh.Forget(pluginID)
	d.cb.Forget(pluginID)
}

func (d *Dispatcher) removeRoutes(pluginID string) {
	// A new slice, not d.routes[:0]: compacting in place would rewrite the
	// array under anyone still reading the old one.
	filtered := make([]routeEntry, 0, len(d.routes))
	for _, r := range d.routes {
		if r.pluginID != pluginID {
			filtered = append(filtered, r)
		}
	}
	d.routes = filtered
}

// match returns a copy of the route that answers, or nil. A copy, because the
// caller goes on using it after the lock is gone: a pointer into the table
// could become another route, with another permission, half-way through a
// request when a plugin registers or leaves.
func (d *Dispatcher) match(method, path string) *routeEntry {
	d.mu.RLock()
	defer d.mu.RUnlock()
	for i := range d.routes {
		r := &d.routes[i]
		if methodMatch(r.method, method) && r.pattern == path && d.answered(r) {
			found := *r
			return &found
		}
	}
	for i := range d.routes {
		r := &d.routes[i]
		if !methodMatch(r.method, method) || !d.answered(r) {
			continue
		}
		// gin-style :param segments match any single segment
		if patternMatch(r.pattern, path) {
			found := *r
			return &found
		}
		prefix := strings.TrimSuffix(r.pattern, "/*")
		if prefix != r.pattern && strings.HasPrefix(path, prefix) {
			found := *r
			return &found
		}
	}
	return nil
}

// answered is false for a route whose plugin left too long ago; d.mu held.
func (d *Dispatcher) answered(r *routeEntry) bool {
	_, tooLong := d.isAway(r.pluginID)
	return !tooLong
}

func methodMatch(pattern, method string) bool {
	return pattern == "*" || pattern == method
}

// patternMatch matches a gin-style pattern (with :param) against a concrete path.
func patternMatch(pattern, path string) bool {
	pp := strings.Split(strings.Trim(pattern, "/"), "/")
	cp := strings.Split(strings.Trim(path, "/"), "/")
	if len(pp) != len(cp) {
		return false
	}
	for i := range pp {
		if strings.HasPrefix(pp[i], ":") {
			continue // param matches any segment
		}
		if pp[i] != cp[i] {
			return false
		}
	}
	return true
}

// IsPublic returns true if the matched route is public (no token required).
func (d *Dispatcher) IsPublic(method, path string) bool {
	entry := d.match(method, path)
	return entry != nil && entry.public
}

// IsRoutable reports whether some registered plugin route already covers
// method+path — the ordinary case. When false, the request may still be a
// custom-domain request whose Host carries the tenant instead of the path;
// see middleware.ResolveCustomDomain, which rewrites the path before this
// would otherwise 404.
func (d *Dispatcher) IsRoutable(method, path string) bool {
	return d.match(method, path) != nil
}

// FindDomainSurface exposes the registry's plugin-surface lookup (see
// registry.FindByDomainSurface) — where a resolved custom-domain request should
// be rewritten to, and whether that surface takes its tenant from the session
// rather than from a slug in the URL.
func (d *Dispatcher) FindDomainSurface(surface string) (manifest.DomainSurface, bool) {
	if _, declared, ok := d.reg.FindByDomainSurface(surface); ok {
		return declared, true
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	for id, a := range d.away {
		if _, tooLong := d.isAway(id); tooLong {
			continue
		}
		for _, s := range a.surfaces {
			if s.Surface == surface {
				return s, true // the plugin is back in a moment
			}
		}
	}
	return manifest.DomainSurface{}, false
}

// authorized reports whether the resolved identity (fresh
// from introspection) satisfies entry's declared permission: either the
// permission itself (wildcards honored) or platform_admin, since platform
// admins act across tenants by design and may hold no tenant role — and thus no
// tenant-scoped permissions — at all. Callers only invoke this when
// entry.permission != "" (an empty permission means "any authenticated user").
func authorized(id *auth.Identity, entry *routeEntry) bool {
	if id == nil {
		return false
	}
	if id.UserType == "platform_admin" {
		return true
	}
	return middleware.PermissionAllowed(id.Permissions, entry.permission)
}

// Dispatch is the Gin catch-all handler. It matches the request to a plugin,
// runs the protection layers, injects tenant headers, starts a trace span, and
// proxies the request (streaming, or hijacked for WebSocket). It records metrics
// and a structured log line for every request.
func (d *Dispatcher) Dispatch(c *gin.Context) {
	start := time.Now()
	path := c.Request.URL.Path
	method := c.Request.Method
	requestID := c.GetHeader("X-Request-ID")
	if requestID == "" {
		requestID = uuid.New().String()
		c.Request.Header.Set("X-Request-ID", requestID)
		c.Header("X-Request-ID", requestID)
	}

	// Layer 1: firewall
	if protection.IsRouteBlocked(path) {
		protection.RequestsRejected.WithLabelValues("_firewall", "blocked").Inc()
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	entry := d.match(method, path)
	if d.Away(method, path) {
		d.RefuseAway(c) // it left since the sign-in was checked
		return
	}
	if entry == nil {
		if home := d.homeFor(c); home != "" {
			c.Redirect(http.StatusFound, home)
			return
		}
		c.JSON(http.StatusNotFound, gin.H{"error": "no plugin handles this route"})
		return
	}
	plugin := entry.pluginName
	route := loggedPath(entry.pattern, path)
	c.Set(routeKey, route)

	// An account reaches only the routes opened to accounts: a route written
	// for staff with no permission declared would otherwise take any caller
	// with a valid token, and a student has one.
	if id := middleware.IdentityFrom(c); id != nil && id.UserType == middleware.UserTypeAccount && !entry.public && !entry.accounts {
		protection.RequestsRejected.WithLabelValues(plugin, "forbidden").Inc()
		c.JSON(http.StatusForbidden, gin.H{"error": "not open to student and guardian accounts", "code": "not_for_accounts"})
		return
	}

	// Authorization: a non-public route declaring a permission requires the
	// caller's verified claims to satisfy it. Auth middleware has already run,
	// so claims are present for protected routes.
	if !entry.public && entry.permission != "" && !authorized(middleware.IdentityFrom(c), entry) {
		protection.RequestsRejected.WithLabelValues(plugin, "forbidden").Inc()
		c.JSON(http.StatusForbidden, gin.H{"error": "missing permission: " + entry.permission})
		return
	}

	pluginEntry, ok := d.reg.Get(entry.pluginID)
	if !ok || !pluginEntry.Alive {
		protection.RequestsRejected.WithLabelValues(plugin, "unavailable").Inc()
		refuse(c, http.StatusServiceUnavailable, 0, gin.H{"error": "plugin unavailable"}, refusal.Down)
		return
	}

	// Maintenance: the plugin is up, and must not be reached.
	//
	// Structural work on its tables is only safe with nothing serving requests
	// against them, and the alternative — stopping the plugin — costs its
	// registration and, with hot reload, starts an eviction fight. Checked
	// before the rate limiter and the bulkhead deliberately: a request that is
	// going to be refused should not first spend anyone's budget.
	if w, inMaintenance := d.reg.MaintenanceFor(plugin); inMaintenance {
		protection.RequestsRejected.WithLabelValues(plugin, "maintenance").Inc()
		// Retry-After in seconds, from the window's own expiry, so a client
		// backs off for as long as this will actually last rather than guessing.
		refuse(c, http.StatusServiceUnavailable, atLeastOne(time.Until(w.Until)), gin.H{
			"error":  "plugin under maintenance",
			"reason": w.Reason,
			"until":  w.Until.UTC().Format(time.RFC3339),
		}, refusal.Down)
		return
	}

	// Layer 2: rate limiter — plugin-wide budget, then (if configured) each
	// tenant's own sub-limit within it. The plugin-wide check runs first so a
	// plugin already at its overall budget rejects before spending any
	// tenant-limiter bookkeeping.
	d.mu.RLock()
	rl := d.pluginRL[entry.pluginID]
	trl := d.tenantRL[entry.pluginID]
	requestTimeout := d.instances[entry.pluginID].limits.RequestTimeout
	d.mu.RUnlock()
	if rl != nil && !rl.Allow(entry.pluginID) {
		protection.RequestsRejected.WithLabelValues(plugin, "rate_limit").Inc()
		// The budget is everybody's, not this caller's: a crowd, to a person.
		refuse(c, http.StatusTooManyRequests, rl.Wait(entry.pluginID), gin.H{"error": "rate limit exceeded"}, refusal.Crowded)
		return
	}
	// Public routes carry no verified tenant identity — there's nothing to
	// key a per-tenant limit on, so only protected routes get this layer.
	if trl != nil {
		if id := middleware.IdentityFrom(c); id != nil && id.TenantID != "" {
			if !trl.Allow(entry.pluginID + ":" + id.TenantID) {
				protection.RequestsRejected.WithLabelValues(plugin, "tenant_rate_limit").Inc()
				refuse(c, http.StatusTooManyRequests, trl.Wait(entry.pluginID+":"+id.TenantID), gin.H{"error": "rate limit exceeded for this shop"}, refusal.Crowded)
				return
			}
		}
	}

	// Layer 3: bulkhead. A moment in line first: most bursts are over in
	// milliseconds, and a refusal costs the caller seconds.
	if err := d.bh.AcquireWithin(c.Request.Context(), entry.pluginID, d.wait); err != nil {
		protection.RequestsRejected.WithLabelValues(plugin, "bulkhead").Inc()
		refuse(c, http.StatusServiceUnavailable, busyRetryAfter, gin.H{"error": "plugin busy"}, refusal.Crowded)
		return
	}
	defer d.bh.Release(entry.pluginID)

	// Layer 4: circuit breaker
	if err := d.cb.Allow(entry.pluginID); err != nil {
		protection.RequestsRejected.WithLabelValues(plugin, "circuit_breaker").Inc()
		refuse(c, http.StatusServiceUnavailable, d.cb.RetryIn(entry.pluginID), gin.H{"error": "service temporarily unavailable"}, refusal.Down)
		return
	}

	// The hostname the browser asked for. Injected before the tenant headers
	// and outside their identity check: the director is about to overwrite Host
	// with the plugin's address, and a public route — which resolves no
	// identity — is the main thing that needs this.
	middleware.InjectForwardedHost(c)

	// inject trusted tenant headers (claims set by auth middleware; nil for public routes)
	//
	// The schema is derived per plugin, not taken from the identity: the identity
	// carries the tenant's base schema, and each plugin owns a schema of its own
	// under it. Deriving it here — the one place Core knows both the tenant and
	// which plugin the request is going to — is what keeps a plugin's database
	// role unable to name another plugin's tables.
	schema := ""
	nav := ""
	if id := middleware.IdentityFrom(c); id != nil {
		schema = manifest.TenantSchemaFor(id.SchemaName, plugin, pluginEntry.Manifest.TenantSchema)
		// The suite's menu, assembled here for the same reason the schema is:
		// this is the one place that knows both the caller and every plugin.
		// Only for requests a person is making — an API client has no sidebar,
		// and encoding one onto every proxied call would be work nobody reads.
		if wantsNav(c) {
			nav = encodeNav(buildNav(d.reg.List(), id.Permissions, id.Features))
		}
	}
	middleware.InjectTenantHeaders(c, schema, nav)

	// Signed last, over everything Core injected, for this plugin only: a
	// plugin that verifies can then refuse a request that did not come
	// through here, and one captured on its way to another plugin.
	if s := d.signer.Get(); s != nil {
		if err := s.Sign(c.Request, plugin); err != nil {
			log.Printf("[proxy] signing headers for %s: %v", plugin, err)
			protection.RequestsRejected.WithLabelValues(plugin, "sign").Inc()
			c.JSON(http.StatusInternalServerError, gin.H{"error": "could not sign the request"})
			return
		}
	}

	tenantID := c.Request.Header.Get(middleware.HeaderTenantID)

	// start a span for the proxied request; propagate trace context to the plugin
	ctx, span := tracing.Tracer().Start(c.Request.Context(), "proxy "+plugin,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			tracing.PluginAttr(plugin),
			attribute.String("http.method", method),
			attribute.String("http.route", entry.pattern),
			attribute.String("tenant.id", tenantID),
		),
	)
	defer span.End()
	req := c.Request.WithContext(ctx)
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(req.Header))

	protection.RequestsInFlight.WithLabelValues(plugin).Inc()
	defer protection.RequestsInFlight.WithLabelValues(plugin).Dec()

	// WebSocket upgrade → hijack proxy
	if isWebSocketUpgrade(req) {
		d.proxyWebSocket(c, pluginEntry)
		d.cb.RecordSuccess(entry.pluginID)
		protection.RequestsTotal.WithLabelValues(plugin, "WS", "websocket").Inc()
		return
	}

	// HTTP → streaming reverse proxy, under this plugin's request timeout —
	// until the plugin starts answering, not for the whole exchange (see
	// headerDeadline). WebSocket above is exempt: it upgrades, and then runs
	// for as long as the conversation does.
	req, deadline := withHeaderDeadline(req, requestTimeout)
	defer deadline.done()
	rec := &statusRecorder{ResponseWriter: c.Writer, status: http.StatusOK, onHeader: deadline.stop, nonce: secheaders.Nonce(c), route: route}
	secheaders.ForPlugin(c.Writer.Header())
	pluginEntry.Proxy.ServeHTTP(rec, req)
	span.SetAttributes(attribute.Int("http.status_code", rec.status))

	duration := time.Since(start)
	// The breaker counts silence, not the status. A plugin that answers 503 —
	// a feature switched off, a provider that is down — is up, and those
	// answers can be drawn from its public routes by anybody: counted, five of
	// them would shut the whole plugin for everyone. A caller who hung up says
	// nothing about the plugin either way.
	switch {
	case rec.callerCut:
	case rec.noAnswer == nil:
		d.cb.RecordSuccess(entry.pluginID)
	case c.Request.Context().Err() == nil:
		d.cb.RecordFailure(entry.pluginID)
	}
	protection.CircuitBreakerState.WithLabelValues(plugin).Set(d.cb.StateMetric(entry.pluginID))

	protection.RequestsTotal.WithLabelValues(plugin, method, protection.StatusClass(rec.status)).Inc()
	protection.RequestDuration.WithLabelValues(plugin, method).Observe(duration.Seconds())
	protection.LogRequest(protection.RequestLog{
		PluginID: entry.pluginID, TenantID: tenantID,
		Path: route, Method: method, Status: rec.status,
		Duration: duration, RequestID: requestID,
	})
}

func routeOf(w http.ResponseWriter) string {
	if rec, ok := w.(*statusRecorder); ok {
		return rec.route
	}
	return "(no route)"
}

// statusRecorder captures the response status for logging / circuit breaker.
type statusRecorder struct {
	gin.ResponseWriter
	status  int
	written bool
	// onHeader runs when the response headers go out: the plugin has started
	// answering, and its request timeout no longer applies.
	onHeader func()
	// nonce is the response's CSP nonce, for the page ProxyFor's error handler
	// writes when the plugin gave no answer.
	nonce string
	// route is what the log calls the request (loggedPath).
	route string
	// noAnswer is why the plugin gave no answer: it could not be reached, hung
	// up, or ran past its request timeout. Nil when it answered, whatever the
	// status.
	noAnswer error
	// callerCut is set when the request stopped short on the caller's side,
	// which says nothing about the plugin.
	callerCut bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.written {
		r.status = code
		r.written = true
		if r.onHeader != nil {
			r.onHeader()
		}
	}
	r.ResponseWriter.WriteHeader(code)
}

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") &&
		strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

// proxyWebSocket hijacks the client connection and pipes it to the plugin,
// preserving full-duplex WebSocket traffic.
func (d *Dispatcher) proxyWebSocket(c *gin.Context, entry *registry.PluginEntry) {
	target := entry.Target

	// dial the plugin
	pluginConn, err := net.DialTimeout("tcp", target.Host, 10*time.Second)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "cannot reach plugin"})
		return
	}
	defer pluginConn.Close()

	// hijack the client connection
	hj, ok := c.Writer.(http.Hijacker)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "hijack unsupported"})
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	// replay the (modified) handshake request to the plugin
	if err := c.Request.Write(pluginConn); err != nil {
		return
	}

	// bidirectional copy
	errc := make(chan error, 2)
	go func() { _, e := io.Copy(pluginConn, clientConn); errc <- e }()
	go func() { _, e := io.Copy(clientConn, pluginConn); errc <- e }()
	<-errc
}

// wantsNav reports whether this request is a page a person will look at.
//
// Same test as the login redirect, and for the same reason: guessing from user
// agents would be a rule nobody could predict. A plugin serving HTML asks for
// HTML.
// homeFor is where a signed-in person opening the bare origin belongs: the
// first page of the suite's menu they can open. "" when this is not that
// request, or there is nowhere to send them.
//
// Nothing owns "/" unless a plugin declares it, and the sign-in page sends
// anyone who reached it directly — with no page to return to — to "/". They
// were signed in and then shown {"error":"no plugin handles this route"},
// which reads as a failed sign-in. Only a browser's GET of "/" is answered
// this way, and only when no route matched, so a plugin that does own "/" —
// a tenant's website on its own domain — still gets it, and an API client
// still gets its 404.
func (d *Dispatcher) homeFor(c *gin.Context) string {
	if c.Request.URL.Path != "/" || !wantsNav(c) {
		return ""
	}
	id := middleware.IdentityFrom(c)
	if id == nil {
		return ""
	}
	nav := buildNav(d.reg.List(), id.Permissions, id.Features)
	if len(nav) == 0 {
		return ""
	}
	return nav[0].Href
}

func wantsNav(c *gin.Context) bool {
	if c.Request.Method != http.MethodGet {
		return false
	}
	return strings.Contains(c.Request.Header.Get("Accept"), "text/html")
}

// stripCORSHeaders removes every Access-Control-* header a plugin sent.
func stripCORSHeaders(h http.Header) {
	for k := range h {
		if strings.HasPrefix(k, "Access-Control-") {
			delete(h, k)
		}
	}
}
