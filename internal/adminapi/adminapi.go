// Package adminapi serves the gateway dashboard's config screens: plugin
// database connections, their history, and the audit trail. Every route sits
// behind the dashboard session (see controlplane), and nothing here ever sends
// a stored DSN back — only its redacted form.
package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/clientaddr"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/headersig"
	"github.com/msrsiddik/apicorex/internal/middleware"
	"github.com/msrsiddik/apicorex/internal/registry"
	"github.com/msrsiddik/apicorex/internal/secheaders"
	"github.com/msrsiddik/apicorex/internal/store"
)

// Registry is what the handlers need from Core's plugin registry.
type Registry interface {
	// Names lists the plugins currently registered, so the database screen
	// can show a plugin that has no row of its own yet.
	Names() []string
	// DBStateByName is what a plugin last reported about its pool.
	DBStateByName(name string) (source string, version int64, ok bool)
	// SettingsStateByName is what a plugin last reported about its settings,
	// and the settings its manifest declares.
	SettingsStateByName(name string) (registry.SettingsState, bool)
	// AuthByName is how a registered plugin authenticated: "own" or "shared".
	AuthByName(name string) (string, bool)
}

// Handlers serves the admin config API.
type Handlers struct {
	store *store.Store
	reg   Registry
	// writable is false when the dashboard login is disabled. Reads still
	// work; changing where a plugin connects, or connecting to a host on
	// someone's say-so, needs a login in front of it.
	writable bool
	prober   Prober
	snaps    Snapshots  // nil when store snapshots are off
	prot     Protection // nil until SetProtection
	protBase config.Limits

	// Header signing (headersig.go); sigMu guards sigInfo, which a rotation
	// replaces.
	sigHolder    *headersig.Holder
	sigMu        sync.Mutex
	sigInfo      store.SigningKeyInfo
	sigPersisted bool

	// Browser-origin allowlist (cors.go).
	cors corsState

	// Security headers and CSP reports (secheaders.go).
	secHdr     *secheaders.Headers
	secReports *secheaders.Reports
	flood      floodState
}

// New builds the handlers.
func New(st *store.Store, reg Registry, writable bool, prober Prober) *Handlers {
	return &Handlers{store: st, reg: reg, writable: writable, prober: prober}
}

// Mount registers the routes on the dashboard's session-gated admin group.
func (h *Handlers) Mount(admin *gin.RouterGroup) {
	admin.GET("/db-config", h.listDBConfig)
	admin.GET("/db-config/:plugin/history", h.history)
	admin.GET("/postgres", h.postgres)
	admin.GET("/audit", h.audit)
	admin.GET("/commands/:plugin", h.listCommands)
	admin.GET("/settings", h.listSettings)
	admin.GET("/settings/:plugin/history", h.settingsHistory)
	admin.GET("/settings-requests", h.listSettingsRequests)
	admin.GET("/keys", h.listKeys)
	admin.GET("/header-signing", h.getHeaderSigning)
	admin.GET("/cors", h.getCORS)
	admin.GET("/security-headers", h.getSecurityHeaders)
	admin.GET("/flood-guard", h.getFloodGuard)
	admin.GET("/store/snapshots", h.listSnapshots)
	admin.GET("/protection", h.listProtection)
	admin.GET("/protection/:plugin/history", h.protectionHistory)

	w := admin.Group("", h.requireWritable)
	w.PUT("/db-config/:plugin", h.save)
	w.DELETE("/db-config/:plugin", h.remove)
	w.POST("/db-config/:plugin/rollback", h.rollback)
	w.POST("/db-config/:plugin/test", h.test)
	w.POST("/commands/:plugin", h.queueCommand)
	w.PUT("/settings/:plugin", h.saveSettings)
	w.POST("/settings/:plugin/restore", h.restoreSetting)
	w.POST("/settings-requests/:id/approve", h.approveSettingsRequest)
	w.POST("/settings-requests/:id/reject", h.rejectSettingsRequest)
	w.POST("/keys/:plugin", h.issueKey)
	w.DELETE("/keys/:plugin/:id", h.revokeKey)
	w.PUT("/shared-key", h.setSharedKey)
	w.PUT("/cors", h.setCORS)
	w.PUT("/security-headers", h.setSecurityHeaders)
	w.DELETE("/security-headers/reports", h.clearCSPReports)
	w.PUT("/flood-guard", h.setFloodGuard)
	w.DELETE("/flood-guard/refusals", h.clearFloodRefusals)
	w.PUT("/header-signing/mode", h.setHeaderSigningMode)
	w.POST("/header-signing/rotate", h.rotateHeaderSigningKey)
	w.POST("/store/snapshots", h.takeSnapshot)
	w.PUT("/protection/:plugin", h.saveProtection)
	w.DELETE("/protection/:plugin", h.removeProtection)
	w.POST("/protection/:plugin/rollback", h.rollbackProtection)
	// A copy of the whole store — sealed secrets, client addresses in the
	// audit trail — goes only to a dashboard with a login in front of it.
	w.GET("/store/snapshots/:name", h.downloadSnapshot)
}

func (h *Handlers) requireWritable(c *gin.Context) {
	if !h.writable {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error": "dashboard login is disabled (APICOREX_SECRET is not set), so config cannot be changed from here",
		})
		return
	}
	c.Next()
}

func actor(c *gin.Context) string { return Actor(c) }

// Actor names who made a change, for the audit trail and the log.
//
// A personal platform admin signed in through the console is named, with
// their user id ("console:Rahim Uddin (u-1)@203.0.113.5"). The shared key has
// no person behind it, so for it the address is the most there is to tell one
// session from another ("dashboard@203.0.113.5").
func Actor(c *gin.Context) string {
	ip := clientaddr.IPOf(c)
	if id := middleware.IdentityFrom(c); id != nil && id.UserID != "" {
		name := id.UserID
		if n := strings.TrimSpace(id.FullName); n != "" {
			name = n + " (" + id.UserID + ")"
		}
		return "console:" + name + "@" + ip
	}
	return "dashboard@" + ip
}

// fail maps store errors onto status codes, keeping their messages: they say
// which field was wrong, or that the master key is missing, which is exactly
// what the operator needs to read.
func fail(c *gin.Context, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, store.ErrInvalid):
		status = http.StatusBadRequest
	case errors.Is(err, store.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, store.ErrNoMasterKey), errors.Is(err, store.ErrWrongKey):
		status = http.StatusConflict
	}
	c.JSON(status, gin.H{"error": err.Error()})
}

type poolView struct {
	MaxOpen            int `json:"max_open"`
	MaxIdle            int `json:"max_idle"`
	ConnMaxLifetimeSec int `json:"conn_max_lifetime_s"`
	ConnMaxIdleSec     int `json:"conn_max_idle_s"`
}

func viewOf(e store.EffectiveDBConfig) poolView {
	return poolView{
		MaxOpen:            e.MaxOpen,
		MaxIdle:            e.MaxIdle,
		ConnMaxLifetimeSec: int(e.ConnMaxLifetime.Seconds()),
		ConnMaxIdleSec:     int(e.ConnMaxIdleTime.Seconds()),
	}
}

type pluginView struct {
	Name       string `json:"name"`
	Registered bool   `json:"registered"`
	HasOwnRow  bool   `json:"has_own_row"`
	// DSNSource is "own", "default", or "" when no DSN is set anywhere.
	DSNSource string   `json:"dsn_source"`
	Effective poolView `json:"effective"`
	Version   int64    `json:"version"`
	// Running is what the plugin itself last reported: "core" at
	// RunningVersion, "env" (its own DATABASE_URL, which this screen cannot
	// change), or "" when it reports nothing or is not registered.
	Running        string `json:"running"`
	RunningVersion int64  `json:"running_version"`
}

func (h *Handlers) listDBConfig(c *gin.Context) {
	ctx := c.Request.Context()
	rows, err := h.store.ListDBConfigs(ctx)
	if err != nil {
		fail(c, err)
		return
	}

	registered := map[string]bool{}
	for _, n := range h.reg.Names() {
		registered[n] = true
	}
	own := map[string]bool{}
	names := map[string]bool{}
	for _, r := range rows {
		if r.Plugin != store.DefaultPlugin {
			own[r.Plugin] = true
			names[r.Plugin] = true
		}
	}
	for n := range registered {
		names[n] = true
	}

	plugins := []pluginView{}
	total := 0
	for n := range names {
		// A registered name Core would never store (one the manifest allowed
		// but the store's naming rule does not) is skipped rather than failing
		// the whole screen.
		if store.ValidatePluginName(n) != nil {
			continue
		}
		eff, err := h.store.ResolveDBConfig(ctx, n)
		if err != nil {
			fail(c, err)
			return
		}
		src := ""
		switch eff.DSNSource {
		case store.DefaultPlugin:
			src = "default"
		case n:
			src = "own"
		}
		running, runningVer, _ := h.reg.DBStateByName(n)
		plugins = append(plugins, pluginView{
			Name: n, Registered: registered[n], HasOwnRow: own[n],
			DSNSource: src, Effective: viewOf(eff), Version: eff.Version,
			Running: running, RunningVersion: runningVer,
		})
		// Only plugins that will actually open a pool count against the
		// budget; one with no DSN anywhere opens nothing.
		if src != "" {
			total += eff.MaxOpen
		}
	}
	sort.Slice(plugins, func(i, j int) bool { return plugins[i].Name < plugins[j].Name })

	c.JSON(http.StatusOK, gin.H{
		"has_master_key": h.store.HasMasterKey(),
		"writable":       h.writable,
		"rows":           rows,
		"plugins":        plugins,
		"total_max_open": total,
	})
}

// codeConfirmSwitch is the refusal of a database change that would move
// running plugins without the caller having said it means to.
const codeConfirmSwitch = "confirm_switch_required"

// switchDelaySeconds is about how long a moved plugin takes to swap: one
// heartbeat.
const switchDelaySeconds = 15

// refuseUnconfirmedSwitch answers a change that would move plugins to another
// database while they run, sent without "confirm_switch": true. The plugins
// it would move are listed, so the caller can say exactly that to whoever
// confirms.
func (h *Handlers) refuseUnconfirmedSwitch(c *gin.Context, plugin string) {
	affected, err := h.switchedBy(c.Request.Context(), plugin)
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusBadRequest, gin.H{
		"error": "this change moves running plugins to another database within about 15 seconds, " +
			"and what they write from then on lands there; send \"confirm_switch\": true to go ahead",
		"code":                  codeConfirmSwitch,
		"affected_plugins":      affected,
		"switch_within_seconds": switchDelaySeconds,
	})
}

// switchedBy lists the plugins that take their DSN from plugin's entry: for
// the default, every known plugin without a DSN of its own; for a plugin,
// that plugin.
func (h *Handlers) switchedBy(ctx context.Context, plugin string) ([]string, error) {
	if plugin != store.DefaultPlugin {
		return []string{plugin}, nil
	}
	names, err := h.knownPlugins(ctx)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, n := range names {
		eff, err := h.store.ResolveDBConfig(ctx, n)
		if err != nil {
			return nil, err
		}
		if eff.DSNSource != n {
			out = append(out, n)
		}
	}
	return out, nil
}

// knownPlugins is every plugin registered now or with a row of its own,
// sorted, leaving out names the store would never hold.
func (h *Handlers) knownPlugins(ctx context.Context) ([]string, error) {
	rows, err := h.store.ListDBConfigs(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, r := range rows {
		if r.Plugin != store.DefaultPlugin {
			seen[r.Plugin] = true
		}
	}
	for _, n := range h.reg.Names() {
		seen[n] = true
	}
	out := []string{}
	for n := range seen {
		if store.ValidatePluginName(n) == nil && n != store.DefaultPlugin {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}

// save writes an entry. One that changes the DSN plugins are running on is
// refused unless the body says "confirm_switch": true (see
// refuseUnconfirmedSwitch); a save that keeps the DSN, or sets the one
// already in use, needs nothing.
func (h *Handlers) save(c *gin.Context) {
	var req struct {
		store.DBConfigInput
		ConfirmSwitch bool `json:"confirm_switch"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	ctx := c.Request.Context()
	plugin := c.Param("plugin")
	if !req.ConfirmSwitch {
		moves, err := h.store.SaveSwitchesDatabase(ctx, plugin, req.DBConfigInput)
		if err != nil {
			fail(c, err)
			return
		}
		if moves {
			h.refuseUnconfirmedSwitch(c, plugin)
			return
		}
	}
	cfg, err := h.store.SaveDBConfig(ctx, plugin, req.DBConfigInput, actor(c))
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, cfg)
}

// remove deletes a plugin's own entry, so it inherits the default. When that
// moves it to another database the request must confirm, as for save:
// "confirm_switch": true in a JSON body, or ?confirm_switch=true.
func (h *Handlers) remove(c *gin.Context) {
	ctx := c.Request.Context()
	plugin := c.Param("plugin")
	if !confirmedSwitch(c) {
		moves, err := h.store.DeleteSwitchesDatabase(ctx, plugin)
		if err != nil {
			fail(c, err)
			return
		}
		if moves {
			h.refuseUnconfirmedSwitch(c, plugin)
			return
		}
	}
	if err := h.store.DeleteDBConfig(ctx, plugin, actor(c)); err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

// confirmedSwitch reads confirm_switch from the query or an optional JSON
// body. A body that is not JSON confirms nothing.
func confirmedSwitch(c *gin.Context) bool {
	if v, err := strconv.ParseBool(c.Query("confirm_switch")); err == nil && v {
		return true
	}
	if c.Request.Body == nil || c.Request.ContentLength == 0 {
		return false
	}
	var body struct {
		ConfirmSwitch bool `json:"confirm_switch"`
	}
	if err := json.NewDecoder(io.LimitReader(c.Request.Body, 4096)).Decode(&body); err != nil {
		return false
	}
	return body.ConfirmSwitch
}

func (h *Handlers) history(c *gin.Context) {
	limit, _ := strconv.Atoi(c.Query("limit"))
	v, err := h.store.DBConfigHistory(c.Request.Context(), c.Param("plugin"), limit)
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, v)
}

func (h *Handlers) rollback(c *gin.Context) {
	var req struct {
		Version int64 `json:"version"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Version <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "version required"})
		return
	}
	cfg, err := h.store.RollbackDBConfig(c.Request.Context(), c.Param("plugin"), req.Version, actor(c))
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, cfg)
}

// test checks a connection before it is saved: the DSN typed into the form
// when dsn_action is "set", otherwise what the plugin would connect with now.
//
// It runs from Core, which may not reach the same hosts a plugin does — a
// failure here is worth heeding, a success is not proof. The plugin's own
// check when it reloads is the one that counts.
func (h *Handlers) test(c *gin.Context) {
	var req struct {
		DSNAction string `json:"dsn_action"`
		DSN       string `json:"dsn"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	plugin := c.Param("plugin")
	if err := store.ValidatePluginName(plugin); err != nil {
		fail(c, err)
		return
	}

	dsn := req.DSN
	if req.DSNAction != store.DSNSet {
		eff, err := h.store.EffectiveDBConfig(c.Request.Context(), plugin)
		if err != nil {
			fail(c, err)
			return
		}
		dsn = eff.DSN
	} else if err := store.ValidateDSN(dsn); err != nil {
		fail(c, err)
		return
	}

	res, err := h.prober.Probe(c.Request.Context(), dsn)
	if err != nil {
		// 200 with ok=false: the request worked, the connection did not, and
		// the form shows the driver's message next to the field.
		c.JSON(http.StatusOK, gin.H{"ok": false, "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "result": res})
}

// postgres reports the server's connection limits through the default DSN,
// for the budget on the database screen.
func (h *Handlers) postgres(c *gin.Context) {
	eff, err := h.store.EffectiveDBConfig(c.Request.Context(), store.DefaultPlugin)
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "no default connection string is set"})
		return
	}
	if err != nil {
		fail(c, err)
		return
	}
	res, err := h.prober.Probe(c.Request.Context(), eff.DSN)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"ok": false, "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "result": res})
}

func (h *Handlers) audit(c *gin.Context) {
	limit, _ := strconv.Atoi(c.Query("limit"))
	before, _ := strconv.ParseInt(c.Query("before"), 10, 64)
	entries, err := h.store.ListAudit(c.Request.Context(), limit, before)
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, entries)
}

// queueCommand sends a plugin a restart or reload on its next heartbeat. The
// plugin need not be registered right now — it collects the command when it
// is, within the store's expiry.
func (h *Handlers) queueCommand(c *gin.Context) {
	var req struct {
		Kind string `json:"kind"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	cmd, err := h.store.QueueCommand(c.Request.Context(), c.Param("plugin"), req.Kind, actor(c))
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, cmd)
}

func (h *Handlers) listCommands(c *gin.Context) {
	limit, _ := strconv.Atoi(c.Query("limit"))
	cmds, err := h.store.ListCommands(c.Request.Context(), c.Param("plugin"), limit)
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, cmds)
}
