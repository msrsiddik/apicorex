package adminapi

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/store"
)

type pluginKeysView struct {
	Plugin     string `json:"plugin"`
	Registered bool   `json:"registered"`
	// Auth is how the running plugin registered: "own", "shared", or ""
	// when it is not registered.
	Auth string            `json:"auth"`
	Keys []store.PluginKey `json:"keys"`
	// InternalCalls is who has called the plugin's internal routes since it
	// started ("core", plugin names, "shared", "refused"); absent when the
	// plugin reports nothing (it does not name its callers yet).
	InternalCalls map[string]int64 `json:"internal_calls,omitempty"`
}

// InternalCallsRegistry is what the keys screen reads about internal-route
// callers, apart from Registry.
type InternalCallsRegistry interface {
	InternalCallsByName(name string) (map[string]int64, bool)
}

// sharedKeyBlockers lists why turning the shared key off would break
// something now: a plugin that registered with it, a plugin whose internal
// routes have been called with it, and Identity when it has never accepted
// Core's signed introspection (Core then stops sending the shared key it
// still relies on).
func (h *Handlers) sharedKeyBlockers() []string {
	var out []string
	ic, _ := h.reg.(InternalCallsRegistry)
	for _, n := range h.reg.Names() {
		if auth, ok := h.reg.AuthByName(n); ok && auth == "shared" {
			out = append(out, n+" registers with it")
		}
		if ic == nil {
			continue
		}
		calls, _ := ic.InternalCallsByName(n)
		if calls["shared"] > 0 {
			out = append(out, fmt.Sprintf("%s's internal routes were called with it %d times since it started", n, calls["shared"]))
		}
		if n == "identity" && calls["core"] == 0 {
			out = append(out, "identity has not yet accepted Core's signed introspection")
		}
	}
	sort.Strings(out)
	return out
}

func (h *Handlers) listKeys(c *gin.Context) {
	ctx := c.Request.Context()
	keys, err := h.store.ListPluginKeys(ctx)
	if err != nil {
		fail(c, err)
		return
	}
	accept, err := h.store.AcceptSharedKey(ctx)
	if err != nil {
		fail(c, err)
		return
	}
	byPlugin := map[string]*pluginKeysView{}
	view := func(name string) *pluginKeysView {
		if v, ok := byPlugin[name]; ok {
			return v
		}
		v := &pluginKeysView{Plugin: name, Keys: []store.PluginKey{}}
		if auth, ok := h.reg.AuthByName(name); ok {
			v.Registered, v.Auth = true, auth
		}
		if ic, ok := h.reg.(InternalCallsRegistry); ok {
			v.InternalCalls, _ = ic.InternalCallsByName(name)
		}
		byPlugin[name] = v
		return v
	}
	for _, n := range h.reg.Names() {
		view(n)
	}
	for _, k := range keys {
		v := view(k.Plugin)
		v.Keys = append(v.Keys, k)
	}
	out := make([]*pluginKeysView, 0, len(byPlugin))
	for _, v := range byPlugin {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Plugin < out[j].Plugin })
	c.JSON(http.StatusOK, gin.H{"accept_shared": accept, "plugins": out})
}

// issueKey creates a key for a plugin. The response is the only place the
// key ever appears; Core keeps its hash.
func (h *Handlers) issueKey(c *gin.Context) {
	raw, k, err := h.store.IssuePluginKey(c.Request.Context(), c.Param("plugin"), actor(c))
	if err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"key": raw, "issued": k})
}

func (h *Handlers) revokeKey(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid key id"})
		return
	}
	if err := h.store.RevokePluginKey(c.Request.Context(), c.Param("plugin"), id, actor(c)); err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

// setSharedKey turns acceptance of the shared PLUGIN_API_KEY on or off — for
// calls to Core, and, through register and heartbeat replies, for plugins'
// internal routes. Turning it off while anything still uses it is refused
// unless forced (see sharedKeyBlockers).
func (h *Handlers) setSharedKey(c *gin.Context) {
	var req struct {
		Accept bool `json:"accept"`
		Force  bool `json:"force"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	if !req.Accept && !req.Force {
		if still := h.sharedKeyBlockers(); len(still) > 0 {
			c.JSON(http.StatusConflict, gin.H{
				"error":           "the shared key is still in use, and turning it off would lock these out",
				"still_on_shared": still,
			})
			return
		}
	}
	if err := h.store.SetAcceptSharedKey(c.Request.Context(), req.Accept, actor(c)); err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"accept_shared": req.Accept})
}
