package adminapi

import (
	"net/http"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/middleware"
)

// corsState is the browser-origin allowlist screen: env is fixed by the
// deployment (CORS_ALLOWED_ORIGINS), saved comes from this dashboard, and the
// policy Core enforces is both together.
type corsState struct {
	mu     sync.Mutex
	policy *middleware.CORSPolicy
	env    []string
}

// SetCORS connects the allowlist screen to the policy the server enforces.
func (h *Handlers) SetCORS(policy *middleware.CORSPolicy, env []string) {
	h.cors.mu.Lock()
	defer h.cors.mu.Unlock()
	h.cors.policy, h.cors.env = policy, env
}

// MergeOrigins is env then saved, without repeats — the list Core enforces.
func MergeOrigins(env, saved []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, l := range [][]string{env, saved} {
		for _, o := range l {
			if o != "" && !seen[o] {
				seen[o] = true
				out = append(out, o)
			}
		}
	}
	return out
}

type corsView struct {
	// Env is fixed by the deployment; the dashboard cannot remove it.
	Env   []string `json:"env"`
	Saved []string `json:"saved"`
	// Effective is what Core answers today. Empty means no browser on
	// another origin can read Core's responses.
	Effective []string `json:"effective"`
	// Any is true when "*" is listed: every origin may read, none with
	// cookies or credentials.
	Any bool `json:"any"`
}

func (h *Handlers) corsView(c *gin.Context) (corsView, bool) {
	saved, err := h.store.CORSOrigins(c.Request.Context())
	if err != nil {
		fail(c, err)
		return corsView{}, false
	}
	h.cors.mu.Lock()
	env := append([]string{}, h.cors.env...)
	h.cors.mu.Unlock()
	if saved == nil {
		saved = []string{}
	}
	eff := MergeOrigins(env, saved)
	v := corsView{Env: env, Saved: saved, Effective: eff}
	for _, o := range eff {
		if o == middleware.AnyOrigin {
			v.Any = true
		}
	}
	return v, true
}

func (h *Handlers) getCORS(c *gin.Context) {
	if v, ok := h.corsView(c); ok {
		c.JSON(http.StatusOK, v)
	}
}

// setCORS replaces the dashboard's origins and applies them at once. Every
// entry must be an origin as a browser sends it (scheme://host[:port]) or
// "*"; one that is not fails the whole save, naming it.
func (h *Handlers) setCORS(c *gin.Context) {
	var req struct {
		Origins []string `json:"origins"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	h.cors.mu.Lock()
	policy, env := h.cors.policy, h.cors.env
	h.cors.mu.Unlock()
	if policy == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "the origin allowlist is not connected"})
		return
	}
	var bad []string
	clean := []string{}
	seen := map[string]bool{}
	for _, o := range req.Origins {
		if strings.TrimSpace(o) == "" {
			continue
		}
		n, err := middleware.NormalizeOrigin(o)
		if err != nil {
			bad = append(bad, err.Error())
			continue
		}
		if !seen[n] {
			seen[n] = true
			clean = append(clean, n)
		}
	}
	if len(bad) > 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": strings.Join(bad, "; ")})
		return
	}
	if err := h.store.SetCORSOrigins(c.Request.Context(), clean, actor(c)); err != nil {
		fail(c, err)
		return
	}
	policy.Set(MergeOrigins(env, clean))
	if v, ok := h.corsView(c); ok {
		c.JSON(http.StatusOK, v)
	}
}
