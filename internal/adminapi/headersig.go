package adminapi

import (
	"net/http"
	"sort"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/headersig"
	"github.com/msrsiddik/apicorex/internal/registry"
	"github.com/msrsiddik/apicorex/internal/store"
)

// SigningRegistry is what the signing screen needs from the registry, apart
// from Registry: what each plugin reports about checking the signature.
type SigningRegistry interface {
	SigningByName(name string) (registry.SigningState, bool)
}

// SetHeaderSigning connects the signing screen: holder is the signer the
// dispatcher uses (a rotation swaps it), info describes its key, and persisted
// says whether the key is kept in the store — false when Core runs on a key
// that lives only in memory, which a rotation cannot fix.
func (h *Handlers) SetHeaderSigning(holder *headersig.Holder, info store.SigningKeyInfo, persisted bool) {
	h.sigMu.Lock()
	defer h.sigMu.Unlock()
	h.sigHolder, h.sigInfo, h.sigPersisted = holder, info, persisted
}

type signingPluginView struct {
	Plugin string `json:"plugin"`
	registry.SigningState
	// Verifies is false for a plugin that reports nothing: it does not check
	// the signature, so enforce mode does not protect it.
	Verifies bool `json:"verifies"`
}

func (h *Handlers) getHeaderSigning(c *gin.Context) {
	mode, err := h.store.HeaderSigningMode(c.Request.Context())
	if err != nil {
		fail(c, err)
		return
	}
	out := gin.H{"mode": mode, "signing": h.sigHolder.Get() != nil, "persisted": h.sigPersisted}
	if h.sigHolder.Get() != nil {
		h.sigMu.Lock()
		out["key"] = h.sigInfo
		h.sigMu.Unlock()
	}
	plugins := []signingPluginView{}
	if sr, ok := h.reg.(SigningRegistry); ok {
		for _, n := range h.reg.Names() {
			st, _ := sr.SigningByName(n)
			plugins = append(plugins, signingPluginView{Plugin: n, SigningState: st, Verifies: st.Mode != ""})
		}
	}
	sort.Slice(plugins, func(i, j int) bool { return plugins[i].Plugin < plugins[j].Plugin })
	out["plugins"] = plugins
	c.JSON(http.StatusOK, out)
}

// setHeaderSigningMode switches what Core asks of plugins. Enforce while a
// running plugin still reports failures is refused unless forced: those
// requests would start failing the moment the plugin hears the new mode.
func (h *Handlers) setHeaderSigningMode(c *gin.Context) {
	var req struct {
		Mode  string `json:"mode"`
		Force bool   `json:"force"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || !headersig.ValidMode(req.Mode) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "mode must be report or enforce"})
		return
	}
	if req.Mode == headersig.ModeEnforce {
		if h.sigHolder.Get() == nil {
			c.JSON(http.StatusConflict, gin.H{"error": "Core has no signing key, so there is nothing to enforce"})
			return
		}
		if sr, ok := h.reg.(SigningRegistry); ok && !req.Force {
			var failing []string
			for _, n := range h.reg.Names() {
				if st, _ := sr.SigningByName(n); st.Failed > 0 {
					failing = append(failing, n)
				}
			}
			if len(failing) > 0 {
				sort.Strings(failing)
				c.JSON(http.StatusConflict, gin.H{
					"error":   "these plugins have refused-to-verify requests since they started; enforce would turn them away",
					"failing": failing,
				})
				return
			}
		}
	}
	if err := h.store.SetHeaderSigningMode(c.Request.Context(), req.Mode, actor(c)); err != nil {
		fail(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"mode": req.Mode})
}

// rotateHeaderSigningKey makes a new signing key: advertised now, signing
// after the rotation grace (see store.RotateHeaderSigningKey).
func (h *Handlers) rotateHeaderSigningKey(c *gin.Context) {
	if h.sigHolder == nil || !h.sigPersisted {
		c.JSON(http.StatusConflict, gin.H{"error": "Core's signing key lives only in memory (no CORE_MASTER_KEY); set the master key and restart instead"})
		return
	}
	h.sigMu.Lock()
	defer h.sigMu.Unlock()
	s, info, err := h.store.RotateHeaderSigningKey(c.Request.Context(), actor(c))
	if err != nil {
		fail(c, err)
		return
	}
	h.sigHolder.Set(s)
	h.sigInfo = info
	c.JSON(http.StatusOK, gin.H{"key": info})
}
