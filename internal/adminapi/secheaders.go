package adminapi

import (
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/secheaders"
	"github.com/msrsiddik/apicorex/internal/store"
)

// enforceQuiet is how long the CSP reports must have been quiet before the
// dashboard switches to enforce without being forced: a violation in that
// window is something enforce would break.
const enforceQuiet = time.Hour

// SetSecurityHeaders connects the security-headers screen.
func (h *Handlers) SetSecurityHeaders(hdr *secheaders.Headers, reports *secheaders.Reports) {
	h.secHdr, h.secReports = hdr, reports
}

func (h *Handlers) getSecurityHeaders(c *gin.Context) {
	if h.secHdr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "security headers are not connected"})
		return
	}
	s := h.secHdr.Get()
	viol, dropped := h.secReports.Snapshot()
	c.JSON(http.StatusOK, gin.H{
		"csp_mode":     s.CSPMode,
		"hsts":         s.HSTS,
		"default_hsts": secheaders.DefaultHSTS,
		"violations":   viol,
		"dropped":      dropped,
		"recent":       h.secReports.Since(time.Now().Add(-enforceQuiet)),
	})
}

// hstsValue is max-age=N with the optional includeSubDomains and preload, in
// any order, separated by semicolons.
var hstsValue = regexp.MustCompile(`(?i)^max-age=\d{1,9}(\s*;\s*(includesubdomains|preload))*\s*;?$`)

// setSecurityHeaders changes the CSP mode and/or the HSTS value. Enforce is
// refused while the reports show recent violations — those pages would break
// — unless forced.
func (h *Handlers) setSecurityHeaders(c *gin.Context) {
	if h.secHdr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "security headers are not connected"})
		return
	}
	var req struct {
		CSPMode *string `json:"csp_mode"`
		HSTS    *string `json:"hsts"`
		Force   bool    `json:"force"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	s := h.secHdr.Get()
	if req.CSPMode != nil {
		m := *req.CSPMode
		if !secheaders.ValidMode(m) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "csp_mode must be report, enforce or off"})
			return
		}
		if m == secheaders.ModeEnforce && s.CSPMode != secheaders.ModeEnforce && !req.Force {
			if n := h.secReports.Since(time.Now().Add(-enforceQuiet)); n > 0 {
				c.JSON(http.StatusConflict, gin.H{
					"error":  "pages reported CSP violations in the last hour; enforcing would break them",
					"recent": n,
				})
				return
			}
		}
		if err := h.store.SetSecurityHeaderSetting(c.Request.Context(), store.CSPModeKey, m, actor(c)); err != nil {
			fail(c, err)
			return
		}
		s.CSPMode = m
	}
	if req.HSTS != nil {
		v := strings.TrimSpace(*req.HSTS)
		if v != "" && !hstsValue.MatchString(v) {
			c.JSON(http.StatusBadRequest, gin.H{"error": `hsts must look like "max-age=63072000; includeSubDomains", or be empty for none`})
			return
		}
		if err := h.store.SetSecurityHeaderSetting(c.Request.Context(), store.HSTSKey, v, actor(c)); err != nil {
			fail(c, err)
			return
		}
		s.HSTS = v
	}
	h.secHdr.Set(s)
	h.getSecurityHeaders(c)
}

func (h *Handlers) clearCSPReports(c *gin.Context) {
	if h.secReports == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "security headers are not connected"})
		return
	}
	h.secReports.Clear()
	c.JSON(http.StatusOK, gin.H{"success": true})
}
