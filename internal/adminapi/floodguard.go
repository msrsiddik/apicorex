package adminapi

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/msrsiddik/apicorex/internal/clientaddr"
	"github.com/msrsiddik/apicorex/internal/floodguard"
	"github.com/msrsiddik/apicorex/internal/store"
)

// floodState is what the address-limits screen shows besides the numbers:
// how Core reads the caller's address, and whether it knows their network.
type floodState struct {
	guard *floodguard.Guard
	addr  *clientaddr.Resolver
}

// SetFloodGuard connects the address-limits screen.
func (h *Handlers) SetFloodGuard(g *floodguard.Guard, addr *clientaddr.Resolver) {
	h.flood = floodState{guard: g, addr: addr}
}

func (h *Handlers) getFloodGuard(c *gin.Context) {
	g := h.flood.guard
	if g == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "address limits are not connected"})
		return
	}
	refusals, dropped := g.Refusals()
	hops, v4, v6 := 0, 0, 0
	if a := h.flood.addr; a != nil {
		hops = a.Hops
		if a.ASNs != nil {
			v4, v6 = a.ASNs.Size()
		}
	}
	you := clientaddr.Of(c)
	c.JSON(http.StatusOK, gin.H{
		"settings":      g.Settings(),
		"defaults":      floodguard.Defaults,
		"refusals":      refusals,
		"dropped":       dropped,
		"unattributed":  g.Unattributed(),
		"proxy_hops":    hops,
		"asn_ranges_v4": v4,
		"asn_ranges_v6": v6,
		"your_ip":       you.IP,
		"your_asn":      you.ASN,
		"your_asn_name": you.ASNName,
	})
}

// setFloodGuard saves new numbers, checked, and applies them at once.
func (h *Handlers) setFloodGuard(c *gin.Context) {
	g := h.flood.guard
	if g == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "address limits are not connected"})
		return
	}
	var s floodguard.Settings
	if err := c.ShouldBindJSON(&s); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: " + err.Error()})
		return
	}
	if err := s.Validate(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	b, _ := json.Marshal(s)
	if err := h.store.SetSecurityHeaderSetting(c.Request.Context(), store.FloodGuardKey, string(b), actor(c)); err != nil {
		fail(c, err)
		return
	}
	g.Set(s)
	c.JSON(http.StatusOK, gin.H{"settings": s})
}

func (h *Handlers) clearFloodRefusals(c *gin.Context) {
	if h.flood.guard != nil {
		h.flood.guard.ClearRefusals()
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}
