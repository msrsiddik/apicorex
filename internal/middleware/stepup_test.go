package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/auth"
)

// stepUpRig is Core in front of an Identity whose answer for the session's
// proof time the test controls.
func stepUpRig(t *testing.T) (*gin.Engine, *atomic.Int64, func(method, path string, hdr map[string]string) http.Header) {
	t.Helper()
	var at atomic.Int64
	identity := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(auth.Identity{TenantID: "t_1", UserID: "u_owner", UserType: "tenant_user",
			StepUpAt: at.Load()})
	}))
	t.Cleanup(identity.Close)

	gin.SetMode(gin.ReleaseMode)
	intro := auth.NewIntrospector(stubLookup{url: identity.URL}, "test-key")
	r := gin.New()
	r.Use(StripSpoofedHeaders())
	r.Use(Auth(intro))
	var captured http.Header
	h := func(c *gin.Context) {
		InjectTenantHeaders(c, "", "")
		captured = c.Request.Header.Clone()
		c.Status(http.StatusOK)
	}
	r.GET("/x", h)
	r.POST("/auth/step-up/verify", h)
	r.POST("/auth/platform/step-up/verify", h)
	do := func(method, path string, hdr map[string]string) http.Header {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer zdt_good")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		r.ServeHTTP(httptest.NewRecorder(), req)
		return captured
	}
	return r, &at, do
}

// The proof time reaches the plugin as a trusted header, and a client cannot
// claim proof it never gave.
func TestStepUp_HeaderComesFromIdentityOnly(t *testing.T) {
	_, _, do := stepUpRig(t)
	if got := do("GET", "/x", map[string]string{HeaderStepUpAt: "99999999999"}).Get(HeaderStepUpAt); got != "" {
		t.Fatalf("no proof at Identity, header = %q; a client-sent value survived", got)
	}
}

// Confirming with a code is followed at once by the request that needed it, so
// the cached introspection (30 s) must not hide the new proof time.
func TestStepUp_VerifyForgetsTheCachedProof(t *testing.T) {
	_, at, do := stepUpRig(t)
	at.Store(1000)
	if got := do("GET", "/x", nil).Get(HeaderStepUpAt); got != "1000" {
		t.Fatalf("header = %q, want 1000", got)
	}
	at.Store(2000)
	if got := do("GET", "/x", nil).Get(HeaderStepUpAt); got != "1000" {
		t.Fatalf("cache should still answer before a step-up: %q", got)
	}
	do("POST", "/auth/step-up/verify", nil)
	if got := do("GET", "/x", nil).Get(HeaderStepUpAt); got != "2000" {
		t.Errorf("after step-up the header = %q, want the new time 2000", got)
	}
}

// A platform admin's step-up drops the cache the same way.
func TestStepUp_PlatformVerifyForgetsTheCachedProof(t *testing.T) {
	_, at, do := stepUpRig(t)
	at.Store(1000)
	do("GET", "/x", nil)
	at.Store(3000)
	do("POST", "/auth/platform/step-up/verify", nil)
	if got := do("GET", "/x", nil).Get(HeaderStepUpAt); got != "3000" {
		t.Errorf("after a platform step-up the header = %q, want 3000", got)
	}
}
