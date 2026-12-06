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

// Identity revokes a token the moment it signs out, but Core answers from a
// 30-second cache. A copy of the token must not survive the sign-out by that
// long — QA kept a saved cookie and it still opened the school's pages.
func TestSignOutForgetsTheCachedToken(t *testing.T) {
	var revoked atomic.Bool
	identity := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if revoked.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid token"})
			return
		}
		json.NewEncoder(w).Encode(auth.Identity{TenantID: "t_1", UserID: "u_owner", UserType: "tenant_user"})
	}))
	defer identity.Close()

	gin.SetMode(gin.ReleaseMode)
	intro := auth.NewIntrospector(stubLookup{url: identity.URL}, "test-key")
	r := gin.New()
	r.Use(OptionalAuth(intro))
	r.GET("/x", func(c *gin.Context) {
		if IdentityFrom(c) == nil {
			c.Status(http.StatusUnauthorized)
			return
		}
		c.Status(http.StatusOK)
	})
	r.POST("/logout", func(c *gin.Context) { revoked.Store(true); c.Status(http.StatusSeeOther) })
	r.POST("/other", func(c *gin.Context) { revoked.Store(true); c.Status(http.StatusOK) })

	do := func(method, path string) int {
		req := httptest.NewRequest(method, path, nil)
		req.AddCookie(&http.Cookie{Name: TokenCookie, Value: "zdt_good"})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}

	if got := do("GET", "/x"); got != http.StatusOK {
		t.Fatalf("before sign-out: %d, want 200", got)
	}
	// Some other POST that happens to revoke is not a sign-out and gets no
	// special treatment: the cache still answers, as documented.
	do("POST", "/other")
	if got := do("GET", "/x"); got != http.StatusOK {
		t.Fatalf("cache should still answer after an unrelated POST: %d", got)
	}
	revoked.Store(false)
	do("POST", "/logout")
	if got := do("GET", "/x"); got != http.StatusUnauthorized {
		t.Errorf("after sign-out the saved token still opens the page: %d, want 401", got)
	}
}

// Sign out everywhere ends the calling session too, and the cache must not
// keep it alive for its TTL.
func TestSignOutEverywhereForgetsTheCallersToken(t *testing.T) {
	var revoked atomic.Bool
	identity := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if revoked.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid token"})
			return
		}
		json.NewEncoder(w).Encode(auth.Identity{TenantID: "t_1", UserID: "u_owner", UserType: "tenant_user"})
	}))
	defer identity.Close()

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(Auth(auth.NewIntrospector(stubLookup{url: identity.URL}, "test-key")))
	r.GET("/x", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.POST("/identity/auth/logout-all", func(c *gin.Context) { revoked.Store(true); c.Status(http.StatusOK) })

	do := func(method, path string) int {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer zdt_good")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	if got := do("GET", "/x"); got != http.StatusOK {
		t.Fatalf("before: %d", got)
	}
	do("POST", "/identity/auth/logout-all")
	if got := do("GET", "/x"); got != http.StatusUnauthorized {
		t.Errorf("after sign out everywhere the caller's token still works: %d, want 401", got)
	}
}
