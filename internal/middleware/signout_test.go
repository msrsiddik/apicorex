package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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

// A signed-in person on a public path (a panel shares its prefix with its
// login page) is not taken for a stranger while Identity cannot be asked: the
// plugin would send them to the login, and a form just posted would be lost.
func TestOptionalAuth_IdentityAwayIsNotSignedOut(t *testing.T) {
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(OptionalAuth(auth.NewIntrospector(stubLookup{url: gone.URL}, "test-key")))
	r.NoRoute(func(c *gin.Context) { c.Redirect(http.StatusSeeOther, "/login") })

	for _, c := range []struct {
		name, method, cookie, authz, accept, dest string
		want                                      int
	}{
		{"a page", "GET", "zdt_good", "", "text/html", "document", 503},
		{"a form", "POST", "zdt_good", "", "text/html", "document", 503},
		{"a script's request", "GET", "zdt_good", "", "*/*", "empty", 503},
		{"an app", "GET", "", "Bearer zdt_good", "application/json", "", 503},
		{"an account's phone", "GET", "", "DPoP zat_good", "application/json", "", 503},
		{"a console admin", "GET", "zpa_good", "", "text/html", "document", 503},
		{"the page's style", "GET", "zdt_good", "", "text/css,*/*;q=0.1", "style", 303},
		{"a visitor", "GET", "", "", "text/html", "document", 303},
		{"a token Core does not know", "GET", "", "Bearer szp_x", "application/json", "", 303},
	} {
		req := httptest.NewRequest(c.method, "/school/students", nil)
		if strings.HasPrefix(c.cookie, "zpa_") {
			req.AddCookie(&http.Cookie{Name: ConsoleCookie, Value: c.cookie})
		} else if c.cookie != "" {
			req.AddCookie(&http.Cookie{Name: TokenCookie, Value: c.cookie})
		}
		for k, v := range map[string]string{"Authorization": c.authz, "Accept": c.accept, "Sec-Fetch-Dest": c.dest} {
			if v != "" {
				req.Header.Set(k, v)
			}
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
		if page := strings.HasPrefix(w.Header().Get("Content-Type"), "text/html"); c.want == 503 && page != (c.accept == "text/html") {
			t.Errorf("%s: a page is %v: %s", c.name, page, w.Header().Get("Content-Type"))
		}
	}
}
