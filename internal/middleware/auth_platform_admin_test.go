package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/auth"
)

// newPlatformAdminStub answers introspection for one personal platform admin
// session, "zpa_admin", by hash — and refuses it if an acting user comes
// along, which Core must never send for a console session.
func newPlatformAdminStub(t *testing.T, calls *int) *httptest.Server {
	t.Helper()
	goodHash := auth.HashToken("zpa_admin")
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		var in struct {
			TokenHash     string `json:"token_hash"`
			ActingUserID  string `json:"acting_user_id"`
			PlatformToken string `json:"platform_token"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if in.TokenHash != goodHash || in.ActingUserID != "" || in.PlatformToken != "" {
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid token"})
			return
		}
		json.NewEncoder(w).Encode(auth.Identity{
			UserID: "u_admin", UserType: "platform_admin", FullName: "Admin Person",
			Roles: []string{"support"}, Permissions: []string{"platform.tenants:read"},
			Features: []string{},
		})
	}))
}

// A zpa_ console session resolves through Identity by hash, like a device
// token, with no acting user even when the client sends one; the trusted
// headers carry the admin and the session's hash (for sign-out).
func TestAuth_PlatformAdminSession(t *testing.T) {
	calls := 0
	srv := newPlatformAdminStub(t, &calls)
	defer srv.Close()
	r, captured := authTestRig(t, srv.URL)

	w := doAuth(r, map[string]string{
		"Authorization":  "Bearer zpa_admin",
		HeaderActingUser: "u_someone_else",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", w.Code, w.Body)
	}
	if got := captured.Get(HeaderUserID); got != "u_admin" {
		t.Errorf("user id header = %q, want u_admin", got)
	}
	if got := captured.Get(HeaderUserType); got != "platform_admin" {
		t.Errorf("user type header = %q, want platform_admin", got)
	}
	if got := captured.Get(HeaderTokenHash); got != auth.HashToken("zpa_admin") {
		t.Errorf("token hash header = %q, want the session's hash", got)
	}

	if w := doAuth(r, map[string]string{"Authorization": "Bearer zpa_other"}); w.Code != http.StatusUnauthorized {
		t.Errorf("unknown zpa_ session: status = %d, want 401", w.Code)
	}
}

// OptionalAuth resolves a console session on a public route too.
func TestOptionalAuth_PlatformAdminSession(t *testing.T) {
	calls := 0
	srv := newPlatformAdminStub(t, &calls)
	defer srv.Close()
	gin.SetMode(gin.ReleaseMode)
	intro := auth.NewIntrospector(stubLookup{url: srv.URL}, "test-key")
	var got *auth.Identity
	r := gin.New()
	r.Use(OptionalAuth(intro))
	r.GET("/p", func(c *gin.Context) { got = IdentityFrom(c); c.Status(http.StatusOK) })
	req := httptest.NewRequest("GET", "/p", nil)
	req.Header.Set("Authorization", "Bearer zpa_admin")
	r.ServeHTTP(httptest.NewRecorder(), req)
	if got == nil || got.UserID != "u_admin" {
		t.Fatalf("identity = %+v, want u_admin", got)
	}
}
