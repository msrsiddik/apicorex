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

// consoleRig answers GET and POST /x, reporting who the caller was.
func consoleRig(t *testing.T, srvURL string) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.ReleaseMode)
	intro := auth.NewIntrospector(stubLookup{url: srvURL}, "test-key")
	r := gin.New()
	r.Use(Auth(intro))
	who := func(c *gin.Context) { c.String(http.StatusOK, IdentityFrom(c).UserID) }
	r.GET("/x", who)
	r.POST("/x", who)
	return r
}

func doConsole(r *gin.Engine, method string, cookies map[string]string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/x", nil)
	for k, v := range cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// The console's cookie signs a platform admin in; a write on it needs the
// console's header and must not come from another site.
func TestAuth_ConsoleCookie(t *testing.T) {
	calls := 0
	srv := newPlatformAdminStub(t, &calls)
	defer srv.Close()
	r := consoleRig(t, srv.URL)
	ck := map[string]string{ConsoleCookie: "zpa_admin"}
	mark := map[string]string{HeaderConsoleRequest: "1"}

	if w := doConsole(r, "GET", ck, nil); w.Code != http.StatusOK || w.Body.String() != "u_admin" {
		t.Errorf("read on the console cookie = %d %q", w.Code, w.Body)
	}
	if w := doConsole(r, "POST", ck, nil); w.Code != http.StatusForbidden {
		t.Errorf("write without the console header = %d, want 403", w.Code)
	}
	if w := doConsole(r, "POST", ck, mark); w.Code != http.StatusOK || w.Body.String() != "u_admin" {
		t.Errorf("console write = %d %q", w.Code, w.Body)
	}
	for _, site := range []string{"cross-site", "same-site"} {
		if w := doConsole(r, "POST", ck, map[string]string{HeaderConsoleRequest: "1", "Sec-Fetch-Site": site}); w.Code != http.StatusForbidden {
			t.Errorf("write marked %s = %d, want 403", site, w.Code)
		}
	}
	if w := doConsole(r, "POST", ck, map[string]string{HeaderConsoleRequest: "1", "Sec-Fetch-Site": "same-origin"}); w.Code != http.StatusOK {
		t.Errorf("same-origin console write = %d, want 200", w.Code)
	}
	// A bearer header still wins, and is not held to the console's rule.
	if w := doConsole(r, "POST", ck, map[string]string{"Authorization": "Bearer zpa_admin"}); w.Code != http.StatusOK {
		t.Errorf("bearer write beside the cookie = %d, want 200", w.Code)
	}
}

// With both a school sign-in cookie and the console's, the console's own
// requests act as the admin and everything else as the school user.
func TestAuth_ConsoleCookieBesideSchoolCookie(t *testing.T) {
	srv := newBothStub(t)
	defer srv.Close()
	r := consoleRig(t, srv.URL)
	both := map[string]string{ConsoleCookie: "zpa_admin", TokenCookie: "zdt_good"}
	if w := doConsole(r, "GET", both, map[string]string{HeaderConsoleRequest: "1"}); w.Body.String() != "u_admin" {
		t.Errorf("console request = %q, want u_admin", w.Body)
	}
	if w := doConsole(r, "GET", both, nil); w.Body.String() != "u_owner" {
		t.Errorf("school request = %q, want u_owner", w.Body)
	}
	// Only a console session is read from that cookie: a device token put
	// there (one the stub would resolve) is not.
	if w := doConsole(r, "GET", map[string]string{ConsoleCookie: "zdt_good"}, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("a device token in the console cookie = %d, want 401", w.Code)
	}
}

// newBothStub resolves zdt_good to a school owner and zpa_admin to an admin.
func newBothStub(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			TokenHash string `json:"token_hash"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		switch in.TokenHash {
		case auth.HashToken("zdt_good"):
			json.NewEncoder(w).Encode(auth.Identity{TenantID: "t_1", UserID: "u_owner", UserType: "tenant_user"})
		case auth.HashToken("zpa_admin"):
			json.NewEncoder(w).Encode(auth.Identity{UserID: "u_admin", UserType: "platform_admin"})
		default:
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"invalid token"}`)) //nolint:errcheck
		}
	}))
}
