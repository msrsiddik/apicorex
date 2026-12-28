package middleware

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/auth"
)

// stubLookup satisfies the introspector's registry dependency with a fixed URL.
type stubLookup struct{ url string }

func (s stubLookup) GetBaseURL(string) (string, bool) { return s.url, s.url != "" }

// newIdentityStub runs a fake /internal/introspect: "zdt_good" is
// the owner's token, "zdt_staff" a member's, "zdt_gone" a removed member's. An
// acting user is answered as Identity once did, so a test sees one get through.
func newIdentityStub(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/introspect" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Plugin-Key") != "test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid plugin key"})
			return
		}
		var in struct {
			TokenHash    string `json:"token_hash"`
			ActingUserID string `json:"acting_user_id"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		who := map[string]string{auth.HashToken("zdt_good"): "u_owner", auth.HashToken("zdt_staff"): "u_staff",
			auth.HashToken("zdt_gone"): "u_gone"}[in.TokenHash]
		if who == "" {
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid token"})
			return
		}
		if in.ActingUserID != "" {
			who = in.ActingUserID
		}
		switch who {
		case "u_gone":
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{"error": "membership revoked"})
		case "u_staff":
			json.NewEncoder(w).Encode(auth.Identity{
				TenantID: "t_1", TenantSlug: "acme", SchemaName: "tenant_acme",
				UserID: "u_staff", UserType: "tenant_user",
				Roles: []string{"member"}, Permissions: []string{"user:read", "branch:read"},
				// Per tenant, so the person does not change them.
				Features: []string{"schoolyze:attendance", "schoolyze:fees"},
			})
		default:
			json.NewEncoder(w).Encode(auth.Identity{
				TenantID: "t_1", TenantSlug: "acme", SchemaName: "tenant_acme",
				Edition:     "tutor",
				MaxStudents: 30,
				BranchID:    "br_1", BranchSlug: "main",
				UserID: "u_owner", UserType: "tenant_user",
				Roles: []string{"owner"}, Permissions: []string{"*:*"},
				Features: []string{"schoolyze:attendance", "schoolyze:fees"},
			})
		}
	}))
}

// authTestRig wires StripSpoofedHeaders → Auth → InjectTenantHeaders → capture.
func authTestRig(t *testing.T, srvURL string) (*gin.Engine, *http.Header) {
	t.Helper()
	gin.SetMode(gin.ReleaseMode)
	intro := auth.NewIntrospector(stubLookup{url: srvURL}, "test-key")
	captured := &http.Header{}
	r := gin.New()
	r.Use(StripSpoofedHeaders())
	r.Use(Auth(intro))
	r.GET("/x", func(c *gin.Context) {
		// The rig stands in for Dispatch, which derives the per-plugin schema
		// before injecting. These tests assert on the other headers, so the
		// tenant's base schema is the honest stand-in here.
		schema := ""
		if id := IdentityFrom(c); id != nil {
			schema = id.SchemaName
		}
		// No nav: this rig stands in for Dispatch, and these tests assert on
		// the tenant headers rather than the menu.
		InjectTenantHeaders(c, schema, "")
		*captured = c.Request.Header.Clone()
		c.Status(http.StatusOK)
	})
	return r, captured
}

func doAuth(r *gin.Engine, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "/x", nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// A valid device token resolves to the OWNER by default; the trusted headers
// carry the owner's identity plus the token hash, and any spoofed X-ApiCoreX-*
// input has been stripped.
func TestAuth_OwnerDefault(t *testing.T) {
	srv := newIdentityStub(t)
	defer srv.Close()
	r, captured := authTestRig(t, srv.URL)

	w := doAuth(r, map[string]string{
		"Authorization":   "Bearer zdt_good",
		HeaderUserID:      "u_spoofed", // must be stripped, then overwritten
		HeaderPermissions: "*:*",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", w.Code, w.Body)
	}
	if got := captured.Get(HeaderUserID); got != "u_owner" {
		t.Errorf("user id header = %q, want u_owner", got)
	}
	if got := captured.Get(HeaderTokenHash); got != auth.HashToken("zdt_good") {
		t.Errorf("token hash header = %q, want the bearer's hash", got)
	}
	if got := captured.Get(HeaderBranchSlug); got != "main" {
		t.Errorf("branch slug header = %q, want main", got)
	}
}

// A session is its owner's: naming somebody else in X-Acting-User changes
// nothing, by bearer or by cookie, and the header does not reach a plugin.
func TestAuth_NobodyActsAsAnother(t *testing.T) {
	srv := newIdentityStub(t)
	defer srv.Close()
	r, captured := authTestRig(t, srv.URL)
	named := map[string]string{HeaderActingUser: "u_owner"}
	for how, w := range map[string]*httptest.ResponseRecorder{
		"bearer": doAuth(r, map[string]string{"Authorization": "Bearer zdt_staff", HeaderActingUser: "u_owner"}),
		"cookie": doAuthCookie(r, "zdt_staff", named),
	} {
		if w.Code != http.StatusOK || captured.Get(HeaderUserID) != "u_staff" ||
			captured.Get(HeaderPermissions) != "user:read,branch:read" || captured.Get(HeaderActingUser) != "" {
			t.Errorf("%s naming the owner: %d, went on as %q with %q, header %q", how, w.Code,
				captured.Get(HeaderUserID), captured.Get(HeaderPermissions), captured.Get(HeaderActingUser))
		}
	}
}

// Error mapping: bad/missing bearer → 401 invalid token; removed member →
// 401 membership revoked (verbatim, so the app's revoke detection works);
// identity unreachable → 503, never a session-wiping 401.
func TestAuth_ErrorMapping(t *testing.T) {
	srv := newIdentityStub(t)
	defer srv.Close()
	r, _ := authTestRig(t, srv.URL)

	if w := doAuth(r, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no bearer = %d, want 401", w.Code)
	}
	if w := doAuth(r, map[string]string{"Authorization": "Bearer eyJhbGciOi.jwt.style"}); w.Code != http.StatusUnauthorized {
		t.Errorf("non-zdt bearer = %d, want 401", w.Code)
	}
	if w := doAuth(r, map[string]string{"Authorization": "Bearer zdt_wrong"}); w.Code != http.StatusUnauthorized {
		t.Errorf("unknown token = %d, want 401", w.Code)
	}

	w := doAuth(r, map[string]string{"Authorization": "Bearer zdt_gone"})
	if w.Code != http.StatusUnauthorized {
		t.Errorf("revoked member = %d, want 401", w.Code)
	}
	if body := w.Body.String(); !strings.Contains(body, "membership revoked") {
		t.Errorf("revoked member body = %s, want membership revoked", body)
	}

	// identity down → 503
	rDown, _ := authTestRig(t, "http://127.0.0.1:1") // nothing listens here
	if w := doAuth(rDown, map[string]string{"Authorization": "Bearer zdt_good"}); w.Code != http.StatusServiceUnavailable {
		t.Errorf("identity down = %d, want 503", w.Code)
	} else if !strings.Contains(w.Body.String(), `{"error":"auth unavailable"}`) {
		t.Errorf("identity down: %s", w.Body)
	}
	if w := doAuth(rDown, map[string]string{"Authorization": "Bearer zdt_good", "Accept": "text/html"}); w.Code != http.StatusServiceUnavailable ||
		!strings.Contains(w.Body.String(), "সার্ভার সাময়িকভাবে বন্ধ") || strings.Contains(w.Body.String(), "auth unavailable") {
		t.Errorf("identity down, in a browser = %d %s", w.Code, w.Body)
	}
}

// The code of a 401 tells an app whether its session is over. Only Identity
// can say that; Core being given nothing it knows is not the same.
func TestAuth_RefusalCodes(t *testing.T) {
	srv := newIdentityStub(t)
	defer srv.Close()
	r, _ := authTestRig(t, srv.URL)
	for name, tc := range map[string]struct {
		h    map[string]string
		want string
	}{
		"nothing sent":   {nil, `{"code":"not_signed_in","error":"missing authorization header"}`},
		"a portal token": {map[string]string{"Authorization": "Bearer szp_x"}, `{"code":"unknown_token","error":"invalid token"}`},
		"revoked token":  {map[string]string{"Authorization": "Bearer zdt_wrong"}, `{"code":"invalid_token","error":"invalid token"}`},
		"removed member": {map[string]string{"Authorization": "Bearer zdt_gone"}, `{"code":"membership_revoked","error":"membership revoked"}`},
	} {
		if w := doAuth(r, tc.h); w.Code != http.StatusUnauthorized || strings.TrimSpace(w.Body.String()) != tc.want {
			t.Errorf("%s: %d %s, want %s", name, w.Code, w.Body, tc.want)
		}
	}
}

// Identity refusing Core's own call (a plugin key that no longer matches)
// has said nothing about whoever is asking: nobody is signed out for it.
func TestAuth_IdentityRefusingCoreIsNotASignOut(t *testing.T) {
	srv := newIdentityStub(t)
	defer srv.Close()
	r := gin.New()
	r.Use(Auth(auth.NewIntrospector(stubLookup{url: srv.URL}, "old-key")))
	r.GET("/x", func(c *gin.Context) { c.Status(http.StatusOK) })
	for _, tok := range []string{"zdt_good", "zps_console"} {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: %d %s, want 503", tok, w.Code, w.Body)
		}
	}
}

// Introspection results are cached: a second resolve for the same token
// within the TTL doesn't hit identity again.
func TestAuth_CachesIntrospection(t *testing.T) {
	calls := 0
	goodHash := auth.HashToken("zdt_good")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var in struct {
			TokenHash string `json:"token_hash"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if in.TokenHash != goodHash {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"invalid token"}`)) //nolint:errcheck
			return
		}
		json.NewEncoder(w).Encode(auth.Identity{TenantID: "t_1", UserID: "u_owner", UserType: "tenant_user"})
	}))
	defer srv.Close()

	r, _ := authTestRig(t, srv.URL)
	for range 3 {
		if w := doAuth(r, map[string]string{"Authorization": "Bearer zdt_good"}); w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
	}
	if calls != 1 {
		t.Errorf("identity calls = %d, want 1 (cached)", calls)
	}
}
