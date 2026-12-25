package middleware

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/auth"
)

// A place closed for an unpaid plan: Core passes on Identity's reason, date
// and address, keeps the parts meant for itself, lets the person sign out and
// nothing else, and opens again as soon as Identity does.
func TestPlaceClosed(t *testing.T) {
	gin.SetMode(gin.ReleaseMode)
	key := func() (*ecdsa.PrivateKey, map[string]string) {
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		b := func(n *big.Int) string { return base64.RawURLEncoding.EncodeToString(n.FillBytes(make([]byte, 32))) }
		return priv, map[string]string{"kty": "EC", "crv": "P-256", "x": b(priv.X), "y": b(priv.Y)}
	}
	priv, jwk := key()
	other, ojwk := key()
	h := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + jwk["x"] + `","y":"` + jwk["y"] + `"}`))
	thumb := base64.RawURLEncoding.EncodeToString(h[:])

	const owner, staff, bound, odd = "zdt_owner", "zdt_staff", "zdt_bound", "zdt_odd"
	var open atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			TokenHash string `json:"token_hash"`
		}
		json.NewDecoder(r.Body).Decode(&in) //nolint:errcheck
		if open.Load() {
			json.NewEncoder(w).Encode(auth.Identity{TenantID: "t_1", UserID: "u_1", UserType: "tenant_user"}) //nolint:errcheck
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(map[string]string{ //nolint:errcheck
			auth.HashToken(owner): `{"error":"invalid token","code":"place_closed","closed_at":"2027-01-15T06:00:00Z","renew_url":"https://web.example.test/login?closed=1","user_id":"u_1"}`,
			auth.HashToken(staff): `{"error":"invalid token","code":"place_closed","user_id":"u_2"}`,
			auth.HashToken(bound): `{"error":"invalid token","code":"place_closed","closed_at":"2027-01-15T06:00:00Z","user_id":"u_3","cnf_jkt":"` + thumb + `"}`,
			// A code this Core does not know is the refusal it always was.
			auth.HashToken(odd): `{"error":"invalid token","code":"something_new"}`,
		}[in.TokenHash]))
	}))
	defer srv.Close()

	var seen http.Header
	var reached bool
	rig := func() *gin.Engine {
		intro := auth.NewIntrospector(stubLookup{url: srv.URL}, "test-key")
		capture := func(c *gin.Context) {
			InjectTenantHeaders(c, "", "")
			seen, reached = c.Request.Header.Clone(), true
			c.Status(http.StatusOK)
		}
		r := gin.New()
		r.Use(StripSpoofedHeaders(), KeepRequestPath())
		r.GET("/public", OptionalAuth(intro), capture)
		r.NoRoute(AuthWithLogin(intro, "/login"), capture)
		return r
	}
	r := rig()
	do := func(method, path string, head map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Host = "api.example.com"
		for k, v := range head {
			req.Header.Set(k, v)
		}
		seen, reached = nil, false
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	bearer := func(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }
	dpop := func(method, path string, k *ecdsa.PrivateKey, kj map[string]string) map[string]string {
		return map[string]string{"Authorization": "DPoP " + bound,
			"DPoP": accountProof(t, k, kj, method, "https://api.example.com"+path, bound)}
	}
	refused := func(name string, w *httptest.ResponseRecorder, want string) {
		t.Helper()
		if w.Code != http.StatusUnauthorized || w.Body.String() != want || reached {
			t.Errorf("%s: %d %s, reached %v; want 401 %s", name, w.Code, w.Body, reached, want)
		}
	}
	const (
		full    = `{"closed_at":"2027-01-15T06:00:00Z","code":"place_closed","error":"invalid token","renew_url":"https://web.example.test/login?closed=1"}`
		dated   = `{"closed_at":"2027-01-15T06:00:00Z","code":"place_closed","error":"invalid token"}`
		bare    = `{"code":"place_closed","error":"invalid token"}`
		invalid = `{"code":"invalid_token","error":"invalid token"}`
	)
	for range 2 { // from Identity, then from the cache
		refused("owner", do("GET", "/x", bearer(owner)), full)
		refused("staff", do("GET", "/x", bearer(staff)), bare)
		w := do("GET", "/x", dpop("GET", "/x", priv, jwk))
		refused("the app", w, dated)
		if !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Errorf("the app: WWW-Authenticate %q", w.Header().Get("WWW-Authenticate"))
		}
	}
	refused("an unknown code", do("GET", "/x", bearer(odd)), invalid)

	// A copy of the app's token learns nothing and signs nobody out.
	refused("copied, as a bearer", do("GET", "/x", bearer(bound)), invalid)
	refused("copied, signing out as a bearer", do("POST", "/auth/logout", bearer(bound)), invalid)
	for _, path := range []string{"/x", "/auth/logout-all"} {
		method := map[bool]string{true: "GET", false: "POST"}[path == "/x"]
		if w := do(method, path, dpop(method, path, other, ojwk)); w.Code != http.StatusUnauthorized || reached ||
			!strings.Contains(w.Body.String(), "invalid_dpop_proof") {
			t.Errorf("another key on %s: %d %s", path, w.Code, w.Body)
		}
	}

	// A browser goes to the sign-in page as before; an htmx fragment too.
	head := bearer(owner)
	head["Accept"] = "text/html"
	if w := do("GET", "/school/", head); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login?next=%2Fschool%2F" {
		t.Errorf("browser: %d %q", w.Code, w.Header().Get("Location"))
	}
	head = bearer(owner)
	head["HX-Request"] = "true"
	if w := do("GET", "/school/list", head); w.Code != http.StatusUnauthorized || !strings.HasPrefix(w.Header().Get("HX-Redirect"), "/login?next=") {
		t.Errorf("htmx: %d %q", w.Code, w.Header().Get("HX-Redirect"))
	}
	if w := do("GET", "/public", bearer(owner)); w.Code != http.StatusOK || seen.Get(HeaderUserID) != "" {
		t.Errorf("public route: %d as %q", w.Code, seen.Get(HeaderUserID))
	}

	// Signing out reaches Identity with who and which token, and no more.
	for _, path := range []string{"/auth/logout", "/identity/auth/logout-all"} {
		for name, call := range map[string]struct {
			head       map[string]string
			user, hash string
		}{
			"bearer": {bearer(staff), "u_2", auth.HashToken(staff)},
			"app":    {dpop("POST", path, priv, jwk), "u_3", auth.HashToken(bound)},
		} {
			w := do("POST", path, call.head)
			if w.Code != http.StatusOK || seen.Get(HeaderUserID) != call.user || seen.Get(HeaderTokenHash) != call.hash {
				t.Errorf("%s %s: %d as %q", name, path, w.Code, seen.Get(HeaderUserID))
				continue
			}
			if seen.Get(HeaderTenantID)+seen.Get(HeaderPermissions)+seen.Get(HeaderRoles)+seen.Get(HeaderTenantSchema) != "" {
				t.Errorf("%s %s: sent on with a tenant or rights: %v", name, path, seen)
			}
		}
	}
	refused("reading a sign-out path", do("GET", "/auth/logout", bearer(staff)), bare)
	refused("a path that only starts alike", do("POST", "/auth/logout/x", bearer(staff)), bare)

	// Paid: the very same token, once the cached answer has run out.
	open.Store(true)
	refused("just paid, still cached", do("GET", "/x", bearer(owner)), full)
	r = rig()
	if w := do("GET", "/x", bearer(owner)); w.Code != http.StatusOK || seen.Get(HeaderTenantID) != "t_1" {
		t.Errorf("after the payment: %d %s", w.Code, w.Body)
	}
}
