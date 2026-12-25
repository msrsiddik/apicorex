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
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/auth"
	"github.com/msrsiddik/apicorex/internal/dpop"
)

func accountProof(t *testing.T, priv *ecdsa.PrivateKey, jwk map[string]string, method, htu, token string) string {
	t.Helper()
	jti := make([]byte, 12)
	rand.Read(jti) //nolint:errcheck
	hb, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk})
	cb, _ := json.Marshal(map[string]any{"jti": base64.RawURLEncoding.EncodeToString(jti), "htm": method, "htu": htu,
		"iat": time.Now().Unix(), "ath": dpop.TokenHash(token)})
	in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	sum := sha256.Sum256([]byte(in))
	r, s, _ := ecdsa.Sign(rand.Reader, priv, sum[:])
	return in + "." + base64.RawURLEncoding.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

// The proof names the URL the client used; a host rewrite after it changes
// the path Core routes on, not the one the proof is checked against. And an
// account signing itself out is forgotten from the cache at once.
func TestAccountProofUsesThePathAsAsked(t *testing.T) {
	gin.SetMode(gin.ReleaseMode)
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b := func(n *big.Int) string { return base64.RawURLEncoding.EncodeToString(n.FillBytes(make([]byte, 32))) }
	jwk := map[string]string{"kty": "EC", "crv": "P-256", "x": b(priv.X), "y": b(priv.Y)}
	h := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + jwk["x"] + `","y":"` + jwk["y"] + `"}`))
	thumb := base64.RawURLEncoding.EncodeToString(h[:])
	const token = "zat_t"
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		json.NewEncoder(w).Encode(auth.Identity{UserID: "ac_1", UserType: "account", AccountID: "ac_1", AccountKind: "student", CnfJKT: thumb, //nolint:errcheck
			StepUpAt: 1700000000 + int64(calls.Load())})
	}))
	defer srv.Close()
	intro := auth.NewIntrospector(stubLookup{url: srv.URL}, "test-key")
	r := gin.New()
	r.Use(KeepRequestPath(), func(c *gin.Context) {
		// A product host: /links on the plugin's host is /edu/links inside.
		c.Request.URL.Path = "/edu" + c.Request.URL.Path
		c.Next()
	}, Auth(intro))
	r.GET("/edu/links", func(c *gin.Context) { c.Status(http.StatusOK) })
	// Routing happened before the rewrite: everything lands here.
	var stepUpAt string
	r.NoRoute(OptionalAuth(intro), func(c *gin.Context) {
		if id := IdentityFrom(c); id != nil {
			injectAccountHeaders(c, id)
			stepUpAt = c.GetHeader(HeaderStepUpAt)
		}
		c.Status(http.StatusOK)
	})
	do := func(method, path, htu string) int {
		req := httptest.NewRequest(method, path, nil)
		req.Host = "panel.example.com"
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", accountProof(t, priv, jwk, method, htu, token))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	if code := do("GET", "/links", "https://panel.example.com/links"); code != http.StatusOK {
		t.Fatalf("path as asked: %d", code)
	}
	if code := do("GET", "/links", "https://panel.example.com/edu/links"); code != http.StatusUnauthorized {
		t.Fatalf("rewritten path in the proof: %d", code)
	}
	if code := do("GET", "/links", "https://other.example.com/links"); code != http.StatusUnauthorized {
		t.Fatalf("another host: %d", code)
	}
	// Cached: one introspection for all three.
	if calls.Load() != 1 {
		t.Fatalf("%d introspections", calls.Load())
	}
	// Signing out (a public route) forgets the cached answer.
	if code := do("DELETE", "/accounts/sessions", "https://panel.example.com/accounts/sessions"); code != http.StatusOK {
		t.Fatalf("sign out: %d", code)
	}
	do("GET", "/links", "https://panel.example.com/links")
	if calls.Load() != 2 {
		t.Fatalf("not forgotten after sign-out: %d introspections", calls.Load())
	}
	if stepUpAt != "1700000002" {
		t.Fatalf("step-up time: %q", stepUpAt)
	}
	// So does a step-up: the next request carries the new time.
	if code := do("POST", "/accounts/step-up/verify", "https://panel.example.com/accounts/step-up/verify"); code != http.StatusOK {
		t.Fatalf("step up: %d", code)
	}
	do("GET", "/links", "https://panel.example.com/links")
	if calls.Load() != 3 || stepUpAt != "1700000003" {
		t.Fatalf("not forgotten after step-up: %d introspections, %q", calls.Load(), stepUpAt)
	}
	// Any other public POST keeps it.
	do("POST", "/accounts/notices/read", "https://panel.example.com/accounts/notices/read")
	do("GET", "/links", "https://panel.example.com/links")
	if calls.Load() != 3 {
		t.Fatalf("forgotten for nothing: %d", calls.Load())
	}
}

// A tutor's switched tenant token is bound to the app's key: it works only as
// "DPoP zdt_…" with a proof by that key, and then it is a tenant identity.
// As a bearer it is refused; an unbound one never comes with DPoP.
func TestBoundTenantToken(t *testing.T) {
	gin.SetMode(gin.ReleaseMode)
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b := func(n *big.Int) string { return base64.RawURLEncoding.EncodeToString(n.FillBytes(make([]byte, 32))) }
	jwk := map[string]string{"kty": "EC", "crv": "P-256", "x": b(priv.X), "y": b(priv.Y)}
	h := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + jwk["x"] + `","y":"` + jwk["y"] + `"}`))
	thumb := base64.RawURLEncoding.EncodeToString(h[:])
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ojwk := map[string]string{"kty": "EC", "crv": "P-256", "x": b(other.X), "y": b(other.Y)}

	const bound, plain, acct = "zdt_bound", "zdt_plain", "zat_tenantish"
	const boundAccount, otherKind = "zdt_accountish", "zpa_bound"
	var calls atomic.Int32
	var boundActing []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var in struct {
			TokenHash string `json:"token_hash"`
			Acting    string `json:"acting_user_id"`
		}
		json.NewDecoder(r.Body).Decode(&in) //nolint:errcheck
		id := auth.Identity{TenantID: "t_1", TenantSlug: "tuition", SchemaName: "tenant_tuition", UserID: "u_1",
			UserType: "tenant_user", Roles: []string{}, Permissions: []string{"x.read"}, Features: []string{}}
		// Permissive on purpose: Core's own checks are under test.
		switch in.TokenHash {
		case auth.HashToken(bound):
			boundActing = append(boundActing, in.Acting)
			id.CnfJKT = thumb
		case auth.HashToken(acct), auth.HashToken(otherKind):
			id.CnfJKT = thumb
		case auth.HashToken(boundAccount):
			id = auth.Identity{UserID: "ac_1", UserType: "account", AccountID: "ac_1", AccountKind: "student", CnfJKT: thumb}
		case auth.HashToken(plain):
		default:
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"invalid token"}`)) //nolint:errcheck
			return
		}
		json.NewEncoder(w).Encode(id) //nolint:errcheck
	}))
	defer srv.Close()
	intro := auth.NewIntrospector(stubLookup{url: srv.URL}, "test-key")
	r := gin.New()
	var tenantID, userType string
	capture := func(c *gin.Context) {
		tenantID, userType = "", ""
		InjectTenantHeaders(c, "tenant_tuition", "")
		tenantID, userType = c.GetHeader(HeaderTenantID), c.GetHeader(HeaderUserType)
		c.Status(http.StatusOK)
	}
	r.Use(KeepRequestPath())
	r.GET("/edu/classes", Auth(intro), capture)
	r.NoRoute(OptionalAuth(intro), capture)
	do := func(method, path, scheme, token string, key *ecdsa.PrivateKey, kjwk map[string]string) int {
		req := httptest.NewRequest(method, path, nil)
		req.Host = "api.example.com"
		req.Header.Set("Authorization", scheme+" "+token)
		req.Header.Set(HeaderActingUser, "u_someone_else")
		if key != nil {
			req.Header.Set("DPoP", accountProof(t, key, kjwk, method, "https://api.example.com"+path, token))
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	if code := do("GET", "/edu/classes", "DPoP", bound, priv, jwk); code != http.StatusOK || tenantID != "t_1" || userType != "tenant_user" {
		t.Fatalf("bound with its proof: %d %q %q", code, tenantID, userType)
	}
	// Resolved for its owner only: the client's acting user is not sent.
	if len(boundActing) != 1 || boundActing[0] != "" {
		t.Fatalf("acting users sent for a bound token: %q", boundActing)
	}
	for name, code := range map[string]int{
		"bound as a bearer":       do("GET", "/edu/classes", "Bearer", bound, nil, nil),
		"bound without a proof":   do("GET", "/edu/classes", "DPoP", bound, nil, nil),
		"bound, another key":      do("GET", "/edu/classes", "DPoP", bound, other, ojwk),
		"unbound with DPoP":       do("GET", "/edu/classes", "DPoP", plain, priv, jwk),
		"account token, a tenant": do("GET", "/edu/classes", "DPoP", acct, priv, jwk),
		"unknown":                 do("GET", "/edu/classes", "DPoP", "zdt_nope", priv, jwk),
		"another prefix":          do("GET", "/edu/classes", "DPoP", otherKind, priv, jwk),
		"tenant prefix, account":  do("GET", "/edu/classes", "DPoP", boundAccount, priv, jwk),
	} {
		if code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, code)
		}
	}
	// The unbound kind keeps working as a bearer.
	if code := do("GET", "/edu/classes", "Bearer", plain, nil, nil); code != http.StatusOK || tenantID != "t_1" {
		t.Fatalf("unbound bearer: %d %q", code, tenantID)
	}
	// On a public route a bound bearer is nobody.
	if code := do("GET", "/public", "Bearer", bound, nil, nil); code != http.StatusOK || tenantID != "" {
		t.Fatalf("bound bearer on a public route: %d %q", code, tenantID)
	}
	if code := do("GET", "/public", "DPoP", bound, priv, jwk); code != http.StatusOK || tenantID != "t_1" {
		t.Fatalf("bound on a public route: %d %q", code, tenantID)
	}
	// Signing out forgets the cached answer; any other POST keeps it.
	before := calls.Load()
	do("POST", "/auth/step-up/start", "DPoP", bound, priv, jwk)
	do("GET", "/edu/classes", "DPoP", bound, priv, jwk)
	if calls.Load() != before {
		t.Fatalf("forgotten for nothing: %d → %d", before, calls.Load())
	}
	for _, p := range []string{"/auth/logout", "/auth/logout-all"} {
		before := calls.Load()
		do("POST", p, "DPoP", bound, priv, jwk)
		do("GET", "/edu/classes", "DPoP", bound, priv, jwk)
		if calls.Load() == before {
			t.Fatalf("not forgotten after %s", p)
		}
	}
}

// Only an approved device's request says so; a waiting one's never does,
// whatever the client sent.
func TestAccountApprovedHeader(t *testing.T) {
	gin.SetMode(gin.ReleaseMode)
	for _, approved := range []bool{true, false} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest("GET", "/edu/links", nil)
		c.Request.Header.Set(HeaderAccountApproved, "true")
		injectAccountHeaders(c, &auth.Identity{UserID: "ac_1", UserType: "account", AccountID: "ac_1", AccountKind: "student", AccountApproved: approved})
		want := map[bool]string{true: "true", false: ""}[approved]
		if got := c.Request.Header.Get(HeaderAccountApproved); got != want {
			t.Errorf("approved %v: header %q", approved, got)
		}
	}
}
