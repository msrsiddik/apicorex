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
