package dispatcher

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
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/auth"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/dpop"
	"github.com/msrsiddik/apicorex/internal/manifest"
	"github.com/msrsiddik/apicorex/internal/middleware"
	"github.com/msrsiddik/apicorex/internal/protection"
	"github.com/msrsiddik/apicorex/internal/registry"
)

type deviceKey struct {
	priv  *ecdsa.PrivateKey
	jwk   map[string]string
	thumb string
}

func newDeviceKey(t *testing.T) deviceKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := func(n *big.Int) string { return base64.RawURLEncoding.EncodeToString(n.FillBytes(make([]byte, 32))) }
	j := map[string]string{"kty": "EC", "crv": "P-256", "x": b(priv.X), "y": b(priv.Y)}
	h := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + j["x"] + `","y":"` + j["y"] + `"}`))
	return deviceKey{priv: priv, jwk: j, thumb: base64.RawURLEncoding.EncodeToString(h[:])}
}

func (d deviceKey) proof(t *testing.T, method, htu, token string) string {
	t.Helper()
	jti := make([]byte, 12)
	rand.Read(jti) //nolint:errcheck
	hb, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": d.jwk})
	cb, _ := json.Marshal(map[string]any{"jti": base64.RawURLEncoding.EncodeToString(jti), "htm": method, "htu": htu,
		"iat": time.Now().Unix(), "ath": dpop.TokenHash(token)})
	in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, d.priv, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

type stubLookup struct{ url string }

func (s stubLookup) GetBaseURL(string) (string, bool) { return s.url, true }

// An account through Core end to end: its token and proof checked, routes
// not opened to accounts refused, the plugin given who it is and no tenant.
func TestDispatch_Accounts(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dev := newDeviceKey(t)
	const token = "zat_device-bound"
	identity := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			TokenHash string `json:"token_hash"`
		}
		json.NewDecoder(r.Body).Decode(&in) //nolint:errcheck
		switch in.TokenHash {
		case auth.HashToken(token):
			json.NewEncoder(w).Encode(auth.Identity{UserID: "ac_1", UserType: "account", AccountID: "ac_1", //nolint:errcheck
				AccountKind: "guardian", AccountApproved: true, CnfJKT: dev.thumb, Roles: []string{}, Permissions: []string{}, Features: []string{}})
		case auth.HashToken("zat_staffish"):
			// A token Identity answers for, but not as an account.
			json.NewEncoder(w).Encode(auth.Identity{TenantID: "t_1", UserID: "u_1", UserType: "tenant_user", //nolint:errcheck
				AccountID: "ac_1", AccountKind: "guardian", CnfJKT: dev.thumb})
		default:
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"invalid token"}`)) //nolint:errcheck
		}
	}))
	defer identity.Close()

	seen := make(chan http.Header, 1)
	plugin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer plugin.Close()

	reg := registry.New()
	disp := New(reg, protection.NewCircuitBreaker(5, 0), protection.NewBulkhead(10), config.Defaults())
	routes := []manifest.Route{
		{Method: "GET", Path: "/edu/links", Accounts: true},
		{Method: "GET", Path: "/edu/staff"},
		{Method: "GET", Path: "/edu/fees", Accounts: true, Permission: "fees:read"},
		{Method: "GET", Path: "/edu/open", Public: true},
	}
	disp.AddRoutes("p1", "edukorno", "internal", routes)
	if err := reg.Register("p1", "edukorno", plugin.URL, "1.0.0", "internal", manifest.Manifest{Routes: routes}, disp.ProxyFor); err != nil {
		t.Fatal(err)
	}
	intro := auth.NewIntrospector(stubLookup{identity.URL}, "k")
	engine := gin.New()
	engine.Use(middleware.StripSpoofedHeaders(), middleware.KeepRequestPath())
	authMW, optional := middleware.Auth(intro), middleware.OptionalAuth(intro)
	engine.Use(func(c *gin.Context) {
		if disp.IsPublic(c.Request.Method, c.Request.URL.Path) {
			optional(c)
			return
		}
		authMW(c)
	})
	engine.NoRoute(disp.Dispatch)
	gw := httptest.NewServer(engine)
	defer gw.Close()
	host := strings.TrimPrefix(gw.URL, "http://")

	call := func(method, path string, hdr map[string]string) (int, string, http.Header) {
		t.Helper()
		req, _ := http.NewRequest(method, gw.URL+path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := gw.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body strings.Builder
		buf := make([]byte, 512)
		n, _ := resp.Body.Read(buf)
		body.Write(buf[:n])
		var h http.Header
		select {
		case h = <-seen:
		default:
		}
		return resp.StatusCode, body.String() + " " + resp.Header.Get("WWW-Authenticate"), h
	}
	signed := func(dev deviceKey, method, path, tok string) map[string]string {
		return map[string]string{"Authorization": "DPoP " + tok, "DPoP": dev.proof(t, method, "http://"+host+path, tok)}
	}

	code, body, h := call("GET", "/edu/links", signed(dev, "GET", "/edu/links", token))
	if code != http.StatusOK || h == nil {
		t.Fatalf("account on its route: %d %s", code, body)
	}
	if h.Get(middleware.HeaderAccountID) != "ac_1" || h.Get(middleware.HeaderAccountKind) != "guardian" ||
		h.Get(middleware.HeaderUserType) != "account" || h.Get(middleware.HeaderTenantID) != "" ||
		h.Get(middleware.HeaderPermissions) != "" || h.Get("DPoP") == "" || h.Get(middleware.HeaderAccountApproved) != "true" {
		t.Fatalf("plugin saw: %v", h)
	}
	// A spoofed account header from the client is gone.
	hdr := map[string]string{middleware.HeaderAccountID: "ac_admin", middleware.HeaderAccountApproved: "true"}
	if code, _, h := call("GET", "/edu/open", hdr); code != http.StatusOK || h.Get(middleware.HeaderAccountID) != "" ||
		h.Get(middleware.HeaderAccountApproved) != "" {
		t.Fatalf("spoofed header: %d %v", code, h)
	}
	// A public route with a good proof knows the account; with a bad one,
	// nobody, and still answers.
	if code, _, h := call("GET", "/edu/open", signed(dev, "GET", "/edu/open", token)); code != http.StatusOK || h.Get(middleware.HeaderAccountID) != "ac_1" {
		t.Fatalf("public route, account: %d %v", code, h)
	}
	if code, _, h := call("GET", "/edu/open", signed(dev, "GET", "/edu/links", token)); code != http.StatusOK || h.Get(middleware.HeaderAccountID) != "" {
		t.Fatalf("public route, bad proof: %d %v", code, h)
	}

	for name, c := range map[string]struct {
		path string
		hdr  map[string]string
		want int
		has  string
	}{
		"staff route":      {"/edu/staff", signed(dev, "GET", "/edu/staff", token), http.StatusForbidden, "not_for_accounts"},
		"permission route": {"/edu/fees", signed(dev, "GET", "/edu/fees", token), http.StatusForbidden, "missing permission"},
		"another key":      {"/edu/links", signed(newDeviceKey(t), "GET", "/edu/links", token), http.StatusUnauthorized, `invalid_dpop_proof`},
		"another URL":      {"/edu/links", signed(dev, "GET", "/edu/staff", token), http.StatusUnauthorized, `invalid_dpop_proof`},
		"another method":   {"/edu/links", signed(dev, "POST", "/edu/links", token), http.StatusUnauthorized, `invalid_dpop_proof`},
		"no proof":         {"/edu/links", map[string]string{"Authorization": "DPoP " + token}, http.StatusUnauthorized, `invalid_dpop_proof`},
		"as bearer":        {"/edu/links", map[string]string{"Authorization": "Bearer " + token, "DPoP": dev.proof(t, "GET", "http://"+host+"/edu/links", token)}, http.StatusUnauthorized, "invalid token"},
		"unknown token":    {"/edu/links", signed(dev, "GET", "/edu/links", "zat_unknown"), http.StatusUnauthorized, `error="invalid_token"`},
		"not an account":   {"/edu/links", signed(dev, "GET", "/edu/links", "zat_staffish"), http.StatusUnauthorized, `error="invalid_token"`},
		"device token":     {"/edu/links", signed(dev, "GET", "/edu/links", "zdt_x"), http.StatusUnauthorized, `error="invalid_token"`},
		"proof for other token": {"/edu/links", map[string]string{"Authorization": "DPoP " + token,
			"DPoP": dev.proof(t, "GET", "http://"+host+"/edu/links", "zat_other")}, http.StatusUnauthorized, `invalid_dpop_proof`},
	} {
		code, body, _ := call("GET", c.path, c.hdr)
		if code != c.want || !strings.Contains(body, c.has) {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}

	// One proof only: two, even both good, is refused.
	req, _ := http.NewRequest("GET", gw.URL+"/edu/links", nil)
	req.Header.Set("Authorization", "DPoP "+token)
	req.Header.Add("DPoP", dev.proof(t, "GET", "http://"+host+"/edu/links", token))
	req.Header.Add("DPoP", dev.proof(t, "GET", "http://"+host+"/edu/links", token))
	if resp, err := gw.Client().Do(req); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("two proofs: %v %v", resp.StatusCode, err)
	}

	// A proof is accepted once.
	once := signed(dev, "GET", "/edu/links", token)
	if code, _, _ := call("GET", "/edu/links", once); code != http.StatusOK {
		t.Fatalf("first use: %d", code)
	}
	if code, body, _ := call("GET", "/edu/links", once); code != http.StatusUnauthorized || !strings.Contains(body, "already used") {
		t.Fatalf("replay: %d %s", code, body)
	}
}
