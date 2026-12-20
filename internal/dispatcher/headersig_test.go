package dispatcher

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/headersig"
	"github.com/msrsiddik/apicorex/internal/manifest"
	"github.com/msrsiddik/apicorex/internal/middleware"
	"github.com/msrsiddik/apicorex/internal/protection"
	"github.com/msrsiddik/apicorex/internal/registry"
)

// The signature must verify as the plugin receives the request — after the
// reverse proxy has rebuilt it — not only as Core built it. End-to-end for the
// same reason as TestDispatch_ForwardsBrowserHost: the bug would live between
// the two.
func TestDispatch_SignsInjectedHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)

	priv, err := headersig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := headersig.NewSigner(priv)
	if err != nil {
		t.Fatal(err)
	}

	type seen struct {
		ok      bool
		reason  string
		userID  string
		headers []string
	}
	got := make(chan seen, 1)
	plugin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := seen{userID: r.Header.Get(middleware.HeaderUserID)}
		f, err := headersig.Parse(r.Header.Get(headersig.Header))
		if err != nil {
			s.reason = err.Error()
		} else {
			s.headers = f.Headers
			msg, err := headersig.Canonical(f, "schoolyze", r.Method, r.RequestURI, r.Header)
			sig, _ := base64.RawURLEncoding.DecodeString(f.Sig)
			switch {
			case err != nil:
				s.reason = err.Error()
			case f.KID != signer.KID():
				s.reason = "kid"
			default:
				s.ok = ed25519.Verify(priv.Public().(ed25519.PublicKey), msg, sig)
				if !s.ok {
					s.reason = "bad signature"
				}
			}
		}
		got <- s
		w.WriteHeader(http.StatusOK)
	}))
	defer plugin.Close()

	reg := registry.New()
	disp := New(reg, protection.NewCircuitBreaker(5, 0), protection.NewBulkhead(10), config.Defaults())
	holder := &headersig.Holder{}
	holder.Set(signer)
	disp.SetHeaderSigner(holder)
	routes := []manifest.Route{{Method: "*", Path: "/school/*", Public: true}}
	disp.AddRoutes("id1", "schoolyze", "internal", routes)
	if err := reg.Register("id1", "schoolyze", plugin.URL, "1.0.0", "internal",
		manifest.Manifest{Routes: routes}, disp.ProxyFor); err != nil {
		t.Fatalf("register: %v", err)
	}

	engine := gin.New()
	engine.Use(middleware.StripSpoofedHeaders())
	engine.NoRoute(disp.Dispatch)
	gateway := httptest.NewServer(engine)
	defer gateway.Close()

	req, _ := http.NewRequest(http.MethodPost, gateway.URL+"/school/portal/a%20b?x=1&y=%E0%A6%95", nil)
	req.Host = "abc.example.com"
	// What a caller might try: name a user, and bring a signature of its own.
	req.Header.Set(middleware.HeaderUserID, "admin")
	req.Header.Set(headersig.Header, "v1;kid=x;ts=1;nonce=n;h=;sig=s")
	resp, err := gateway.Client().Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp.Body.Close()

	s := <-got
	if !s.ok {
		t.Fatalf("plugin could not verify Core's signature: %s", s.reason)
	}
	if s.userID != "" {
		t.Errorf("caller's %s reached the plugin: %q", middleware.HeaderUserID, s.userID)
	}
	if len(s.headers) != 1 || s.headers[0] != "x-apicorex-forwarded-host" {
		t.Errorf("signed headers = %v, want only the forwarded host on a public route", s.headers)
	}
}

// Without a signer, nothing is signed and requests still flow.
func TestDispatch_NoSignerSignsNothing(t *testing.T) {
	gin.SetMode(gin.TestMode)
	got := make(chan string, 1)
	plugin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get(headersig.Header)
	}))
	defer plugin.Close()
	reg := registry.New()
	disp := New(reg, protection.NewCircuitBreaker(5, 0), protection.NewBulkhead(10), config.Defaults())
	routes := []manifest.Route{{Method: "GET", Path: "/school/*", Public: true}}
	disp.AddRoutes("id1", "schoolyze", "internal", routes)
	if err := reg.Register("id1", "schoolyze", plugin.URL, "1.0.0", "internal",
		manifest.Manifest{Routes: routes}, disp.ProxyFor); err != nil {
		t.Fatal(err)
	}
	engine := gin.New()
	engine.NoRoute(disp.Dispatch)
	gateway := httptest.NewServer(engine)
	defer gateway.Close()
	resp, err := gateway.Client().Get(gateway.URL + "/school/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if sig := <-got; sig != "" {
		t.Fatalf("signature without a signer: %q", sig)
	}
}
