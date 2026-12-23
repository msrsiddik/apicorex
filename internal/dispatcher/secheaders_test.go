package dispatcher

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/headersig"
	"github.com/msrsiddik/apicorex/internal/manifest"
	"github.com/msrsiddik/apicorex/internal/middleware"
	"github.com/msrsiddik/apicorex/internal/protection"
	"github.com/msrsiddik/apicorex/internal/registry"
	"github.com/msrsiddik/apicorex/internal/secheaders"
)

// The plugin gets the page's nonce under Core's signature — not one the
// caller chose — and the response carries Core's headers, with the plugin's
// own CSP kept beside Core's and its weaker copies of the rest dropped.
func TestDispatch_CSPNonceAndSecurityHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	priv, _ := headersig.GenerateKey()
	signer, _ := headersig.NewSigner(priv)
	type seen struct {
		nonce  string
		signed bool
	}
	got := make(chan seen, 1)
	plugin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := seen{nonce: r.Header.Get(secheaders.HeaderNonce)}
		if f, err := headersig.Parse(r.Header.Get(headersig.Header)); err == nil {
			msg, err := headersig.Canonical(f, "schoolyze", r.Method, r.RequestURI, r.Header)
			sig, _ := base64.RawURLEncoding.DecodeString(f.Sig)
			covered := false
			for _, h := range f.Headers {
				if h == "x-apicorex-csp-nonce" {
					covered = true
				}
			}
			s.signed = err == nil && covered && ed25519.Verify(priv.Public().(ed25519.PublicKey), msg, sig)
		}
		got <- s
		w.Header().Set("Content-Security-Policy", "sandbox")
		w.Header().Set("X-Frame-Options", "ALLOWALL")
		w.Header().Set("Permissions-Policy", "camera=*, microphone=*")
		w.WriteHeader(http.StatusOK)
	}))
	defer plugin.Close()

	reg := registry.New()
	disp := New(reg, protection.NewCircuitBreaker(5, 0), protection.NewBulkhead(10), config.Defaults())
	holder := &headersig.Holder{}
	holder.Set(signer)
	disp.SetHeaderSigner(holder)
	routes := []manifest.Route{{Method: "GET", Path: "/school/*", Public: true}}
	disp.AddRoutes("id1", "schoolyze", "internal", routes)
	if err := reg.Register("id1", "schoolyze", plugin.URL, "1.0.0", "internal",
		manifest.Manifest{Routes: routes}, disp.ProxyFor); err != nil {
		t.Fatal(err)
	}

	sec := secheaders.New(secheaders.Settings{CSPMode: secheaders.ModeReport})
	var pageNonce string
	engine := gin.New()
	engine.Use(sec.Middleware())
	engine.Use(func(c *gin.Context) { c.Next(); pageNonce = secheaders.Nonce(c) })
	engine.Use(middleware.StripSpoofedHeaders())
	engine.Use(secheaders.PassNonce())
	engine.NoRoute(disp.Dispatch)

	r := httptest.NewRequest(http.MethodGet, "/school/x", nil)
	r.Header.Set(secheaders.HeaderNonce, "chosen-by-the-caller")
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, r)

	s := <-got
	if s.nonce == "" || s.nonce == "chosen-by-the-caller" || s.nonce != pageNonce {
		t.Fatalf("plugin nonce %q, page nonce %q", s.nonce, pageNonce)
	}
	if !s.signed {
		t.Fatal("the nonce did not arrive under Core's signature")
	}
	if got := w.Header().Values("X-Frame-Options"); len(got) != 1 || got[0] != "DENY" {
		t.Errorf("X-Frame-Options = %v, want Core's DENY alone", got)
	}
	if got := w.Header().Values("Content-Security-Policy"); len(got) != 1 || got[0] != "sandbox" {
		t.Errorf("plugin's own CSP = %v, want it kept", got)
	}
	if w.Header().Get("Content-Security-Policy-Report-Only") == "" {
		t.Error("Core's report-only policy missing")
	}
	// The plugin's pages may ask for the camera on this origin; its own
	// wider policy is dropped.
	if got := w.Header().Values("Permissions-Policy"); len(got) != 1 || got[0] != secheaders.PluginPermissions {
		t.Errorf("Permissions-Policy = %v, want Core's plugin policy alone", got)
	}
	if !strings.Contains(secheaders.PluginPermissions, "camera=(self)") || !strings.Contains(secheaders.PluginPermissions, "microphone=()") {
		t.Errorf("plugin policy %q: camera on this origin only, the rest off", secheaders.PluginPermissions)
	}

	// Core's own responses keep the camera off.
	engine.GET("/core-page", func(c *gin.Context) { c.Status(http.StatusOK) })
	w = httptest.NewRecorder()
	engine.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/core-page", nil))
	if got := w.Header().Get("Permissions-Policy"); !strings.Contains(got, "camera=()") {
		t.Errorf("Core's page Permissions-Policy = %q, want camera=()", got)
	}
}
