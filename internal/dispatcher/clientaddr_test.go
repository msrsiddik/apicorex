package dispatcher

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/clientaddr"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/headersig"
	"github.com/msrsiddik/apicorex/internal/manifest"
	"github.com/msrsiddik/apicorex/internal/middleware"
	"github.com/msrsiddik/apicorex/internal/protection"
	"github.com/msrsiddik/apicorex/internal/registry"
)

// The plugin learns the caller's address and network from Core, signed —
// the address read from what Core's proxy wrote, not the caller's own
// X-Forwarded-For entry, and never a Client-IP header the caller sent.
func TestDispatch_ClientAddressArrivesSigned(t *testing.T) {
	gin.SetMode(gin.TestMode)
	priv, _ := headersig.GenerateKey()
	signer, _ := headersig.NewSigner(priv)
	type seen struct {
		ip, asn string
		signed  bool
	}
	got := make(chan seen, 1)
	plugin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := seen{ip: r.Header.Get(clientaddr.HeaderIP), asn: r.Header.Get(clientaddr.HeaderASN)}
		if f, err := headersig.Parse(r.Header.Get(headersig.Header)); err == nil {
			msg, err := headersig.Canonical(f, "schoolyze", r.Method, r.RequestURI, r.Header)
			sig, _ := base64.RawURLEncoding.DecodeString(f.Sig)
			covered := 0
			for _, h := range f.Headers {
				if h == "x-apicorex-client-ip" || h == "x-apicorex-client-asn" {
					covered++
				}
			}
			s.signed = err == nil && covered == 2 && ed25519.Verify(priv.Public().(ed25519.PublicKey), msg, sig)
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
	routes := []manifest.Route{{Method: "GET", Path: "/school/*", Public: true}}
	disp.AddRoutes("id1", "schoolyze", "internal", routes)
	if err := reg.Register("id1", "schoolyze", plugin.URL, "1.0.0", "internal",
		manifest.Manifest{Routes: routes}, disp.ProxyFor); err != nil {
		t.Fatal(err)
	}

	asnFile := filepath.Join(t.TempDir(), "ip2asn.tsv")
	_ = os.WriteFile(asnFile, []byte("37.111.192.0\t37.111.208.255\t24389\tBD\tGRAMEENPHONE-AS-AP\n"), 0o600)
	asns, err := clientaddr.Load(asnFile)
	if err != nil {
		t.Fatal(err)
	}
	addrs := &clientaddr.Resolver{Hops: 1, ASNs: asns}
	engine := gin.New()
	clientaddr.Engine(engine)
	engine.Use(addrs.Resolve())
	engine.Use(middleware.StripSpoofedHeaders())
	engine.Use(clientaddr.PassHeaders())
	engine.NoRoute(disp.Dispatch)

	r := httptest.NewRequest(http.MethodGet, "/school/x", nil)
	r.RemoteAddr = "127.0.0.1:5555" // the proxy in front of Core
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 37.111.200.9")
	r.Header.Set(clientaddr.HeaderIP, "6.6.6.6")
	r.Header.Set(clientaddr.HeaderASN, "13335")
	engine.ServeHTTP(httptest.NewRecorder(), r)

	s := <-got
	if s.ip != "37.111.200.9" || s.asn != "24389" {
		t.Fatalf("plugin saw ip %q asn %q", s.ip, s.asn)
	}
	if !s.signed {
		t.Fatal("the address did not arrive under Core's signature")
	}
}
