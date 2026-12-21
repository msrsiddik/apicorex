package server

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/appversion"
	"github.com/msrsiddik/apicorex/internal/auth"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/controlplane"
	"github.com/msrsiddik/apicorex/internal/dispatcher"
	"github.com/msrsiddik/apicorex/internal/manifest"
	"github.com/msrsiddik/apicorex/internal/openapi"
	"github.com/msrsiddik/apicorex/internal/protection"
	"github.com/msrsiddik/apicorex/internal/registry"
)

// The real chain: an app too old to serve is told to update before auth
// runs — a 401 would send it to sign in again, round and round — and can
// still read what to update to.
func TestAppVersionGateRunsBeforeAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := registry.New()
	disp := dispatcher.New(reg, protection.NewCircuitBreaker(5, 0), protection.NewBulkhead(10), config.Defaults())
	routes := []manifest.Route{
		{Method: "GET", Path: "/school/*"},
		{Method: "GET", Path: "/app/versions/:app", Public: true},
	}
	disp.AddRoutes("id1", "identity", "internal", routes)
	if err := reg.Register("id1", "identity", "http://127.0.0.1:1", "1.0.0", "internal",
		manifest.Manifest{Routes: routes},
		func(u *url.URL) *httputil.ReverseProxy { return httputil.NewSingleHostReverseProxy(u) }); err != nil {
		t.Fatalf("register: %v", err)
	}
	injector := openapi.NewInjector()
	introspector := auth.NewIntrospector(reg, "k")
	cp := controlplane.New(reg, disp, injector, "k", nil, "k", "")
	gate := appversion.New()
	gate.Set([]appversion.Policy{{App: "edukorno-android", Minimum: "1.4"}})
	s := NewHTTP(reg, disp, injector, introspector, auth.NewDomainResolver(reg, "k"), cp, nil, ":0", nil, nil, nil, nil, nil, gate)

	get := func(path, version string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set(appversion.HeaderApp, "edukorno-android")
		req.Header.Set(appversion.HeaderVersion, version)
		w := httptest.NewRecorder()
		s.engine.ServeHTTP(w, req)
		return w.Code
	}
	if code := get("/school/home", "1.0"); code != http.StatusUpgradeRequired {
		t.Fatalf("old app, no token: %d, want 426", code)
	}
	if code := get("/school/home", "1.4"); code != http.StatusUnauthorized {
		t.Fatalf("current app, no token: %d, want 401", code)
	}
	if code := get("/app/versions/edukorno-android", "1.0"); code == http.StatusUpgradeRequired {
		t.Fatal("an old app could not read what to update to")
	}
	if code := get("/health", "1.0"); code != http.StatusOK {
		t.Fatalf("Core's own path: %d", code)
	}
}
