package dispatcher

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/manifest"
	"github.com/msrsiddik/apicorex/internal/middleware"
	"github.com/msrsiddik/apicorex/internal/protection"
	"github.com/msrsiddik/apicorex/internal/registry"
)

// CORS is Core's alone: a plugin that answers with its own Access-Control-*
// headers neither opens itself to every site nor doubles Core's answer.
func TestDispatch_StripsPluginCORSHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	plugin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Expose-Headers", "X-Secret")
		w.Header().Set("X-Kept", "yes")
		w.WriteHeader(http.StatusOK)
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

	call := func(policy *middleware.CORSPolicy, origin string) http.Header {
		engine := gin.New()
		engine.Use(middleware.CORS(policy))
		engine.NoRoute(disp.Dispatch)
		r := httptest.NewRequest(http.MethodGet, "/school/x", nil)
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("status %d", w.Code)
		}
		return w.Header()
	}

	h := call(middleware.NewCORSPolicy(nil), "https://evil.example")
	for _, k := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Access-Control-Expose-Headers"} {
		if v := h.Values(k); len(v) != 0 {
			t.Errorf("unlisted origin got the plugin's %s: %v", k, v)
		}
	}
	if h.Get("X-Kept") != "yes" {
		t.Error("an ordinary plugin header was dropped")
	}

	h = call(middleware.NewCORSPolicy([]string{"https://app.example.com"}), "https://app.example.com")
	if v := h.Values("Access-Control-Allow-Origin"); len(v) != 1 || v[0] != "https://app.example.com" {
		t.Errorf("listed origin: Allow-Origin = %v, want Core's one", v)
	}
}
