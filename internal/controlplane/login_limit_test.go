package controlplane

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/clientaddr"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/dispatcher"
	"github.com/msrsiddik/apicorex/internal/floodguard"
	"github.com/msrsiddik/apicorex/internal/openapi"
	"github.com/msrsiddik/apicorex/internal/protection"
	"github.com/msrsiddik/apicorex/internal/registry"
)

// Guessing the dashboard secret: an address gets a few wrong tries, then
// waits — the right key included — while another address is unaffected.
func TestDashboardLoginIsLimitedPerAddress(t *testing.T) {
	gin.SetMode(gin.TestMode)
	reg := registry.New()
	disp := dispatcher.New(reg, protection.NewCircuitBreaker(5, 0), protection.NewBulkhead(10), config.Defaults())
	h := New(reg, disp, openapi.NewInjector(), "plugin-key", nil, "plugin-key", "dashboard-secret")
	h.SetFloodGuard(floodguard.New(floodguard.Settings{Enabled: true, Rate: 20, Burst: 300, LoginFailures: 3, LoginWindow: 15 * time.Minute}))
	e := gin.New()
	e.Use((&clientaddr.Resolver{}).Resolve())
	h.Mount(e)

	login := func(ip, key string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"key": key})
		r := httptest.NewRequest(http.MethodPost, "/_core/admin/login", bytes.NewReader(body))
		r.RemoteAddr = ip + ":1"
		w := httptest.NewRecorder()
		e.ServeHTTP(w, r)
		return w
	}
	for i := 0; i < 3; i++ {
		if w := login("198.51.100.1", "guess"); w.Code != http.StatusUnauthorized {
			t.Fatalf("guess %d: %d", i+1, w.Code)
		}
	}
	w := login("198.51.100.1", "dashboard-secret")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("after 3 wrong keys: %d %q", w.Code, w.Header().Get("Retry-After"))
	}
	if w := login("203.0.113.5", "dashboard-secret"); w.Code != http.StatusOK {
		t.Fatalf("another address: %d", w.Code)
	}
}
