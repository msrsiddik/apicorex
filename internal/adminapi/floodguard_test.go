package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/clientaddr"
	"github.com/msrsiddik/apicorex/internal/floodguard"
	"github.com/msrsiddik/apicorex/internal/store"
)

func newFloodHarness(t *testing.T, writable bool) (*harness, *floodguard.Guard) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "core.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h := New(st, fakeRegistry{state: map[string][]any{}}, writable, &fakeProber{})
	g := floodguard.New(floodguard.Defaults)
	h.SetFloodGuard(g, &clientaddr.Resolver{Hops: 1})
	e := gin.New()
	h.Mount(e.Group("/_core/admin"))
	return &harness{engine: e, store: st}, g
}

func TestFloodGuardScreen(t *testing.T) {
	h, g := newFloodHarness(t, true)
	code, out, body := h.do(t, http.MethodGet, "/_core/admin/flood-guard", nil)
	if code != http.StatusOK || out["proxy_hops"] != float64(1) || out["settings"] == nil {
		t.Fatalf("%d %s", code, body)
	}

	next := map[string]any{"enabled": true, "rate": 50, "burst": 500, "login_failures": 5, "login_window": "30m"}
	if code, _, body := h.do(t, http.MethodPut, "/_core/admin/flood-guard", next); code != http.StatusOK {
		t.Fatalf("save: %d %s", code, body)
	}
	if s := g.Settings(); s.Rate != 50 || s.Burst != 500 || s.LoginFailures != 5 || s.LoginWindow.Minutes() != 30 {
		t.Fatalf("not applied: %+v", s)
	}
	v, ok, _ := h.store.SecurityHeaderSetting(context.Background(), store.FloodGuardKey)
	var saved floodguard.Settings
	if !ok || json.Unmarshal([]byte(v), &saved) != nil || saved != g.Settings() {
		t.Fatalf("not saved: %q", v)
	}

	for _, bad := range []map[string]any{
		{"enabled": true, "rate": 0, "burst": 10, "login_failures": 5, "login_window": "15m"},
		{"enabled": true, "rate": 10, "burst": 5, "login_failures": 5, "login_window": "15m"},
		{"enabled": true, "rate": 10, "burst": 50, "login_failures": 5, "login_window": "soon"},
	} {
		if code, _, _ := h.do(t, http.MethodPut, "/_core/admin/flood-guard", bad); code != http.StatusBadRequest {
			t.Errorf("%v accepted: %d", bad, code)
		}
	}
	if g.Settings().Rate != 50 {
		t.Error("a refused save changed the guard")
	}
	if code, _, _ := h.do(t, http.MethodDelete, "/_core/admin/flood-guard/refusals", nil); code != http.StatusOK {
		t.Fatalf("clear: %d", code)
	}
}

func TestFloodGuardWritesNeedLogin(t *testing.T) {
	h, _ := newFloodHarness(t, false)
	if code, _, _ := h.do(t, http.MethodPut, "/_core/admin/flood-guard", map[string]any{"enabled": false}); code != http.StatusForbidden {
		t.Fatalf("save without login: %d", code)
	}
	if code, _, _ := h.do(t, http.MethodDelete, "/_core/admin/flood-guard/refusals", nil); code != http.StatusForbidden {
		t.Fatalf("clear without login: %d", code)
	}
}
