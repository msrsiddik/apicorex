package adminapi

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/secheaders"
	"github.com/msrsiddik/apicorex/internal/store"
)

func newSecHarness(t *testing.T, writable bool) (*harness, *secheaders.Headers, *secheaders.Reports) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "core.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h := New(st, fakeRegistry{state: map[string][]any{}}, writable, &fakeProber{})
	hdr := secheaders.New(secheaders.Settings{CSPMode: secheaders.ModeReport, HSTS: secheaders.DefaultHSTS})
	rep := secheaders.NewReports()
	h.SetSecurityHeaders(hdr, rep)
	e := gin.New()
	h.Mount(e.Group("/_core/admin"))
	return &harness{engine: e, store: st}, hdr, rep
}

func TestSecurityHeadersScreen(t *testing.T) {
	h, hdr, rep := newSecHarness(t, true)
	rep.Add("script-src-elem", "inline", "/school/", "")
	code, out, body := h.do(t, http.MethodGet, "/_core/admin/security-headers", nil)
	if code != http.StatusOK || out["csp_mode"] != "report" || out["hsts"] != secheaders.DefaultHSTS || out["recent"] != float64(1) {
		t.Fatalf("%d %s", code, body)
	}

	// Enforce would break the page that reported; refused unless forced.
	code, out, _ = h.do(t, http.MethodPut, "/_core/admin/security-headers", map[string]any{"csp_mode": "enforce"})
	if code != http.StatusConflict || hdr.Get().CSPMode != "report" {
		t.Fatalf("enforce with recent violations: %d %v", code, out)
	}
	rep.Clear()
	if code, _, body := h.do(t, http.MethodPut, "/_core/admin/security-headers", map[string]any{"csp_mode": "enforce"}); code != http.StatusOK {
		t.Fatalf("enforce once quiet: %d %s", code, body)
	}
	if hdr.Get().CSPMode != "enforce" {
		t.Fatal("not applied")
	}
	if v, ok, _ := h.store.SecurityHeaderSetting(context.Background(), store.CSPModeKey); !ok || v != "enforce" {
		t.Fatalf("not saved: %q %v", v, ok)
	}

	// HSTS: a value of the right shape, or empty for none.
	if code, _, _ := h.do(t, http.MethodPut, "/_core/admin/security-headers", map[string]any{"hsts": "max-age=63072000; includeSubDomains; preload"}); code != http.StatusOK ||
		hdr.Get().HSTS != "max-age=63072000; includeSubDomains; preload" {
		t.Fatalf("preload: %d %q", code, hdr.Get().HSTS)
	}
	for _, bad := range []string{"max-age=abc", "includeSubDomains", "max-age=1; evil\r\nX: y", "max-age=1; report-uri=x"} {
		if code, _, _ := h.do(t, http.MethodPut, "/_core/admin/security-headers", map[string]any{"hsts": bad}); code != http.StatusBadRequest {
			t.Errorf("hsts %q accepted: %d", bad, code)
		}
	}
	if code, _, _ := h.do(t, http.MethodPut, "/_core/admin/security-headers", map[string]any{"hsts": ""}); code != http.StatusOK || hdr.Get().HSTS != "" {
		t.Fatalf("hsts off: %d %q", code, hdr.Get().HSTS)
	}
	if code, _, _ := h.do(t, http.MethodPut, "/_core/admin/security-headers", map[string]any{"csp_mode": "loose"}); code != http.StatusBadRequest {
		t.Fatalf("bad mode: %d", code)
	}
}

func TestSecurityHeadersForceAndClear(t *testing.T) {
	h, hdr, rep := newSecHarness(t, true)
	rep.Add("script-src-elem", "inline", "/school/", "")
	if code, _, _ := h.do(t, http.MethodPut, "/_core/admin/security-headers", map[string]any{"csp_mode": "enforce", "force": true}); code != http.StatusOK || hdr.Get().CSPMode != "enforce" {
		t.Fatalf("forced: %d", code)
	}
	if code, _, _ := h.do(t, http.MethodDelete, "/_core/admin/security-headers/reports", nil); code != http.StatusOK {
		t.Fatalf("clear: %d", code)
	}
	if v, _ := rep.Snapshot(); len(v) != 0 {
		t.Fatal("not cleared")
	}
}

func TestSecurityHeadersWritesNeedLogin(t *testing.T) {
	h, _, _ := newSecHarness(t, false)
	if code, _, _ := h.do(t, http.MethodPut, "/_core/admin/security-headers", map[string]any{"csp_mode": "off"}); code != http.StatusForbidden {
		t.Fatalf("save without login: %d", code)
	}
	if code, _, _ := h.do(t, http.MethodDelete, "/_core/admin/security-headers/reports", nil); code != http.StatusForbidden {
		t.Fatalf("clear without login: %d", code)
	}
}
