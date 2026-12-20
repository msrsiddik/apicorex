package secheaders

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func serve(h *Headers, r *http.Request, handler gin.HandlerFunc) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.Use(h.Middleware())
	e.GET("/x", handler)
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	return w
}

func TestHeadersOnEveryResponse(t *testing.T) {
	h := New(Settings{CSPMode: ModeReport, HSTS: DefaultHSTS})
	var nonce string
	w := serve(h, httptest.NewRequest(http.MethodGet, "/x", nil), func(c *gin.Context) { nonce = Nonce(c) })
	for k, v := range fixed {
		if got := w.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if w.Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS over plain http")
	}
	csp := w.Header().Get("Content-Security-Policy-Report-Only")
	if nonce == "" || !strings.Contains(csp, "'nonce-"+nonce+"'") || w.Header().Get("Content-Security-Policy") != "" {
		t.Fatalf("report mode: nonce %q, policy %q", nonce, csp)
	}
	for _, d := range []string{"object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "report-uri " + ReportPath} {
		if !strings.Contains(csp, d) {
			t.Errorf("policy lacks %s", d)
		}
	}
	// Inline script only with the nonce.
	script := strings.Split(strings.SplitN(csp, "script-src", 2)[1], ";")[0]
	if strings.Contains(script, "unsafe-inline") || strings.Contains(script, "*") {
		t.Errorf("script-src allows inline or any host: %s", script)
	}

	// A fresh nonce per request.
	var second string
	serve(h, httptest.NewRequest(http.MethodGet, "/x", nil), func(c *gin.Context) { second = Nonce(c) })
	if second == nonce {
		t.Error("the nonce repeats")
	}
}

func TestHSTSOnlyOverHTTPS(t *testing.T) {
	h := New(Settings{CSPMode: ModeReport, HSTS: DefaultHSTS})
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	if got := serve(h, r, func(*gin.Context) {}).Header().Get("Strict-Transport-Security"); got != DefaultHSTS {
		t.Fatalf("HSTS behind https proxy = %q", got)
	}
	h.Set(Settings{CSPMode: ModeReport, HSTS: ""})
	if got := serve(h, r, func(*gin.Context) {}).Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("HSTS turned off still sent: %q", got)
	}
}

func TestCSPModes(t *testing.T) {
	h := New(Settings{CSPMode: ModeEnforce})
	w := serve(h, httptest.NewRequest(http.MethodGet, "/x", nil), func(*gin.Context) {})
	if w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("Content-Security-Policy-Report-Only") != "" {
		t.Fatalf("enforce: %v", w.Header())
	}
	h.Set(Settings{CSPMode: ModeOff})
	var nonce string
	w = serve(h, httptest.NewRequest(http.MethodGet, "/x", nil), func(c *gin.Context) { nonce = Nonce(c) })
	if w.Header().Get("Content-Security-Policy") != "" || w.Header().Get("Content-Security-Policy-Report-Only") != "" || nonce != "" {
		t.Fatalf("off: %v nonce %q", w.Header(), nonce)
	}
	if w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("off turned the other headers off too")
	}
	h.Set(Settings{CSPMode: "bogus"})
	if h.Get().CSPMode != ModeReport {
		t.Fatal("an unknown mode must fall back to report")
	}
}

func TestAddNonce(t *testing.T) {
	got := string(AddNonce([]byte(`<head><script src="/a.js"></script><script>x()</script></head>`), "N1"))
	if strings.Count(got, `<script nonce="N1"`) != 2 {
		t.Fatalf("%s", got)
	}
	if string(AddNonce([]byte("<script>"), "")) != "<script>" {
		t.Fatal("no nonce must leave the page alone")
	}
}

func TestStripPluginHeadersKeepsItsOwnCSP(t *testing.T) {
	h := http.Header{}
	h.Set("X-Frame-Options", "ALLOWALL")
	h.Set("Referrer-Policy", "unsafe-url")
	h.Set("Strict-Transport-Security", "max-age=0")
	h.Set("Content-Security-Policy", "sandbox")
	h.Set("Content-Security-Policy-Report-Only", "default-src *")
	h.Set("Content-Type", "image/svg+xml")
	StripPluginHeaders(h)
	if h.Get("X-Frame-Options") != "" || h.Get("Referrer-Policy") != "" || h.Get("Strict-Transport-Security") != "" || h.Get("Content-Security-Policy-Report-Only") != "" {
		t.Fatalf("a plugin's weaker header survived: %v", h)
	}
	if h.Get("Content-Security-Policy") != "sandbox" || h.Get("Content-Type") == "" {
		t.Fatalf("dropped what it should keep: %v", h)
	}
}

func postReport(r *Reports, ctype, body string) int {
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.POST(ReportPath, r.Handler)
	req := httptest.NewRequest(http.MethodPost, ReportPath, strings.NewReader(body))
	req.Header.Set("Content-Type", ctype)
	w := httptest.NewRecorder()
	e.ServeHTTP(w, req)
	return w.Code
}

func TestReportsBothFormats(t *testing.T) {
	r := NewReports()
	legacy := `{"csp-report":{"document-uri":"https://a.example/school/students?token=secret","blocked-uri":"inline",
		"effective-directive":"script-src-elem","script-sample":"alert(1)"}}`
	if code := postReport(r, "application/csp-report", legacy); code != http.StatusNoContent {
		t.Fatalf("legacy: %d", code)
	}
	postReport(r, "application/csp-report", legacy)
	modern := `[{"type":"csp-violation","body":{"documentURL":"https://a.example/dashboard/","blockedURL":"https://cdn.example/x.js?k=v",
		"effectiveDirective":"script-src-elem"}},{"type":"deprecation","body":{}}]`
	postReport(r, "application/reports+json", modern)
	v, dropped := r.Snapshot()
	if len(v) != 2 || dropped != 0 {
		t.Fatalf("%+v", v)
	}
	for _, x := range v {
		if strings.Contains(x.Page, "token") || strings.Contains(x.Blocked, "k=v") {
			t.Errorf("a query string was kept: %+v", x)
		}
		switch x.Page {
		case "/school/students":
			if x.Count != 2 || x.Blocked != "inline" || x.Sample != "alert(1)" {
				t.Errorf("legacy = %+v", x)
			}
		case "/dashboard/":
			if x.Blocked != "https://cdn.example/x.js" {
				t.Errorf("modern = %+v", x)
			}
		default:
			t.Errorf("unexpected %+v", x)
		}
	}
	if r.Since(time.Now().Add(-time.Minute)) != 3 {
		t.Errorf("since = %d", r.Since(time.Now().Add(-time.Minute)))
	}
	r.Clear()
	if v, _ := r.Snapshot(); len(v) != 0 {
		t.Fatal("clear")
	}
}

// Anyone can post a report; the collector must not grow on that.
func TestReportsAreBounded(t *testing.T) {
	r := NewReports()
	for i := 0; i < maxDistinct+50; i++ {
		r.Add("script-src", "inline", "/p"+strings.Repeat("x", i%300)+string(rune('a'+i%26)), "")
	}
	v, dropped := r.Snapshot()
	if len(v) != maxDistinct || dropped != 50 {
		t.Fatalf("kept %d, dropped %d", len(v), dropped)
	}
	if code := postReport(r, "application/csp-report", strings.Repeat("x", maxReportBody+10)); code != http.StatusNoContent {
		t.Fatalf("oversized: %d", code)
	}
	if code := postReport(r, "application/csp-report", "not json"); code != http.StatusNoContent {
		t.Fatalf("garbage: %d", code)
	}
}
