package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func corsServer(p *CORSPolicy) *gin.Engine {
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.Use(CORS(p))
	e.Any("/x", func(c *gin.Context) { c.String(http.StatusOK, "ok") })
	return e
}

func corsCall(e *gin.Engine, method, origin string, preflight bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/x", nil)
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if preflight {
		r.Header.Set("Access-Control-Request-Method", "POST")
		r.Header.Set("Access-Control-Request-Headers", "Authorization, Content-Type")
	}
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	return w
}

// A listed origin is answered as itself, with credentials, and the answer is
// marked as varying by Origin.
func TestCORSAllowedOrigin(t *testing.T) {
	e := corsServer(NewCORSPolicy([]string{"https://app.example.com"}))
	w := corsCall(e, http.MethodGet, "https://app.example.com", false)
	if w.Code != http.StatusOK || w.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" ||
		w.Header().Get("Access-Control-Allow-Credentials") != "true" || w.Header().Get("Vary") != "Origin" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	w = corsCall(e, http.MethodOptions, "https://app.example.com", true)
	if w.Code != http.StatusNoContent || w.Header().Get("Access-Control-Allow-Methods") == "" ||
		w.Header().Get("Access-Control-Allow-Headers") != "Authorization, Content-Type" {
		t.Fatalf("preflight: %d %v", w.Code, w.Header())
	}
	// Browsers send the origin as typed by nobody: an upper-case host or a
	// default port in the allowlist still matches.
	e = corsServer(NewCORSPolicy([]string{mustNorm(t, "HTTPS://App.Example.com:443/")}))
	if w := corsCall(e, http.MethodGet, "https://app.example.com", false); w.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("normalised entry did not match: %v", w.Header())
	}
}

// An origin not on the list gets no CORS headers — the browser keeps the
// response from the page — and its preflight is refused.
func TestCORSUnknownOrigin(t *testing.T) {
	e := corsServer(NewCORSPolicy([]string{"https://app.example.com"}))
	for _, origin := range []string{"https://evil.example", "https://app.example.com.evil.example", "null", "http://app.example.com"} {
		w := corsCall(e, http.MethodGet, origin, false)
		if w.Header().Get("Access-Control-Allow-Origin") != "" || w.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s: %v", origin, w.Header())
		}
		if w.Header().Get("Vary") != "Origin" {
			t.Errorf("%s: no Vary: Origin", origin)
		}
		if w := corsCall(e, http.MethodOptions, origin, true); w.Code != http.StatusForbidden || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s preflight: %d %v", origin, w.Code, w.Header())
		}
	}
}

// Empty used to mean "any origin, echoed, with credentials". Now it means none.
func TestCORSEmptyAllowsNone(t *testing.T) {
	for _, p := range []*CORSPolicy{NewCORSPolicy(nil), NewCORSPolicy([]string{})} {
		e := corsServer(p)
		w := corsCall(e, http.MethodGet, "https://anything.example", false)
		if w.Code != http.StatusOK || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("%d %v", w.Code, w.Header())
		}
		if w := corsCall(e, http.MethodOptions, "https://anything.example", true); w.Code != http.StatusForbidden {
			t.Fatalf("preflight: %d", w.Code)
		}
	}
	// Same-origin and non-browser requests carry no Origin and are untouched.
	if w := corsCall(corsServer(NewCORSPolicy(nil)), http.MethodGet, "", false); w.Code != http.StatusOK || w.Header().Get("Vary") != "" {
		t.Fatalf("no origin: %d %v", w.Code, w.Header())
	}
}

// "*" lets any origin read, never with credentials; a listed origin beside it
// keeps its credentials.
func TestCORSAnyOriginNeverWithCredentials(t *testing.T) {
	e := corsServer(NewCORSPolicy([]string{AnyOrigin, "https://app.example.com"}))
	w := corsCall(e, http.MethodGet, "https://other.example", false)
	if w.Header().Get("Access-Control-Allow-Origin") != "*" || w.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("any: %v", w.Header())
	}
	w = corsCall(e, http.MethodGet, "https://app.example.com", false)
	if w.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" || w.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("listed beside *: %v", w.Header())
	}
}

// The dashboard swaps the list while Core runs.
func TestCORSPolicySet(t *testing.T) {
	p := NewCORSPolicy(nil)
	e := corsServer(p)
	if w := corsCall(e, http.MethodGet, "https://app.example.com", false); w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("allowed before it was added")
	}
	p.Set([]string{"https://app.example.com"})
	if w := corsCall(e, http.MethodGet, "https://app.example.com", false); w.Header().Get("Access-Control-Allow-Origin") == "" {
		t.Fatal("not allowed after it was added")
	}
	p.Set(nil)
	if w := corsCall(e, http.MethodGet, "https://app.example.com", false); w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("still allowed after it was removed")
	}
}

func mustNorm(t *testing.T, s string) string {
	t.Helper()
	n, err := NormalizeOrigin(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestNormalizeOrigin(t *testing.T) {
	good := map[string]string{
		"https://app.example.com":     "https://app.example.com",
		" HTTPS://App.Example.COM/ ":  "https://app.example.com",
		"https://app.example.com:443": "https://app.example.com",
		"http://localhost:80":         "http://localhost",
		"http://localhost:8081":       "http://localhost:8081",
		"http://[::1]:8081":           "http://[::1]:8081",
		"*":                           "*",
	}
	for in, want := range good {
		if got, err := NormalizeOrigin(in); err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "null", "NULL", "app.example.com", "ftp://app.example.com",
		"https://app.example.com/path", "https://app.example.com?x=1", "https://user@app.example.com",
		"https://", "file:///etc/passwd", "javascript:alert(1)"} {
		if got, err := NormalizeOrigin(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
	origins, bad := ParseOrigins("https://a.example, ,https://A.example/,bad, http://localhost:8081")
	if len(origins) != 2 || origins[0] != "https://a.example" || origins[1] != "http://localhost:8081" || len(bad) != 1 {
		t.Fatalf("ParseOrigins = %v, bad %v", origins, bad)
	}
}
