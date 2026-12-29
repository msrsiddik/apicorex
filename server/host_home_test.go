package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestParseHostHomes(t *testing.T) {
	got, err := parseHostHomes(" Web.Example.com=/school/ , books.example.com=/accounting/,")
	if err != nil || len(got) != 2 || got["web.example.com"] != "/school/" || got["books.example.com"] != "/accounting/" {
		t.Fatalf("= %v, %v", got, err)
	}
	if got, err := parseHostHomes("  "); err != nil || got != nil {
		t.Errorf("unset = %v, %v", got, err)
	}
	for _, raw := range []string{
		"web.example.com", "=/school/", "web.example.com=", "web.example.com=/", "web.example.com=school/",
		"web.example.com=//other.example", "web.example.com=///other.example", `web.example.com=/\other.example`, "web.example.com=https://other.example/",
		"web.example.com=/school/?a=b", "https://web.example.com=/school/", "web.example.com:443=/school/",
		"web.example.com=/school/,WEB.example.com=/x/",
	} {
		if got, err := parseHostHomes(raw); err == nil {
			t.Errorf("%q was taken: %v", raw, got)
		}
	}
}

func TestHostHome(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(hostHome(map[string]string{"web.example.com": "/school/"}))
	engine.NoRoute(func(c *gin.Context) { c.Status(http.StatusTeapot) })
	for _, c := range []struct {
		method, host, target string
		want                 int
	}{
		{"GET", "web.example.com", "/", http.StatusFound},
		{"HEAD", "WEB.example.com:443", "/?utm=1", http.StatusFound},
		{"POST", "web.example.com", "/", http.StatusTeapot},
		{"GET", "web.example.com", "//", http.StatusTeapot},
		{"GET", "web.example.com", "/login", http.StatusTeapot},
		{"GET", "api.example.com", "/", http.StatusTeapot},
	} {
		req := httptest.NewRequest(c.method, "http://"+c.host+c.target, nil)
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		if w.Code != c.want {
			t.Errorf("%s %s%s = %d, want %d", c.method, c.host, c.target, w.Code, c.want)
		}
		if to := w.Header().Get("Location"); c.want == http.StatusFound && (to != "/school/" || w.Header().Get("Cache-Control") != "no-store") {
			t.Errorf("%s%s goes to %q, %v", c.host, c.target, to, w.Header())
		}
	}
}
