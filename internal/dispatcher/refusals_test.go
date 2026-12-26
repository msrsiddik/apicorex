package dispatcher

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/secheaders"
)

// Every way Core turns a request away: a client gets the JSON it always got,
// a person in a browser a page. Only where the plugin cannot have seen a form
// does the page say it was not saved.
func TestDispatch_RefusalsInABrowser(t *testing.T) {
	const (
		browser  = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
		crowded  = "এখন অনেক ভিড়"
		down     = "সার্ভার সাময়িকভাবে বন্ধ"
		slow     = "সার্ভার সময়মতো উত্তর দেয়নি"
		notSaved = "কিছু জমা হয়নি"
		notKnown = "জমা হয়েছে কি না নিশ্চিত নয়"
	)
	answer := func(status int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }
	}
	hang := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	cut := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic(http.ErrAbortHandler) })
	for _, c := range []struct {
		name    string
		backend http.Handler
		limits  config.Limits
		prepare func(s *stack)
		status  int
		retry   string
		err     string
		title   string
		form    string
	}{
		{"rate limit", answer(200), config.Limits{RatePerSec: 0.1, RateBurst: 1}, func(s *stack) { s.get("/slow/a") },
			429, "10", "rate limit exceeded", crowded, notSaved},
		{"breaker", http.HandlerFunc(hangUp), config.Limits{CBThreshold: 1, CBResetTimeout: 20 * time.Second}, func(s *stack) { s.get("/slow/a") },
			503, "20", "service temporarily unavailable", down, notSaved},
		{"maintenance", answer(200), config.Limits{}, func(s *stack) { s.d.reg.SetMaintenance("slow", "moving tables", 30*time.Second) },
			503, "30", "plugin under maintenance", down, notSaved},
		{"not alive", answer(200), config.Limits{}, func(s *stack) { s.d.reg.MarkDead("slow-1") },
			503, "", "plugin unavailable", down, notSaved},
		{"nothing listens", nil, config.Limits{}, nil,
			502, "", "plugin unavailable", down, notSaved},
		{"cut off", cut, config.Limits{}, nil,
			502, "", "plugin unavailable", down, notKnown},
		{"timeout", hang, config.Limits{RequestTimeout: 50 * time.Millisecond}, nil,
			504, "", "plugin did not answer in time", slow, notKnown},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newStack(t, c.backend, c.limits)
			if c.backend == nil {
				s.srv.Close()
			}
			if c.prepare != nil {
				c.prepare(s)
			}
			e := gin.New()
			e.Use(secheaders.New(secheaders.Settings{CSPMode: secheaders.ModeEnforce}).Middleware())
			nonce := ""
			e.Use(func(gc *gin.Context) { nonce = secheaders.Nonce(gc) })
			e.NoRoute(s.d.Dispatch)
			ask := func(method, accept, htmx string) string {
				r := live(httptest.NewRequest(method, "/slow/x", nil))
				r.Header.Set("Accept", accept)
				if htmx != "" {
					r.Header.Set("HX-Request", htmx)
				}
				w := httptest.NewRecorder()
				e.ServeHTTP(w, r)
				if w.Code != c.status || w.Header().Get("Retry-After") != c.retry || w.Header().Get("Cache-Control") != "no-store" {
					t.Errorf("%s %q = %d %v", method, accept, w.Code, w.Header())
				}
				return w.Body.String()
			}
			for _, client := range [][2]string{{"*/*", ""}, {"application/json", ""}, {browser, "true"}} {
				b := ask("POST", client[0], client[1])
				var body map[string]any
				if err := json.Unmarshal([]byte(b), &body); err != nil || body["error"] != c.err ||
					(c.name == "maintenance") != (body["reason"] == "moving tables" && body["until"] != nil) {
					t.Errorf("%q: %s", client, b)
				}
			}
			if b := ask("GET", browser, ""); !strings.Contains(b, c.title) || strings.Contains(b, "<script") || strings.Contains(b, "moving") {
				t.Errorf("GET: %s", b)
			}
			if b := ask("POST", browser, ""); !strings.Contains(b, c.title) || !strings.Contains(b, c.form) ||
				strings.Contains(b, notSaved) == strings.Contains(b, notKnown) || nonce == "" || !strings.Contains(b, `<script nonce="`+nonce+`">`) {
				t.Errorf("POST: %s", b)
			}
		})
	}
}

// A plugin's own errors are its own to word.
func TestDispatch_PluginsOwnErrorsPass(t *testing.T) {
	s := newStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("mine"))
	}), config.Limits{})
	r := live(httptest.NewRequest("GET", "/slow/x", nil))
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	s.engine.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != "mine" {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
