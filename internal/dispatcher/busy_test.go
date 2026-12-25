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

// A request that finds the plugin full waits in line, and goes in when
// another ends.
func TestDispatch_BusyForAMoment(t *testing.T) {
	started, release := make(chan struct{}, 2), make(chan struct{})
	s := newStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
	}), config.Limits{BulkheadMax: 1})
	s.d.wait = bulkheadWait
	codes := make(chan int, 2)
	for range 2 {
		go func() { codes <- s.get("/slow/x").Code }()
	}
	<-started
	time.Sleep(50 * time.Millisecond)
	if len(started) != 0 {
		t.Error("two at once at a plugin with room for one")
	}
	close(release)
	if a, b := <-codes, <-codes; a != http.StatusOK || b != http.StatusOK {
		t.Errorf("%d and %d", a, b)
	}
}

// With no room left at the plugin, a person gets a page that says so and a
// way to try again; an API client gets the JSON it always got. Neither
// reaches the plugin.
func TestDispatch_BusyInABrowser(t *testing.T) {
	const browser = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	reached := 0
	started, release := make(chan struct{}), make(chan struct{})
	s := newStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reached++; reached == 1 {
			close(started)
			<-release
		}
	}), config.Limits{BulkheadMax: 1})
	sec := secheaders.New(secheaders.Settings{CSPMode: secheaders.ModeEnforce})
	e := gin.New()
	e.Use(sec.Middleware())
	nonce := ""
	e.Use(func(c *gin.Context) { nonce = secheaders.Nonce(c); c.Header("Vary", "Origin"); c.Next() })
	e.NoRoute(s.d.Dispatch)

	first := make(chan struct{})
	go func() { defer close(first); s.get("/slow/first") }()
	<-started

	ask := func(method, accept, htmx string) *httptest.ResponseRecorder {
		r := live(httptest.NewRequest(method, `/slow/x?next="><script>`, nil))
		r.Header.Set("Accept", accept)
		if htmx != "" {
			r.Header.Set("HX-Request", htmx)
		}
		w := httptest.NewRecorder()
		e.ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "5" || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s %q = %d %v", method, accept, w.Code, w.Header())
		}
		if v := strings.Join(w.Header().Values("Vary"), ","); v != "Origin,Accept" {
			t.Errorf("Vary = %q", v)
		}
		return w
	}
	for _, c := range []struct{ method, accept, htmx string }{
		{"GET", "application/json", ""}, {"GET", "*/*", ""}, {"GET", "", ""}, {"POST", "application/json", ""}, {"GET", browser, "true"},
	} {
		w := ask(c.method, c.accept, c.htmx)
		var body map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body) != 1 || body["error"] != "plugin busy" {
			t.Errorf("%+v: %s", c, w.Body)
		}
	}

	w := ask("GET", browser, "")
	b := w.Body.String()
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || !strings.Contains(b, "এখন অনেক ভিড়") ||
		!strings.Contains(b, "কয়েক সেকেন্ড পরে আবার চেষ্টা করুন") || !strings.Contains(b, `href="">আবার চেষ্টা করুন</a>`) {
		t.Errorf("GET: %s", b)
	}
	// Nothing of the address is put on the page, and it needs no script.
	if strings.Contains(b, "<script") || strings.Contains(b, "next") {
		t.Errorf("GET: %s", b)
	}

	// A form is not sent again by a link; the page says it was not sent.
	b = ask("POST", browser, "").Body.String()
	if strings.Contains(b, "href=") || !strings.Contains(b, "কিছু জমা হয়নি") || nonce == "" || !strings.Contains(b, `<script nonce="`+nonce+`">`) {
		t.Errorf("POST: %s", b)
	}

	close(release)
	<-first
	if reached != 1 {
		t.Errorf("the plugin was reached %d times while full", reached)
	}
	if w := s.get("/slow/after"); w.Code != http.StatusOK {
		t.Errorf("with room again = %d", w.Code)
	}
}
