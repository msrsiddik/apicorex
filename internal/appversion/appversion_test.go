package appversion

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestOlder(t *testing.T) {
	cases := []struct {
		v, than string
		want    bool
	}{
		{"1.3.9", "1.4.0", true},
		{"1.4.0", "1.4.0", false},
		{"1.4", "1.4.0", false},
		{"1.4.0", "1.4", false},
		{"1.4", "1.4.1", true},
		{"1.10", "1.9", false},
		{"1.9", "1.10", true},
		{"2", "1.99.99", false},
		{"0.9.9.9", "1", true},
		{"v1.3", "1.4", true},
		{"1.3.0-beta", "1.4", true},
		{"1.4.0+77", "1.4", false},
		{"1.3 (42)", "1.4", true},
		{"junk", "1.0", false},
		{"1.0", "junk", false},
		{"1.2.3.4.5", "9", false},
		{"", "1", false},
	}
	for _, c := range cases {
		if got := Older(c.v, c.than); got != c.want {
			t.Errorf("Older(%q, %q) = %v, want %v", c.v, c.than, got, c.want)
		}
	}
}

func serve(g *Gate, app, version, path string) *httptest.ResponseRecorder {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(g.Middleware(func(p string) bool { return strings.HasPrefix(p, "/app/versions/") }))
	r.NoRoute(func(c *gin.Context) { c.Status(http.StatusTeapot) })
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if app != "" {
		req.Header.Set(HeaderApp, app)
	}
	if version != "" {
		req.Header.Set(HeaderVersion, version)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestMiddleware(t *testing.T) {
	g := New()
	// Nothing is refused before the first read.
	if w := serve(g, "edukorno-android", "0.1", "/x"); w.Code != http.StatusTeapot {
		t.Fatalf("before any policy: %d", w.Code)
	}
	g.Set([]Policy{
		{App: "edukorno-android", Minimum: "1.4", Latest: "1.6", UpdateURL: "https://x.example/get", MessageBN: "আপডেট করুন", MessageEN: "Please update"},
		{App: "recommend-only", Latest: "2.0"},
	})
	for name, c := range map[string]struct {
		app, version, path string
		want               int
		update             string
	}{
		"browser":            {"", "", "/x", http.StatusTeapot, ""},
		"browser, a version": {"", "0.1", "/x", http.StatusTeapot, ""},
		"unknown app":        {"other-app", "0.1", "/x", http.StatusTeapot, ""},
		"too old":            {"edukorno-android", "1.3.9", "/x", http.StatusUpgradeRequired, ""},
		"no version":         {"edukorno-android", "", "/x", http.StatusUpgradeRequired, ""},
		"unreadable version": {"edukorno-android", "latest", "/x", http.StatusUpgradeRequired, ""},
		"the minimum":        {"edukorno-android", "1.4.0", "/x", http.StatusTeapot, "recommended"},
		"between":            {"edukorno-android", "1.5", "/x", http.StatusTeapot, "recommended"},
		"current":            {"edukorno-android", "1.6", "/x", http.StatusTeapot, ""},
		"newer":              {"edukorno-android", "2.0", "/x", http.StatusTeapot, ""},
		"too old, exempt":    {"edukorno-android", "1.0", "/app/versions/edukorno-android", http.StatusTeapot, ""},
		"no minimum":         {"recommend-only", "0.1", "/x", http.StatusTeapot, "recommended"},
		"no minimum, none":   {"recommend-only", "", "/x", http.StatusTeapot, ""},
		"spaces around id":   {" edukorno-android ", "1.0", "/x", http.StatusUpgradeRequired, ""},
	} {
		w := serve(g, c.app, c.version, c.path)
		if w.Code != c.want || w.Header().Get(HeaderUpdate) != c.update {
			t.Errorf("%s: %d update=%q, want %d %q", name, w.Code, w.Header().Get(HeaderUpdate), c.want, c.update)
		}
	}

	// The refusal says what to do, in both languages.
	w := serve(g, "edukorno-android", "1.0", "/x")
	var got UpdateRequired
	json.Unmarshal(w.Body.Bytes(), &got)
	want := UpdateRequired{Error: got.Error, Code: "update_required", App: "edukorno-android", Minimum: "1.4", Latest: "1.6",
		UpdateURL: "https://x.example/get", MessageBN: "আপডেট করুন", MessageEN: "Please update"}
	if got != want || got.Error == "" {
		t.Fatalf("refusal %s", w.Body)
	}

	// A preflight is never refused.
	r := gin.New()
	r.Use(g.Middleware(nil))
	r.NoRoute(func(c *gin.Context) { c.Status(http.StatusNoContent) })
	req := httptest.NewRequest(http.MethodOptions, "/x", nil)
	req.Header.Set(HeaderApp, "edukorno-android")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight: %d", rec.Code)
	}

	// Set replaces: an app dropped from the list is no longer refused.
	g.Set([]Policy{{App: "recommend-only", Latest: "2.0"}})
	if w := serve(g, "edukorno-android", "1.0", "/x"); w.Code != http.StatusTeapot {
		t.Fatalf("after the policy went: %d", w.Code)
	}
}

// A failed read keeps the last policies; a later one replaces them.
func TestRunKeepsTheLastOnFailure(t *testing.T) {
	g := New()
	var calls atomic.Int32
	fetch := func(context.Context) ([]Policy, error) {
		switch calls.Add(1) {
		case 1:
			return []Policy{{App: "a-app", Minimum: "2"}}, nil
		case 2, 3:
			return nil, errors.New("identity down")
		default:
			return []Policy{}, nil
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { g.Run(ctx, fetch, 30*time.Millisecond); close(done) }()
	waitFor(t, func() bool { return calls.Load() >= 3 })
	if _, ok := g.policy("a-app"); !ok {
		cancel()
		t.Fatal("a failed read dropped the policy")
	}
	waitFor(t, func() bool { _, ok := g.policy("a-app"); return !ok })
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop")
	}
}

// Until the first read works, Run asks again within seconds, not a full
// interval later.
func TestRunRetriesSoonUntilLoaded(t *testing.T) {
	g := New()
	var calls atomic.Int32
	fetch := func(context.Context) ([]Policy, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("identity not registered yet")
		}
		return []Policy{{App: "a-app", Minimum: "2"}}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	go g.Run(ctx, fetch, time.Hour)
	waitForWithin(t, 7*time.Second, func() bool { _, ok := g.policy("a-app"); return ok })
	if took := time.Since(start); took < 4*time.Second {
		t.Fatalf("retried after %s: too eager", took)
	}
}

func waitFor(t *testing.T, ok func() bool) { t.Helper(); waitForWithin(t, 2*time.Second, ok) }

func waitForWithin(t *testing.T, d time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
