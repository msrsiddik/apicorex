package dispatcher

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/manifest"
)

// awayStack is newStack with a clock the test moves.
func awayStack(t *testing.T) (*stack, *time.Time) {
	t.Helper()
	s := newStack(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("served")) }), config.Limits{})
	now := time.Now()
	s.d.now = func() time.Time { return now }
	return s, &now
}

// leave is what the control plane does when a plugin says goodbye.
func (s *stack) leave() {
	s.d.Leave("slow-1")
	s.d.reg.Deregister("slow-1")
}

// back registers the plugin again, under a new ID, with these routes.
func (s *stack) back(t *testing.T, id string, routes []manifest.Route) {
	t.Helper()
	if err := s.d.reg.Register(id, "slow", s.srv.URL, "2", "internal", manifest.Manifest{Name: "slow", Routes: routes}, s.d.ProxyFor); err != nil {
		t.Fatal(err)
	}
	s.d.AddRoutes(id, "slow", "internal", routes)
}

func TestAPluginThatStoppedIsBeingUpdated(t *testing.T) {
	s, _ := awayStack(t)
	if w := s.get("/slow/a"); w.Code != http.StatusOK || s.d.Away("GET", "/slow/a") {
		t.Fatalf("running: %d", w.Code)
	}
	s.leave()
	w := s.get("/slow/a")
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "30" ||
		strings.TrimSpace(w.Body.String()) != `{"code":"updating","error":"the server is being updated; try again in a minute"}` {
		t.Fatalf("stopped: %d %v %s", w.Code, w.Header(), w.Body)
	}
	if !s.d.IsPublic("GET", "/slow/a") || !s.d.IsRoutable("POST", "/slow/a") {
		t.Fatal("its routes went with it")
	}
	// A path that was never its own is not taken for one.
	if s.d.Away("GET", "/other") || s.d.Away("DELETE", "/slow/a") || s.get("/other").Code != http.StatusNotFound {
		t.Fatal("somebody else's path")
	}

	r := httptest.NewRequest(http.MethodGet, "/slow/a", nil)
	r.Header.Set("Accept", "text/html")
	w = httptest.NewRecorder()
	s.engine.ServeHTTP(w, live(r))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "সার্ভার আপডেট হচ্ছে") || strings.Contains(w.Body.String(), "updating") {
		t.Fatalf("in a browser: %d %s", w.Code, w.Body)
	}

	// Back under a new ID, with one route fewer: served, and the old one gone.
	s.back(t, "slow-2", []manifest.Route{{Method: "GET", Path: "/slow/*", Public: true}})
	if w := s.get("/slow/a"); w.Code != http.StatusOK || w.Body.String() != "served" {
		t.Fatalf("back: %d %s", w.Code, w.Body)
	}
	if s.d.IsRoutable("POST", "/slow/a") {
		t.Fatal("a route the new version dropped is still there")
	}
	if len(s.d.away) != 0 || len(s.d.routes) != 1 {
		t.Fatalf("left over: %d away, %d routes", len(s.d.away), len(s.d.routes))
	}
}

func TestAPluginAwayTooLongIsGone(t *testing.T) {
	s, now := awayStack(t)
	s.leave()
	*now = now.Add(awayFor - time.Second)
	if !s.d.Away("GET", "/slow/a") {
		t.Fatal("given up too soon")
	}
	*now = now.Add(time.Second)
	if s.d.Away("GET", "/slow/a") || s.d.IsRoutable("GET", "/slow/a") || s.get("/slow/a").Code != http.StatusNotFound {
		t.Fatal("still waited for")
	}
	// The next plugin to leave clears it away for good.
	s.back(t, "slow-2", nil)
	if len(s.d.away) != 0 || len(s.d.routes) != 0 {
		t.Fatalf("left over: %d away, %d routes", len(s.d.away), len(s.d.routes))
	}
}

func TestLeavingSweepsWhoNeverCameBack(t *testing.T) {
	s, now := awayStack(t)
	s.leave()
	*now = now.Add(awayFor)
	if err := s.d.reg.Register("b-1", "b", s.srv.URL, "1", "internal", manifest.Manifest{Name: "b"}, s.d.ProxyFor); err != nil {
		t.Fatal(err)
	}
	s.d.AddRoutes("b-1", "b", "internal", []manifest.Route{{Method: "GET", Path: "/b"}})
	s.d.Leave("b-1")
	if len(s.d.away) != 1 || len(s.d.routes) != 1 || !s.d.Away("GET", "/b") {
		t.Fatalf("%d away, %d routes", len(s.d.away), len(s.d.routes))
	}
}

func TestARemovedPluginIsNotWaitedFor(t *testing.T) {
	for name, remove := range map[string]func(*stack){
		"while running":    func(s *stack) { s.d.RemoveRoutes("slow-1") },
		"after it stopped": func(s *stack) { s.leave(); s.d.RemoveRoutes("slow-1") },
	} {
		s, _ := awayStack(t)
		remove(s)
		if s.d.Away("GET", "/slow/a") || s.get("/slow/a").Code != http.StatusNotFound || len(s.d.away) != 0 {
			t.Errorf("%s: still there", name)
		}
	}
	// Leaving when Core never knew it, or twice, keeps nothing.
	s, _ := awayStack(t)
	s.d.Leave("nobody-1")
	if len(s.d.away) != 0 {
		t.Error("a stranger is away")
	}
}

// A custom domain finds its plugin by the surface it declared, also while
// the plugin restarts: without it the request would look like nobody's.
func TestASurfaceOutlivesItsPlugin(t *testing.T) {
	s, now := awayStack(t)
	m := manifest.Manifest{Name: "site", DomainSurfaces: []manifest.DomainSurface{{Surface: "site", PathPrefix: "/site"}}}
	if err := s.d.reg.Register("site-1", "site", s.srv.URL, "1", "internal", m, s.d.ProxyFor); err != nil {
		t.Fatal(err)
	}
	s.d.AddRoutes("site-1", "site", "internal", []manifest.Route{{Method: "GET", Path: "/site/*"}})
	s.d.Leave("site-1")
	s.d.reg.Deregister("site-1")
	if got, ok := s.d.FindDomainSurface("site"); !ok || got.PathPrefix != "/site" {
		t.Fatalf("%+v %v", got, ok)
	}
	*now = now.Add(awayFor)
	if _, ok := s.d.FindDomainSurface("site"); ok {
		t.Fatal("kept past its time")
	}
}

// A Core that has just started knows no plugin yet, and must not send
// everyone to sign in until they have registered.
func TestStartingCoreExpectsItsPlugins(t *testing.T) {
	s, now := awayStack(t)
	s.d.ExpectPlugins(time.Minute)
	if !s.d.Away("GET", "/portal/me") || s.get("/portal/me").Code != http.StatusServiceUnavailable {
		t.Fatal("an unknown path is refused as unknown")
	}
	if s.d.Away("GET", "/") {
		t.Fatal(`"/" is Core's own to answer`)
	}
	if s.d.Away("GET", "/slow/a") || s.get("/slow/a").Code != http.StatusOK {
		t.Fatal("a plugin that is there is not served")
	}
	*now = now.Add(time.Minute)
	if s.d.Away("GET", "/portal/me") || s.get("/portal/me").Code != http.StatusNotFound {
		t.Fatal("expected for ever")
	}
}
