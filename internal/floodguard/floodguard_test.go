package floodguard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/msrsiddik/apicorex/internal/clientaddr"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func guard(s Settings) (*Guard, *clock) {
	g := New(s)
	c := &clock{t: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)}
	g.now = c.now
	return g, c
}

// engine runs the guard with a fake sign-in: a request carrying "Bearer ok"
// is signed in, "Bearer plugin-session" is a token only the plugin knows
// (Core lets it through), any other Authorization header gets a 401 like
// Core's auth.
func engine(g *Guard) *gin.Engine {
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.Use((&clientaddr.Resolver{}).Resolve())
	e.Use(g.Middleware(func(c *gin.Context) bool { return c.GetHeader("Authorization") != "" },
		func(p string) bool { return strings.HasPrefix(p, "/_core/") }))
	e.Use(func(c *gin.Context) {
		switch h := c.GetHeader("Authorization"); {
		case h == "Bearer ok", h == "Bearer plugin-session":
			c.Set("signed_in", h == "Bearer ok")
		case h != "":
			c.AbortWithStatus(http.StatusUnauthorized)
		}
	})
	e.NoRoute(func(c *gin.Context) { c.Status(http.StatusOK) })
	return e
}

func hit(e *gin.Engine, ip, path, auth string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.RemoteAddr = ip + ":1234"
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	return w
}

func TestAnonymousBurstThenRefusedThenRefills(t *testing.T) {
	g, clk := guard(Settings{Enabled: true, Rate: 2, Burst: 5, LoginFailures: 10, LoginWindow: time.Minute})
	e := engine(g)
	for i := 0; i < 5; i++ {
		if w := hit(e, "198.51.100.1", "/school/", ""); w.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i+1, w.Code)
		}
	}
	w := hit(e, "198.51.100.1", "/school/", "")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "rate_limited") {
		t.Fatalf("6th: %d %q %s", w.Code, w.Header().Get("Retry-After"), w.Body)
	}
	// A person in a browser is told in a page, not shown the JSON.
	r := httptest.NewRequest(http.MethodGet, "/school/", nil)
	r.RemoteAddr = "198.51.100.1:1234"
	r.Header.Set("Accept", "text/html,*/*;q=0.8")
	p := httptest.NewRecorder()
	e.ServeHTTP(p, r)
	if p.Code != http.StatusTooManyRequests || p.Header().Get("Retry-After") != w.Header().Get("Retry-After") || !strings.Contains(p.Body.String(), "অনেকবার চেষ্টা হয়েছে") {
		t.Errorf("in a browser: %d %v %s", p.Code, p.Header(), p.Body)
	}
	// Another address is untouched.
	if w := hit(e, "198.51.100.2", "/school/", ""); w.Code != http.StatusOK {
		t.Errorf("other address: %d", w.Code)
	}
	clk.t = clk.t.Add(time.Second) // 2 tokens back
	for i := 0; i < 2; i++ {
		if w := hit(e, "198.51.100.1", "/school/", ""); w.Code != http.StatusOK {
			t.Fatalf("after refill %d: %d", i+1, w.Code)
		}
	}
	if w := hit(e, "198.51.100.1", "/school/", ""); w.Code != http.StatusTooManyRequests {
		t.Errorf("refill gave more than the rate: %d", w.Code)
	}
	rs, _ := g.Refusals()
	if len(rs) != 1 || rs[0].IP != "198.51.100.1" || rs[0].Kind != "requests" || rs[0].Count != 3 {
		t.Errorf("refusals %+v", rs)
	}
}

// Signed-in traffic is not charged: a school behind one address keeps working
// however busy it is. A bad token is anonymous and is.
func TestOnlyAnonymousRequestsAreCharged(t *testing.T) {
	g, _ := guard(Settings{Enabled: true, Rate: 1, Burst: 3, LoginFailures: 10, LoginWindow: time.Minute})
	e := engine(g)
	for i := 0; i < 50; i++ {
		if w := hit(e, "198.51.100.3", "/school/", "Bearer ok"); w.Code != http.StatusOK {
			t.Fatalf("signed-in request %d: %d", i+1, w.Code)
		}
	}
	for i := 0; i < 3; i++ {
		if w := hit(e, "198.51.100.4", "/school/", "Bearer forged"); w.Code != http.StatusUnauthorized {
			t.Fatalf("bad token %d: %d", i+1, w.Code)
		}
	}
	if w := hit(e, "198.51.100.4", "/school/", "Bearer forged"); w.Code != http.StatusTooManyRequests {
		t.Errorf("bad tokens were not charged: %d", w.Code)
	}
}

func TestExemptPathsAndSwitchedOff(t *testing.T) {
	g, _ := guard(Settings{Enabled: true, Rate: 1, Burst: 1, LoginFailures: 10, LoginWindow: time.Minute})
	e := engine(g)
	for i := 0; i < 5; i++ {
		if w := hit(e, "198.51.100.5", "/_core/heartbeat", ""); w.Code != http.StatusOK {
			t.Fatalf("exempt path refused: %d", w.Code)
		}
	}
	off := Defaults
	off.Enabled = false
	g.Set(off)
	for i := 0; i < 5; i++ {
		if w := hit(e, "198.51.100.6", "/x", ""); w.Code != http.StatusOK {
			t.Fatalf("switched off yet refused: %d", w.Code)
		}
	}
}

func TestDashboardLoginFailures(t *testing.T) {
	g, clk := guard(Settings{Enabled: true, Rate: 20, Burst: 300, LoginFailures: 3, LoginWindow: 15 * time.Minute})
	a := clientaddr.Addr{IP: "198.51.100.7"}
	for i := 0; i < 3; i++ {
		if w := g.LoginWait(a); w != 0 {
			t.Fatalf("attempt %d refused", i+1)
		}
		g.LoginFailed(a)
		clk.t = clk.t.Add(time.Minute)
	}
	w := g.LoginWait(a)
	if w <= 0 || w > 15*time.Minute {
		t.Fatalf("4th attempt wait %v", w)
	}
	if g.LoginWait(clientaddr.Addr{IP: "203.0.113.1"}) != 0 {
		t.Error("another address was refused")
	}
	clk.t = clk.t.Add(w)
	if g.LoginWait(a) != 0 {
		t.Error("still refused after the oldest failure aged out")
	}
	g.LoginFailed(a)
	g.LoginSucceeded(a)
	if g.LoginWait(a) != 0 {
		t.Error("success did not clear")
	}
}

func TestSweepForgetsRefilledAddresses(t *testing.T) {
	g, clk := guard(Settings{Enabled: true, Rate: 10, Burst: 10, LoginFailures: 3, LoginWindow: time.Minute})
	e := engine(g)
	hit(e, "198.51.100.8", "/x", "")
	g.LoginFailed(clientaddr.Addr{IP: "198.51.100.8"})
	clk.t = clk.t.Add(2 * time.Minute)
	g.Sweep()
	if len(g.buckets) != 0 || len(g.failures) != 0 {
		t.Errorf("left %d buckets, %d failure lists", len(g.buckets), len(g.failures))
	}
}

func TestRefusalListIsBounded(t *testing.T) {
	g, _ := guard(Settings{Enabled: true, Rate: 1, Burst: 1, LoginFailures: 3, LoginWindow: time.Minute})
	e := engine(g)
	for i := 0; i < maxRefusals+20; i++ {
		ip := "10.1." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250)
		hit(e, ip, "/x", "")
		hit(e, ip, "/x", "")
	}
	rs, dropped := g.Refusals()
	if len(rs) != maxRefusals || dropped != 20 {
		t.Errorf("%d kept, %d dropped", len(rs), dropped)
	}
	g.ClearRefusals()
	if rs, _ := g.Refusals(); len(rs) != 0 {
		t.Error("not cleared")
	}
}

func TestSettingsValidateAndJSON(t *testing.T) {
	if err := Defaults.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Settings{
		{Rate: 0, Burst: 10, LoginFailures: 10, LoginWindow: time.Minute},
		{Rate: 10, Burst: 5, LoginFailures: 10, LoginWindow: time.Minute},
		{Rate: 10, Burst: 50, LoginFailures: 1, LoginWindow: time.Minute},
		{Rate: 10, Burst: 50, LoginFailures: 10, LoginWindow: time.Second},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	b, _ := json.Marshal(Defaults)
	if !strings.Contains(string(b), `"login_window":"15m0s"`) {
		t.Errorf("json %s", b)
	}
	var back Settings
	if err := json.Unmarshal(b, &back); err != nil || back != Defaults {
		t.Errorf("round trip %+v, %v", back, err)
	}
	if err := json.Unmarshal([]byte(`{"login_window":600}`), &back); err != nil || back.LoginWindow != 10*time.Minute {
		t.Errorf("seconds form: %v %v", back.LoginWindow, err)
	}
}

// Behind a proxy Core was not told about, everyone shares the proxy's address;
// limiting it would refuse everyone, so it is let through and counted.
func TestUnattributedRequestsAreNotLimited(t *testing.T) {
	g, _ := guard(Settings{Enabled: true, Rate: 1, Burst: 2, LoginFailures: 10, LoginWindow: time.Minute})
	e := engine(g)
	for i := 0; i < 10; i++ {
		r := httptest.NewRequest(http.MethodGet, "/school/", nil)
		r.RemoteAddr = "172.17.0.1:1"
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
		w := httptest.NewRecorder()
		e.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i+1, w.Code)
		}
	}
	if g.Unattributed() != 10 {
		t.Errorf("unattributed %d", g.Unattributed())
	}
}

// Anonymous browsing from an address does not lock out the people signed in
// behind it.
func TestAnonymousFloodDoesNotRefuseSignedInNeighbours(t *testing.T) {
	g, _ := guard(Settings{Enabled: true, Rate: 1, Burst: 3, LoginFailures: 10, LoginWindow: time.Minute})
	e := engine(g)
	for i := 0; i < 10; i++ {
		hit(e, "198.51.100.9", "/school/", "")
	}
	if w := hit(e, "198.51.100.9", "/school/", ""); w.Code != http.StatusTooManyRequests {
		t.Fatalf("anonymous flood not limited: %d", w.Code)
	}
	if w := hit(e, "198.51.100.9", "/school/", "Bearer ok"); w.Code != http.StatusOK {
		t.Fatalf("signed-in neighbour refused: %d", w.Code)
	}
}

// A token only the plugin knows (a portal session on a public route) is not a
// failure: it is not charged.
func TestPluginSessionsAreNotCharged(t *testing.T) {
	g, _ := guard(Settings{Enabled: true, Rate: 1, Burst: 3, LoginFailures: 10, LoginWindow: time.Minute})
	e := engine(g)
	for i := 0; i < 30; i++ {
		if w := hit(e, "198.51.100.10", "/portal/", "Bearer plugin-session"); w.Code != http.StatusOK {
			t.Fatalf("plugin session %d: %d", i+1, w.Code)
		}
	}
}

// One IPv6 connection has a whole /64 to call from: changing the address
// within it starts neither a new bucket nor new tries at the dashboard.
func TestOneIPv6ConnectionIsOneCaller(t *testing.T) {
	g, _ := guard(Settings{Enabled: true, Rate: 1, Burst: 2, LoginFailures: 2, LoginWindow: time.Minute})
	e := engine(g)
	same := []string{"2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::3"}
	for i, ip := range same {
		want := http.StatusOK
		if i == 2 {
			want = http.StatusTooManyRequests
		}
		if w := hit(e, "["+ip+"]", "/school/", ""); w.Code != want {
			t.Errorf("request %d: %d, want %d", i+1, w.Code, want)
		}
		if refused := g.LoginWait(clientaddr.Addr{IP: ip}) > 0; refused != (i == 2) {
			t.Errorf("dashboard try %d: refused %v", i+1, refused)
		}
		g.LoginFailed(clientaddr.Addr{IP: ip})
	}
	if w := hit(e, "[2001:db8:1:3::1]", "/school/", ""); w.Code != http.StatusOK {
		t.Errorf("another connection: %d", w.Code)
	}
	if g.LoginWait(clientaddr.Addr{IP: "2001:db8:1:3::1"}) != 0 {
		t.Error("another connection may not try the dashboard")
	}
}
