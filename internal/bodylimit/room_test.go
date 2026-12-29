package bodylimit

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/msrsiddik/apicorex/internal/clientaddr"
)

// One address has its share, everybody together theirs, and what is given back
// is there again.
func TestRoom(t *testing.T) {
	r := &room{each: 10, all: 25}
	for _, s := range []struct {
		addr string
		n    int64
		want int
	}{
		{"a", 10, 0}, {"a", 1, http.StatusTooManyRequests}, {"b", 10, 0},
		{"c", 6, http.StatusServiceUnavailable}, {"c", 5, 0}, {"", 1, http.StatusServiceUnavailable},
	} {
		if got := r.take(s.addr, s.n); got != s.want {
			t.Errorf("take(%q, %d) = %d, want %d", s.addr, s.n, got, s.want)
		}
	}
	r.give("a", 10)
	// An address nobody can be told apart by is held by the total alone.
	if got := r.take("", 10); got != 0 {
		t.Errorf("a proxy's address: %d", got)
	}
	r.give("", 10)
	r.give("b", 10)
	r.give("c", 5)
	if r.total != 0 || len(r.byAddr) != 0 {
		t.Errorf("left over: %d, %v", r.total, r.byAddr)
	}
}

// Whose share it is: the caller's own address as the proxy Core trusts names
// it, never what a caller says of itself, and nobody's share when all Core
// sees is a proxy it was not told about.
func TestRoomIsTheCallersOwn(t *testing.T) {
	wasB, wasS := brief, strangers
	defer func() { brief, strangers = wasB, wasS }()
	strangers = &room{} // the brief room's overflow: nothing here
	proxies, err := clientaddr.ParseProxies("172.31.250.10")
	if err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	for _, c := range []struct {
		name, peer string
		callers    []string // CF-Connecting-IP of each request
		want       int      // the last one's answer
	}{
		{"two people behind our proxy", "172.31.250.10:1", []string{"203.0.113.5", "203.0.113.6"}, 200},
		{"one person twice behind our proxy", "172.31.250.10:1", []string{"203.0.113.5", "203.0.113.5"}, 429},
		{"somebody calling themselves two", "198.51.100.7:1", []string{"203.0.113.5", "203.0.113.6"}, 429},
		{"one IPv6 connection, two of its addresses", "172.31.250.10:1", []string{"2001:db8:1:2::5", "2001:db8:1:2:ffff::6"}, 429},
		{"two IPv6 connections", "172.31.250.10:1", []string{"2001:db8:1:2::5", "2001:db8:1:3::5"}, 200},
		{"an IPv4 caller written both ways", "172.31.250.10:1", []string{"203.0.113.5", "::ffff:203.0.113.5"}, 429},
		{"a proxy we were not told about", "172.18.0.9:1", []string{"203.0.113.5", "203.0.113.5"}, 200},
	} {
		brief = &room{each: 10, all: 100}
		e := gin.New()
		e.Use((&clientaddr.Resolver{Hops: 1, Proxies: proxies}).Resolve(), Middleware(func(*gin.Context) Limit { return Anonymous }))
		var last *httptest.ResponseRecorder
		next := 0
		send := func() {
			q := httptest.NewRequest("POST", "/", strings.NewReader("12345678"))
			q.RemoteAddr = c.peer
			q.Header.Set(clientaddr.HeaderConnectingIP, c.callers[next])
			next++
			last = httptest.NewRecorder()
			w := last
			e.ServeHTTP(w, q)
			last = w
		}
		// The second arrives while the first, eight bytes, is still answered.
		var second *httptest.ResponseRecorder
		e.POST("/", func(g *gin.Context) {
			if next == 1 {
				send()
				second = last
			}
		})
		send()
		if second.Code != c.want || last.Code != http.StatusOK {
			t.Errorf("%s: the first %d, the second %d, want 200 and %d", c.name, last.Code, second.Code, c.want)
		}
		if brief.total != 0 || len(brief.byAddr) != 0 {
			t.Errorf("%s: %d bytes never given back", c.name, brief.total)
		}
	}
}

// A sign-in still gets through while somebody at the same address fills the
// strangers' room, with bodies that say they are large or say nothing.
func TestBriefBodiesHaveTheirOwnRoom(t *testing.T) {
	wasS, wasB := strangers, brief
	defer func() { strangers, brief = wasS, wasB }()
	strangers, brief = &room{each: 1, all: 1}, &room{each: 2 * briefBytes, all: 100 * briefBytes}
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.Use((&clientaddr.Resolver{}).Resolve(), Middleware(func(*gin.Context) Limit { return Anonymous }))
	e.POST("/", func(*gin.Context) {})
	for _, c := range []struct {
		name string
		size int
		says bool
		want int
	}{
		{"a sign-in", 200, true, 200},
		{"as large as brief goes", briefBytes, true, 200},
		{"one more", briefBytes + 1, true, http.StatusTooManyRequests},
		{"small, and not saying so", 200, false, http.StatusTooManyRequests},
	} {
		q := httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x", c.size)))
		if !c.says {
			q.ContentLength = -1
		}
		w := httptest.NewRecorder()
		e.ServeHTTP(w, q)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
	}
	// Saying little and sending more is cut off at what was said, by net/http;
	// the brief room itself is bounded like the others.
	if got := brief.take("a", 2*briefBytes+1); got != http.StatusTooManyRequests {
		t.Errorf("one address took more than its share of brief bodies: %d", got)
	}
}

// A brief body that finds its own room full, for its address or for everybody,
// goes to the strangers' room, and is refused when there is none there either.
// Every byte goes back to the room it came from.
func TestBriefBodiesOverflow(t *testing.T) {
	wasS, wasB := strangers, brief
	defer func() { strangers, brief = wasS, wasB }()
	gin.SetMode(gin.TestMode)
	for _, c := range []struct {
		name             string
		brief, strangers *room
		want             int
	}{
		{"everybody's share is gone", &room{each: 1 << 20, all: 100}, &room{each: 1 << 20, all: 1 << 20}, 200},
		{"this address's share is gone", &room{each: 100, all: 1 << 20}, &room{each: 1 << 20, all: 1 << 20}, 200},
		{"no room for this address in either", &room{each: 100, all: 1 << 20}, &room{each: 100, all: 1 << 20}, http.StatusTooManyRequests},
		{"no room for anybody in either", &room{each: 1 << 20, all: 100}, &room{each: 1 << 20, all: 100}, http.StatusServiceUnavailable},
	} {
		// Somebody holds the brief room's last 100 bytes, or this address does.
		brief, strangers = c.brief, c.strangers
		if got := brief.take("192.0.2.1", 100); got != 0 {
			t.Fatal(c.name, got)
		}
		e := gin.New()
		e.Use((&clientaddr.Resolver{}).Resolve(), Middleware(func(*gin.Context) Limit { return Anonymous }))
		var inBrief, inStrangers int64
		e.POST("/", func(*gin.Context) { inBrief, inStrangers = brief.total, strangers.total })
		w := httptest.NewRecorder()
		e.ServeHTTP(w, httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x", 200))))
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
		if c.want == 200 && (inBrief != 100 || inStrangers != 200) {
			t.Errorf("%s: %d bytes in the brief room, %d in the strangers'", c.name, inBrief, inStrangers)
		}
		if brief.total != 100 || strangers.total != 0 || len(strangers.byAddr) != 0 {
			t.Errorf("%s: %d and %d bytes held afterwards", c.name, brief.total, strangers.total)
		}
	}
}
