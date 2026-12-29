// Package floodguard is Core's per-address limits: how fast one address may
// send requests nobody has signed in for, and how many wrong dashboard
// secrets it may try.
//
// Only anonymous requests are counted. A signed-in request already counts
// against its plugin's and its tenant's limits, and an address is often many
// people — a school's office behind one router, a mobile operator's carrier
// NAT with thousands of phones behind one address — so the limit is a flood
// guard, generous by default, not a per-person quota. A request whose token
// turns out to be bad is anonymous and counts.
//
// In memory: Core is one process in front of everything, and a flood guard
// that needs a database round-trip per request is one more thing to flood.
// Per-person and per-lane limits that must survive restarts are the plugins'
// (plugin-go ratelimit, in Postgres); Core hands them the address and its
// network (clientaddr) to key them on.
package floodguard

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/msrsiddik/apicorex/internal/clientaddr"
	"github.com/msrsiddik/apicorex/internal/refusal"
	"github.com/msrsiddik/apicorex/internal/secheaders"
)

// Settings are the guard's numbers, editable from the dashboard.
type Settings struct {
	// Enabled turns the anonymous-request limit on. The dashboard login
	// limit is always on.
	Enabled bool `json:"enabled"`
	// Rate is anonymous requests per second one address may keep up; Burst
	// how many it may send at once before Rate applies.
	Rate  float64 `json:"rate"`
	Burst float64 `json:"burst"`
	// LoginFailures is wrong dashboard secrets one address may send in
	// LoginWindow before it must wait.
	LoginFailures int           `json:"login_failures"`
	LoginWindow   time.Duration `json:"login_window"`
}

// Defaults: 20 a second with bursts of 300 is far beyond what people behind
// one address do by hand — a page with its scripts and images is tens of
// requests — and far below what a script does. Ten wrong dashboard secrets
// in 15 minutes is ten more than a person who knows it needs.
var Defaults = Settings{Enabled: true, Rate: 20, Burst: 300, LoginFailures: 10, LoginWindow: 15 * time.Minute}

// Validate refuses numbers that would turn the guard into an outage or into
// nothing.
func (s Settings) Validate() error {
	switch {
	case s.Rate < 1 || s.Rate > 10000:
		return fmt.Errorf("rate must be 1–10000 requests a second")
	case s.Burst < s.Rate || s.Burst > 100000:
		return fmt.Errorf("burst must be at least the rate and at most 100000")
	case s.LoginFailures < 3 || s.LoginFailures > 1000:
		return fmt.Errorf("login failures must be 3–1000")
	case s.LoginWindow < time.Minute || s.LoginWindow > 24*time.Hour:
		return fmt.Errorf("login window must be 1 minute to 24 hours")
	}
	return nil
}

// MarshalJSON writes LoginWindow as a duration string ("15m0s").
func (s Settings) MarshalJSON() ([]byte, error) {
	type plain Settings
	return json.Marshal(struct {
		plain
		LoginWindow string `json:"login_window"`
	}{plain(s), s.LoginWindow.String()})
}

// UnmarshalJSON reads LoginWindow as a duration string or seconds.
func (s *Settings) UnmarshalJSON(b []byte) error {
	type plain Settings
	var v struct {
		plain
		LoginWindow json.RawMessage `json:"login_window"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*s = Settings(v.plain)
	if len(v.LoginWindow) > 0 {
		var str string
		if err := json.Unmarshal(v.LoginWindow, &str); err == nil {
			d, err := time.ParseDuration(str)
			if err != nil {
				return fmt.Errorf("login_window: %w", err)
			}
			s.LoginWindow = d
		} else {
			var secs float64
			if err := json.Unmarshal(v.LoginWindow, &secs); err != nil {
				return fmt.Errorf("login_window: %w", err)
			}
			s.LoginWindow = time.Duration(secs * float64(time.Second))
		}
	}
	return nil
}

type bucket struct {
	tokens float64
	last   time.Time
}

// Refusal is one address the guard has turned away, for the dashboard.
type Refusal struct {
	IP      string    `json:"ip"`
	ASN     uint32    `json:"asn,omitempty"`
	ASNName string    `json:"asn_name,omitempty"`
	Kind    string    `json:"kind"` // "requests" or "login"
	Count   int       `json:"count"`
	Last    time.Time `json:"last"`
}

const maxRefusals = 200

// Guard holds the counters.
type Guard struct {
	settings atomic.Pointer[Settings]
	now      func() time.Time

	mu       sync.Mutex
	buckets  map[string]*bucket
	failures map[string][]time.Time
	refused  map[string]*Refusal
	dropped  int
	// unattributed counts anonymous requests let through uncounted because
	// they came through a proxy Core was not told about (see
	// clientaddr.Addr.Unattributed).
	unattributed atomic.Int64
	warned       atomic.Bool
}

// New returns a guard with s.
func New(s Settings) *Guard {
	g := &Guard{now: time.Now, buckets: map[string]*bucket{}, failures: map[string][]time.Time{}, refused: map[string]*Refusal{}}
	g.Set(s)
	return g
}

// Set swaps the settings in; counters carry over.
func (g *Guard) Set(s Settings) { g.settings.Store(&s) }

// Settings in force.
func (g *Guard) Settings() Settings { return *g.settings.Load() }

// wait refills key's bucket and reports how long until a token is there; 0
// means one is.
func (g *Guard) wait(key string, s Settings, now time.Time) time.Duration {
	b := g.buckets[key]
	if b == nil {
		b = &bucket{tokens: s.Burst, last: now}
		g.buckets[key] = b
	}
	b.tokens = math.Min(s.Burst, b.tokens+now.Sub(b.last).Seconds()*s.Rate)
	b.last = now
	if b.tokens >= 1 {
		return 0
	}
	return time.Duration((1 - b.tokens) / s.Rate * float64(time.Second))
}

// Middleware refuses an address that has used up its allowance (429 with
// Retry-After) and, once the request has run, charges what it used.
//
// Two allowances per address: one for requests carrying no credential (every
// one is charged), one for requests carrying a credential that was refused
// (charged on a 401). A request with a credential is checked only against the
// second, so people signed in behind a busy address — an office router, a
// carrier NAT — are not refused because others there browse anonymously, and
// a token Core does not know but the plugin does (a portal session) costs
// nothing; a flood of made-up tokens still runs out, and costs no
// introspection call once it has.
//
// hasCredential reports a token or session on the request; exempt names the
// paths left alone.
func (g *Guard) Middleware(hasCredential func(*gin.Context) bool, exempt func(path string) bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		s := g.Settings()
		a := clientaddr.Of(c)
		if !s.Enabled || a.IP == "" || exempt(c.Request.URL.Path) {
			c.Next()
			return
		}
		// Through a proxy Core does not know about, the address is the
		// proxy's and everybody's: limiting it would limit everyone at once.
		// Let it through, count it, and say so loudly once.
		if a.Unattributed {
			g.unattributed.Add(1)
			if g.warned.CompareAndSwap(false, true) {
				log.Printf("[floodguard] ALERT: requests arrive through a proxy at %s that Core does not read (TRUSTED_PROXIES / TRUSTED_PROXY_HOPS) — every caller looks like that one address, so anonymous requests are NOT limited per address until it is set", a.IP)
			}
			c.Next()
			return
		}
		cred := hasCredential(c)
		key := "anon|" + a.Counted()
		if cred {
			key = "badauth|" + a.Counted()
		}
		g.mu.Lock()
		w := g.wait(key, s, g.now())
		if w > 0 {
			g.refuse(a, "requests")
		}
		g.mu.Unlock()
		if w > 0 {
			c.Abort()
			refusal.Write(c.Writer, c.Request, secheaders.Nonce(c), http.StatusTooManyRequests, w,
				gin.H{"error": "too many requests from this address: slow down", "code": "rate_limited"}, refusal.TooMany)
			return
		}
		c.Next()
		if cred && c.Writer.Status() != http.StatusUnauthorized {
			return
		}
		g.mu.Lock()
		if b := g.buckets[key]; b != nil {
			b.tokens--
		}
		g.mu.Unlock()
	}
}

// LoginWait is how long ip must wait before another dashboard login attempt;
// 0 when it may try now.
func (g *Guard) LoginWait(a clientaddr.Addr) time.Duration {
	s := g.Settings()
	g.mu.Lock()
	defer g.mu.Unlock()
	fs := g.liveFailures(a.Counted(), s, g.now())
	if len(fs) < s.LoginFailures {
		return 0
	}
	g.refuse(a, "login")
	return fs[len(fs)-s.LoginFailures].Add(s.LoginWindow).Sub(g.now())
}

// LoginFailed records a wrong dashboard secret from a.
func (g *Guard) LoginFailed(a clientaddr.Addr) {
	s := g.Settings()
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	from := a.Counted()
	g.failures[from] = append(g.liveFailures(from, s, now), now)
}

// LoginSucceeded clears a's failures.
func (g *Guard) LoginSucceeded(a clientaddr.Addr) {
	g.mu.Lock()
	delete(g.failures, a.Counted())
	g.mu.Unlock()
}

func (g *Guard) liveFailures(ip string, s Settings, now time.Time) []time.Time {
	fs := g.failures[ip]
	cut := now.Add(-s.LoginWindow)
	i := 0
	for i < len(fs) && !fs[i].After(cut) {
		i++
	}
	fs = fs[i:]
	if len(fs) == 0 {
		delete(g.failures, ip)
	} else {
		g.failures[ip] = fs
	}
	return fs
}

// refuse records a refusal. Callers hold mu.
func (g *Guard) refuse(a clientaddr.Addr, kind string) {
	key := kind + "|" + a.IP
	r := g.refused[key]
	if r == nil {
		if len(g.refused) >= maxRefusals {
			g.dropped++
			return
		}
		r = &Refusal{IP: a.IP, ASN: a.ASN, ASNName: a.ASNName, Kind: kind}
		g.refused[key] = r
	}
	r.Count++
	r.Last = g.now()
}

// Refusals lists who was turned away, most recent first, and how many more
// were not kept.
func (g *Guard) Refusals() ([]Refusal, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]Refusal, 0, len(g.refused))
	for _, r := range g.refused {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	return out, g.dropped
}

// Unattributed is how many anonymous requests went unlimited because they came
// through a proxy Core was not told about.
func (g *Guard) Unattributed() int64 { return g.unattributed.Load() }

// ClearRefusals empties the list.
func (g *Guard) ClearRefusals() {
	g.mu.Lock()
	g.refused = map[string]*Refusal{}
	g.dropped = 0
	g.mu.Unlock()
}

// Sweep drops buckets that have refilled and failures that have expired, so
// addresses seen once do not stay in memory.
func (g *Guard) Sweep() {
	s := g.Settings()
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	for key, b := range g.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*s.Rate >= s.Burst {
			delete(g.buckets, key)
		}
	}
	for ip := range g.failures {
		g.liveFailures(ip, s, now)
	}
}

// SweepEvery runs Sweep until stop is closed.
func (g *Guard) SweepEvery(every time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			g.Sweep()
		}
	}
}
