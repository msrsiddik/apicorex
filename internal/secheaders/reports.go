package secheaders

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// maxReportBody bounds one report; real ones are well under a kilobyte.
const maxReportBody = 16 << 10

// maxDistinct caps how many different violations are kept. Anyone can post a
// report, so the collector must not grow on someone else's say-so: past the
// cap, new kinds are only counted as dropped.
const maxDistinct = 200

// Violation is one kind of CSP violation, counted.
type Violation struct {
	Directive string    `json:"directive"` // e.g. script-src-elem
	Blocked   string    `json:"blocked"`   // "inline", "eval", or the blocked URL's origin+path
	Page      string    `json:"page"`      // the page's path, no query
	Sample    string    `json:"sample,omitempty"`
	Count     int64     `json:"count"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Reports collects violations in memory. They show what still needs a nonce
// before enforce; they are not a record, and a restart clears them.
type Reports struct {
	mu      sync.Mutex
	byKey   map[string]*Violation
	dropped int64
	now     func() time.Time
}

// NewReports returns an empty collector.
func NewReports() *Reports {
	return &Reports{byKey: map[string]*Violation{}, now: time.Now}
}

// Add counts one violation.
func (r *Reports) Add(directive, blocked, page, sample string) {
	directive, blocked, page = clip(directive, 60), clip(blocked, 300), clip(page, 300)
	if directive == "" {
		return
	}
	key := directive + "\x00" + blocked + "\x00" + page
	t := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, ok := r.byKey[key]; ok {
		v.Count++
		v.LastSeen = t
		return
	}
	if len(r.byKey) >= maxDistinct {
		r.dropped++
		return
	}
	r.byKey[key] = &Violation{Directive: directive, Blocked: blocked, Page: page, Sample: clip(sample, 120),
		Count: 1, FirstSeen: t, LastSeen: t}
}

// Snapshot is every violation, most recent first, and how many were dropped.
func (r *Reports) Snapshot() ([]Violation, int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Violation, 0, len(r.byKey))
	for _, v := range r.byKey {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out, r.dropped
}

// Since counts violations seen after t.
func (r *Reports) Since(t time.Time) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var n int64
	for _, v := range r.byKey {
		if v.LastSeen.After(t) {
			n += v.Count
		}
	}
	return n
}

// Clear forgets everything collected.
func (r *Reports) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byKey = map[string]*Violation{}
	r.dropped = 0
}

// Handler receives reports in both formats browsers send: the old
// application/csp-report body ({"csp-report": {...}}) and the Reporting API's
// application/reports+json (a list of {"type":"csp-violation","body":{...}}).
// It always answers 204 — a browser does nothing with the answer, and a
// prober learns nothing from it.
func (r *Reports) Handler(c *gin.Context) {
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxReportBody+1))
	if err != nil || len(body) > maxReportBody {
		c.Status(http.StatusNoContent)
		return
	}
	var legacy struct {
		Report struct {
			DocumentURI        string `json:"document-uri"`
			BlockedURI         string `json:"blocked-uri"`
			EffectiveDirective string `json:"effective-directive"`
			ViolatedDirective  string `json:"violated-directive"`
			ScriptSample       string `json:"script-sample"`
		} `json:"csp-report"`
	}
	if json.Unmarshal(body, &legacy) == nil && legacy.Report.DocumentURI != "" {
		d := legacy.Report.EffectiveDirective
		if d == "" {
			d, _, _ = strings.Cut(legacy.Report.ViolatedDirective, " ")
		}
		r.Add(d, blockedName(legacy.Report.BlockedURI), pagePath(legacy.Report.DocumentURI), legacy.Report.ScriptSample)
		c.Status(http.StatusNoContent)
		return
	}
	var modern []struct {
		Type string `json:"type"`
		Body struct {
			DocumentURL        string `json:"documentURL"`
			BlockedURL         string `json:"blockedURL"`
			EffectiveDirective string `json:"effectiveDirective"`
			Sample             string `json:"sample"`
		} `json:"body"`
	}
	if json.Unmarshal(body, &modern) == nil {
		for i, m := range modern {
			if i >= 20 {
				break
			}
			if m.Type == "csp-violation" {
				r.Add(m.Body.EffectiveDirective, blockedName(m.Body.BlockedURL), pagePath(m.Body.DocumentURL), m.Body.Sample)
			}
		}
	}
	c.Status(http.StatusNoContent)
}

// blockedName keeps a blocked URL's origin and path — no query, which can
// carry tokens — and passes the keywords ("inline", "eval") through.
func blockedName(s string) string {
	if s == "" {
		return "inline"
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return s
	}
	return u.Scheme + "://" + u.Host + u.Path
}

// pagePath is the page's path alone: which screen, not whose data.
func pagePath(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Path == "" {
		return "/"
	}
	return u.Path
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}
