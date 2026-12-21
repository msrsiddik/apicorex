// Package appversion refuses requests from app versions older than the
// oldest one still served, before they reach any plugin.
//
// Identity keeps, per app, the oldest version served and the one to
// recommend (set from its console). Core reads them every half minute and
// answers a request whose X-App-Id names such an app, and whose
// X-App-Version is older than its minimum, with 426 and code
// "update_required". A request without X-App-Id — a browser — is never
// refused for its version; nor is a request for an app with no policy.
package appversion

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// Headers an app names itself with.
const (
	HeaderApp     = "X-App-Id"
	HeaderVersion = "X-App-Version"
	// HeaderUpdate is set on a response to an app below its recommended
	// version: "recommended". The request is served.
	HeaderUpdate = "X-App-Update"
)

// Policy is one app's versions, as Identity hands them out.
type Policy struct {
	App       string `json:"app"`
	Minimum   string `json:"minimum"`
	Latest    string `json:"latest"`
	UpdateURL string `json:"update_url"`
	MessageBN string `json:"message_bn"`
	MessageEN string `json:"message_en"`
}

// UpdateRequired is the 426 an app too old to serve gets.
type UpdateRequired struct {
	Error     string `json:"error"`
	Code      string `json:"code"`
	App       string `json:"app"`
	Minimum   string `json:"minimum"`
	Latest    string `json:"latest,omitempty"`
	UpdateURL string `json:"update_url,omitempty"`
	MessageBN string `json:"message_bn,omitempty"`
	MessageEN string `json:"message_en,omitempty"`
}

// Gate holds the policies Core last read.
type Gate struct {
	mu   sync.RWMutex
	apps map[string]Policy
}

// New returns a gate that refuses nothing until it is given policies.
func New() *Gate { return &Gate{apps: map[string]Policy{}} }

// Set replaces every policy.
func (g *Gate) Set(list []Policy) {
	apps := make(map[string]Policy, len(list))
	for _, p := range list {
		apps[p.App] = p
	}
	g.mu.Lock()
	g.apps = apps
	g.mu.Unlock()
}

func (g *Gate) policy(app string) (Policy, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	p, ok := g.apps[app]
	return p, ok
}

// Run reads the policies with fetch every interval until ctx is done; every
// few seconds instead while it has never managed to. A failed read keeps the
// last policies: Identity being down must not undo a minimum.
func (g *Gate) Run(ctx context.Context, fetch func(context.Context) ([]Policy, error), every time.Duration) {
	loaded, failing := false, false
	for {
		list, err := fetch(ctx)
		switch {
		case err == nil:
			g.Set(list)
			if failing {
				log.Printf("[appversion] reading the minimum app versions again")
			}
			loaded, failing = true, false
		case !failing:
			log.Printf("[appversion] could not read the minimum app versions (keeping the last): %v", err)
			failing = true
		}
		wait := every
		if !loaded {
			wait = min(every, 5*time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Middleware refuses an app older than its minimum, and marks the response
// to one below its recommended version. skip names paths it leaves alone:
// Core's own, and the one an app reads its versions from.
func (g *Gate) Middleware(skip func(path string) bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		app := strings.TrimSpace(c.GetHeader(HeaderApp))
		if app == "" || c.Request.Method == http.MethodOptions || (skip != nil && skip(c.Request.URL.Path)) {
			c.Next()
			return
		}
		p, ok := g.policy(app)
		if !ok {
			c.Next()
			return
		}
		v := c.GetHeader(HeaderVersion)
		if p.Minimum != "" {
			// An app that names itself but not a readable version is not
			// given the benefit of the doubt: every build that sends the
			// one sends the other.
			if _, readable := parse(v); !readable || Older(v, p.Minimum) {
				c.AbortWithStatusJSON(http.StatusUpgradeRequired, UpdateRequired{
					Error: "this version of the app is no longer supported; please update",
					Code:  "update_required", App: p.App, Minimum: p.Minimum, Latest: p.Latest,
					UpdateURL: p.UpdateURL, MessageBN: p.MessageBN, MessageEN: p.MessageEN,
				})
				return
			}
		}
		if p.Latest != "" && Older(v, p.Latest) {
			c.Header(HeaderUpdate, "recommended")
		}
		c.Next()
	}
}

// Older reports whether v is older than than; false when either is not a
// version. Versions are one to four dotted numbers, a leading "v" allowed,
// anything from "-", "+" or a space on ignored; a missing part is 0.
func Older(v, than string) bool {
	a, okA := parse(v)
	b, okB := parse(than)
	if !okA || !okB {
		return false
	}
	for i := 0; i < max(len(a), len(b)); i++ {
		x, y := 0, 0
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x < y
		}
	}
	return false
}

func parse(v string) ([]int, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "+- "); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if v == "" || len(parts) > 4 {
		return nil, false
	}
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 1_000_000 {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}
