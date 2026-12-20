package middleware

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/gin-gonic/gin"
)

// AnyOrigin, in the allowlist, lets every origin read responses — without
// credentials. A cookie or HTTP-auth request from an unlisted origin is still
// refused by the browser; a bearer token in Authorization still works, as it
// would from any non-browser client.
const AnyOrigin = "*"

// CORSPolicy is the set of browser origins allowed to call Core, swapped as a
// whole when the dashboard saves a new list (so a request sees one list or the
// other, never half of each).
type CORSPolicy struct {
	cur atomic.Pointer[corsSet]
}

type corsSet struct {
	exact map[string]bool
	any   bool
}

// NewCORSPolicy returns a policy allowing origins (already normalised, see
// NormalizeOrigin). Nil or empty allows no cross-origin access at all.
func NewCORSPolicy(origins []string) *CORSPolicy {
	p := &CORSPolicy{}
	p.Set(origins)
	return p
}

// Set replaces the allowed origins.
func (p *CORSPolicy) Set(origins []string) {
	s := &corsSet{exact: make(map[string]bool, len(origins))}
	for _, o := range origins {
		if o == AnyOrigin {
			s.any = true
			continue
		}
		if o != "" {
			s.exact[o] = true
		}
	}
	p.cur.Store(s)
}

// decide is what one Origin gets: echoed with credentials when listed,
// "*" without credentials when the list has "*", nothing otherwise.
func (p *CORSPolicy) decide(origin string) (allowOrigin string, credentials bool) {
	s := p.cur.Load()
	if s == nil || origin == "" {
		return "", false
	}
	if n, err := NormalizeOrigin(origin); err == nil && s.exact[n] {
		return origin, true
	}
	if s.any {
		return AnyOrigin, false
	}
	return "", false
}

// CORS handles cross-origin requests from browser clients (e.g. a Compose Web
// app on another origin). It must run before the auth middleware so a
// browser's OPTIONS preflight is answered instead of getting a 401.
//
// Only origins in the policy are answered. An empty policy allows none —
// before, it echoed any origin back with credentials, so any site a signed-in
// user visited could read their responses. A refused preflight gets 403 and no
// CORS headers; a refused simple request still runs (the browser just keeps
// its response from the page), as it would without this middleware.
func CORS(policy *CORSPolicy) gin.HandlerFunc {
	return func(c *gin.Context) {
		origin := c.GetHeader("Origin")
		preflight := c.Request.Method == http.MethodOptions && c.GetHeader("Access-Control-Request-Method") != ""
		if origin != "" {
			// Whether this response carries CORS headers depends on Origin,
			// so a shared cache must not hand one origin's answer to another.
			c.Writer.Header().Add("Vary", "Origin")
			allow, creds := policy.decide(origin)
			if allow == "" {
				if preflight {
					c.AbortWithStatus(http.StatusForbidden)
					return
				}
			} else {
				h := c.Writer.Header()
				h.Set("Access-Control-Allow-Origin", allow)
				if creds {
					h.Set("Access-Control-Allow-Credentials", "true")
				}
				if preflight {
					h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
					reqHeaders := c.GetHeader("Access-Control-Request-Headers")
					if reqHeaders == "" {
						reqHeaders = "Authorization, Content-Type"
					}
					h.Set("Access-Control-Allow-Headers", reqHeaders)
					h.Set("Access-Control-Max-Age", "600")
				}
			}
		}

		// short-circuit the preflight: no auth, no proxying.
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

// NormalizeOrigin turns an allowlist entry into the form a browser sends in
// Origin: scheme://host[:port], lower case, default port dropped, nothing
// after the host. "*" is returned as is. "null" (sandboxed frames, file://)
// and anything with a path, query, user or non-http(s) scheme is refused, so
// a typo cannot quietly allow nothing or something else.
func NormalizeOrigin(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == AnyOrigin {
		return s, nil
	}
	if s == "" || strings.EqualFold(s, "null") {
		return "", fmt.Errorf("origin %q is not allowed", s)
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("origin %q: %v", s, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("origin %q: scheme must be http or https", s)
	}
	if u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", fmt.Errorf("origin %q: only scheme://host[:port], nothing after it", s)
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if strings.Contains(host, ":") { // IPv6 literal
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port, nil
	}
	return scheme + "://" + host, nil
}

// ParseOrigins splits a comma-separated CORS_ALLOWED_ORIGINS value into
// normalised origins, returning the entries it could not use separately so
// the caller can say so at startup.
func ParseOrigins(env string) (origins []string, bad []error) {
	seen := map[string]bool{}
	for _, p := range strings.Split(env, ",") {
		if strings.TrimSpace(p) == "" {
			continue
		}
		o, err := NormalizeOrigin(p)
		if err != nil {
			bad = append(bad, err)
			continue
		}
		if !seen[o] {
			seen[o] = true
			origins = append(origins, o)
		}
	}
	return origins, bad
}
