// Package secheaders sets the browser security headers on everything Core
// serves — its own pages and every plugin's — and collects the reports a
// browser sends when the Content-Security-Policy would block something.
//
// Core owns these headers the way it owns CORS: a plugin's own copies of the
// fixed ones are dropped (StripPluginHeaders), so a plugin cannot weaken them.
// The one exception is a plugin's own Content-Security-Policy, which is kept:
// a second policy can only narrow what the first allows (a browser enforces
// both), and some responses need a narrower one — an uploaded SVG served with
// "sandbox", say.
//
// The CSP is nonce-based. Core makes a fresh nonce per request and hands it to
// the plugin in the signed X-ApiCoreX-CSP-Nonce header; a page puts it on each
// <script> it writes. It starts in report-only mode, so nothing breaks while
// the reports show what still needs a nonce; the dashboard switches it to
// enforce once they stop.
package secheaders

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/gin-gonic/gin"
)

// HeaderNonce carries the request's CSP nonce to the plugin. Like every
// X-ApiCoreX-* header it is stripped from what a client sends and covered by
// Core's header signature.
const HeaderNonce = "X-ApiCoreX-CSP-Nonce"

// ReportPath is where browsers send CSP violation reports.
const ReportPath = "/_core/csp-report"

// CSP modes.
const (
	ModeReport  = "report"  // Content-Security-Policy-Report-Only: reports, blocks nothing
	ModeEnforce = "enforce" // Content-Security-Policy: blocks, and reports
	ModeOff     = "off"     // no CSP from Core (the other headers stay)
)

// ValidMode reports whether m is a CSP mode.
func ValidMode(m string) bool { return m == ModeReport || m == ModeEnforce || m == ModeOff }

const nonceKey = "apicorex.csp_nonce"

// DefaultHSTS is sent on HTTPS responses: two years, subdomains included.
// "preload" is left to the operator (Settings) — once a domain is on the
// browsers' preload list, taking it off takes months.
const DefaultHSTS = "max-age=63072000; includeSubDomains"

// Settings is what the dashboard can change. Swapped as a whole.
type Settings struct {
	CSPMode string
	HSTS    string // empty sends none
}

// Headers is the live configuration the middleware reads.
type Headers struct {
	cur atomic.Pointer[Settings]
}

// New returns headers with s applied.
func New(s Settings) *Headers {
	h := &Headers{}
	h.Set(s)
	return h
}

// Set replaces the settings.
func (h *Headers) Set(s Settings) {
	if !ValidMode(s.CSPMode) {
		s.CSPMode = ModeReport
	}
	h.cur.Store(&s)
}

// Get returns the current settings.
func (h *Headers) Get() Settings { return *h.cur.Load() }

// fixed are the headers Core always sends and a plugin may not replace.
var fixed = map[string]string{
	"X-Content-Type-Options": "nosniff",
	"Referrer-Policy":        "strict-origin-when-cross-origin",
	// Nothing Core or its plugins serve uses these from a page.
	"Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()",
	// No page is meant to be framed (frame-ancestors says the same in the CSP,
	// but report-only CSP cannot enforce it).
	"X-Frame-Options": "DENY",
	// Isolates the page from windows it did not open; popups it opens (a
	// payment gateway, say) still work.
	"Cross-Origin-Opener-Policy": "same-origin-allow-popups",
}

// PluginPermissions is the Permissions-Policy on what a plugin serves: the
// same as Core's, except that the plugin's own pages may use the camera (a
// staff panel scanning a student's join QR, accounts tracker 3.8). Only this
// origin — never a frame or another site — and the browser still asks the
// person first. A plugin cannot choose its own: StripPluginHeaders drops it.
const PluginPermissions = "camera=(self), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()"

// ForPlugin sets the Permissions-Policy for a response a plugin is about to
// write, in place of Core's.
func ForPlugin(h http.Header) { h.Set("Permissions-Policy", PluginPermissions) }

// Policy is the CSP for one nonce. Scripts: this origin's files, and inline
// ones only with the nonce. 'unsafe-eval' stays until the panels' Alpine.js
// moves to its CSP build; it does not let an injected <script> or onclick=
// run. Styles allow inline: the panels set style= attributes, and CSS cannot
// run code.
func Policy(nonce string) string {
	return strings.Join([]string{
		"default-src 'self'",
		"script-src 'self' 'nonce-" + nonce + "' 'unsafe-eval'",
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data: blob: https:",
		"font-src 'self' data:",
		"connect-src 'self'",
		"media-src 'self' blob:",
		"object-src 'none'",
		"base-uri 'none'",
		"form-action 'self'",
		"frame-ancestors 'none'",
		// report-uri only. With report-to beside it Chrome ignores report-uri
		// and hands reports to the Reporting API, which in testing delivered
		// nothing; report-uri works in every browser.
		"report-uri " + ReportPath,
	}, "; ")
}

// Middleware sets the headers and makes the request's nonce. It runs before
// anything can write a response, Core's own pages included.
func (h *Headers) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		s := h.Get()
		w := c.Writer.Header()
		for k, v := range fixed {
			w.Set(k, v)
		}
		if s.HSTS != "" && isHTTPS(c.Request) {
			w.Set("Strict-Transport-Security", s.HSTS)
		}
		if s.CSPMode != ModeOff {
			nonce := newNonce()
			c.Set(nonceKey, nonce)
			name := "Content-Security-Policy-Report-Only"
			if s.CSPMode == ModeEnforce {
				name = "Content-Security-Policy"
			}
			// Add, not Set: a plugin's own policy (kept by StripPluginHeaders)
			// arrives later and must sit beside this one.
			w.Add(name, Policy(nonce))
		}
		c.Next()
	}
}

// PassNonce puts the request's nonce on the request for the plugin. It must run
// after middleware.StripSpoofedHeaders, which would remove it.
func PassNonce() gin.HandlerFunc {
	return func(c *gin.Context) {
		if n := Nonce(c); n != "" {
			c.Request.Header.Set(HeaderNonce, n)
		}
		c.Next()
	}
}

// Nonce is the request's CSP nonce, or "" when the CSP is off.
func Nonce(c *gin.Context) string { return c.GetString(nonceKey) }

// AddNonce puts nonce on every <script tag in an HTML page Core serves itself
// (the dashboard is a static export it cannot template).
func AddNonce(html []byte, nonce string) []byte {
	if nonce == "" {
		return html
	}
	return []byte(strings.ReplaceAll(string(html), "<script", `<script nonce="`+nonce+`"`))
}

// StripPluginHeaders removes from a plugin's response the headers Core sets
// itself, so Core's are the only ones. A plugin's Content-Security-Policy is
// kept (see the package comment); its report-only policy is not, since Core's
// reports would then mix with ones Core never asked for.
func StripPluginHeaders(h http.Header) {
	for k := range fixed {
		h.Del(k)
	}
	h.Del("Strict-Transport-Security")
	h.Del("Content-Security-Policy-Report-Only")
	h.Del("Reporting-Endpoints")
	h.Del("Report-To")
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	// Behind Caddy. A client faking this on plain http gains nothing: browsers
	// ignore HSTS that does not arrive over https.
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func newNonce() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}
