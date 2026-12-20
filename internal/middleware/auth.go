// Package middleware holds Core's Gin middleware: device-token authentication
// (via Identity introspection) and tenant-context header handling. Together
// they ensure every proxied request carries trusted, un-spoofable tenant
// identity resolved fresh for the ACTING user.
package middleware

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/auth"
)

const identityKey = "identity"

// HasCredential reports whether a request carries a token or a session
// cookie — valid or not.
func HasCredential(c *gin.Context) bool {
	if c.GetHeader("Authorization") != "" {
		return true
	}
	_, err := c.Cookie(TokenCookie)
	return err == nil
}

// Authenticated reports whether a request's caller was identified (a valid
// token or session); after the auth middleware has run.
func Authenticated(c *gin.Context) bool {
	_, ok := c.Get(identityKey)
	return ok
}

// TokenCookie is where a browser-driven plugin UI keeps its device token.
//
// A server-rendered page cannot set an Authorization header on an ordinary
// navigation — a bookmark, a refresh, a link — so a plugin that serves HTML
// (rather than being called by an app) has no way to authenticate the very
// first request. Reading the same token from a cookie fixes that without
// changing anything downstream: it is hashed, introspected and turned into the
// same X-ApiCoreX-* headers as a bearer token.
//
// The header still wins when both are present, so apps are unaffected.
//
// Whoever sets this cookie must mark it HttpOnly and Secure, and must protect
// mutating requests against CSRF: unlike a bearer header, a cookie is attached
// by the browser automatically, so a cross-site form post would otherwise
// carry the user's credentials.
const TokenCookie = "apicorex_token"

// signOutPath is the suite's one sign-out, served by Identity.
const signOutPath = "/logout"

// signOutEverywhereSuffix ends the path of Identity's sign-out-everywhere call,
// whatever prefix Core serves Identity under.
const signOutEverywhereSuffix = "/auth/logout-all"

// stepUpVerifySuffix ends the path of Identity's step-up confirmation. The
// session's proof time is part of the cached introspection, so the cache is
// dropped once Identity has answered: the request the client repeats right
// after must carry the new time, not wait out the cache.
const stepUpVerifySuffix = "/auth/step-up/verify"

// HeaderActingUser is CLIENT-supplied input: the PIN-unlocked user the device
// claims is operating it. It is validated (membership + status) during
// introspection, then consumed — plugins never see it, only the trusted
// X-ApiCoreX-User-ID that results.
const HeaderActingUser = "X-Acting-User"

// Auth returns middleware that requires a valid opaque device token
// (Bearer zdt_...). The token is hashed and resolved through Identity together
// with the optional X-Acting-User header; the resulting Identity is stored on
// the context for IdentityFrom. A nil introspector disables auth (dev only).
func Auth(introspector *auth.Introspector) gin.HandlerFunc {
	return AuthWithLogin(introspector, "")
}

// AuthWithLogin is Auth, plus somewhere to send a browser that is not signed in.
//
// Without loginURL an unauthenticated request gets 401 JSON whatever asked for
// it — correct for an API client and wrong for a person, who sees
// {"error":"missing authorization header"} where a login form belongs. That is
// what a browser gets today from any plugin panel that has not built a login of
// its own, which is every panel except Schoolyze's.
//
// Empty keeps exactly today's behaviour, so a deployment that sets nothing is
// unaffected.
func AuthWithLogin(introspector *auth.Introspector, loginURL string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if introspector == nil {
			c.Next()
			return
		}
		tokenStr, ok := deviceToken(c)
		if !ok {
			rejectUnauthenticated(c, loginURL, "missing authorization header")
			return
		}
		var (
			id  *auth.Identity
			err error
		)
		switch {
		case strings.HasPrefix(tokenStr, "zps_"):
			// A PLATFORM_SECRET session: self-verifying, no tenant/user — sent
			// raw, not hashed (see Introspector.ResolvePlatform).
			id, err = introspector.ResolvePlatform(c.Request.Context(), tokenStr)
		case strings.HasPrefix(tokenStr, "zdt_"):
			id, err = introspector.Resolve(c.Request.Context(), auth.HashToken(tokenStr), c.GetHeader(HeaderActingUser))
		case strings.HasPrefix(tokenStr, "zpa_"):
			// A personal platform admin's console session: a database row like
			// a device token, so resolved the same way, by hash. Never with an
			// acting user — nobody PIN-switches into a console.
			id, err = introspector.Resolve(c.Request.Context(), auth.HashToken(tokenStr), "")
		default:
			rejectUnauthenticated(c, loginURL, "invalid token")
			return
		}
		switch {
		case errors.Is(err, auth.ErrMembershipRevoked):
			rejectUnauthenticated(c, loginURL, "membership revoked")
			return
		case errors.Is(err, auth.ErrInvalidToken):
			rejectUnauthenticated(c, loginURL, "invalid token")
			return
		case err != nil:
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "auth unavailable"})
			return
		}
		c.Set(identityKey, id)
		if c.Request.Method == http.MethodPost && strings.HasSuffix(c.Request.URL.Path, signOutEverywhereSuffix) {
			// "Sign out everywhere" ends this session too. Same reason as the
			// plain sign-out: forget the cached answer once Identity has
			// replied, or this token outlives the click by the cache's TTL.
			defer introspector.Forget(auth.HashToken(tokenStr))
		}
		if c.Request.Method == http.MethodPost && strings.HasSuffix(c.Request.URL.Path, stepUpVerifySuffix) {
			defer introspector.Forget(auth.HashToken(tokenStr))
		}
		c.Next()
	}
}

// OptionalAuth resolves whatever token is present and stores the identity for
// IdentityFrom, but never rejects the request — a missing, malformed, or
// invalid token just leaves the identity unset. For public routes.
//
// A public route serves both an unauthenticated visitor (a login page, a
// static asset) and, on the very same path, a signed-in one reading a
// cookie-based session (a server-rendered dashboard under that same public
// prefix — see TokenCookie): Auth would reject the first, and skipping auth
// entirely for public routes leaves the second permanently logged out, since
// InjectTenantHeaders has no identity to inject from. This is the middle
// ground: try to resolve, keep going either way.
func OptionalAuth(introspector *auth.Introspector) gin.HandlerFunc {
	return func(c *gin.Context) {
		if introspector == nil {
			c.Next()
			return
		}
		tokenStr, ok := deviceToken(c)
		if !ok {
			c.Next()
			return
		}
		if c.Request.Method == http.MethodPost && c.Request.URL.Path == signOutPath {
			// Sign-out is public (a session Core already rejects must still be
			// able to clear its cookie), so it lands here. Identity revokes the
			// token while the request is proxied; once it has answered, forget
			// what was cached, or the token keeps working for the cache's TTL.
			defer introspector.Forget(auth.HashToken(tokenStr))
		}
		var (
			id  *auth.Identity
			err error
		)
		switch {
		case strings.HasPrefix(tokenStr, "zps_"):
			id, err = introspector.ResolvePlatform(c.Request.Context(), tokenStr)
		case strings.HasPrefix(tokenStr, "zdt_"):
			id, err = introspector.Resolve(c.Request.Context(), auth.HashToken(tokenStr), c.GetHeader(HeaderActingUser))
		case strings.HasPrefix(tokenStr, "zpa_"):
			id, err = introspector.Resolve(c.Request.Context(), auth.HashToken(tokenStr), "")
		default:
			c.Next()
			return
		}
		if err == nil {
			c.Set(identityKey, id)
		}
		c.Next()
	}
}

// deviceToken pulls the caller's device token from the Authorization header,
// falling back to the cookie a server-rendered plugin UI sets (see TokenCookie).
//
// The header takes precedence so an app that sends both is never surprised by a
// stale cookie left over from a browser session on the same host.
func deviceToken(c *gin.Context) (string, bool) {
	if h := c.GetHeader("Authorization"); strings.HasPrefix(h, "Bearer ") {
		if t := strings.TrimPrefix(h, "Bearer "); t != "" {
			return t, true
		}
	}
	if t, err := c.Cookie(TokenCookie); err == nil && t != "" {
		return t, true
	}
	return "", false
}

// SetIdentity stores a resolved identity, the counterpart to IdentityFrom.
//
// Auth and OptionalAuth are the only things that call it in the server; it is
// exported so that a test exercising a middleware which reads an identity can
// establish one without standing up token introspection to do it.
func SetIdentity(c *gin.Context, id *auth.Identity) {
	c.Set(identityKey, id)
}

// IdentityFrom returns the resolved identity stored by Auth, or nil if the
// request was not authenticated (e.g. a public route).
func IdentityFrom(c *gin.Context) *auth.Identity {
	v, _ := c.Get(identityKey)
	id, _ := v.(*auth.Identity)
	return id
}

// rejectUnauthenticated answers a signed-out request.
//
// A browser is sent to the login and back afterwards; anything else gets the
// JSON it can act on. The distinction is deliberately not clever — Accept
// containing text/html and nothing more. A client that asks for HTML and is
// handed a redirect to an HTML page has been answered honestly, and guessing
// from user agents or cookies would be a rule nobody could predict.
func rejectUnauthenticated(c *gin.Context, loginURL, reason string) {
	// An htmx request is a page asking for a piece of itself — a list search, a
	// swapped panel. A 303 to the login is followed by the browser and the login
	// page lands in the fragment's target; and `next` would be the fragment's
	// address, so signing in afterwards left the person on a bare unstyled list
	// (QA F-093). htmx obeys HX-Redirect with a whole-window navigation, so the
	// answer is that, with `next` the page the person was looking at, which the
	// request names in HX-Current-URL. Any method: a form posted from an expired
	// page gets the same answer instead of a silent 401.
	if loginURL != "" && c.GetHeader("HX-Request") == "true" {
		next := htmxCurrentPath(c.Request)
		if next == "" {
			next = c.Request.URL.RequestURI()
		}
		c.Header("HX-Redirect", loginURL+"?next="+url.QueryEscape(next))
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	if loginURL != "" && wantsHTML(c.Request) {
		// Where they were going, so the login can return them. Path and query
		// only: a full URL here would let a crafted link bounce a user to
		// another site after signing in, and Core has no business sending
		// anyone off its own origin.
		next := c.Request.URL.RequestURI()
		c.Redirect(http.StatusSeeOther, loginURL+"?next="+url.QueryEscape(next))
		c.Abort()
		return
	}
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": reason})
}

// wantsHTML reports whether this looks like a person in a browser.
func wantsHTML(r *http.Request) bool {
	// Only GET and HEAD. Redirecting a POST loses its body and lands the user
	// on a login having silently dropped whatever they submitted.
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// htmxCurrentPath is the path and query of the page an htmx request was made
// from (the HX-Current-URL header), or "" when it is missing or not a plain
// path on this site. Path and query only, for the reason given in
// rejectUnauthenticated: nothing here may send a person to another origin.
func htmxCurrentPath(r *http.Request) string {
	raw := r.Header.Get("HX-Current-URL")
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	p := u.EscapedPath()
	if p == "" || p[0] != '/' || strings.HasPrefix(p, "//") {
		return ""
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return p
}
