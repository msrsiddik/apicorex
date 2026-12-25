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
	if _, err := c.Cookie(TokenCookie); err == nil {
		return true
	}
	_, err := c.Cookie(ConsoleCookie)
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

// ConsoleCookie is where Identity's console keeps a personal platform admin's
// session (zpa_), HttpOnly, Secure and SameSite=Strict, so the page's scripts
// never hold it. It is read only for zpa_ tokens.
//
// A write that rides on it must carry HeaderConsoleRequest and must not come
// from another site (Sec-Fetch-Site): SameSite=Strict already keeps other
// sites from sending the cookie, and a custom header cannot be added by a
// plain form or a cross-origin page without passing CORS.
const ConsoleCookie = "__Host-apicorex_console"

// HeaderConsoleRequest marks a request as the console's own. It also picks the
// console cookie over TokenCookie when a browser holds both.
const HeaderConsoleRequest = "X-Console-Request"

// signOutSuffix ends the path of Identity's API sign-out.
const signOutSuffix = "/auth/logout"

// signOutPath is the suite's one sign-out, served by Identity.
const signOutPath = "/logout"

// signOutEverywhereSuffix ends the path of Identity's sign-out-everywhere call,
// whatever prefix Core serves Identity under.
const signOutEverywhereSuffix = "/auth/logout-all"

// stepUpVerifySuffix ends the path of Identity's step-up confirmations — a
// school session's (/auth/step-up/verify) and a platform admin's
// (/auth/platform/step-up/verify). The session's proof time is part of the
// cached introspection, so the cache is dropped once Identity has answered:
// the request the client repeats right after must carry the new time, not wait
// out the cache.
const stepUpVerifySuffix = "/step-up/verify"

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
		// A student's or guardian's device: its token and proof, or nothing.
		if tok, isDPoP := accountToken(c); isDPoP {
			id, err := resolveAccount(c, introspector, tok)
			if err != nil {
				rejectAccount(c, err)
				return
			}
			c.Set(identityKey, id)
			defer forgetOnAccountSignOut(c, introspector, tok)
			c.Next()
			return
		}
		tokenStr, console, ok := deviceToken(c)
		if !ok {
			rejectUnauthenticated(c, loginURL, "missing authorization header", codeNotSignedIn)
			return
		}
		if console && !ConsoleWriteOK(c) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "refused: not a console request"})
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
			rejectUnauthenticated(c, loginURL, "invalid token", codeUnknownToken)
			return
		}
		if err == nil && id.CnfJKT != "" {
			// A device-bound token without its proof — a copy off the phone.
			err = auth.ErrInvalidToken
		}
		closed := auth.PlaceClosed(err)
		if closed != nil && closed.CnfJKT != "" {
			closed, err = nil, auth.ErrInvalidToken // the same copy
		}
		if closed != nil && signsOut(c.Request) {
			id, err = closed.SignOutIdentity(), nil
		} else if closed != nil {
			if page := closed.PlanPageIdentity(c.Request); page != nil {
				id, err = page, nil
			}
		}
		switch {
		case err != nil && closed != nil:
			rejectBrowserOr(c, loginURL, placeClosedBody(closed))
			return
		case errors.Is(err, auth.ErrMembershipRevoked):
			rejectUnauthenticated(c, loginURL, "membership revoked", codeMembershipRevoked)
			return
		case errors.Is(err, auth.ErrInvalidToken):
			rejectUnauthenticated(c, loginURL, "invalid token", codeInvalidToken)
			return
		case err != nil:
			authUnavailable(c)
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
		if c.Request.Method == http.MethodPost && strings.HasSuffix(c.Request.URL.Path, signOutSuffix) {
			// The API sign-out (the console's): same reason as the others.
			defer introspector.Forget(auth.HashToken(tokenStr))
		}
		c.Next()
	}
}

// OptionalAuth resolves whatever token is present and stores the identity for
// IdentityFrom, and does not mind what it finds: a missing, malformed, or
// invalid token just leaves the identity unset. For public routes. Only when
// Identity cannot say whose the token is does it answer itself (503): passed
// on as nobody's, a signed-in person would be sent to the login page, and a
// form they just sent would be lost.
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
		if tok, isDPoP := accountToken(c); isDPoP {
			id, err := resolveAccount(c, introspector, tok)
			if errors.Is(err, auth.ErrUnavailable) {
				authUnavailable(c)
				return
			}
			if err == nil {
				c.Set(identityKey, id)
				defer forgetOnAccountSignOut(c, introspector, tok)
			}
			c.Next()
			return
		}
		tokenStr, console, ok := deviceToken(c)
		if !ok || (console && !ConsoleWriteOK(c)) {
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
		if errors.Is(err, auth.ErrUnavailable) && !pagePart(c.Request) {
			authUnavailable(c)
			return
		}
		// The plan page of a closed place, for whoever may renew it. A panel
		// under a public prefix comes this way, not through AuthWithLogin.
		if closed := auth.PlaceClosed(err); closed != nil {
			if page := closed.PlanPageIdentity(c.Request); page != nil {
				id, err = page, nil
			}
		}
		// A device-bound token without its proof stays anonymous.
		if err == nil && id.CnfJKT == "" {
			c.Set(identityKey, id)
		}
		c.Next()
	}
}

// pagePart reports whether a browser asks for a page's style, script, picture
// or font: the same for everybody, so never held back for the cookie it carries.
func pagePart(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Dest") {
	case "style", "script", "image", "font":
		return true
	}
	return false
}

// deviceToken pulls the caller's device token from the Authorization header,
// falling back to the cookie a server-rendered plugin UI sets (see TokenCookie)
// and then to the console's (see ConsoleCookie). console reports that the
// token came from the console's cookie.
//
// The header takes precedence so an app that sends both is never surprised by a
// stale cookie left over from a browser session on the same host. A request
// marked as the console's reads the console cookie first: an admin who is
// also signed in to a school on the same host must not have the console act
// as that school's user.
func deviceToken(c *gin.Context) (token string, console bool, ok bool) {
	if h := c.GetHeader("Authorization"); strings.HasPrefix(h, "Bearer ") {
		if t := strings.TrimPrefix(h, "Bearer "); t != "" {
			return t, false, true
		}
	}
	consoleTok := ""
	if t, err := c.Cookie(ConsoleCookie); err == nil && strings.HasPrefix(t, "zpa_") {
		consoleTok = t
	}
	if consoleTok != "" && c.GetHeader(HeaderConsoleRequest) != "" {
		return consoleTok, true, true
	}
	if t, err := c.Cookie(TokenCookie); err == nil && t != "" {
		return t, false, true
	}
	if consoleTok != "" {
		return consoleTok, true, true
	}
	return "", false, false
}

// ConsoleWriteOK is the console cookie's CSRF rule: reads pass; anything else
// must say it is the console's (HeaderConsoleRequest) and must not be marked
// by the browser as coming from another site.
func ConsoleWriteOK(c *gin.Context) bool {
	switch c.Request.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if c.GetHeader(HeaderConsoleRequest) != "1" {
		return false
	}
	switch c.GetHeader("Sec-Fetch-Site") {
	case "cross-site", "same-site":
		return false
	}
	return true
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

// The codes of a 401. The first two say the session is over, because
// Identity said so: an app signs that person out. The other two say only that
// Core was given nothing it knows, which is not proof of an end. There is a
// fifth, auth.CodePlaceClosed: the place is closed for an unpaid plan, and the
// session works again once it is paid.
const (
	codeInvalidToken      = "invalid_token"
	codeMembershipRevoked = "membership_revoked"
	codeNotSignedIn       = "not_signed_in"
	codeUnknownToken      = "unknown_token"
)

// rejectUnauthenticated answers a signed-out request.
//
// A browser is sent to the login and back afterwards; anything else gets the
// JSON it can act on. The distinction is deliberately not clever — Accept
// containing text/html and nothing more. A client that asks for HTML and is
// handed a redirect to an HTML page has been answered honestly, and guessing
// from user agents or cookies would be a rule nobody could predict.
func rejectUnauthenticated(c *gin.Context, loginURL, reason, code string) {
	rejectBrowserOr(c, loginURL, gin.H{"error": reason, "code": code})
}

// placeClosedBody is the 401 at a closed place: what Identity said, without
// the parts meant for Core.
func placeClosedBody(e *auth.PlaceClosedError) gin.H {
	body := gin.H{"error": e.Error(), "code": auth.CodePlaceClosed}
	if e.ClosedAt != "" {
		body["closed_at"] = e.ClosedAt
	}
	if e.RenewURL != "" {
		body["renew_url"] = e.RenewURL
	}
	return body
}

// signsOut reports whether the request is one of Identity's sign-out calls,
// which a closed place's people may still make.
func signsOut(r *http.Request) bool {
	return r.Method == http.MethodPost &&
		(strings.HasSuffix(r.URL.Path, signOutSuffix) || strings.HasSuffix(r.URL.Path, signOutEverywhereSuffix))
}

// rejectBrowserOr sends a browser to the login, and anything else body.
func rejectBrowserOr(c *gin.Context, loginURL string, body gin.H) {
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
	c.AbortWithStatusJSON(http.StatusUnauthorized, body)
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
