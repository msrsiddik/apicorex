package middleware

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/auth"
	"github.com/msrsiddik/apicorex/internal/dpop"
	"github.com/msrsiddik/apicorex/internal/refusal"
	"github.com/msrsiddik/apicorex/internal/secheaders"
)

// Accounts — students and guardians, Identity's accounts — present an access
// token bound to their device key: "Authorization: DPoP zat_…" with a "DPoP"
// header holding a fresh proof by that key (see internal/dpop). Core resolves
// the token through Identity like any other, then checks the proof against
// the key Identity names (cnf.jkt), the method, the URL the client used, the
// time, the token, and that it was not seen before. The identity has no
// tenant; it reaches only routes a plugin opened to accounts (see
// dispatcher), and the plugin gets X-ApiCoreX-Account-ID/-Kind.
//
// A tutor's or staff member's app works the same way for its tenant tokens:
// Identity's POST /auth/switch mints a "zdt_" token bound to the app's device
// key, sent as "Authorization: DPoP zdt_…" with a proof. Once checked it is an
// ordinary tenant identity. Such a token sent as a bearer is refused.

// Account headers Core injects for an account's request.
const (
	HeaderAccountID   = "X-ApiCoreX-Account-ID"
	HeaderAccountKind = "X-ApiCoreX-Account-Kind"
	// HeaderAccountApproved is "true" for an approved device's request, and
	// absent while the device waits for approval (plugin-go's
	// RequireApprovedAccount).
	HeaderAccountApproved = "X-ApiCoreX-Account-Approved"
)

// UserTypeAccount is an account's X-ApiCoreX-User-Type.
const UserTypeAccount = "account"

// UserTypePlatformAdmin is a platform administrator's.
const UserTypePlatformAdmin = "platform_admin"

// accountSessionsPath is Identity's account sign-out route.
const accountSessionsPath = "/accounts/sessions"

// accountTokenPrefix starts every account access token.
const accountTokenPrefix = "zat_"

// boundTokenPrefix starts a tenant token, which comes with a DPoP proof only
// when it is bound to a device key (cnf.jkt).
const boundTokenPrefix = "zdt_"

// accountProofs is every proof seen in the last couple of minutes.
var accountProofs = dpop.NewSeen(200_000)

const requestPathKey = "apicorex_request_path"

// KeepRequestPath remembers the path the client asked for, before a host
// rewrite (product hosts, custom domains) changes it: a DPoP proof names the
// URL the client used. Install it ahead of the rewrites.
func KeepRequestPath() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set(requestPathKey, c.Request.URL.Path)
		c.Next()
	}
}

func requestPath(c *gin.Context) string {
	if v, ok := c.Get(requestPathKey); ok {
		if p, ok := v.(string); ok {
			return p
		}
	}
	return c.Request.URL.Path
}

// accountToken reads "Authorization: DPoP <token>". dpopScheme is true when
// the scheme is DPoP at all — a DPoP-scheme token that is not an account
// token is refused, never tried as something else.
func accountToken(c *gin.Context) (token string, dpopScheme bool) {
	scheme, tok, ok := strings.Cut(c.GetHeader("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "DPoP") {
		return "", false
	}
	if !(strings.HasPrefix(tok, accountTokenPrefix) || strings.HasPrefix(tok, boundTokenPrefix)) || strings.ContainsAny(tok, " \t") {
		return "", true
	}
	return tok, true
}

// resolveAccount resolves an account token and checks its proof.
func resolveAccount(c *gin.Context, introspector *auth.Introspector, token string) (*auth.Identity, error) {
	if token == "" {
		return nil, auth.ErrInvalidToken
	}
	id, err := introspector.Resolve(c.Request.Context(), auth.HashToken(token))
	closed := auth.PlaceClosed(err)
	if closed != nil {
		// Its holder proves the key like any other before being told.
		id = closed.SignOutIdentity()
	} else if err != nil {
		return nil, err
	}
	if strings.HasPrefix(token, boundTokenPrefix) {
		// A tenant token comes this way only when it is bound to a key.
		if id.UserType == UserTypeAccount || id.CnfJKT == "" {
			return nil, auth.ErrInvalidToken
		}
	} else if id.UserType != UserTypeAccount || id.AccountID == "" || id.CnfJKT == "" {
		return nil, auth.ErrInvalidToken
	}
	proofs := c.Request.Header.Values("DPoP")
	if len(proofs) != 1 {
		return nil, dpop.ErrProof
	}
	p, err := dpop.Check(proofs[0], c.Request.Method, c.Request.Host, requestPath(c), token, time.Now())
	if err != nil {
		return nil, err
	}
	if p.Thumbprint != id.CnfJKT {
		return nil, dpop.ErrProof
	}
	if err := accountProofs.Use(p); err != nil {
		return nil, err
	}
	if closed != nil && !signsOut(c.Request) {
		return nil, closed
	}
	return id, nil
}

// authUnavailable answers when Identity cannot say whose session this is.
func authUnavailable(c *gin.Context) {
	c.Abort()
	refusal.Write(c.Writer, c.Request, secheaders.Nonce(c), http.StatusServiceUnavailable, 0,
		gin.H{"error": "auth unavailable"}, refusal.Down)
}

// rejectAccount answers a refused account request the way RFC 9449 asks.
func rejectAccount(c *gin.Context, err error) {
	switch {
	case errors.Is(err, dpop.ErrProof), errors.Is(err, dpop.ErrReplay):
		c.Header("WWW-Authenticate", `DPoP error="invalid_dpop_proof", algs="ES256"`)
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": err.Error(), "code": "invalid_dpop_proof"})
	case auth.PlaceClosed(err) != nil:
		c.Header("WWW-Authenticate", `DPoP error="invalid_token", algs="ES256"`)
		c.AbortWithStatusJSON(http.StatusUnauthorized, placeClosedBody(auth.PlaceClosed(err)))
	case errors.Is(err, auth.ErrInvalidToken), errors.Is(err, auth.ErrMembershipRevoked):
		c.Header("WWW-Authenticate", `DPoP error="invalid_token", algs="ES256"`)
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid token", "code": "invalid_token"})
	default:
		authUnavailable(c)
	}
}

// injectAccountHeaders is InjectTenantHeaders for an account: who, and of
// what kind — no tenant, branch, roles or permissions.
func injectAccountHeaders(c *gin.Context, id *auth.Identity) {
	h := c.Request.Header
	h.Set(HeaderUserID, id.AccountID)
	h.Set(HeaderUserType, UserTypeAccount)
	h.Set(HeaderAccountID, id.AccountID)
	h.Set(HeaderAccountKind, id.AccountKind)
	h.Del(HeaderAccountApproved)
	if id.AccountApproved {
		h.Set(HeaderAccountApproved, "true")
	}
	// When the device last proved it is the person (its step-up key or a
	// code), for plugin-go's RequireStepUp. A client's own was stripped.
	if id.StepUpAt > 0 {
		h.Set(HeaderStepUpAt, strconv.FormatInt(id.StepUpAt, 10))
	}
	if rid := c.GetHeader("X-Request-ID"); rid != "" {
		h.Set(HeaderRequestID, rid)
	}
}

// forgetOnAccountSignOut drops the cached answer for an account's token once
// it has signed out (Identity's DELETE /accounts/sessions…), so the token
// does not outlive the sign-out by the cache's TTL, and once it has stepped
// up (POST …/step-up/verify), so the request repeated next carries the new
// time. Deferred: it runs after Identity has answered.
func forgetOnAccountSignOut(c *gin.Context, introspector *auth.Introspector, token string) {
	switch {
	case c.Request.Method == http.MethodDelete && strings.Contains(c.Request.URL.Path, accountSessionsPath),
		c.Request.Method == http.MethodPost && strings.HasSuffix(c.Request.URL.Path, stepUpVerifySuffix),
		// A bound tenant token signing out, here or everywhere.
		c.Request.Method == http.MethodPost && strings.HasSuffix(c.Request.URL.Path, signOutSuffix),
		c.Request.Method == http.MethodPost && strings.HasSuffix(c.Request.URL.Path, signOutEverywhereSuffix):
		introspector.Forget(auth.HashToken(token))
	}
}
