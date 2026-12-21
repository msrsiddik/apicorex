package controlplane

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/adminapi"
	"github.com/msrsiddik/apicorex/internal/auth"
	"github.com/msrsiddik/apicorex/internal/clientaddr"
	"github.com/msrsiddik/apicorex/internal/middleware"
)

// Signing in to the gateway dashboard with a console account.
//
// The dashboard used to have one shared key, APICOREX_SECRET: whoever held it
// could do everything, and the audit trail could only say "dashboard@<ip>".
// A personal platform admin (Identity's console) is a person with a role, a
// second factor and a session that can be revoked on its own. The dashboard
// now accepts that session too, so the key can become what it should have
// been all along: a break-glass for when Identity is down.
//
// What a console admin may do here is two permissions from Identity's role
// matrix: platform.gateway:read to look, platform.gateway:write for anything
// that changes Core. Only the owner holds write; nothing short of it may
// re-point a plugin's database, issue a plugin key or download the store.

const (
	// PermGatewayRead lets a console admin open the dashboard and read it.
	PermGatewayRead = "platform.gateway:read"
	// PermGatewayWrite lets a console admin change Core from the dashboard.
	PermGatewayWrite = "platform.gateway:write"
)

// writeReads are GET routes that hand out what a write would: a snapshot is a
// copy of the whole store, sealed secrets and the audit trail's addresses
// included, so reading one needs write.
var writeReads = map[string]bool{
	"/_core/admin/store/snapshots/:name": true,
}

// PlatformAuth is what the dashboard asks Identity: who a console session
// (zpa_, by hash) belongs to, and whether the dashboard key may let anyone in
// (break-glass). Core's introspector is one; tests use a stub.
type PlatformAuth interface {
	Resolve(ctx context.Context, tokenHash, actingUserID string) (*auth.Identity, error)
	BreakGlass(ctx context.Context, use bool, ip, userAgent string) (*auth.BreakGlassAnswer, error)
}

// SetPlatformAuth lets personal platform admins (Identity's console) sign in
// to the dashboard with their console session, and puts the dashboard key
// under Identity's break-glass rule. nil leaves only the key, always open.
func (h *Handlers) SetPlatformAuth(p PlatformAuth) { h.platform = p }

// breakGlassRecheck is how long a "the key is open" answer is trusted for a
// key session already signed in, before Identity is asked again.
const breakGlassRecheck = time.Minute

// keyOpen reports whether the dashboard key may be used now, and when
// everyone was last signed out (unix seconds, 0 never), for a session signed
// in with it before. Identity unreachable keeps it open: that is what the key
// is for.
func (h *Handlers) keyOpen(c *gin.Context) (bool, int64) {
	if h.platform == nil {
		return true, 0
	}
	h.bgMu.Lock()
	if time.Now().Before(h.bgUntil) {
		open, nb := h.bgOpen, h.bgNotBefore
		h.bgMu.Unlock()
		return open, nb
	}
	nb := h.bgNotBefore
	h.bgMu.Unlock()
	ans, err := h.platform.BreakGlass(c.Request.Context(), false, clientaddr.IPOf(c), c.Request.UserAgent())
	if err != nil {
		// Unreachable: open, but a sign-out already heard of still holds.
		return true, nb
	}
	h.rememberBreakGlass(ans.Open, ans.SessionsNotBefore)
	return ans.Open, ans.SessionsNotBefore
}

func (h *Handlers) rememberBreakGlass(open bool, notBefore int64) {
	h.bgMu.Lock()
	h.bgOpen, h.bgNotBefore, h.bgUntil = open, notBefore, time.Now().Add(breakGlassRecheck)
	h.bgMu.Unlock()
}

// keySession checks a session signed in with the key: refused when the key
// is switched off, or when everyone was signed out after it was issued. It
// has answered when it returns false.
func (h *Handlers) keySession(c *gin.Context, token string) bool {
	open, notBefore := h.keyOpen(c)
	if !open {
		keyClosed(c)
		return false
	}
	if notBefore > 0 && h.sessionSigner.issuedAt(token).Unix() <= notBefore {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
			"error": "everyone was signed out: sign in again",
			"code":  "signed_out",
		})
		return false
	}
	return true
}

// keyClosed answers a key session refused because the key is switched off.
func keyClosed(c *gin.Context) {
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
		"error": "the dashboard key is switched off: sign in with your console account",
		"code":  "break_glass_closed",
	})
}

// gatewayPermission is what route c needs from a console admin.
func gatewayPermission(c *gin.Context) string {
	switch c.Request.Method {
	case http.MethodGet, http.MethodHead:
		if writeReads[c.FullPath()] {
			return PermGatewayWrite
		}
		return PermGatewayRead
	}
	return PermGatewayWrite
}

// consoleAdmin checks a console session against the permission the route
// needs. On failure it has already answered and returns nil.
func (h *Handlers) consoleAdmin(c *gin.Context, token string, cookie bool, perm string) *auth.Identity {
	if h.platform == nil {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "console sign-in is not available here", "code": "console_unavailable"})
		return nil
	}
	// The cookie rides along on its own, so a write on it must prove it is
	// the page's own request (same rule as everywhere else the cookie works).
	if cookie && !middleware.ConsoleWriteOK(c) {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "refused: not a console request"})
		return nil
	}
	id, err := h.platform.Resolve(c.Request.Context(), auth.HashToken(token), "")
	switch {
	case errors.Is(err, auth.ErrInvalidToken), errors.Is(err, auth.ErrMembershipRevoked):
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired session"})
		return nil
	case err != nil:
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "sign-in check unavailable: is Identity running?"})
		return nil
	}
	if id.UserType != "platform_admin" || id.UserID == "" {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "only a platform admin may use the gateway dashboard", "code": "forbidden"})
		return nil
	}
	if !middleware.PermissionAllowed(id.Permissions, perm) {
		log.Printf("[controlplane] dashboard: %s (%s) refused %s %s (needs %s)", id.UserID, clientaddr.IPOf(c), c.Request.Method, c.FullPath(), perm)
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error":      "your console role does not allow this here",
			"code":       "forbidden",
			"permission": perm,
		})
		return nil
	}
	// Changing Core needs the same fresh proof as Identity's sensitive
	// changes: a console left signed in on someone's desk can look, not
	// re-point a plugin's database.
	if perm == PermGatewayWrite && !freshProof(id, time.Now()) {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error": "confirm it is you (passkey or authenticator code) to make this change",
			"code":  "step_up_required",
		})
		return nil
	}
	return id
}

// stepUpWindow is how long a proof counts for a write, as in Identity.
const stepUpWindow = 10 * time.Minute

// freshProof reports whether a console session proved its admin recently.
func freshProof(id *auth.Identity, now time.Time) bool {
	if id.StepUpAt <= 0 {
		return false
	}
	at := time.Unix(id.StepUpAt, 0)
	return !at.After(now.Add(time.Minute)) && now.Sub(at) <= stepUpWindow
}

// actor names who is acting on the dashboard, as the audit trail does.
func actor(c *gin.Context) string { return adminapi.Actor(c) }

// sessionInfo answers who is signed in and what they may do, so the page can
// name them and keep buttons they cannot use out of the way.
func (h *Handlers) sessionInfo(c *gin.Context) {
	if id := middleware.IdentityFrom(c); id != nil {
		c.JSON(http.StatusOK, gin.H{
			"ok":        true,
			"via":       "console",
			"user_id":   id.UserID,
			"full_name": id.FullName,
			"can_write": middleware.PermissionAllowed(id.Permissions, PermGatewayWrite),
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "via": "key", "can_write": true})
}
