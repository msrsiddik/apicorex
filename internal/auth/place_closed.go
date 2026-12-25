package auth

import (
	"errors"
	"net/http"
)

// CodePlaceClosed is Identity's word that the token is fine but its place is
// closed for an unpaid plan.
const CodePlaceClosed = "place_closed"

// PlaceClosedError refuses a token at a closed place. It is an ErrInvalidToken
// to whoever asks no further. The session itself is not over: it works again
// once the plan is paid.
type PlaceClosedError struct {
	// ClosedAt and RenewURL are passed on as Identity gave them; either may
	// be empty.
	ClosedAt string
	RenewURL string
	// CnfJKT is the device key the token is bound to, checked as for any
	// other token before its holder is told anything.
	CnfJKT string

	userID    string
	tokenHash string
	renew     *renewalAccess
}

// renewalAccess is Identity's word that this person may open the closed
// place's plan page, to pay for it. Only that path, and only for a browser
// session of their own.
type renewalAccess struct {
	Path       string `json:"path"`
	TenantID   string `json:"tenant_id"`
	TenantSlug string `json:"tenant_slug"`
	TenantName string `json:"tenant_name"`
	Edition    string `json:"edition"`
	SchemaName string `json:"schema_name"`
}

// permBillingView is Identity's permission to see the plan: the one thing
// PlanPageIdentity may do.
const permBillingView = "billing:view"

// PlanPageIdentity is who opens the closed place's plan page with r, or nil
// when r is any other request or this person may not. They are at their place,
// with leave to see its plan and no other: no role, no module.
func (e *PlaceClosedError) PlanPageIdentity(r *http.Request) *Identity {
	if e.renew == nil || e.renew.TenantID == "" || len(e.renew.Path) < 2 || e.CnfJKT != "" || r.URL.Path != e.renew.Path {
		return nil
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		return nil
	}
	return &Identity{TenantID: e.renew.TenantID, TenantSlug: e.renew.TenantSlug, TenantName: e.renew.TenantName,
		Edition: e.renew.Edition, SchemaName: e.renew.SchemaName, UserID: e.userID, UserType: "tenant_user",
		Roles: []string{}, Permissions: []string{permBillingView}, Features: []string{}, PlaceClosed: true, TokenHash: e.tokenHash}
}

func (e *PlaceClosedError) Error() string { return ErrInvalidToken.Error() }
func (e *PlaceClosedError) Unwrap() error { return ErrInvalidToken }

// SignOutIdentity is who may still sign out of the closed place: the person
// and their token, with no tenant, role or permission. Without it a sign-out
// there would be refused, and the session would be back after the payment.
func (e *PlaceClosedError) SignOutIdentity() *Identity {
	return &Identity{UserID: e.userID, UserType: "tenant_user", Roles: []string{}, Permissions: []string{},
		Features: []string{}, CnfJKT: e.CnfJKT, TokenHash: e.tokenHash}
}

// PlaceClosed returns err's PlaceClosedError, or nil.
func PlaceClosed(err error) *PlaceClosedError {
	var e *PlaceClosedError
	if errors.As(err, &e) {
		return e
	}
	return nil
}
