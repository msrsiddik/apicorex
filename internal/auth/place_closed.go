package auth

import "errors"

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
