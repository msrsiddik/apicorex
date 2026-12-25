package auth

import (
	"testing"
	"time"
)

// A device waiting for approval is asked about again within seconds, so it
// gets its records soon after another device lets it in, and so is a closed
// place, which opens once it is paid; everyone else is kept for cacheTTL.
func TestPendingAccountIsCachedBriefly(t *testing.T) {
	for name, c := range map[string]struct {
		id   *Identity
		err  error
		want time.Duration
	}{
		"waiting account":  {&Identity{UserType: "account", AccountID: "ac_1"}, nil, pendingTTL},
		"approved account": {&Identity{UserType: "account", AccountID: "ac_1", AccountApproved: true}, nil, cacheTTL},
		"staff":            {&Identity{UserType: "tenant_user", UserID: "u_1"}, nil, cacheTTL},
		"refused":          {nil, ErrInvalidToken, cacheTTL},
		"a closed place":   {nil, &PlaceClosedError{}, pendingTTL},
	} {
		if got := ttlFor(c.id, c.err); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if pendingTTL >= cacheTTL || pendingTTL > 5*time.Second {
		t.Fatalf("pendingTTL %v", pendingTTL)
	}
}
