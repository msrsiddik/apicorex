package auth

import (
	"testing"
	"time"
)

// A device waiting for approval is asked about again within seconds, so it
// gets its records soon after another device lets it in; everyone else is
// kept for cacheTTL.
func TestPendingAccountIsCachedBriefly(t *testing.T) {
	for name, c := range map[string]struct {
		id   *Identity
		want time.Duration
	}{
		"waiting account":  {&Identity{UserType: "account", AccountID: "ac_1"}, pendingTTL},
		"approved account": {&Identity{UserType: "account", AccountID: "ac_1", AccountApproved: true}, cacheTTL},
		"staff":            {&Identity{UserType: "tenant_user", UserID: "u_1"}, cacheTTL},
		"refused":          {nil, cacheTTL},
	} {
		if got := ttlFor(c.id); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	if pendingTTL >= cacheTTL || pendingTTL > 5*time.Second {
		t.Fatalf("pendingTTL %v", pendingTTL)
	}
}
