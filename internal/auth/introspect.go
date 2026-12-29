// Package auth resolves the opaque device tokens issued by the Identity plugin.
// Core never sees claims — every request's bearer is hashed and introspected
// against Identity (with a short cache), which returns the tenant scope and the
// person's fresh role/permissions. Core only forwards trusted headers; it
// never issues or parses tokens itself.
package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ErrInvalidToken: unknown or revoked device token — the device must log in again.
var ErrInvalidToken = errors.New("invalid token")

// ErrMembershipRevoked: the token is fine but its owner
// has been removed/suspended from the tenant.
var ErrMembershipRevoked = errors.New("membership revoked")

// ErrUnavailable: Identity could not be reached — the caller gets a 503, not a
// 401, so an identity outage doesn't wipe app sessions.
var ErrUnavailable = errors.New("auth unavailable")

// cacheTTL bounds how stale an introspection result may be. Revocations and
// role changes take effect within this window.
const cacheTTL = 30 * time.Second

// pendingTTL is cacheTTL for an account device still waiting for approval:
// once another device lets it in, it should not wait half a minute more for
// its records.
const pendingTTL = 3 * time.Second

// ttlFor is how long an answer is kept. A closed place's is short too: whoever
// just paid should not wait half a minute for it to open.
func ttlFor(id *Identity, err error) time.Duration {
	if id != nil && id.UserType == "account" && !id.AccountApproved {
		return pendingTTL
	}
	if PlaceClosed(err) != nil {
		return pendingTTL
	}
	return cacheTTL
}

// Identity is the resolved request identity Core injects as X-ApiCoreX-*
// headers: tenant/branch scope from the device token, user/roles/permissions
// from the token's owner (fresh from Identity's DB).
type Identity struct {
	TenantID   string `json:"tenant_id"`
	TenantSlug string `json:"tenant_slug"`
	TenantName string `json:"tenant_name,omitempty"`
	// Edition is the tenant's product, "school" or "tutor" (Lite), sent on
	// as X-ApiCoreX-Edition.
	Edition    string `json:"edition,omitempty"`
	SchemaName string `json:"schema_name"`
	BranchID   string `json:"branch_id,omitempty"`
	BranchSlug string `json:"branch_slug,omitempty"`
	BranchName string `json:"branch_name,omitempty"`
	UserID     string `json:"user_id"`
	// FullName is who the person is, for a panel's header. Identity has
	// always returned it; Core did not carry it, so every panel showed the raw
	// id — "u_d6372ffa" where a person's name belongs.
	FullName    string   `json:"full_name,omitempty"`
	UserType    string   `json:"user_type"`
	Roles       []string `json:"roles"`
	Permissions []string `json:"permissions"`
	// Features are the tenant's enabled plugin modules ("plugin:key"). Carried
	// alongside permissions because they ride the same introspection call —
	// every plugin gets them with no extra request and no new trust boundary.
	Features []string `json:"features"`
	// MaxStudents is the plan's cap on active students; 0 is none. Sent on
	// as X-ApiCoreX-Max-Students.
	MaxStudents int `json:"max_students,omitempty"`
	// StepUpAt is when the session's owner last proved who they are (unix
	// seconds), forwarded as X-ApiCoreX-Step-Up-At. Zero when there is no
	// proof to report.
	StepUpAt int64 `json:"step_up_at,omitempty"`
	// AccountID and AccountKind are set for a student's or guardian's
	// account token (UserType "account"); CnfJKT is the thumbprint of the
	// device key the token is bound to, which every request's DPoP proof
	// must be signed by (see internal/dpop).
	AccountID   string `json:"account_id,omitempty"`
	AccountKind string `json:"account_kind,omitempty"`
	CnfJKT      string `json:"cnf_jkt,omitempty"`
	// AccountApproved is true when the account's device is approved (its
	// first device, or one an approved device let in), forwarded as
	// X-ApiCoreX-Account-Approved. A device that signed in with the phone's
	// code alone is still waiting; plugins keep records from it.
	AccountApproved bool `json:"account_approved,omitempty"`
	// TokenHash is the sha256 of the bearer — injected so Identity's logout /
	// branch-switch can act on the exact token row.
	TokenHash string `json:"-"`
	// PlaceClosed marks a person at the plan page of a place that is closed
	// for an unpaid plan (PlaceClosedError.PlanPageIdentity), forwarded as
	// X-ApiCoreX-Place-Closed.
	PlaceClosed bool `json:"-"`
}

// HashToken returns the sha256 hex digest of a raw device token — the only form
// that ever leaves Core.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// baseURLLookup is how the Introspector finds the live Identity plugin —
// satisfied by *registry.Registry.
type baseURLLookup interface {
	GetBaseURL(name string) (string, bool)
}

type cacheEntry struct {
	id  *Identity
	err error
	exp time.Time
}

// Introspector resolves device tokens by calling Identity's plugin-to-plugin
// /internal/introspect endpoint, with a small in-memory cache keyed by
// token hash.
type Introspector struct {
	reg       baseURLLookup
	pluginKey string
	client    *http.Client
	// auth, when set, replaces the bare shared key (see CallAuth).
	auth *CallAuth

	mu    sync.Mutex
	cache map[string]cacheEntry
	// forgets counts Forget and ForgetUser calls: an answer asked for before one is not
	// kept after it, since it may be from before the change.
	forgets uint64
}

// NewIntrospector builds an Introspector. pluginKey is the shared PLUGIN_API_KEY
// that authenticates Core to Identity's internal endpoint.
func NewIntrospector(reg baseURLLookup, pluginKey string) *Introspector {
	return &Introspector{
		reg:       reg,
		pluginKey: pluginKey,
		client:    &http.Client{Timeout: 5 * time.Second},
		cache:     map[string]cacheEntry{},
	}
}

type introspectRequest struct {
	TokenHash     string `json:"token_hash"`
	PlatformToken string `json:"platform_token,omitempty"`
}

// Resolve turns a token hash into the request Identity: the person the token
// was issued to, and nobody a client could name instead.
// Definitive auth answers (valid, invalid, revoked) are cached for cacheTTL;
// transport failures are never cached.
func (i *Introspector) Resolve(ctx context.Context, tokenHash string) (*Identity, error) {
	i.mu.Lock()
	if e, ok := i.cache[tokenHash]; ok && time.Now().Before(e.exp) {
		i.mu.Unlock()
		return e.id, e.err
	}
	asked := i.forgets
	i.mu.Unlock()

	id, err := i.fetch(ctx, tokenHash)
	if !errors.Is(err, ErrUnavailable) {
		i.mu.Lock()
		// opportunistic sweep so dead entries don't accumulate forever
		now := time.Now()
		for k, e := range i.cache {
			if now.After(e.exp) {
				delete(i.cache, k)
			}
		}
		if asked == i.forgets {
			i.cache[tokenHash] = cacheEntry{id: id, err: err, exp: now.Add(ttlFor(id, err))}
		}
		i.mu.Unlock()
	}
	return id, err
}

// ForgetUser drops every cached answer that is userID, whatever the session
// or institution, so that the next request asks Identity again. It is for a
// login closed by somebody else: Core never saw that session's token.
func (i *Introspector) ForgetUser(userID string) {
	if userID == "" {
		return
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.forgets++
	for k, e := range i.cache {
		if e.id != nil && e.id.UserID == userID {
			delete(i.cache, k)
		}
	}
}

// Forget drops the cached answer for a token. It exists for sign-out: Identity
// revokes the token in its database at once, but Core keeps answering "valid"
// from this cache for up to cacheTTL, so without it a copy of the token
// outlives the click on "Sign out" by that long.
func (i *Introspector) Forget(tokenHash string) {
	if tokenHash == "" {
		return
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.forgets++ // an answer on its way is from before, as in ForgetUser
	delete(i.cache, tokenHash)
}

// ResolvePlatform resolves a self-contained PLATFORM_SECRET session token
// (Identity's zps_... prefix). Unlike Resolve, the RAW token — not a hash —
// travels to Identity: there is no DB row behind it to protect, since the
// token's own HMAC signature and embedded expiry are what Identity verifies.
func (i *Introspector) ResolvePlatform(ctx context.Context, rawToken string) (*Identity, error) {
	key := "platform|" + rawToken

	i.mu.Lock()
	if e, ok := i.cache[key]; ok && time.Now().Before(e.exp) {
		i.mu.Unlock()
		return e.id, e.err
	}
	i.mu.Unlock()

	id, err := i.fetchPlatform(ctx, rawToken)
	if !errors.Is(err, ErrUnavailable) {
		i.mu.Lock()
		now := time.Now()
		for k, e := range i.cache {
			if now.After(e.exp) {
				delete(i.cache, k)
			}
		}
		i.cache[key] = cacheEntry{id: id, err: err, exp: now.Add(cacheTTL)}
		i.mu.Unlock()
	}
	return id, err
}

// refusedAs reads Identity's 401. Only what it says about the token ends a
// session. A 401 for Core itself (a wrong plugin key, a signature its clock
// rejects) says nothing about the caller, who would otherwise be signed out
// for a mistake in the setup.
func refusedAs(body io.Reader, tokenHash string) error {
	var out struct {
		Error    string `json:"error"`
		Code     string `json:"code"`
		ClosedAt string `json:"closed_at"`
		RenewURL string `json:"renew_url"`
		UserID   string `json:"user_id"`
		CnfJKT   string `json:"cnf_jkt"`

		Renew *renewalAccess `json:"renew"`
	}
	_ = json.NewDecoder(io.LimitReader(body, 4096)).Decode(&out)
	switch out.Error {
	case ErrInvalidToken.Error():
		if out.Code == CodePlaceClosed {
			return &PlaceClosedError{ClosedAt: out.ClosedAt, RenewURL: out.RenewURL, CnfJKT: out.CnfJKT,
				userID: out.UserID, tokenHash: tokenHash, renew: out.Renew}
		}
		return ErrInvalidToken
	case ErrMembershipRevoked.Error():
		return ErrMembershipRevoked
	}
	log.Printf("[auth] Identity refused Core's own call: %q", out.Error)
	return ErrUnavailable
}

func (i *Introspector) fetchPlatform(ctx context.Context, rawToken string) (*Identity, error) {
	baseURL, ok := i.reg.GetBaseURL("identity")
	if !ok {
		return nil, ErrUnavailable
	}
	body, _ := json.Marshal(introspectRequest{PlatformToken: rawToken})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(baseURL, "/")+"/internal/introspect", bytes.NewReader(body))
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	i.authenticate(req, body)

	resp, err := i.client.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		var id Identity
		if err := json.NewDecoder(resp.Body).Decode(&id); err != nil {
			return nil, ErrUnavailable
		}
		return &id, nil
	case http.StatusUnauthorized:
		return nil, refusedAs(resp.Body, "")
	default:
		return nil, ErrUnavailable
	}
}

func (i *Introspector) fetch(ctx context.Context, tokenHash string) (*Identity, error) {
	baseURL, ok := i.reg.GetBaseURL("identity")
	if !ok {
		return nil, ErrUnavailable
	}
	body, _ := json.Marshal(introspectRequest{TokenHash: tokenHash})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(baseURL, "/")+"/internal/introspect", bytes.NewReader(body))
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	i.authenticate(req, body)

	resp, err := i.client.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		var id Identity
		if err := json.NewDecoder(resp.Body).Decode(&id); err != nil {
			return nil, ErrUnavailable
		}
		id.TokenHash = tokenHash
		return &id, nil
	case http.StatusUnauthorized:
		return nil, refusedAs(resp.Body, tokenHash)
	default:
		return nil, ErrUnavailable
	}
}

// SetCallAuth makes i sign its calls to Identity (see CallAuth) instead of
// sending the shared key alone.
func (i *Introspector) SetCallAuth(a *CallAuth) { i.auth = a }

func (i *Introspector) authenticate(req *http.Request, body []byte) {
	if i.auth != nil {
		i.auth.apply(req, "identity", body)
		return
	}
	req.Header.Set("X-Plugin-Key", i.pluginKey)
}
