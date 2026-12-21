// Package dpop checks DPoP proofs (RFC 9449) for account access tokens.
//
// A student's or guardian's access token (Identity's zat_…) is bound to the
// device key it was issued to: introspection names the key (cnf.jkt), and
// every request must carry a fresh proof signed by that key, naming the
// method and URL, made within the last minute, never seen before, and naming
// the token (ath). A copied token is no use without the key, which stays in
// the phone's Keystore.
//
// The wire format is normative in PLUGIN_GUIDE.md ("Account tokens"). Identity
// checks the same proofs on its own /accounts routes.
package dpop

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"
)

// MaxSkew is how far a proof's iat may be from Core's clock, either way.
const MaxSkew = 60 * time.Second

var (
	// ErrProof is a missing, malformed, mis-signed, stale or misdirected proof.
	ErrProof = errors.New("a valid DPoP proof is needed")
	// ErrReplay is a proof seen before.
	ErrReplay = errors.New("this DPoP proof was already used")
)

// Proof is a checked proof.
type Proof struct {
	// Thumbprint is the key's RFC 7638 thumbprint — what cnf.jkt names.
	Thumbprint string
	JTI        string
	IssuedAt   time.Time
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (k jwk) key() (*ecdsa.PublicKey, error) {
	if k.Kty != "EC" || k.Crv != "P-256" {
		return nil, ErrProof
	}
	x, err1 := base64.RawURLEncoding.DecodeString(k.X)
	y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
	if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 ||
		base64.RawURLEncoding.EncodeToString(x) != k.X || base64.RawURLEncoding.EncodeToString(y) != k.Y {
		return nil, ErrProof
	}
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, ErrProof
	}
	return pub, nil
}

func (k jwk) thumbprint() string {
	h := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + k.X + `","y":"` + k.Y + `"}`))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func decode(part string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return d.Decode(v)
}

// TokenHash is the ath a proof carries for an access token.
func TokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// Check verifies proof for a request to host and path with method, carrying
// token. host compares without case; the scheme is not compared (Core may sit
// behind a proxy that ends TLS), nor the query.
func Check(proof, method, host, path, token string, now time.Time) (Proof, error) {
	parts := strings.Split(proof, ".")
	if len(proof) > 4096 || len(parts) != 3 {
		return Proof{}, ErrProof
	}
	var hdr struct {
		Typ string                     `json:"typ"`
		Alg string                     `json:"alg"`
		JWK map[string]json.RawMessage `json:"jwk"`
	}
	if decode(parts[0], &hdr) != nil || hdr.Typ != "dpop+jwt" || hdr.Alg != "ES256" || hdr.JWK == nil {
		return Proof{}, ErrProof
	}
	if _, ok := hdr.JWK["d"]; ok {
		return Proof{}, ErrProof
	}
	var k jwk
	for name, dst := range map[string]*string{"kty": &k.Kty, "crv": &k.Crv, "x": &k.X, "y": &k.Y} {
		if json.Unmarshal(hdr.JWK[name], dst) != nil {
			return Proof{}, ErrProof
		}
	}
	pub, err := k.key()
	if err != nil {
		return Proof{}, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return Proof{}, ErrProof
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return Proof{}, ErrProof
	}
	var claims struct {
		JTI string      `json:"jti"`
		HTM string      `json:"htm"`
		HTU string      `json:"htu"`
		IAT json.Number `json:"iat"`
		ATH string      `json:"ath"`
	}
	if decode(parts[1], &claims) != nil || claims.JTI == "" || len(claims.JTI) > 128 || claims.HTM != method {
		return Proof{}, ErrProof
	}
	u, err := url.Parse(claims.HTU)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || !strings.EqualFold(u.Host, host) || u.Path != path {
		return Proof{}, ErrProof
	}
	iat, err := claims.IAT.Int64()
	if err != nil {
		return Proof{}, ErrProof
	}
	at := time.Unix(iat, 0)
	if d := now.Sub(at); d > MaxSkew || d < -MaxSkew {
		return Proof{}, ErrProof
	}
	if claims.ATH != TokenHash(token) {
		return Proof{}, ErrProof
	}
	return Proof{Thumbprint: k.thumbprint(), JTI: claims.JTI, IssuedAt: at}, nil
}

// Seen remembers proofs for as long as they could be accepted, so one is
// accepted once. In memory: each Core replica keeps its own, so with several
// replicas a proof could be replayed once to each within its minute — the
// token and key are still needed, and the minute is short.
type Seen struct {
	mu   sync.Mutex
	m    map[string]time.Time
	max  int
	now  func() time.Time
	last time.Time
}

// NewSeen keeps up to max proofs; when full it refuses new ones rather than
// forget old ones, since forgetting would let them be replayed.
func NewSeen(max int) *Seen {
	return &Seen{m: map[string]time.Time{}, max: max, now: time.Now}
}

// Use records p, or returns ErrReplay when it was seen. A full cache answers
// ErrReplay too: refusing a request is safer than accepting a replay.
func (s *Seen) Use(p Proof) error {
	key := p.Thumbprint + "|" + p.JTI
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.last) > 10*time.Second || len(s.m) >= s.max {
		for k, exp := range s.m {
			if now.After(exp) {
				delete(s.m, k)
			}
		}
		s.last = now
	}
	if exp, ok := s.m[key]; ok && !now.After(exp) {
		return ErrReplay
	}
	if len(s.m) >= s.max {
		return ErrReplay
	}
	// Past the proof's own window, whichever way its clock leant.
	s.m[key] = p.IssuedAt.Add(MaxSkew).Add(time.Second)
	if until := now.Add(MaxSkew); s.m[key].Before(until) {
		s.m[key] = until
	}
	return nil
}
