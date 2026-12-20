// Package headersig signs the X-ApiCoreX-* headers Core injects into a
// proxied request, so a plugin can tell a request that came through Core from
// one sent straight to its port with hand-written headers.
//
// Before this, a plugin trusted whatever X-ApiCoreX-* headers reached it:
// Core strips the ones a client sends, but anything able to reach the plugin's
// own address (another container on the network, a misrouted port) could name
// any tenant and user. The signature is ed25519 so that no plugin holds
// anything that lets it sign: a plugin that is broken into can read requests
// sent to it, not forge requests to the others.
//
// The wire format is normative in PLUGIN_GUIDE.md ("Signed headers") — plugins
// in other languages verify it too. Core signs; apicorex-plugin-go verifies.
package headersig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Header carries the signature.
const Header = "X-ApiCoreX-Signature"

// Version is the only format so far; it is the first line of what is signed,
// and the first field of the header.
const Version = "v1"

// Modes Core advertises to plugins. A plugin may be stricter than Core asks
// (its own setting), never looser.
const (
	// ModeReport: verify and log failures, serve the request anyway. The
	// rollout state, so a plugin that cannot verify yet is seen, not broken.
	ModeReport = "report"
	// ModeEnforce: refuse a proxied route whose signature is missing, bad,
	// old or replayed.
	ModeEnforce = "enforce"
)

// ValidMode reports whether m is a mode Core can advertise.
func ValidMode(m string) bool { return m == ModeReport || m == ModeEnforce }

// PublicKey is a verification key as plugins receive it.
type PublicKey struct {
	KID       string `json:"kid"`
	PublicKey string `json:"public_key"` // base64url, no padding, 32 bytes
}

// KeyID names a public key: the first 8 bytes of its sha256, in hex.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// Signer signs with one private key, and advertises the public keys a plugin
// should accept: its own, and the one before it while a rotation settles.
type Signer struct {
	priv   ed25519.PrivateKey
	kid    string
	accept []PublicKey
	now    func() time.Time

	// During a rotation's grace period Core keeps signing with the old key
	// while advertising the new one, so a plugin that has not had a heartbeat
	// since the rotation still knows the key a request is signed with.
	oldPriv  ed25519.PrivateKey
	oldKID   string
	oldUntil time.Time
	// advertiseUntil, when set, is when the previous keys stop being
	// advertised: a key rotated out because it leaked must stop verifying
	// soon, not at the next rotation.
	advertiseUntil time.Time
}

// RotationGrace is how long a rotated-out key keeps signing: three of a
// plugin's 15-second heartbeats, so every live plugin has heard of the new key
// before the first request is signed with it.
const RotationGrace = 45 * time.Second

// WithGrace makes s sign with old, the key it replaced, until until, and
// stop advertising the previous keys RotationGrace after that — long enough
// for the last request signed with old to arrive, and for every plugin to
// drop it on its next heartbeat. old's public key must be among NewSigner's
// previous.
func (s *Signer) WithGrace(old ed25519.PrivateKey, until time.Time) *Signer {
	if len(old) == ed25519.PrivateKeySize {
		s.oldPriv, s.oldKID, s.oldUntil = old, KeyID(old.Public().(ed25519.PublicKey)), until
	}
	s.advertiseUntil = until.Add(RotationGrace)
	return s
}

// signingKey is the key a request is signed with now.
func (s *Signer) signingKey() (ed25519.PrivateKey, string) {
	if s.oldPriv != nil && s.now().Before(s.oldUntil) {
		return s.oldPriv, s.oldKID
	}
	return s.priv, s.kid
}

// NewSigner builds a Signer for priv. previous are public keys still accepted
// (a rotation's old key); they are advertised, never used to sign.
func NewSigner(priv ed25519.PrivateKey, previous ...ed25519.PublicKey) (*Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("headersig: private key has the wrong size")
	}
	pub := priv.Public().(ed25519.PublicKey)
	s := &Signer{priv: priv, kid: KeyID(pub), now: time.Now}
	s.accept = append(s.accept, PublicKey{KID: s.kid, PublicKey: base64.RawURLEncoding.EncodeToString(pub)})
	for _, p := range previous {
		if len(p) != ed25519.PublicKeySize || KeyID(p) == s.kid {
			continue
		}
		s.accept = append(s.accept, PublicKey{KID: KeyID(p), PublicKey: base64.RawURLEncoding.EncodeToString(p)})
	}
	return s, nil
}

// KID is the id of the newest key — the one this Signer signs with once any
// rotation grace is over.
func (s *Signer) KID() string { return s.kid }

// SigningKID is the id of the key requests are signed with right now.
func (s *Signer) SigningKID() string {
	_, kid := s.signingKey()
	return kid
}

// PublicKeys is what plugins should accept, newest first.
func (s *Signer) PublicKeys() []PublicKey {
	n := len(s.accept)
	if !s.advertiseUntil.IsZero() && !s.now().Before(s.advertiseUntil) {
		n = 1
	}
	out := make([]PublicKey, n)
	copy(out, s.accept[:n])
	return out
}

// Sign adds the signature header to r for audience, the name of the plugin
// the request is going to. It signs every X-ApiCoreX-* header present on r —
// Core strips any a client sent before it injects its own, so what is there
// is Core's — and the method and request URI the plugin will see.
func (s *Signer) Sign(r *http.Request, audience string) error {
	r.Header.Del(Header)
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	priv, kid := s.signingKey()
	f := Fields{
		KID:     kid,
		TS:      s.now().Unix(),
		Nonce:   base64.RawURLEncoding.EncodeToString(nonce),
		Headers: SignableHeaders(r.Header),
	}
	msg, err := Canonical(f, audience, r.Method, r.URL.RequestURI(), r.Header)
	if err != nil {
		return err
	}
	f.Sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, msg))
	r.Header.Set(Header, f.String())
	return nil
}

// Fields are the parts of the signature header.
type Fields struct {
	KID     string
	TS      int64
	Nonce   string
	Headers []string // lower-case names, sorted
	Sig     string
}

// String renders the header value:
//
//	v1;kid=<kid>;ts=<unix>;nonce=<b64url>;h=<name>,<name>;sig=<b64url>
func (f Fields) String() string {
	return Version + ";kid=" + f.KID + ";ts=" + strconv.FormatInt(f.TS, 10) +
		";nonce=" + f.Nonce + ";h=" + strings.Join(f.Headers, ",") + ";sig=" + f.Sig
}

// Parse reads a signature header value.
func Parse(v string) (Fields, error) {
	parts := strings.Split(v, ";")
	if len(parts) == 0 || strings.TrimSpace(parts[0]) != Version {
		return Fields{}, errors.New("headersig: unknown signature version")
	}
	var f Fields
	seen := map[string]bool{}
	for _, p := range parts[1:] {
		k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || seen[k] {
			return Fields{}, fmt.Errorf("headersig: malformed field %q", p)
		}
		seen[k] = true
		switch k {
		case "kid":
			f.KID = val
		case "ts":
			ts, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				return Fields{}, errors.New("headersig: bad ts")
			}
			f.TS = ts
		case "nonce":
			f.Nonce = val
		case "h":
			if val != "" {
				f.Headers = strings.Split(val, ",")
			}
		case "sig":
			f.Sig = val
		}
	}
	if f.KID == "" || f.TS == 0 || f.Nonce == "" || f.Sig == "" || !seen["h"] {
		return Fields{}, errors.New("headersig: missing field")
	}
	return f, nil
}

// prefix is what every Core header starts with, lower-cased.
const prefix = "x-apicorex-"

// SignableHeaders lists the X-ApiCoreX-* headers on h, lower-cased and
// sorted, leaving out the signature itself.
func SignableHeaders(h http.Header) []string {
	var names []string
	for name := range h {
		l := strings.ToLower(name)
		if strings.HasPrefix(l, prefix) && l != strings.ToLower(Header) {
			names = append(names, l)
		}
	}
	sort.Strings(names)
	return names
}

// Canonical builds the bytes that are signed, one field per line:
//
//	v1
//	<kid>
//	<ts>
//	<nonce>
//	<audience>
//	<METHOD>
//	<request URI, as on the request line>
//	<name>:<value>   one line per signed header, in the order of f.Headers
//
// A header value is taken as an HTTP parser hands it over: CR and LF become
// spaces (Go writes them that way) and surrounding spaces and tabs are
// trimmed. A signed header must appear exactly once.
func Canonical(f Fields, audience, method, requestURI string, h http.Header) ([]byte, error) {
	var b strings.Builder
	for _, line := range []string{Version, f.KID, strconv.FormatInt(f.TS, 10), f.Nonce, audience, method, requestURI} {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	for i, name := range f.Headers {
		if i > 0 && f.Headers[i-1] >= name {
			return nil, errors.New("headersig: header names not sorted or repeated")
		}
		vals := h.Values(name)
		if len(vals) != 1 {
			return nil, fmt.Errorf("headersig: header %s appears %d times", name, len(vals))
		}
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(normValue(vals[0]))
		b.WriteByte('\n')
	}
	return []byte(b.String()), nil
}

var newlines = strings.NewReplacer("\r", " ", "\n", " ")

func normValue(v string) string { return strings.Trim(newlines.Replace(v), " \t") }

// GenerateKey makes a new signing key.
func GenerateKey() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

// Holder is the signer in use, swapped whole on a rotation. Its zero value
// holds none, and Sign is then a no-op: a Core with no key signs nothing, and
// plugins in report mode say so.
type Holder struct{ p atomic.Pointer[Signer] }

// Set makes s the signer in use.
func (h *Holder) Set(s *Signer) { h.p.Store(s) }

// Get returns the signer in use, or nil.
func (h *Holder) Get() *Signer {
	if h == nil {
		return nil
	}
	return h.p.Load()
}

// Advert is what Core tells a plugin in its register and heartbeat replies.
type Advert struct {
	Mode string      `json:"mode"`
	Keys []PublicKey `json:"keys"`
}

// HeaderContentSHA256 is the hex sha256 of a request's body. Core sets it on
// the internal calls it makes to plugins (introspection, domain resolution),
// where it is signed with the rest, so the signature covers what is asked and
// not only where.
const HeaderContentSHA256 = "X-ApiCoreX-Content-SHA256"

// SignCall signs an internal call Core makes to audience, body included.
func (s *Signer) SignCall(r *http.Request, audience string, body []byte) error {
	sum := sha256.Sum256(body)
	r.Header.Set(HeaderContentSHA256, hex.EncodeToString(sum[:]))
	return s.Sign(r, audience)
}
