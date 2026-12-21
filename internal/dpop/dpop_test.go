package dpop

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

type key struct {
	priv *ecdsa.PrivateKey
	jwk  map[string]any
}

func newKey(t *testing.T) key {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := func(n *big.Int) string { return base64.RawURLEncoding.EncodeToString(n.FillBytes(make([]byte, 32))) }
	return key{priv: priv, jwk: map[string]any{"kty": "EC", "crv": "P-256", "x": b(priv.X), "y": b(priv.Y)}}
}

func (k key) thumb() string {
	return jwk{Kty: "EC", Crv: "P-256", X: k.jwk["x"].(string), Y: k.jwk["y"].(string)}.thumbprint()
}

func (k key) sign(t *testing.T, in string) string {
	h := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

func (k key) proof(t *testing.T, method, htu, token string, iat time.Time, edit func(h, c map[string]any)) string {
	t.Helper()
	jw := map[string]any{}
	for n, v := range k.jwk {
		jw[n] = v
	}
	h := map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": jw}
	j := make([]byte, 9)
	rand.Read(j) //nolint:errcheck
	c := map[string]any{"jti": base64.RawURLEncoding.EncodeToString(j), "htm": method, "htu": htu, "iat": iat.Unix(), "ath": TokenHash(token)}
	if edit != nil {
		edit(h, c)
	}
	hb, _ := json.Marshal(h)
	cb, _ := json.Marshal(c)
	in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	return in + "." + k.sign(t, in)
}

func TestCheck(t *testing.T) {
	k := newKey(t)
	now := time.Now()
	const tok = "zat_abc"
	url := "https://api.edukorno.top/edukorno/links"
	p, err := Check(k.proof(t, "GET", url, tok, now, nil), "GET", "api.edukorno.top", "/edukorno/links", tok, now)
	if err != nil || p.Thumbprint != k.thumb() || p.JTI == "" {
		t.Fatalf("good: %+v %v", p, err)
	}
	for name, c := range map[string]struct {
		proof string
		ok    bool
	}{
		"59s old":       {k.proof(t, "GET", url, tok, now.Add(-59*time.Second), nil), true},
		"59s ahead":     {k.proof(t, "GET", url, tok, now.Add(59*time.Second), nil), true},
		"61s old":       {k.proof(t, "GET", url, tok, now.Add(-61*time.Second), nil), false},
		"61s ahead":     {k.proof(t, "GET", url, tok, now.Add(61*time.Second), nil), false},
		"host case":     {k.proof(t, "GET", "https://API.Edukorno.top/edukorno/links", tok, now, nil), true},
		"http":          {k.proof(t, "GET", "http://api.edukorno.top/edukorno/links", tok, now, nil), true},
		"query":         {k.proof(t, "GET", url+"?page=2", tok, now, nil), true},
		"other host":    {k.proof(t, "GET", "https://evil.example/edukorno/links", tok, now, nil), false},
		"host and port": {k.proof(t, "GET", "https://api.edukorno.top:8443/edukorno/links", tok, now, nil), false},
		"other path":    {k.proof(t, "GET", "https://api.edukorno.top/edukorno/links/1", tok, now, nil), false},
		"ftp":           {k.proof(t, "GET", "ftp://api.edukorno.top/edukorno/links", tok, now, nil), false},
		"other method":  {k.proof(t, "POST", url, tok, now, nil), false},
		"other token":   {k.proof(t, "GET", url, "zat_other", now, nil), false},
		"no ath":        {k.proof(t, "GET", url, tok, now, func(h, c map[string]any) { delete(c, "ath") }), false},
		"typ":           {k.proof(t, "GET", url, tok, now, func(h, c map[string]any) { h["typ"] = "JWT" }), false},
		"alg":           {k.proof(t, "GET", url, tok, now, func(h, c map[string]any) { h["alg"] = "HS256" }), false},
		"no jwk":        {k.proof(t, "GET", url, tok, now, func(h, c map[string]any) { delete(h, "jwk") }), false},
		"private":       {k.proof(t, "GET", url, tok, now, func(h, c map[string]any) { h["jwk"].(map[string]any)["d"] = "x" }), false},
		"P-384":         {k.proof(t, "GET", url, tok, now, func(h, c map[string]any) { h["jwk"].(map[string]any)["crv"] = "P-384" }), false},
		"RSA":           {k.proof(t, "GET", url, tok, now, func(h, c map[string]any) { h["jwk"].(map[string]any)["kty"] = "RSA" }), false},
		"no jti":        {k.proof(t, "GET", url, tok, now, func(h, c map[string]any) { delete(c, "jti") }), false},
		"jti 128":       {k.proof(t, "GET", url, tok, now, func(h, c map[string]any) { c["jti"] = strings.Repeat("j", 128) }), true},
		"jti 129":       {k.proof(t, "GET", url, tok, now, func(h, c map[string]any) { c["jti"] = strings.Repeat("j", 129) }), false},
		"iat float":     {k.proof(t, "GET", url, tok, now, func(h, c map[string]any) { c["iat"] = 1.5 }), false},
		"huge":          {k.proof(t, "GET", url, tok, now, func(h, c map[string]any) { h["kid"] = strings.Repeat("k", 4000) }), false},
		"two parts":     {"a.b", false},
	} {
		_, err := Check(c.proof, "GET", "api.edukorno.top", "/edukorno/links", tok, now)
		if (err == nil) != c.ok || err != nil && !errors.Is(err, ErrProof) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Signed by another key; respelled key; point off the curve.
	good := strings.Split(k.proof(t, "GET", url, tok, now, nil), ".")
	other := newKey(t)
	if _, err := Check(good[0]+"."+good[1]+"."+other.sign(t, good[0]+"."+good[1]), "GET", "api.edukorno.top", "/edukorno/links", tok, now); err == nil {
		t.Error("another key's signature accepted")
	}
	respell := func(s string) string {
		const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		return s[:len(s)-1] + string(a[strings.IndexByte(a, s[len(s)-1])^1])
	}
	if _, err := Check(k.proof(t, "GET", url, tok, now, func(h, c map[string]any) {
		h["jwk"].(map[string]any)["x"] = respell(k.jwk["x"].(string))
	}), "GET", "api.edukorno.top", "/edukorno/links", tok, now); err == nil {
		t.Error("respelled key accepted")
	}
	y, _ := base64.RawURLEncoding.DecodeString(k.jwk["y"].(string))
	y[31] ^= 1
	if _, err := Check(k.proof(t, "GET", url, tok, now, func(h, c map[string]any) {
		h["jwk"].(map[string]any)["y"] = base64.RawURLEncoding.EncodeToString(y)
	}), "GET", "api.edukorno.top", "/edukorno/links", tok, now); err == nil {
		t.Error("point off the curve accepted")
	}
}

func TestSeen(t *testing.T) {
	s := NewSeen(3)
	now := time.Now()
	s.now = func() time.Time { return now }
	p := Proof{Thumbprint: "k", JTI: "1", IssuedAt: now}
	if err := s.Use(p); err != nil {
		t.Fatal(err)
	}
	if err := s.Use(p); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay: %v", err)
	}
	// The same jti from another key is another proof.
	if err := s.Use(Proof{Thumbprint: "k2", JTI: "1", IssuedAt: now}); err != nil {
		t.Fatal(err)
	}
	// Remembered past the proof's window, whichever way its clock leant.
	ahead := Proof{Thumbprint: "k", JTI: "2", IssuedAt: now.Add(MaxSkew)}
	if err := s.Use(ahead); err != nil {
		t.Fatal(err)
	}
	// Full: refuses rather than forgets.
	if err := s.Use(Proof{Thumbprint: "k", JTI: "3", IssuedAt: now}); !errors.Is(err, ErrReplay) {
		t.Fatalf("full: %v", err)
	}
	now = now.Add(2*MaxSkew - time.Second)
	if err := s.Use(ahead); !errors.Is(err, ErrReplay) {
		t.Fatalf("forgotten while still acceptable: %v", err)
	}
	// Later the old ones go and there is room.
	now = now.Add(3 * MaxSkew)
	if err := s.Use(Proof{Thumbprint: "k", JTI: "4", IssuedAt: now}); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
	if err := s.Use(p); err != nil {
		t.Fatalf("an old proof, long forgotten, is the clock's to refuse: %v", err)
	}
}
