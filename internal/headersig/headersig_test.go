package headersig

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func verify(t *testing.T, s *Signer, r *http.Request, audience string) error {
	t.Helper()
	f, err := Parse(r.Header.Get(Header))
	if err != nil {
		return err
	}
	msg, err := Canonical(f, audience, r.Method, r.URL.RequestURI(), r.Header)
	if err != nil {
		return err
	}
	sig, _ := base64.RawURLEncoding.DecodeString(f.Sig)
	for _, k := range s.PublicKeys() {
		if k.KID != f.KID {
			continue
		}
		pub, _ := base64.RawURLEncoding.DecodeString(k.PublicKey)
		if ed25519.Verify(pub, msg, sig) {
			return nil
		}
	}
	return errBad
}

var errBad = &badSig{}

type badSig struct{}

func (*badSig) Error() string { return "bad signature" }

func signed(t *testing.T) (*Signer, *http.Request) {
	t.Helper()
	s, err := NewSigner(testKey())
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/students/7?x=1&y=%20", nil)
	r.Header.Set("X-ApiCoreX-Tenant-ID", "t1")
	r.Header.Set("X-ApiCoreX-User-ID", "u1")
	r.Header.Set("X-ApiCoreX-Branch-ID", "")
	r.Header.Set("Content-Type", "application/json")
	if err := s.Sign(r, "schoolyze"); err != nil {
		t.Fatal(err)
	}
	return s, r
}

func TestSignVerifies(t *testing.T) {
	s, r := signed(t)
	if err := verify(t, s, r, "schoolyze"); err != nil {
		t.Fatalf("own signature: %v", err)
	}
	f, _ := Parse(r.Header.Get(Header))
	if got := strings.Join(f.Headers, ","); got != "x-apicorex-branch-id,x-apicorex-tenant-id,x-apicorex-user-id" {
		t.Fatalf("signed headers = %q", got)
	}
}

func TestTamperBreaks(t *testing.T) {
	cases := map[string]func(r *http.Request) (*http.Request, string){
		"header value changed": func(r *http.Request) (*http.Request, string) {
			r.Header.Set("X-ApiCoreX-User-ID", "admin")
			return r, "schoolyze"
		},
		"signed header removed": func(r *http.Request) (*http.Request, string) {
			r.Header.Del("X-ApiCoreX-Tenant-ID")
			return r, "schoolyze"
		},
		"signed header doubled": func(r *http.Request) (*http.Request, string) {
			r.Header.Add("X-ApiCoreX-Tenant-ID", "t2")
			return r, "schoolyze"
		},
		"other plugin": func(r *http.Request) (*http.Request, string) {
			return r, "accounting"
		},
		"other path": func(r *http.Request) (*http.Request, string) {
			r2 := httptest.NewRequest(http.MethodPost, "/students/8?x=1&y=%20", nil)
			r2.Header = r.Header
			return r2, "schoolyze"
		},
		"other method": func(r *http.Request) (*http.Request, string) {
			r.Method = http.MethodDelete
			return r, "schoolyze"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s, r := signed(t)
			r, aud := mutate(r)
			if err := verify(t, s, r, aud); err == nil {
				t.Fatal("tampered request verified")
			}
		})
	}
}

func TestOtherKeyRefused(t *testing.T) {
	_, r := signed(t)
	other, _ := GenerateKey()
	s2, _ := NewSigner(other)
	if err := verify(t, s2, r, "schoolyze"); err == nil {
		t.Fatal("verified under a key that did not sign")
	}
}

func TestRotationAdvertisesPrevious(t *testing.T) {
	old := testKey()
	next, _ := GenerateKey()
	s, _ := NewSigner(next, old.Public().(ed25519.PublicKey))
	keys := s.PublicKeys()
	if len(keys) != 2 || keys[0].KID != s.KID() || keys[1].KID != KeyID(old.Public().(ed25519.PublicKey)) {
		t.Fatalf("keys = %+v", keys)
	}
}

func TestParseRejects(t *testing.T) {
	for _, v := range []string{
		"",
		"v2;kid=a;ts=1;nonce=n;h=;sig=s",
		"v1;kid=a;ts=1;nonce=n;sig=s",          // no h
		"v1;kid=a;kid=b;ts=1;nonce=n;h=;sig=s", // repeated field
		"v1;kid=a;ts=x;nonce=n;h=;sig=s",
		"v1;kid=a;ts=1;h=;sig=s",
	} {
		if _, err := Parse(v); err == nil {
			t.Errorf("Parse(%q) accepted", v)
		}
	}
}

func TestValueNormalised(t *testing.T) {
	h := http.Header{}
	h.Set("X-Apicorex-User-Name", " \tRahim\nUddin \t")
	msg, err := Canonical(Fields{KID: "k", TS: 1, Nonce: "n", Headers: []string{"x-apicorex-user-name"}}, "a", "GET", "/", h)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(msg), "x-apicorex-user-name:Rahim Uddin\n") {
		t.Fatalf("canonical = %q", msg)
	}
}

// TestVector pins the format. apicorex-plugin-go's verifier test checks the
// same header against the same key; a change here that is not made there
// breaks every plugin in enforce mode.
func TestVector(t *testing.T) {
	s, _ := NewSigner(testKey())
	s.now = func() time.Time { return time.Unix(1797700000, 0) }
	f := Fields{KID: s.KID(), TS: 1797700000, Nonce: "AAAAAAAAAAAAAAAAAAAAAA",
		Headers: []string{"x-apicorex-tenant-id", "x-apicorex-user-id"}}
	h := http.Header{}
	h.Set("X-ApiCoreX-Tenant-ID", "t1")
	h.Set("X-ApiCoreX-User-ID", "u1")
	msg, err := Canonical(f, "schoolyze", "GET", "/students?page=2", h)
	if err != nil {
		t.Fatal(err)
	}
	f.Sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.priv, msg))
	const wantPub = "ebVWLo_mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ"
	if got := s.PublicKeys()[0].PublicKey; got != wantPub {
		t.Fatalf("public key = %s", got)
	}
	const want = "v1;kid=65b60673d6ed884b;ts=1797700000;nonce=AAAAAAAAAAAAAAAAAAAAAA;h=x-apicorex-tenant-id,x-apicorex-user-id;" +
		"sig=NFi3VuhxKKb1k0ONtcGn-0AZyhk_kYfvkIEZw_Cgmdto52tF7547UydY0Pp4eSlSNYzHx_XLutHuBG93vIqXDA"
	if got := f.String(); got != want {
		t.Fatalf("header = %s", got)
	}
}

func TestGraceSignsWithOldKeyThenDropsIt(t *testing.T) {
	old := testKey()
	next, _ := GenerateKey()
	at := time.Unix(1797700000, 0)
	s, _ := NewSigner(next, old.Public().(ed25519.PublicKey))
	s.now = func() time.Time { return at }
	s.WithGrace(old, at.Add(RotationGrace))
	oldKID := KeyID(old.Public().(ed25519.PublicKey))

	if s.SigningKID() != oldKID || s.KID() == oldKID {
		t.Fatalf("in grace: signing %s, newest %s", s.SigningKID(), s.KID())
	}
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	if err := s.Sign(r, "p"); err != nil {
		t.Fatal(err)
	}
	if f, _ := Parse(r.Header.Get(Header)); f.KID != oldKID {
		t.Fatalf("signed in grace with %s", f.KID)
	}
	if err := verify(t, s, r, "p"); err != nil {
		t.Fatalf("grace signature does not verify against the advert: %v", err)
	}
	if len(s.PublicKeys()) != 2 {
		t.Fatal("both keys must be advertised in grace")
	}

	at = at.Add(RotationGrace)
	if s.SigningKID() != s.KID() {
		t.Fatal("still signing with the old key after grace")
	}
	if len(s.PublicKeys()) != 2 {
		t.Fatal("old key dropped while its last signatures may be in flight")
	}

	at = at.Add(RotationGrace)
	if keys := s.PublicKeys(); len(keys) != 1 || keys[0].KID != s.KID() {
		t.Fatalf("old key still advertised after grace: %+v", keys)
	}
}
