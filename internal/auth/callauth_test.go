package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/msrsiddik/apicorex/internal/headersig"
)

type seenCall struct {
	sigOK    bool
	bodyOK   bool
	sharedOK bool
	key      string
}

// identityStub answers introspection, recording how Core authenticated.
func identityStub(t *testing.T, pub ed25519.PublicKey, seen chan<- seenCall) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s := seenCall{key: r.Header.Get("X-Plugin-Key")}
		if f, err := headersig.Parse(r.Header.Get(headersig.Header)); err == nil {
			msg, err := headersig.Canonical(f, "identity", r.Method, r.RequestURI, r.Header)
			sig, _ := base64.RawURLEncoding.DecodeString(f.Sig)
			s.sigOK = err == nil && ed25519.Verify(pub, msg, sig)
		}
		sum := sha256.Sum256(body)
		s.bodyOK = r.Header.Get(headersig.HeaderContentSHA256) == hex.EncodeToString(sum[:])
		seen <- s
		json.NewEncoder(w).Encode(Identity{TenantID: "t1", UserID: "u1"})
	}))
}

func TestIntrospectionIsSignedAndSharedKeyFollowsTheSwitch(t *testing.T) {
	priv, _ := headersig.GenerateKey()
	signer, _ := headersig.NewSigner(priv)
	holder := &headersig.Holder{}
	holder.Set(signer)
	seen := make(chan seenCall, 4)
	srv := identityStub(t, priv.Public().(ed25519.PublicKey), seen)
	defer srv.Close()

	shared := true
	ca := &CallAuth{Signer: holder, SharedKey: "shared-secret", SharedOK: func() bool { return shared }}
	in := NewIntrospector(fakeRegistry{baseURL: srv.URL}, "shared-secret")
	in.SetCallAuth(ca)

	if _, err := in.Resolve(context.Background(), "hash-1", ""); err != nil {
		t.Fatal(err)
	}
	s := <-seen
	if !s.sigOK || !s.bodyOK || s.key != "shared-secret" {
		t.Fatalf("while the shared key is accepted: %+v", s)
	}

	shared = false
	if _, err := in.Resolve(context.Background(), "hash-2", ""); err != nil {
		t.Fatal(err)
	}
	s = <-seen
	if !s.sigOK || !s.bodyOK || s.key != "" {
		t.Fatalf("after the switch Core must prove itself by signature alone: %+v", s)
	}

	dr := NewDomainResolver(fakeRegistry{baseURL: srv.URL}, "shared-secret")
	dr.SetCallAuth(ca)
	dr.Resolve(context.Background(), "portal.acme.com")
	if s = <-seen; !s.sigOK || !s.bodyOK || s.key != "" {
		t.Fatalf("domain resolution: %+v", s)
	}
}
