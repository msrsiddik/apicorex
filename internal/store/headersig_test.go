package store

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/msrsiddik/apicorex/internal/headersig"
)

func TestHeaderSignerIsCreatedOnceAndKept(t *testing.T) {
	ctx := context.Background()
	s := openTest(t, testKey(t))
	a, infoA, err := s.HeaderSigner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, infoB, err := s.HeaderSigner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if a.KID() != b.KID() || infoA.KID != infoB.KID || infoA.KID == "" {
		t.Fatalf("second load made a new key: %s vs %s", a.KID(), b.KID())
	}
	var raw string
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM core_settings WHERE key = ?`, coreHeaderSigningKeys).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, sealedPrefix+".") || strings.Contains(raw, "seed") {
		t.Fatalf("signing key is not sealed: %.30s…", raw)
	}
}

func TestHeaderSignerNeedsMasterKey(t *testing.T) {
	s := openTest(t, nil)
	if _, _, err := s.HeaderSigner(context.Background()); !errors.Is(err, ErrNoMasterKey) {
		t.Fatalf("err = %v, want ErrNoMasterKey", err)
	}
}

func TestHeaderSignerWrongMasterKey(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s1, err := Open(ctx, dir+"/core.db", testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s1.HeaderSigner(ctx); err != nil {
		t.Fatal(err)
	}
	s1.Close()
	s2, err := Open(ctx, dir+"/core.db", testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, _, err := s2.HeaderSigner(ctx); err == nil {
		t.Fatal("a different master key opened the signing key, or replaced it silently")
	}
}

func TestRotateKeepsPreviousAdvertised(t *testing.T) {
	ctx := context.Background()
	s := openTest(t, testKey(t))
	first, _, err := s.HeaderSigner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	second, info, err := s.RotateHeaderSigningKey(ctx, "ops")
	if err != nil {
		t.Fatal(err)
	}
	if second.KID() == first.KID() || info.PreviousKID != first.KID() || info.GraceUntil == nil {
		t.Fatalf("rotate: new %s prev %s, first %s", second.KID(), info.PreviousKID, first.KID())
	}
	if second.SigningKID() != first.KID() {
		t.Fatal("the new key signs before plugins can have heard of it")
	}
	keys := second.PublicKeys()
	if len(keys) != 2 || keys[1].KID != first.KID() {
		t.Fatalf("advertised = %+v", keys)
	}
	again, _, err := s.HeaderSigner(ctx)
	if err != nil || again.KID() != second.KID() || again.SigningKID() != first.KID() {
		t.Fatalf("reload inside the grace period lost it: %v %s", err, again.KID())
	}
	third, _, err := s.RotateHeaderSigningKey(ctx, "ops")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range third.PublicKeys() {
		if k.KID == first.KID() {
			t.Fatal("a key two rotations old is still advertised")
		}
	}
	entries, err := s.ListAudit(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	rotations := 0
	for _, e := range entries {
		if e.Action == "core.header_signing_key.rotate" && e.Actor == "ops" {
			rotations++
		}
	}
	if rotations != 2 {
		t.Fatalf("audit rows for rotation = %d, want 2", rotations)
	}
}

func TestHeaderSigningMode(t *testing.T) {
	ctx := context.Background()
	s := openTest(t, nil)
	if m, err := s.HeaderSigningMode(ctx); err != nil || m != headersig.ModeReport {
		t.Fatalf("default mode = %q %v", m, err)
	}
	if err := s.SetHeaderSigningMode(ctx, "off", "ops"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid mode: %v", err)
	}
	if err := s.SetHeaderSigningMode(ctx, headersig.ModeEnforce, "ops"); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.HeaderSigningMode(ctx); m != headersig.ModeEnforce {
		t.Fatalf("mode = %q", m)
	}
}
