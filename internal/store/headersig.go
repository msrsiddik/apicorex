package store

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/msrsiddik/apicorex/internal/headersig"
)

// Header signing (see internal/headersig): Core's signing key, sealed under
// the master key like every other secret here, and the mode it advertises to
// plugins.
const (
	coreHeaderSigningKeys = "header_signing_keys"
	coreHeaderSigningMode = "header_signing_mode"
)

// signingKeys is what is sealed: the current private key's seed, and the
// public key it replaced, still accepted by plugins until the next rotation.
type signingKeys struct {
	Seed      string    `json:"seed"`
	Previous  string    `json:"previous,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// The old key keeps signing until GraceUntil (headersig.RotationGrace
	// after a rotation), so plugins hear of the new one before it is used.
	// Kept here, not only in memory, so a restart inside the grace period
	// does not cut it short.
	PreviousSeed string    `json:"previous_seed,omitempty"`
	GraceUntil   time.Time `json:"grace_until,omitempty"`
}

// SigningKeyInfo is what the dashboard may see of the keys: ids and age,
// never a private key.
type SigningKeyInfo struct {
	KID         string    `json:"kid"`
	CreatedAt   time.Time `json:"created_at"`
	PreviousKID string    `json:"previous_kid,omitempty"`
	// GraceUntil is set while the previous key still signs, after a rotation.
	GraceUntil *time.Time `json:"grace_until,omitempty"`
}

// HeaderSigner returns a signer for Core's header-signing key, creating the
// key the first time. It needs the master key: without one there is nowhere
// safe to keep a private key, and the caller decides what to do (Core runs on
// a key that lives only in memory).
func (s *Store) HeaderSigner(ctx context.Context) (*headersig.Signer, SigningKeyInfo, error) {
	if s.sealer == nil {
		return nil, SigningKeyInfo{}, ErrNoMasterKey
	}
	var k signingKeys
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var sealed string
		err := tx.QueryRowContext(ctx, `SELECT value FROM core_settings WHERE key = ?`, coreHeaderSigningKeys).Scan(&sealed)
		if err == nil {
			plain, err := s.openSecret(sealed, coreHeaderSigningKeys)
			if err != nil {
				return err
			}
			return json.Unmarshal([]byte(plain), &k)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		priv, err := headersig.GenerateKey()
		if err != nil {
			return err
		}
		k = signingKeys{Seed: base64.RawURLEncoding.EncodeToString(priv.Seed()), CreatedAt: time.Now().UTC()}
		if err := s.putSigningKeys(ctx, tx, k, "system"); err != nil {
			return err
		}
		return writeAudit(ctx, tx, "system", "core.header_signing_key.create", "", headersig.KeyID(priv.Public().(ed25519.PublicKey)))
	})
	if err != nil {
		return nil, SigningKeyInfo{}, err
	}
	return k.signer()
}

// RotateHeaderSigningKey replaces the signing key. The new key is advertised
// at once and signs after headersig.RotationGrace, by when every live plugin
// has heard of it on a heartbeat; the old key signs until then and is
// advertised for another RotationGrace, then dropped — so a key rotated out
// because it leaked stops verifying within about a minute and a half.
func (s *Store) RotateHeaderSigningKey(ctx context.Context, actor string) (*headersig.Signer, SigningKeyInfo, error) {
	if s.sealer == nil {
		return nil, SigningKeyInfo{}, ErrNoMasterKey
	}
	cur, _, err := s.HeaderSigner(ctx)
	if err != nil {
		return nil, SigningKeyInfo{}, err
	}
	priv, err := headersig.GenerateKey()
	if err != nil {
		return nil, SigningKeyInfo{}, err
	}
	var k signingKeys
	if err := s.readSigningKeys(ctx, &k); err != nil {
		return nil, SigningKeyInfo{}, err
	}
	oldSeed := k.Seed
	k = signingKeys{
		Seed:         base64.RawURLEncoding.EncodeToString(priv.Seed()),
		Previous:     cur.PublicKeys()[0].PublicKey,
		CreatedAt:    time.Now().UTC(),
		PreviousSeed: oldSeed,
		GraceUntil:   time.Now().UTC().Add(headersig.RotationGrace),
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := s.putSigningKeys(ctx, tx, k, actor); err != nil {
			return err
		}
		return writeAudit(ctx, tx, actor, "core.header_signing_key.rotate", "",
			cur.KID()+" -> "+headersig.KeyID(priv.Public().(ed25519.PublicKey)))
	})
	if err != nil {
		return nil, SigningKeyInfo{}, err
	}
	return k.signer()
}

func (s *Store) readSigningKeys(ctx context.Context, k *signingKeys) error {
	var sealed string
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM core_settings WHERE key = ?`, coreHeaderSigningKeys).Scan(&sealed); err != nil {
		return err
	}
	plain, err := s.openSecret(sealed, coreHeaderSigningKeys)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(plain), k)
}

func (s *Store) putSigningKeys(ctx context.Context, tx *sql.Tx, k signingKeys, actor string) error {
	raw, err := json.Marshal(k)
	if err != nil {
		return err
	}
	sealed, err := s.sealSecret(string(raw), coreHeaderSigningKeys)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO core_settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
		coreHeaderSigningKeys, sealed, now(), actor)
	return err
}

func (k signingKeys) signer() (*headersig.Signer, SigningKeyInfo, error) {
	seed, err := base64.RawURLEncoding.DecodeString(k.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, SigningKeyInfo{}, fmt.Errorf("store: header signing key is corrupt")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	info := SigningKeyInfo{CreatedAt: k.CreatedAt}
	// The previous key is advertised only around a rotation: while it still
	// signs, and RotationGrace after. A key rotated out because it leaked
	// must stop verifying, not wait for the next rotation.
	if k.Previous == "" || !time.Now().Before(k.GraceUntil.Add(headersig.RotationGrace)) {
		sg, err := headersig.NewSigner(priv)
		if err != nil {
			return nil, SigningKeyInfo{}, err
		}
		info.KID = sg.KID()
		return sg, info, nil
	}
	p, err := base64.RawURLEncoding.DecodeString(k.Previous)
	if err != nil || len(p) != ed25519.PublicKeySize {
		return nil, SigningKeyInfo{}, fmt.Errorf("store: previous header signing key is corrupt")
	}
	old, err := base64.RawURLEncoding.DecodeString(k.PreviousSeed)
	if err != nil || len(old) != ed25519.SeedSize {
		return nil, SigningKeyInfo{}, fmt.Errorf("store: previous header signing key is corrupt")
	}
	sg, err := headersig.NewSigner(priv, ed25519.PublicKey(p))
	if err != nil {
		return nil, SigningKeyInfo{}, err
	}
	sg.WithGrace(ed25519.NewKeyFromSeed(old), k.GraceUntil)
	info.PreviousKID = headersig.KeyID(p)
	info.GraceUntil = &k.GraceUntil
	info.KID = sg.KID()
	return sg, info, nil
}

// HeaderSigningMode is the mode Core advertises to plugins: report until an
// operator turns on enforce.
func (s *Store) HeaderSigningMode(ctx context.Context) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM core_settings WHERE key = ?`, coreHeaderSigningMode).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return headersig.ModeReport, nil
	}
	if err != nil {
		return headersig.ModeReport, err
	}
	if !headersig.ValidMode(v) {
		return headersig.ModeReport, nil
	}
	return v, nil
}

// SetHeaderSigningMode changes the advertised mode.
func (s *Store) SetHeaderSigningMode(ctx context.Context, mode, actor string) error {
	if !headersig.ValidMode(mode) {
		return fmt.Errorf("%w: header signing mode %q", ErrInvalid, mode)
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO core_settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
			coreHeaderSigningMode, mode, now(), actor); err != nil {
			return err
		}
		return writeAudit(ctx, tx, actor, "core.header_signing_mode", "", mode)
	})
}
