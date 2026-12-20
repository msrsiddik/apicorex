package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

const (
	coreCSPMode    = "csp_mode"
	coreHSTS       = "hsts"
	coreFloodGuard = "flood_guard"
)

func knownCoreSetting(key string) bool {
	return key == coreCSPMode || key == coreHSTS || key == coreFloodGuard
}

// SecurityHeaderSetting reads one of the security-header settings, with ok
// false when the dashboard never saved it (the caller's default applies).
func (s *Store) SecurityHeaderSetting(ctx context.Context, key string) (value string, ok bool, err error) {
	if !knownCoreSetting(key) {
		return "", false, fmt.Errorf("%w: setting %q", ErrInvalid, key)
	}
	err = s.db.QueryRowContext(ctx, `SELECT value FROM core_settings WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

// CSPModeKey, HSTSKey and FloodGuardKey name the settings for
// SecurityHeaderSetting (the flood guard's is its settings as JSON).
const (
	CSPModeKey    = coreCSPMode
	HSTSKey       = coreHSTS
	FloodGuardKey = coreFloodGuard
)

// SetSecurityHeaderSetting saves one, audited as core.<key>. The caller
// validates the value.
func (s *Store) SetSecurityHeaderSetting(ctx context.Context, key, value, actor string) error {
	if !knownCoreSetting(key) {
		return fmt.Errorf("%w: setting %q", ErrInvalid, key)
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO core_settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
			key, value, now(), actor); err != nil {
			return err
		}
		detail := value
		if detail == "" {
			detail = "(none)"
		}
		return writeAudit(ctx, tx, actor, "core."+key, "", detail)
	})
}
