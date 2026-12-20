package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

const coreCORSOrigins = "cors_allowed_origins"

// CORSOrigins is the browser-origin allowlist saved on the dashboard, on top of
// CORS_ALLOWED_ORIGINS from the environment. Empty when nothing was saved.
func (s *Store) CORSOrigins(ctx context.Context) ([]string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM core_settings WHERE key = ?`, coreCORSOrigins).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	if err := json.Unmarshal([]byte(v), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// SetCORSOrigins replaces the dashboard's allowlist. The caller normalises the
// entries (middleware.NormalizeOrigin); the store keeps them as given.
func (s *Store) SetCORSOrigins(ctx context.Context, origins []string, actor string) error {
	if origins == nil {
		origins = []string{}
	}
	b, err := json.Marshal(origins)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO core_settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
			coreCORSOrigins, string(b), now(), actor); err != nil {
			return err
		}
		detail := strings.Join(origins, ", ")
		if detail == "" {
			detail = "(none)"
		}
		return writeAudit(ctx, tx, actor, "core.cors_origins", "", detail)
	})
}
