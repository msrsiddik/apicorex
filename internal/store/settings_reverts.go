package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// MaxTemporary is the longest a temporary settings change may last.
const MaxTemporary = 30 * 24 * time.Hour

// SettingRevert is a temporary change still to end.
type SettingRevert struct {
	Plugin   string    `json:"plugin"`
	Key      string    `json:"key"`
	RevertAt time.Time `json:"revert_at"`
	// Version is the change that will be undone; a later change to the key
	// cancels the revert.
	Version int64 `json:"version"`
}

// addRevert records that key goes back to back (stored as it was: sealed
// for a secret; nil: unset) after d, if version is still its latest change.
func addRevert(ctx context.Context, tx *sql.Tx, plugin, key string, back *string, backSecret bool, version int64, d time.Duration) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO settings_reverts (plugin, key, value, secret, applied_version, revert_at)
		VALUES (?, ?, ?, ?, ?, ?)`, plugin, key, back, backSecret, version, time.Now().Add(d).Unix())
	return err
}

// PendingReverts returns plugin's temporary changes still to end, soonest
// first, leaving out those a later change has already overtaken.
func (s *Store) PendingReverts(ctx context.Context, plugin string) ([]SettingRevert, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.plugin, r.key, r.revert_at, r.applied_version FROM settings_reverts r
		WHERE r.done_at IS NULL AND r.plugin = ?
		  AND r.applied_version = (SELECT max(h.id) FROM plugin_settings_history h WHERE h.plugin = r.plugin AND h.key = r.key)
		ORDER BY r.revert_at, r.id`, plugin)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SettingRevert{}
	for rows.Next() {
		var r SettingRevert
		var at int64
		if err := rows.Scan(&r.Plugin, &r.Key, &at, &r.Version); err != nil {
			return nil, err
		}
		r.RevertAt = time.Unix(at, 0).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// RunDueReverts ends the temporary changes whose time has come, returning
// how many it put back. A key changed again since — by hand, or by another
// temporary change — keeps that newer value: the revert is skipped, and the
// audit trail says so.
func (s *Store) RunDueReverts(ctx context.Context, actor string) (int, error) {
	type due struct {
		id, version int64
		plugin, key string
		value       sql.NullString
		secret      bool
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, plugin, key, value, secret, applied_version FROM settings_reverts
		WHERE done_at IS NULL AND revert_at <= ? ORDER BY revert_at, id`, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	var list []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.plugin, &d.key, &d.value, &d.secret, &d.version); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	reverted := 0
	for _, d := range list {
		err := s.inTx(ctx, func(tx *sql.Tx) error {
			var done sql.NullString
			if err := tx.QueryRowContext(ctx, `SELECT done_at FROM settings_reverts WHERE id = ?`, d.id).Scan(&done); err != nil {
				return err
			}
			if done.Valid {
				return nil
			}
			latest, err := latestVersions(ctx, tx, d.plugin, []string{d.key})
			if err != nil {
				return err
			}
			outcome := "reverted"
			if latest[d.key] != d.version {
				outcome = fmt.Sprintf("kept: %s was changed again after version %d", d.key, d.version)
			} else {
				var back *string
				if d.value.Valid {
					back = &d.value.String
				}
				note := fmt.Sprintf("temporary change (version %d) ended", d.version)
				if _, err := writeSetting(ctx, tx, d.plugin, d.key, back, d.secret, note, actor); err != nil {
					return err
				}
				detail := d.key + " " + note
				if back != nil && !d.secret {
					detail = d.key + "=" + *back + " " + note
				} else if back == nil {
					detail = d.key + " cleared, " + note
				}
				if err := writeAudit(ctx, tx, actor, "settings.revert", d.plugin, detail); err != nil {
					return err
				}
				reverted++
			}
			_, err = tx.ExecContext(ctx, `UPDATE settings_reverts SET done_at = ?, outcome = ? WHERE id = ?`, now(), outcome, d.id)
			return err
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			return reverted, err
		}
	}
	return reverted, nil
}
