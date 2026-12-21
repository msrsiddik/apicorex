package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// RequestLifetime is how long a settings change waits for a second admin
// before it lapses.
const RequestLifetime = 24 * time.Hour

var (
	// ErrSameApprover: the admin who asked for a change cannot approve it.
	ErrSameApprover = errors.New("a change must be approved by a different admin than the one who asked for it")
	// ErrNotPending: the request was already decided, withdrawn or lapsed.
	ErrNotPending = errors.New("this request is no longer waiting for approval")
	// ErrSuperseded: a key the request changes was changed since it was
	// asked for, so approving it would undo a change nobody reviewed with it.
	ErrSuperseded = errors.New("a setting in this request was changed since it was asked for; ask again")
)

// SettingsRequest is a settings change that waits for a second admin. A
// secret's value is never shown: Values holds nil for it.
type SettingsRequest struct {
	ID            int64              `json:"id"`
	Plugin        string             `json:"plugin"`
	Values        map[string]*string `json:"values"`
	Cleared       []string           `json:"cleared"`
	Secret        []string           `json:"secret"`
	Lowers        []string           `json:"lowers"`
	Note          string             `json:"note"`
	TemporaryS    int64              `json:"temporary_s,omitempty"`
	RequestedBy   string             `json:"requested_by"`
	RequestedUser string             `json:"requested_user"`
	RequestedAt   time.Time          `json:"requested_at"`
	ExpiresAt     time.Time          `json:"expires_at"`
	Status        string             `json:"status"`
	DecidedBy     string             `json:"decided_by,omitempty"`
	DecidedAt     *time.Time         `json:"decided_at,omitempty"`
}

// latestVersions returns each key's newest history id for plugin, 0 for a
// key never set: what a request is based on, and what must still hold when
// it is approved.
func latestVersions(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, plugin string, keys []string) (map[string]int64, error) {
	out := map[string]int64{}
	for _, k := range keys {
		var v sql.NullInt64
		if err := q.QueryRowContext(ctx, `SELECT max(id) FROM plugin_settings_history WHERE plugin = ? AND key = ?`,
			plugin, k).Scan(&v); err != nil {
			return nil, err
		}
		out[k] = v.Int64
	}
	return out, nil
}

// RequestSettings records changes (as SaveSettingsFor takes them) to wait
// for a second admin instead of applying them. lowers names the keys that
// made it wait. user is the asking admin's account id — the one who may not
// approve it; it is required, since without it nobody could be told apart.
func (s *Store) RequestSettings(ctx context.Context, plugin string, changes map[string]*string, secret map[string]bool,
	lowers []string, note, actor, user string, temporary time.Duration) (int64, error) {
	if err := ValidatePluginName(plugin); err != nil || plugin == DefaultPlugin {
		return 0, fmt.Errorf("%w: plugin name %q", ErrInvalid, plugin)
	}
	keys, stored, err := s.sealChanges(plugin, changes, secret)
	if err != nil {
		return 0, err
	}
	return s.addRequest(ctx, plugin, keys, stored, secret, lowers, note, actor, user, temporary)
}

// RequestRestore is RestoreSetting as a request: the version's value (sealed
// as it is, for a secret) waits for a second admin.
func (s *Store) RequestRestore(ctx context.Context, plugin string, version int64, lowers []string, reason, actor, user string) (int64, error) {
	var key string
	var v sql.NullString
	var secret bool
	err := s.db.QueryRowContext(ctx, `SELECT key, value, secret FROM plugin_settings_history WHERE id = ? AND plugin = ?`,
		version, plugin).Scan(&key, &v, &secret)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	var val *string
	if v.Valid {
		val = &v.String
	}
	note := fmt.Sprintf("restore version %d", version)
	if reason != "" {
		note += " — " + reason
	}
	return s.addRequest(ctx, plugin, []string{key}, map[string]*string{key: val}, map[string]bool{key: secret}, lowers, note, actor, user, 0)
}

func (s *Store) addRequest(ctx context.Context, plugin string, keys []string, stored map[string]*string, secret map[string]bool,
	lowers []string, note, actor, user string, temporary time.Duration) (int64, error) {
	if strings.TrimSpace(user) == "" {
		return 0, fmt.Errorf("%w: a change that needs approval must come from a signed-in admin", ErrInvalid)
	}
	var secretKeys []string
	for _, k := range keys {
		if secret[k] {
			secretKeys = append(secretKeys, k)
		}
	}
	sort.Strings(lowers)
	var id int64
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		base, err := latestVersions(ctx, tx, plugin, keys)
		if err != nil {
			return err
		}
		changesJSON, _ := json.Marshal(stored)
		secretJSON, _ := json.Marshal(nonNil(secretKeys))
		baseJSON, _ := json.Marshal(base)
		lowersJSON, _ := json.Marshal(nonNil(lowers))
		res, err := tx.ExecContext(ctx, `INSERT INTO settings_requests
			(plugin, changes, secret, base, lowers, note, temporary_s, requested_by, requested_user, requested_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			plugin, string(changesJSON), string(secretJSON), string(baseJSON), string(lowersJSON), note,
			int64(temporary/time.Second), actor, user, now(), time.Now().Add(RequestLifetime).Unix())
		if err != nil {
			return err
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
		detail := fmt.Sprintf("#%d %s waits for a second admin", id, strings.Join(describeStored(keys, stored, secret), ", "))
		if note != "" {
			detail += " — " + note
		}
		return writeAudit(ctx, tx, actor, "settings.request", plugin, detail)
	})
	return id, err
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func describeStored(keys []string, stored map[string]*string, secret map[string]bool) []string {
	var out []string
	for _, k := range keys {
		v := stored[k]
		switch {
		case v == nil:
			out = append(out, k+" cleared")
		case secret[k]:
			out = append(out, k+" set (secret)")
		default:
			out = append(out, k+"="+*v)
		}
	}
	return out
}

// expireRequests marks requests past their time as expired.
func expireRequests(ctx context.Context, x execer) error {
	_, err := x.ExecContext(ctx, `UPDATE settings_requests SET status = 'expired'
		WHERE status = 'pending' AND expires_at <= ?`, time.Now().Unix())
	return err
}

// SettingsRequests returns the requests waiting for approval — for plugin,
// or for every plugin when it is "" — oldest first.
func (s *Store) SettingsRequests(ctx context.Context, plugin string) ([]SettingsRequest, error) {
	if err := expireRequests(ctx, s.db); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, plugin, changes, secret, lowers, note, temporary_s, requested_by,
		requested_user, requested_at, expires_at, status, decided_by, decided_at
		FROM settings_requests WHERE status = 'pending' AND (? = '' OR plugin = ?) ORDER BY id`, plugin, plugin)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SettingsRequest{}
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func scanRequest(row scanner) (SettingsRequest, error) {
	var r SettingsRequest
	var changes, secret, lowers, at string
	var expires int64
	var decidedAt sql.NullString
	if err := row.Scan(&r.ID, &r.Plugin, &changes, &secret, &lowers, &r.Note, &r.TemporaryS, &r.RequestedBy,
		&r.RequestedUser, &at, &expires, &r.Status, &r.DecidedBy, &decidedAt); err != nil {
		return r, err
	}
	stored := map[string]*string{}
	if err := json.Unmarshal([]byte(changes), &stored); err != nil {
		return r, err
	}
	_ = json.Unmarshal([]byte(secret), &r.Secret)
	_ = json.Unmarshal([]byte(lowers), &r.Lowers)
	isSecret := map[string]bool{}
	for _, k := range r.Secret {
		isSecret[k] = true
	}
	r.Values, r.Cleared = map[string]*string{}, []string{}
	for k, v := range stored {
		switch {
		case v == nil:
			r.Cleared = append(r.Cleared, k)
		case isSecret[k]:
			r.Values[k] = nil
		default:
			val := *v
			r.Values[k] = &val
		}
	}
	sort.Strings(r.Cleared)
	r.Secret, r.Lowers = nonNil(r.Secret), nonNil(r.Lowers)
	r.RequestedAt = parseTime(at)
	r.ExpiresAt = time.Unix(expires, 0).UTC()
	if decidedAt.Valid {
		t := parseTime(decidedAt.String)
		r.DecidedAt = &t
	}
	return r, nil
}

// DecideSettingsRequest approves or rejects request id. Approving applies it
// — saved under the asking admin's name, the note naming the approver —
// and must come from a different admin (user) than the one who asked. A
// rejection by the asking admin is a withdrawal. A request whose keys were
// changed since it was asked for cannot be approved: it is marked superseded.
func (s *Store) DecideSettingsRequest(ctx context.Context, id int64, approve bool, actor, user string) (SettingsRequest, error) {
	var r SettingsRequest
	var superseded bool
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := expireRequests(ctx, tx); err != nil {
			return err
		}
		row := tx.QueryRowContext(ctx, `SELECT id, plugin, changes, secret, lowers, note, temporary_s, requested_by,
			requested_user, requested_at, expires_at, status, decided_by, decided_at
			FROM settings_requests WHERE id = ?`, id)
		var err error
		if r, err = scanRequest(row); errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if r.Status != "pending" {
			return ErrNotPending
		}
		if strings.TrimSpace(user) == "" {
			return fmt.Errorf("%w: deciding a request needs a signed-in admin", ErrInvalid)
		}
		status, action := "rejected", "settings.reject"
		if user == r.RequestedUser {
			status, action = "withdrawn", "settings.withdraw"
			if approve {
				return ErrSameApprover
			}
		}
		if approve {
			status, action = "approved", "settings.approve"
			var changes, base, secret string
			if err := tx.QueryRowContext(ctx, `SELECT changes, base, secret FROM settings_requests WHERE id = ?`, id).
				Scan(&changes, &base, &secret); err != nil {
				return err
			}
			stored, was, secretKeys := map[string]*string{}, map[string]int64{}, []string{}
			if err := json.Unmarshal([]byte(changes), &stored); err != nil {
				return err
			}
			if err := json.Unmarshal([]byte(base), &was); err != nil {
				return err
			}
			_ = json.Unmarshal([]byte(secret), &secretKeys)
			keys := make([]string, 0, len(stored))
			for k := range stored {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			latest, err := latestVersions(ctx, tx, r.Plugin, keys)
			if err != nil {
				return err
			}
			for _, k := range keys {
				if latest[k] != was[k] {
					superseded = true
					status, action = "superseded", "settings.superseded"
				}
			}
			if !superseded {
				isSecret := map[string]bool{}
				for _, k := range secretKeys {
					isSecret[k] = true
				}
				note := fmt.Sprintf("request #%d approved by %s", r.ID, actor)
				if r.Note != "" {
					note = r.Note + " (" + note + ")"
				}
				if _, err := applySettings(ctx, tx, r.Plugin, keys, stored, isSecret, note, r.RequestedBy,
					time.Duration(r.TemporaryS)*time.Second, "settings.save"); err != nil {
					return err
				}
			}
		}
		at := now()
		if _, err := tx.ExecContext(ctx, `UPDATE settings_requests SET status = ?, decided_by = ?, decided_at = ? WHERE id = ?`,
			status, actor, at, id); err != nil {
			return err
		}
		r.Status, r.DecidedBy = status, actor
		t := parseTime(at)
		r.DecidedAt = &t
		return writeAudit(ctx, tx, actor, action, r.Plugin, fmt.Sprintf("#%d asked by %s", r.ID, r.RequestedBy))
	})
	if err == nil && superseded {
		return r, ErrSuperseded
	}
	return r, err
}
