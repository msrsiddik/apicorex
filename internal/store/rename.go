package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Renaming a plugin.
//
// Everything Core keeps about a plugin is keyed by its name: settings, the
// keys it signs in with, its database connection, its protection limits, its
// last declarations. A secret is sealed bound to that name as well, so a plain
// UPDATE of the name would leave every secret unopenable. RenamePlugin moves
// all of it to the new name in one transaction, opening each secret under the
// old binding and sealing it again under the new one.
//
// Other plugins name a plugin too, in their own settings: "schoolyze=<key>" in
// a PLUGIN_KEYS list, "identity" in a list of readers. Those are rewritten as
// well — only whole list entries, the name alone or the name before "=", never
// a substring — and each rewrite is a normal settings change, with history and
// an audit line naming the key, never the value.
//
// The audit log and history rows keep the old name in their text: they are
// what happened, under the name it happened under.
//
// Run with Core and the plugin stopped: a running Core holds settings
// versions and keys in memory and would hand out the old ones.

// RenameReport says what moved. It holds names and counts, never a value.
type RenameReport struct {
	From, To string
	// Moved counts rows per table.
	Moved map[string]int64
	// Resealed counts secret values sealed again under the new name.
	Resealed int
	// References are other plugins' settings that named the plugin, as
	// "plugin.KEY".
	References []string
}

// ErrRenameTarget: the new name already has rows of its own here.
var ErrRenameTarget = errors.New("the new plugin name is already in use")

// RenamePlugin moves everything Core keeps under from to to.
func (s *Store) RenamePlugin(ctx context.Context, from, to, actor string) (RenameReport, error) {
	rep := RenameReport{From: from, To: to, Moved: map[string]int64{}}
	for _, n := range []string{from, to} {
		if err := ValidatePluginName(n); err != nil || n == DefaultPlugin {
			return rep, fmt.Errorf("%w: plugin name %q", ErrInvalid, n)
		}
	}
	if from == to {
		return rep, fmt.Errorf("%w: same name", ErrInvalid)
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		// The new name must be free. Its declarations alone do not count: a
		// plugin started under the new name records them at registration,
		// and they are refreshed at every one.
		for _, t := range []string{"plugin_settings", "plugin_keys", "db_config", "protection_limits"} {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM `+t+` WHERE plugin = ?`, to).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				return fmt.Errorf("%w: %s has %d rows for %q", ErrRenameTarget, t, n, to)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM plugin_declarations WHERE plugin = ?`, to); err != nil {
			return err
		}
		// What waits on the old name — requests, temporary changes to end —
		// holds values sealed for it and versions of its history: it ends
		// here, to be asked for again under the new name.
		if _, err := tx.ExecContext(ctx, `UPDATE settings_requests SET status = 'superseded', decided_by = ?, decided_at = ?
			WHERE plugin = ? AND status = 'pending'`, actor, now(), from); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE settings_reverts SET done_at = ?, outcome = 'kept: plugin renamed'
			WHERE plugin = ? AND done_at IS NULL`, now(), from); err != nil {
			return err
		}

		// Secrets first, while they still open under the old name.
		n, err := s.resealRows(ctx, tx, "plugin_settings", "rowid", "value", from, to, func(r resealRow) string {
			return settingAAD(r.plugin, r.key)
		})
		if err != nil {
			return err
		}
		rep.Resealed += n
		if n, err = s.resealRows(ctx, tx, "plugin_settings_history", "id", "value", from, to, func(r resealRow) string {
			return settingAAD(r.plugin, r.key)
		}); err != nil {
			return err
		}
		rep.Resealed += n
		for _, t := range []string{"db_config", "db_config_history"} {
			id := "rowid"
			if t == "db_config_history" {
				id = "id"
			}
			if n, err = s.resealRows(ctx, tx, t, id, "dsn_sealed", from, to, func(r resealRow) string {
				return dsnAAD(r.plugin)
			}); err != nil {
				return err
			}
			rep.Resealed += n
		}

		for _, t := range []string{
			"plugin_settings", "plugin_settings_history", "plugin_keys", "db_config", "db_config_history",
			"plugin_commands", "plugin_declarations", "protection_limits", "protection_limits_history",
		} {
			res, err := tx.ExecContext(ctx, `UPDATE `+t+` SET plugin = ? WHERE plugin = ?`, to, from)
			if err != nil {
				return fmt.Errorf("%s: %w", t, err)
			}
			if n, _ := res.RowsAffected(); n > 0 {
				rep.Moved[t] = n
			}
		}

		refs, err := s.rewriteReferences(ctx, tx, from, to, actor)
		if err != nil {
			return err
		}
		rep.References = refs

		detail := fmt.Sprintf("%s -> %s; %d secrets resealed", from, to, rep.Resealed)
		if len(refs) > 0 {
			detail += "; references in " + strings.Join(refs, ", ")
		}
		return writeAudit(ctx, tx, actor, "plugin.rename", to, detail)
	})
	return rep, err
}

type resealRow struct {
	id          int64
	plugin, key string
	value       string
}

// resealRows opens each sealed value of from's rows in table and seals it
// under to's binding. Rows whose value is not secret are left alone.
func (s *Store) resealRows(ctx context.Context, tx *sql.Tx, table, idCol, valueCol, from, to string, aad func(resealRow) string) (int, error) {
	q := `SELECT ` + idCol + `, plugin, ` + valueCol
	switch table {
	case "plugin_settings", "plugin_settings_history":
		q += `, key FROM ` + table + ` WHERE plugin = ? AND secret = 1 AND ` + valueCol + ` IS NOT NULL`
	default:
		q += `, '' FROM ` + table + ` WHERE plugin = ? AND ` + valueCol + ` IS NOT NULL`
	}
	rows, err := tx.QueryContext(ctx, q, from)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", table, err)
	}
	var all []resealRow
	for rows.Next() {
		var r resealRow
		if err := rows.Scan(&r.id, &r.plugin, &r.value, &r.key); err != nil {
			rows.Close()
			return 0, err
		}
		all = append(all, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, r := range all {
		plain, err := s.openSecret(r.value, aad(r))
		if err != nil {
			return 0, fmt.Errorf("%s %s: open under %q: %w", table, r.key, from, err)
		}
		moved := r
		moved.plugin = to
		sealed, err := s.sealSecret(plain, aad(moved))
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET `+valueCol+` = ? WHERE `+idCol+` = ?`, sealed, r.id); err != nil {
			return 0, err
		}
	}
	return len(all), nil
}

// rewriteReferences renames from in other plugins' list settings.
func (s *Store) rewriteReferences(ctx context.Context, tx *sql.Tx, from, to, actor string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT plugin, key, value, secret FROM plugin_settings WHERE plugin <> ?`, to)
	if err != nil {
		return nil, err
	}
	type cur struct {
		plugin, key, value string
		secret             bool
	}
	var all []cur
	for rows.Next() {
		var c cur
		if err := rows.Scan(&c.plugin, &c.key, &c.value, &c.secret); err != nil {
			rows.Close()
			return nil, err
		}
		all = append(all, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var refs []string
	for _, c := range all {
		plain := c.value
		if c.secret {
			if plain, err = s.openSecret(c.value, settingAAD(c.plugin, c.key)); err != nil {
				return nil, fmt.Errorf("%s.%s: %w", c.plugin, c.key, err)
			}
		}
		next, changed := renameInList(plain, from, to)
		if !changed {
			continue
		}
		stored := next
		if c.secret {
			if stored, err = s.sealSecret(next, settingAAD(c.plugin, c.key)); err != nil {
				return nil, err
			}
		}
		if _, err := writeSetting(ctx, tx, c.plugin, c.key, &stored, c.secret,
			"plugin "+from+" renamed to "+to, actor); err != nil {
			return nil, err
		}
		refs = append(refs, c.plugin+"."+c.key)
	}
	sort.Strings(refs)
	return refs, nil
}

// renameInList rewrites from to to in a comma-separated list: an entry that
// is the name alone, or the name before "=". Anything else, including a name
// that merely contains from, is left as it was, spacing included.
func renameInList(value, from, to string) (string, bool) {
	parts := strings.Split(value, ",")
	changed := false
	for i, p := range parts {
		lead := p[:len(p)-len(strings.TrimLeft(p, " \t"))]
		body := strings.TrimLeft(p, " \t")
		name, rest, hasEq := strings.Cut(body, "=")
		if strings.TrimSpace(name) != from {
			continue
		}
		if !hasEq && strings.TrimSpace(body) != from {
			continue
		}
		trail := name[len(strings.TrimRight(name, " \t")):]
		if hasEq {
			parts[i] = lead + to + trail + "=" + rest
		} else {
			parts[i] = lead + to + body[len(strings.TrimRight(body, " \t")):]
		}
		changed = true
	}
	return strings.Join(parts, ","), changed
}
