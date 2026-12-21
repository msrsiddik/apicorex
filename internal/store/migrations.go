package store

// migrations is the store's schema history. Version N is migrations[N-1].
//
// Append only. A migration that has shipped is never edited: a store that
// already applied it would keep the old shape while a fresh one got the new,
// and nothing would say they differ.
var migrations = []string{
	// 1: the audit trail. Every change made through the dashboard writes a row
	// in the same transaction as the change, so there is no change without its
	// record. detail never holds a secret — callers describe what changed, not
	// the value it changed to.
	`CREATE TABLE audit_log (
		id     INTEGER PRIMARY KEY AUTOINCREMENT,
		at     TEXT NOT NULL,
		actor  TEXT NOT NULL,
		action TEXT NOT NULL,
		target TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX audit_log_at ON audit_log (at);`,

	// 2: plugin database connections. One row per plugin, plus plugin '*', the
	// default every plugin inherits field by field; NULL means "inherit".
	//
	// db_config_history is append-only and every save, delete and rollback
	// writes a row. Its id doubles as the config version: one sequence across
	// all plugins, so a plugin's effective version (the larger of its own and
	// the default's latest history id) rises whenever either changes.
	`CREATE TABLE db_config_history (
		id                  INTEGER PRIMARY KEY AUTOINCREMENT,
		plugin              TEXT NOT NULL,
		action              TEXT NOT NULL CHECK (action IN ('save', 'delete', 'rollback')),
		dsn_sealed          TEXT,
		dsn_display         TEXT,
		max_open            INTEGER,
		max_idle            INTEGER,
		conn_max_lifetime_s INTEGER,
		conn_max_idle_s     INTEGER,
		note                TEXT NOT NULL DEFAULT '',
		saved_at            TEXT NOT NULL,
		saved_by            TEXT NOT NULL
	);
	CREATE INDEX db_config_history_plugin ON db_config_history (plugin, id);

	CREATE TABLE db_config (
		plugin              TEXT PRIMARY KEY,
		dsn_sealed          TEXT,
		dsn_display         TEXT,
		max_open            INTEGER,
		max_idle            INTEGER,
		conn_max_lifetime_s INTEGER,
		conn_max_idle_s     INTEGER,
		version             INTEGER NOT NULL REFERENCES db_config_history (id),
		updated_at          TEXT NOT NULL,
		updated_by          TEXT NOT NULL
	);`,

	// 3: commands an operator sends a plugin from the dashboard. Delivered on
	// the plugin's next heartbeat, so a command waits here until then. At most
	// one is pending per plugin: a newer one supersedes it.
	`CREATE TABLE plugin_commands (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		plugin       TEXT NOT NULL,
		kind         TEXT NOT NULL CHECK (kind IN ('restart', 'reload')),
		state        TEXT NOT NULL CHECK (state IN ('pending', 'delivered', 'done', 'failed', 'superseded', 'expired')),
		result       TEXT NOT NULL DEFAULT '',
		requested_at TEXT NOT NULL,
		requested_by TEXT NOT NULL,
		delivered_at TEXT,
		finished_at  TEXT
	);
	CREATE INDEX plugin_commands_plugin ON plugin_commands (plugin, id);`,

	// 4: plugin settings set from the dashboard, one row per plugin and key.
	// No row means "not set here": the plugin falls to its environment, then
	// its declared default. History works as for db_config — append-only, its
	// id the version — so a plugin's settings version is the latest history id
	// for it, and clearing a key moves it too.
	`CREATE TABLE plugin_settings_history (
		id       INTEGER PRIMARY KEY AUTOINCREMENT,
		plugin   TEXT NOT NULL,
		key      TEXT NOT NULL,
		value    TEXT,
		note     TEXT NOT NULL DEFAULT '',
		saved_at TEXT NOT NULL,
		saved_by TEXT NOT NULL
	);
	CREATE INDEX plugin_settings_history_plugin ON plugin_settings_history (plugin, id);

	CREATE TABLE plugin_settings (
		plugin     TEXT NOT NULL,
		key        TEXT NOT NULL,
		value      TEXT NOT NULL,
		version    INTEGER NOT NULL REFERENCES plugin_settings_history (id),
		updated_at TEXT NOT NULL,
		updated_by TEXT NOT NULL,
		PRIMARY KEY (plugin, key)
	);`,

	// 5: an API key per plugin, and Core's own settings.
	//
	// Only a key's SHA-256 is kept, so a copy of the store reveals no key. A
	// plugin may hold more than one at once, so a key can be replaced without
	// downtime: issue the new, deploy it, revoke the old. key_hint is the last
	// characters, for telling keys apart on screen.
	//
	// core_settings holds switches about Core itself — whether the shared
	// PLUGIN_API_KEY is still accepted, for a start — that an operator flips
	// from the dashboard. Not plugin settings, which are plugin_settings.
	`CREATE TABLE plugin_keys (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		plugin       TEXT NOT NULL,
		key_hash     TEXT NOT NULL UNIQUE,
		key_hint     TEXT NOT NULL,
		created_at   TEXT NOT NULL,
		created_by   TEXT NOT NULL,
		last_used_at TEXT,
		revoked_at   TEXT,
		revoked_by   TEXT
	);
	CREATE INDEX plugin_keys_plugin ON plugin_keys (plugin);

	CREATE TABLE core_settings (
		key        TEXT PRIMARY KEY,
		value      TEXT NOT NULL,
		updated_at TEXT NOT NULL,
		updated_by TEXT NOT NULL
	);`,

	// 6: secret plugin settings. A secret's value — in the row and in its
	// history — is sealed under CORE_MASTER_KEY and bound to its plugin and
	// key, as DSNs are; the flag says which values are sealed, and so which
	// may never leave Core except to the plugin itself.
	`ALTER TABLE plugin_settings ADD COLUMN secret INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE plugin_settings_history ADD COLUMN secret INTEGER NOT NULL DEFAULT 0;`,

	// 7: each plugin's settings declarations, as last seen at registration.
	// The dashboard validates against them, and must be able to when the
	// plugin is down — a plugin that will not start without a setting, or one
	// crash-looping on a bad value, is exactly when it is needed. Kept as the
	// manifest sent them: Core does not interpret them beyond validating.
	`CREATE TABLE plugin_declarations (
		plugin     TEXT PRIMARY KEY,
		settings   TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);`,

	// 8: protection limits — rate, bulkhead, circuit breaker, request timeout —
	// shaped like db_config: plugin '*' is the default, NULL means inherit, and
	// history is append-only with its id the version. Under both sits Core's
	// environment and CONFIG_FILE, so a field nobody set here still follows
	// them. Durations are milliseconds.
	`CREATE TABLE protection_limits_history (
		id                  INTEGER PRIMARY KEY AUTOINCREMENT,
		plugin              TEXT NOT NULL,
		action              TEXT NOT NULL CHECK (action IN ('save', 'delete', 'rollback')),
		rate_per_sec        REAL,
		rate_burst          REAL,
		tenant_rate_per_sec REAL,
		tenant_rate_burst   REAL,
		bulkhead_max        INTEGER,
		cb_threshold        INTEGER,
		cb_reset_timeout_ms INTEGER,
		request_timeout_ms  INTEGER,
		note                TEXT NOT NULL DEFAULT '',
		saved_at            TEXT NOT NULL,
		saved_by            TEXT NOT NULL
	);
	CREATE INDEX protection_limits_history_plugin ON protection_limits_history (plugin, id);

	CREATE TABLE protection_limits (
		plugin              TEXT PRIMARY KEY,
		rate_per_sec        REAL,
		rate_burst          REAL,
		tenant_rate_per_sec REAL,
		tenant_rate_burst   REAL,
		bulkhead_max        INTEGER,
		cb_threshold        INTEGER,
		cb_reset_timeout_ms INTEGER,
		request_timeout_ms  INTEGER,
		version             INTEGER NOT NULL REFERENCES protection_limits_history (id),
		updated_at          TEXT NOT NULL,
		updated_by          TEXT NOT NULL
	);`,

	// 9: settings changes that wait, and changes that end. A change that can
	// weaken security is a request until a second admin approves it
	// (settings_requests: changes holds what would be stored — sealed for a
	// secret — and base the key's latest history id when asked, so a change
	// made meanwhile voids the request). A temporary change leaves a
	// settings_reverts row: the value to go back to, and the version that
	// must still be current for the revert to happen. Times to act on are
	// unix seconds.
	`CREATE TABLE settings_requests (
		id             INTEGER PRIMARY KEY AUTOINCREMENT,
		plugin         TEXT NOT NULL,
		changes        TEXT NOT NULL,
		secret         TEXT NOT NULL DEFAULT '[]',
		base           TEXT NOT NULL DEFAULT '{}',
		lowers         TEXT NOT NULL DEFAULT '[]',
		note           TEXT NOT NULL DEFAULT '',
		temporary_s    INTEGER NOT NULL DEFAULT 0,
		requested_by   TEXT NOT NULL,
		requested_user TEXT NOT NULL DEFAULT '',
		requested_at   TEXT NOT NULL,
		expires_at     INTEGER NOT NULL,
		status         TEXT NOT NULL DEFAULT 'pending'
			CHECK (status IN ('pending', 'approved', 'rejected', 'withdrawn', 'superseded', 'expired')),
		decided_by     TEXT NOT NULL DEFAULT '',
		decided_at     TEXT
	);
	CREATE INDEX settings_requests_status ON settings_requests (status, plugin);

	CREATE TABLE settings_reverts (
		id              INTEGER PRIMARY KEY AUTOINCREMENT,
		plugin          TEXT NOT NULL,
		key             TEXT NOT NULL,
		value           TEXT,
		secret          INTEGER NOT NULL DEFAULT 0,
		applied_version INTEGER NOT NULL,
		revert_at       INTEGER NOT NULL,
		done_at         TEXT,
		outcome         TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX settings_reverts_due ON settings_reverts (done_at, revert_at);`,
}
