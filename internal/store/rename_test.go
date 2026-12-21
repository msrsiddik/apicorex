package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func strp(s string) *string { return &s }

// Renaming moves a plugin's settings, secrets resealed so they open under the
// new name, its key, its database connection, and rewrites other plugins'
// lists that name it — whole entries only.
func TestRenamePluginMovesEverythingAndReseals(t *testing.T) {
	ctx := context.Background()
	s := openTest(t, testKey(t))

	if _, err := s.SaveSettingsWithSecrets(ctx, "schoolyze",
		map[string]*string{"APP_NAME": strp("x"), "PORTAL_TOKEN_KEY": strp("portal-secret")},
		map[string]bool{"PORTAL_TOKEN_KEY": true}, "", "t"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveSettingsWithSecrets(ctx, "messaging",
		map[string]*string{"PLUGIN_KEYS": strp("schoolyze=key-aaaaaaaaaaaaaaaa, identity=key-bbbbbbbbbbbbbbbb,schoolyzeplus=key-cccccccccccccccc")},
		map[string]bool{"PLUGIN_KEYS": true}, "", "t"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveSettings(ctx, "messaging",
		map[string]*string{"SANDBOX_READERS": strp("identity, schoolyze"), "NOTE": strp("schoolyze rocks")}, "", "t"); err != nil {
		t.Fatal(err)
	}
	raw, _, err := s.IssuePluginKey(ctx, "schoolyze", "t")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveDBConfig(ctx, "schoolyze", DBConfigInput{DSNAction: DSNSet, DSN: "postgres://u:p@db:5432/x"}, "t"); err != nil {
		t.Fatal(err)
	}

	reqID, err := s.RequestSettings(ctx, "schoolyze", map[string]*string{"APP_NAME": strp("y")}, nil, nil, "", "a", "u1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveSettingsFor(ctx, "schoolyze", map[string]*string{"APP_NAME": strp("z")}, nil, "", "a", time.Hour); err != nil {
		t.Fatal(err)
	}

	rep, err := s.RenamePlugin(ctx, "schoolyze", "edukorno", "t")
	if err != nil {
		t.Fatal(err)
	}
	// What waited on the old name ends: a request is not approved, a
	// temporary change not reverted, into a name the plugin no longer has.
	if _, err := s.DecideSettingsRequest(ctx, reqID, true, "b", "u2"); !errors.Is(err, ErrNotPending) {
		t.Errorf("request under the old name after a rename: %v", err)
	}
	s.db.Exec(`UPDATE settings_reverts SET revert_at = 0`)
	if n, err := s.RunDueReverts(ctx, "core"); err != nil || n != 0 {
		t.Errorf("revert under the old name after a rename: %d %v", n, err)
	}
	var outcome string
	s.db.QueryRow(`SELECT outcome FROM settings_reverts WHERE plugin = 'schoolyze'`).Scan(&outcome)
	if outcome != "kept: plugin renamed" {
		t.Errorf("revert outcome after a rename = %q", outcome)
	}
	if rep.Resealed < 3 { // the setting, its history row, the DSN (+ its history)
		t.Errorf("resealed %d", rep.Resealed)
	}

	vals, _, err := s.SettingsForPlugin(ctx, "edukorno", true)
	if err != nil || vals["PORTAL_TOKEN_KEY"] != "portal-secret" || vals["APP_NAME"] != "z" {
		t.Fatalf("settings under the new name = %v, %v", vals, err)
	}
	if old, _, _ := s.SettingsForPlugin(ctx, "schoolyze", true); len(old) != 0 {
		t.Errorf("settings left under the old name: %v", old)
	}
	if who, ok, err := s.LookupPluginKey(ctx, raw); err != nil || !ok || who != "edukorno" {
		t.Errorf("the plugin's key now belongs to %q (%v, %v)", who, ok, err)
	}
	eff, err := s.EffectiveDBConfig(ctx, "edukorno")
	if err != nil || eff.DSN != "postgres://u:p@db:5432/x" {
		t.Errorf("database connection = %+v, %v", eff, err)
	}

	m, _, err := s.SettingsForPlugin(ctx, "messaging", true)
	if err != nil {
		t.Fatal(err)
	}
	if want := "edukorno=key-aaaaaaaaaaaaaaaa, identity=key-bbbbbbbbbbbbbbbb,schoolyzeplus=key-cccccccccccccccc"; m["PLUGIN_KEYS"] != want {
		t.Errorf("PLUGIN_KEYS = %q, want %q", m["PLUGIN_KEYS"], want)
	}
	if m["SANDBOX_READERS"] != "identity, edukorno" || m["NOTE"] != "schoolyze rocks" {
		t.Errorf("lists = %q / %q", m["SANDBOX_READERS"], m["NOTE"])
	}
	if len(rep.References) != 2 {
		t.Errorf("references = %v", rep.References)
	}

	// Once more is refused: the new name now has rows of its own.
	if _, err := s.SaveSettings(ctx, "schoolyze", map[string]*string{"A": strp("b")}, "", "t"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RenamePlugin(ctx, "schoolyze", "edukorno", "t"); !errors.Is(err, ErrRenameTarget) {
		t.Errorf("rename onto a name in use = %v", err)
	}
}

func TestRenameInList(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"schoolyze", "edukorno"},
		{"a=1,schoolyze=2", "a=1,edukorno=2"},
		{" schoolyze =k", " edukorno =k"},
		{"schoolyzex=1,xschoolyze", "schoolyzex=1,xschoolyze"},
		{"schoolyze rocks", "schoolyze rocks"},
		{"", ""},
	} {
		got, _ := renameInList(c.in, "schoolyze", "edukorno")
		if got != c.want {
			t.Errorf("%q = %q, want %q", c.in, got, c.want)
		}
	}
}
