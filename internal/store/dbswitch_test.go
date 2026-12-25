package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestSaveSwitchesDatabase(t *testing.T) {
	s := openTest(t, testKey(t))
	ctx := context.Background()
	set := func(dsn string) DBConfigInput { return DBConfigInput{DSNAction: DSNSet, DSN: dsn} }

	check := func(what string, got bool, err error, want bool) {
		t.Helper()
		if err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", what, got, err, want)
		}
	}
	got, err := s.SaveSwitchesDatabase(ctx, DefaultPlugin, set("postgres://u:a@h/a"))
	check("first default", got, err, false)
	mustSave(t, s, DefaultPlugin, set("postgres://u:a@h/a"))

	got, err = s.SaveSwitchesDatabase(ctx, DefaultPlugin, set("postgres://u:a@h/a"))
	check("same default", got, err, false)
	got, err = s.SaveSwitchesDatabase(ctx, DefaultPlugin, set("postgres://u:b@h/a"))
	check("new password", got, err, true)
	got, err = s.SaveSwitchesDatabase(ctx, DefaultPlugin, DBConfigInput{DSNAction: DSNKeep})
	check("keep", got, err, false)
	got, err = s.SaveSwitchesDatabase(ctx, DefaultPlugin, set("mysql://nope"))
	check("invalid, left to the save", got, err, false)

	got, err = s.SaveSwitchesDatabase(ctx, "p", set("postgres://u:a@h/a"))
	check("plugin: the inherited one as its own", got, err, false)
	got, err = s.SaveSwitchesDatabase(ctx, "p", set("postgres://u:p@h/p"))
	check("plugin: another", got, err, true)
	mustSave(t, s, "p", set("postgres://u:p@h/p"))
	got, err = s.SaveSwitchesDatabase(ctx, "p", DBConfigInput{DSNAction: DSNInherit})
	check("plugin: inherit", got, err, true)
	got, err = s.DeleteSwitchesDatabase(ctx, "p")
	check("plugin: delete", got, err, true)
	got, err = s.DeleteSwitchesDatabase(ctx, "nobody")
	check("no row", got, err, false)

	if _, err := s.SaveSwitchesDatabase(ctx, "Bad Name", set("postgres://u:a@h/a")); err == nil {
		t.Error("bad plugin name accepted")
	}
}

// A DSN this Core cannot open (another master key) cannot be compared: a
// change away from it counts as a move.
func TestUnreadableDSNCountsAsMove(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "core.db")
	s, err := Open(ctx, path, testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	mustSave(t, s, DefaultPlugin, DBConfigInput{DSNAction: DSNSet, DSN: "postgres://u:a@h/a"})
	mustSave(t, s, "p", DBConfigInput{DSNAction: DSNSet, DSN: "postgres://u:a@h/a"})
	s.Close()

	s, err = Open(ctx, path, testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got, err := s.DeleteSwitchesDatabase(ctx, "p"); err != nil || !got {
		t.Errorf("delete with unreadable DSNs: %v %v, want a move", got, err)
	}
	if got, err := s.SaveSwitchesDatabase(ctx, DefaultPlugin, DBConfigInput{DSNAction: DSNSet, DSN: "postgres://u:a@h/a"}); err != nil || !got {
		t.Errorf("set over an unreadable DSN: %v %v, want a move", got, err)
	}
}
