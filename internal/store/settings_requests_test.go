package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSettingsRequestApprovedByAnotherAdmin(t *testing.T) {
	s := openTest(t, testKey(t))
	ctx := context.Background()
	s.SaveSettings(ctx, "identity", map[string]*string{"LOCKOUT_ATTEMPTS": sp("5")}, "start", "dashboard")

	id, err := s.RequestSettings(ctx, "identity", map[string]*string{"LOCKOUT_ATTEMPTS": sp("50"), "API_TOKEN": sp("s3cret")},
		map[string]bool{"API_TOKEN": true}, []string{"LOCKOUT_ATTEMPTS"}, "load test", "console:Ana (u1)@ip", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Nothing is applied while it waits.
	if got, _ := s.ListSettings(ctx, "identity"); got["LOCKOUT_ATTEMPTS"].Value != "5" {
		t.Fatalf("applied before approval: %+v", got)
	}
	list, _ := s.SettingsRequests(ctx, "identity")
	if len(list) != 1 || list[0].ID != id || *list[0].Values["LOCKOUT_ATTEMPTS"] != "50" || list[0].Values["API_TOKEN"] != nil ||
		len(list[0].Secret) != 1 || list[0].Lowers[0] != "LOCKOUT_ATTEMPTS" || list[0].RequestedUser != "u1" {
		t.Fatalf("list %+v", list)
	}
	if other, _ := s.SettingsRequests(ctx, "messaging"); len(other) != 0 {
		t.Fatalf("other plugin sees %+v", other)
	}
	// The asker cannot approve it.
	if _, err := s.DecideSettingsRequest(ctx, id, true, "console:Ana (u1)@ip", "u1"); !errors.Is(err, ErrSameApprover) {
		t.Fatalf("self approval: %v", err)
	}
	if _, err := s.DecideSettingsRequest(ctx, id, true, "dashboard@ip", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("approval without an admin: %v", err)
	}
	r, err := s.DecideSettingsRequest(ctx, id, true, "console:Bo (u2)@ip", "u2")
	if err != nil || r.Status != "approved" {
		t.Fatalf("approve: %+v %v", r, err)
	}
	got, _ := s.ListSettings(ctx, "identity")
	if got["LOCKOUT_ATTEMPTS"].Value != "50" || got["LOCKOUT_ATTEMPTS"].UpdatedBy != "console:Ana (u1)@ip" {
		t.Fatalf("after approval %+v", got)
	}
	// The secret was stored sealed and opens to what was asked for.
	vals, _, err := s.SettingsForPlugin(ctx, "identity", true)
	if err != nil || vals["API_TOKEN"] != "s3cret" {
		t.Fatalf("secret %q %v", vals["API_TOKEN"], err)
	}
	hist, _ := s.SettingsHistory(ctx, "identity", 10)
	if !strings.Contains(hist[0].Note, "approved by console:Bo") || !strings.Contains(hist[0].Note, "load test") {
		t.Fatalf("history note %q", hist[0].Note)
	}
	// The temporary part came with it.
	if rv, _ := s.PendingReverts(ctx, "identity"); len(rv) != 2 {
		t.Fatalf("reverts %+v", rv)
	}
	if _, err := s.DecideSettingsRequest(ctx, id, true, "console:Cy (u3)@ip", "u3"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("second decision: %v", err)
	}
	if list, _ := s.SettingsRequests(ctx, ""); len(list) != 0 {
		t.Fatalf("still listed %+v", list)
	}
	audit, _ := s.ListAudit(ctx, 10, 0)
	if audit[0].Action != "settings.approve" || audit[0].Actor != "console:Bo (u2)@ip" {
		t.Fatalf("audit %+v", audit[0])
	}
}

func TestSettingsRequestSupersededWithdrawnExpired(t *testing.T) {
	s := openTest(t, nil)
	ctx := context.Background()
	id, err := s.RequestSettings(ctx, "identity", map[string]*string{"LOCKOUT_ATTEMPTS": sp("50")}, nil,
		[]string{"LOCKOUT_ATTEMPTS"}, "", "a", "u1", 0)
	if err != nil {
		t.Fatal(err)
	}
	// A change made meanwhile voids it.
	s.SaveSettings(ctx, "identity", map[string]*string{"LOCKOUT_ATTEMPTS": sp("7")}, "", "dashboard")
	r, err := s.DecideSettingsRequest(ctx, id, true, "b", "u2")
	if !errors.Is(err, ErrSuperseded) || r.Status != "superseded" {
		t.Fatalf("superseded: %+v %v", r, err)
	}
	if got, _ := s.ListSettings(ctx, "identity"); got["LOCKOUT_ATTEMPTS"].Value != "7" {
		t.Fatalf("superseded request applied: %+v", got)
	}

	// The asker rejecting it withdraws it; anyone else's rejection rejects it.
	id2, _ := s.RequestSettings(ctx, "identity", map[string]*string{"LOCKOUT_ATTEMPTS": sp("60")}, nil, nil, "", "a", "u1", 0)
	if r, err := s.DecideSettingsRequest(ctx, id2, false, "a", "u1"); err != nil || r.Status != "withdrawn" {
		t.Fatalf("withdraw: %+v %v", r, err)
	}
	id3, _ := s.RequestSettings(ctx, "identity", map[string]*string{"LOCKOUT_ATTEMPTS": sp("60")}, nil, nil, "", "a", "u1", 0)
	if r, err := s.DecideSettingsRequest(ctx, id3, false, "b", "u2"); err != nil || r.Status != "rejected" {
		t.Fatalf("reject: %+v %v", r, err)
	}
	if got, _ := s.ListSettings(ctx, "identity"); got["LOCKOUT_ATTEMPTS"].Value != "7" {
		t.Fatalf("rejected request applied: %+v", got)
	}

	// A lapsed request can no longer be approved.
	id4, _ := s.RequestSettings(ctx, "identity", map[string]*string{"LOCKOUT_ATTEMPTS": sp("60")}, nil, nil, "", "a", "u1", 0)
	s.db.Exec(`UPDATE settings_requests SET expires_at = ? WHERE id = ?`, time.Now().Unix(), id4)
	if _, err := s.DecideSettingsRequest(ctx, id4, true, "b", "u2"); !errors.Is(err, ErrNotPending) {
		t.Fatalf("expired: %v", err)
	}
	// Asking needs an admin to tell apart.
	if _, err := s.RequestSettings(ctx, "identity", map[string]*string{"X": sp("1")}, nil, nil, "", "dashboard", " ", 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("anonymous request: %v", err)
	}
	if _, err := s.DecideSettingsRequest(ctx, 999, true, "b", "u2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
}

func TestRequestRestore(t *testing.T) {
	s := openTest(t, nil)
	ctx := context.Background()
	s.SaveSettings(ctx, "identity", map[string]*string{"LOCKOUT_ATTEMPTS": sp("50")}, "", "dashboard")
	s.SaveSettings(ctx, "identity", map[string]*string{"LOCKOUT_ATTEMPTS": sp("5")}, "", "dashboard")
	hist, _ := s.SettingsHistory(ctx, "identity", 10)
	if hist[0].Previous == nil || *hist[0].Previous != "50" || hist[1].Previous != nil {
		t.Fatalf("previous %+v", hist)
	}
	id, err := s.RequestRestore(ctx, "identity", hist[1].Version, []string{"LOCKOUT_ATTEMPTS"}, "rollback", "a", "u1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DecideSettingsRequest(ctx, id, true, "b", "u2"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListSettings(ctx, "identity"); got["LOCKOUT_ATTEMPTS"].Value != "50" {
		t.Fatalf("restore %+v", got)
	}
	if _, err := s.RequestRestore(ctx, "messaging", hist[1].Version, nil, "", "a", "u1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other plugin's version: %v", err)
	}
}

func dueNow(t *testing.T, s *Store) {
	t.Helper()
	if _, err := s.db.Exec(`UPDATE settings_reverts SET revert_at = ?`, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
}

func TestTemporarySettingReverts(t *testing.T) {
	s := openTest(t, testKey(t))
	ctx := context.Background()
	s.SaveSettingsWithSecrets(ctx, "identity", map[string]*string{"RATE": sp("10"), "TOKEN": sp("old")},
		map[string]bool{"TOKEN": true}, "", "dashboard")
	_, err := s.SaveSettingsFor(ctx, "identity", map[string]*string{"RATE": sp("100"), "TOKEN": sp("new"), "DEBUG": sp("true")},
		map[string]bool{"TOKEN": true}, "incident", "a", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pending, _ := s.PendingReverts(ctx, "identity")
	if len(pending) != 3 || pending[0].RevertAt.Before(time.Now().Add(59*time.Minute)) {
		t.Fatalf("pending %+v", pending)
	}
	// Not due yet: nothing happens.
	if n, err := s.RunDueReverts(ctx, "core"); err != nil || n != 0 {
		t.Fatalf("early run %d %v", n, err)
	}
	dueNow(t, s)
	if n, err := s.RunDueReverts(ctx, "core"); err != nil || n != 3 {
		t.Fatalf("run %d %v", n, err)
	}
	vals, _, _ := s.SettingsForPlugin(ctx, "identity", true)
	if vals["RATE"] != "10" || vals["TOKEN"] != "old" {
		t.Fatalf("after revert %+v", vals)
	}
	if _, set := vals["DEBUG"]; set {
		t.Fatalf("a key that was unset came back set: %+v", vals)
	}
	if n, _ := s.RunDueReverts(ctx, "core"); n != 0 {
		t.Fatalf("ran twice: %d", n)
	}
	// The history diff never shows a secret's earlier (sealed) value.
	hist, _ := s.SettingsHistory(ctx, "identity", 20)
	for _, c := range hist {
		if c.Key == "TOKEN" && c.Previous != nil {
			t.Fatalf("secret's previous value in history: %+v", c)
		}
	}
	audit, _ := s.ListAudit(ctx, 10, 0)
	if audit[0].Action != "settings.revert" || audit[0].Actor != "core" {
		t.Fatalf("audit %+v", audit[0])
	}
}

func TestTemporarySettingKeepsLaterChange(t *testing.T) {
	s := openTest(t, nil)
	ctx := context.Background()
	s.SaveSettings(ctx, "identity", map[string]*string{"RATE": sp("10"), "OTHER": sp("1")}, "", "dashboard")
	s.SaveSettingsFor(ctx, "identity", map[string]*string{"RATE": sp("100"), "OTHER": sp("2")}, nil, "", "a", time.Hour)
	// Someone sets RATE again by hand: that stands, OTHER still goes back.
	s.SaveSettings(ctx, "identity", map[string]*string{"RATE": sp("20")}, "", "b")
	if p, _ := s.PendingReverts(ctx, "identity"); len(p) != 1 || p[0].Key != "OTHER" {
		t.Fatalf("pending %+v", p)
	}
	dueNow(t, s)
	if n, err := s.RunDueReverts(ctx, "core"); err != nil || n != 1 {
		t.Fatalf("run %d %v", n, err)
	}
	got, _ := s.ListSettings(ctx, "identity")
	if got["RATE"].Value != "20" || got["OTHER"].Value != "1" {
		t.Fatalf("after %+v", got)
	}
	var outcome string
	s.db.QueryRow(`SELECT outcome FROM settings_reverts WHERE key = 'RATE'`).Scan(&outcome)
	if !strings.HasPrefix(outcome, "kept") {
		t.Fatalf("outcome %q", outcome)
	}
}
