package adminapi

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

const settingsPath = "/_core/admin/settings/schoolyze"

func TestSettingsChangeNeedsAReason(t *testing.T) {
	h := newHarness(t, true, false, "schoolyze")
	for _, note := range []string{"", "   "} {
		code, out, _ := h.do(t, http.MethodPut, settingsPath, map[string]any{"note": note, "values": map[string]any{"PDF_MAX_CONCURRENT": "4"}})
		if code != http.StatusBadRequest || out["field"] != "note" {
			t.Fatalf("note %q: %d %v", note, code, out)
		}
	}
	h.do(t, http.MethodPut, settingsPath, map[string]any{"note": "more", "values": map[string]any{"PDF_MAX_CONCURRENT": "4"}})
	hist, _ := h.store.SettingsHistory(context.Background(), "schoolyze", 5)
	code, out, _ := h.do(t, http.MethodPost, settingsPath+"/restore", map[string]any{"version": hist[0].Version})
	if code != http.StatusBadRequest || out["field"] != "note" {
		t.Fatalf("restore without a reason: %d %v", code, out)
	}
}

func TestSettingsBoundsAreEnforced(t *testing.T) {
	h := newHarness(t, true, false, "schoolyze")
	for _, v := range []string{"2", "101"} {
		code, out, _ := h.doAs(t, "u1", http.MethodPut, settingsPath, map[string]any{"note": "x", "values": map[string]any{"LOCKOUT_ATTEMPTS": v}})
		if code != http.StatusBadRequest {
			t.Fatalf("%s outside 3..100: %d %v", v, code, out)
		}
	}
	// Tightening is safe: it applies at once.
	code, out, _ := h.doAs(t, "u1", http.MethodPut, settingsPath, map[string]any{"note": "x", "values": map[string]any{"LOCKOUT_ATTEMPTS": "3"}})
	if code != http.StatusOK {
		t.Fatalf("tightening: %d %v", code, out)
	}
}

func TestLoweringSecurityWaitsForASecondAdmin(t *testing.T) {
	h := newHarness(t, true, false, "schoolyze")
	ctx := context.Background()
	body := map[string]any{"note": "load test", "values": map[string]any{"LOCKOUT_ATTEMPTS": "50", "PDF_MAX_CONCURRENT": "8"}}
	code, out, _ := h.doAs(t, "u1", http.MethodPut, settingsPath, body)
	if code != http.StatusAccepted || fmt.Sprint(out["lowers"]) != "[LOCKOUT_ATTEMPTS]" {
		t.Fatalf("raising the lockout limit: %d %v", code, out)
	}
	id := int64(out["pending"].(float64))
	// Nothing of the save applied — the harmless key waits with the risky one.
	if got, _ := h.store.ListSettings(ctx, "schoolyze"); len(got) != 0 {
		t.Fatalf("applied while waiting: %+v", got)
	}
	_, list, _ := h.doAs(t, "u2", http.MethodGet, "/_core/admin/settings-requests?plugin=schoolyze", nil)
	if reqs := list["requests"].([]any); len(reqs) != 1 || list["you"] != "u2" {
		t.Fatalf("listing %v", list)
	}
	approve := fmt.Sprintf("/_core/admin/settings-requests/%d/approve", id)
	if code, out, _ := h.doAs(t, "u1", http.MethodPost, approve, nil); code != http.StatusForbidden {
		t.Fatalf("self approval: %d %v", code, out)
	}
	if code, out, _ := h.do(t, http.MethodPost, approve, nil); code != http.StatusForbidden || !strings.Contains(out["error"].(string), "console") {
		t.Fatalf("approval with the dashboard key: %d %v", code, out)
	}
	if code, out, _ := h.doAs(t, "u2", http.MethodPost, approve, nil); code != http.StatusOK || out["status"] != "approved" {
		t.Fatalf("approval: %d %v", code, out)
	}
	got, _ := h.store.ListSettings(ctx, "schoolyze")
	if got["LOCKOUT_ATTEMPTS"].Value != "50" || got["PDF_MAX_CONCURRENT"].Value != "8" {
		t.Fatalf("after approval %+v", got)
	}
	if code, _, _ := h.doAs(t, "u3", http.MethodPost, approve, nil); code != http.StatusConflict {
		t.Fatalf("approved twice: %d", code)
	}
	// Going back to a weaker value by restoring an old version waits too.
	h.doAs(t, "u1", http.MethodPut, settingsPath, map[string]any{"note": "tighten", "values": map[string]any{"LOCKOUT_ATTEMPTS": "4"}})
	hist, _ := h.store.SettingsHistory(ctx, "schoolyze", 10)
	var weak int64
	for _, c := range hist {
		if c.Key == "LOCKOUT_ATTEMPTS" && c.Value != nil && *c.Value == "50" {
			weak = c.Version
		}
	}
	code, out, _ = h.doAs(t, "u1", http.MethodPost, settingsPath+"/restore", map[string]any{"version": weak, "note": "back"})
	if code != http.StatusAccepted {
		t.Fatalf("restoring a weaker value: %d %v", code, out)
	}
	// Rejected by another admin: it never applies.
	reject := fmt.Sprintf("/_core/admin/settings-requests/%d/reject", int64(out["pending"].(float64)))
	if code, out, _ := h.doAs(t, "u2", http.MethodPost, reject, nil); code != http.StatusOK || out["status"] != "rejected" {
		t.Fatalf("reject: %d %v", code, out)
	}
	if got, _ := h.store.ListSettings(ctx, "schoolyze"); got["LOCKOUT_ATTEMPTS"].Value != "4" {
		t.Fatalf("rejected restore applied: %+v", got)
	}
}

func TestKeySessionChangeWaitsForAnyAdmin(t *testing.T) {
	h := newHarness(t, true, false, "schoolyze")
	code, out, _ := h.do(t, http.MethodPut, settingsPath, map[string]any{"note": "emergency", "values": map[string]any{"LOCKOUT_ATTEMPTS": ""}})
	// Clearing goes back to the default 5 — no weaker than unset: applies.
	if code != http.StatusOK {
		t.Fatalf("clear to default: %d %v", code, out)
	}
	code, out, _ = h.do(t, http.MethodPut, settingsPath, map[string]any{"note": "emergency", "values": map[string]any{"LOCKOUT_ATTEMPTS": "20"}})
	if code != http.StatusAccepted {
		t.Fatalf("key session lowering: %d %v", code, out)
	}
	id := int64(out["pending"].(float64))
	if code, out, _ := h.doAs(t, "u1", http.MethodPost, fmt.Sprintf("/_core/admin/settings-requests/%d/approve", id), nil); code != http.StatusOK {
		t.Fatalf("console approval of a key request: %d %v", code, out)
	}
}

func TestTemporarySettingThroughTheAPI(t *testing.T) {
	h := newHarness(t, true, false, "schoolyze")
	for _, bad := range []string{"soon", "30s", "800h"} {
		code, out, _ := h.do(t, http.MethodPut, settingsPath, map[string]any{"note": "x", "temporary": bad, "values": map[string]any{"PDF_MAX_CONCURRENT": "9"}})
		if code != http.StatusBadRequest || out["field"] != "temporary" {
			t.Fatalf("temporary %q: %d %v", bad, code, out)
		}
	}
	code, out, _ := h.do(t, http.MethodPut, settingsPath, map[string]any{"note": "exam day", "temporary": "2h", "values": map[string]any{"PDF_MAX_CONCURRENT": "9"}})
	if code != http.StatusOK {
		t.Fatalf("temporary save: %d %v", code, out)
	}
	_, _, body := h.do(t, http.MethodGet, "/_core/admin/settings", nil)
	if !strings.Contains(body, `"reverts":[{"plugin":"schoolyze","key":"PDF_MAX_CONCURRENT"`) {
		t.Fatalf("listing without the pending revert: %s", body)
	}
	h.store.RunDueReverts(context.Background(), "x") // not due
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h.handlers.RunSettingReverts(ctx, time.Hour) // returns once ctx is done
	if got, _ := h.store.ListSettings(context.Background(), "schoolyze"); got["PDF_MAX_CONCURRENT"].Value != "9" {
		t.Fatalf("reverted early: %+v", got)
	}
}
