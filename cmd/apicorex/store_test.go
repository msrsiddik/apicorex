package main

import "testing"

// A keep of 0 or less would keep no snapshot: it is raised to 1. What is not
// a number at all keeps the default.
func TestSnapshotKeepFloorIsOne(t *testing.T) {
	for v, want := range map[string]int{"": 7, "0": 1, "-4": 1, "3": 3, "many": 7, " 5 ": 5} {
		t.Setenv("STORE_SNAPSHOT_KEEP", v)
		if _, _, keep := snapshotSettings(); keep != want {
			t.Errorf("STORE_SNAPSHOT_KEEP=%q: keep %d, want %d", v, keep, want)
		}
	}
}

func TestCoreEnvironment(t *testing.T) {
	for v, want := range map[string]string{
		"":             "default",
		"   ":          "default",
		"prod":         "prod",
		"staging-2":    "staging-2",
		"Staging":      "staging",
		"prod env":     "prod-env",
		"--":           "default",
		"eu/prod_main": "eu-prod-main",
	} {
		t.Setenv("CORE_ENVIRONMENT", v)
		if got := coreEnvironment(); got != want {
			t.Errorf("CORE_ENVIRONMENT=%q: %q, want %q", v, got, want)
		}
	}
}
