package store

import (
	"context"
	"testing"
)

func TestCORSOriginsSavedAndAudited(t *testing.T) {
	ctx := context.Background()
	s := openTest(t, nil)
	if got, err := s.CORSOrigins(ctx); err != nil || got != nil {
		t.Fatalf("before any save: %v %v", got, err)
	}
	if err := s.SetCORSOrigins(ctx, []string{"https://app.example.com", "*"}, "dashboard@1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	got, err := s.CORSOrigins(ctx)
	if err != nil || len(got) != 2 || got[0] != "https://app.example.com" || got[1] != "*" {
		t.Fatalf("saved = %v %v", got, err)
	}
	if err := s.SetCORSOrigins(ctx, nil, "dashboard@1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.CORSOrigins(ctx); len(got) != 0 {
		t.Fatalf("cleared = %v", got)
	}
	audit, err := s.ListAudit(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	var details []string
	for _, a := range audit {
		if a.Action == "core.cors_origins" && a.Actor == "dashboard@1.2.3.4" {
			details = append(details, a.Detail)
		}
	}
	if len(details) != 2 || details[0] != "(none)" || details[1] != "https://app.example.com, *" {
		t.Fatalf("audit = %v", details)
	}
}
