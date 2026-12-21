package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Core asks Identity about its dashboard key: the right path, its own
// credentials, the person's address, and an answer it can act on.
func TestIntrospector_BreakGlass(t *testing.T) {
	var got breakGlassRequest
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/break-glass" || r.Header.Get("X-Plugin-Key") != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(BreakGlassAnswer{Open: false, Mode: "auto", Reason: "2 owners are set up", ReadyOwners: 2})
	}))
	defer srv.Close()
	i := NewIntrospector(fakeRegistry{baseURL: srv.URL}, "secret")

	ans, err := i.BreakGlass(context.Background(), true, "203.0.113.7", "Firefox")
	if err != nil || ans.Open || ans.ReadyOwners != 2 {
		t.Fatalf("answer = %+v, %v", ans, err)
	}
	if !got.Use || got.Kind != "dashboard_key" || got.IP != "203.0.113.7" || got.UserAgent != "Firefox" {
		t.Fatalf("asked %+v", got)
	}

	// Anything but a plain answer is "cannot ask": the caller decides.
	status = http.StatusServiceUnavailable
	if _, err := i.BreakGlass(context.Background(), false, "203.0.113.7", ""); !errors.Is(err, ErrUnavailable) {
		t.Errorf("503 = %v, want ErrUnavailable", err)
	}
	if _, err := NewIntrospector(fakeRegistry{baseURL: srv.URL}, "wrong").BreakGlass(context.Background(), false, "", ""); !errors.Is(err, ErrUnavailable) {
		t.Errorf("refused credentials = %v, want ErrUnavailable", err)
	}
	if _, err := NewIntrospector(fakeRegistry{}, "secret").BreakGlass(context.Background(), false, "", ""); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no Identity = %v, want ErrUnavailable", err)
	}
}
