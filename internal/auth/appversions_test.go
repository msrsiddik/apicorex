package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Core reads the minimum app versions from Identity with its own
// credentials, and anything but a plain answer is "cannot ask".
func TestIntrospector_AppVersions(t *testing.T) {
	status, body := http.StatusOK, `{"apps":[{"app":"edukorno-android","minimum":"1.4","latest":"1.6","update_url":"https://x.example"}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/internal/app-versions" || r.Header.Get("X-Plugin-Key") != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	defer srv.Close()
	i := NewIntrospector(fakeRegistry{baseURL: srv.URL}, "secret")

	list, err := i.AppVersions(context.Background())
	if err != nil || len(list) != 1 || list[0].App != "edukorno-android" || list[0].Minimum != "1.4" ||
		list[0].Latest != "1.6" || list[0].UpdateURL != "https://x.example" {
		t.Fatalf("read %+v, %v", list, err)
	}

	// An empty list is an answer; a missing one is not.
	body = `{"apps":[]}`
	if list, err := i.AppVersions(context.Background()); err != nil || len(list) != 0 {
		t.Errorf("empty = %+v, %v", list, err)
	}
	for name, b := range map[string]string{"no apps": `{}`, "junk": `<html>`} {
		body = b
		if _, err := i.AppVersions(context.Background()); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s = %v, want ErrUnavailable", name, err)
		}
	}
	body = `{"apps":[]}`
	status = http.StatusInternalServerError
	if _, err := i.AppVersions(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Errorf("500 = %v, want ErrUnavailable", err)
	}
	status = http.StatusOK
	if _, err := NewIntrospector(fakeRegistry{baseURL: srv.URL}, "wrong").AppVersions(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Errorf("refused credentials = %v, want ErrUnavailable", err)
	}
	if _, err := NewIntrospector(fakeRegistry{}, "secret").AppVersions(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no Identity = %v, want ErrUnavailable", err)
	}
}
