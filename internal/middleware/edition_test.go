package middleware

import (
	"net/http"
	"testing"
)

// The edition decides which product a plugin serves (a school's full panel or
// a tutor's Lite one), so like the features it must come from Identity only.
func TestEdition_InjectedFromIdentity(t *testing.T) {
	srv := newIdentityStub(t)
	defer srv.Close()
	r, captured := authTestRig(t, srv.URL)

	w := doAuth(r, map[string]string{"Authorization": "Bearer zdt_good", HeaderEdition: "school"})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", w.Code, w.Body)
	}
	if got := captured.Get(HeaderEdition); got != "tutor" {
		t.Errorf("edition header = %q, want Identity's tutor", got)
	}
}

// The plan's student cap, from Identity only; none when there is none.
func TestMaxStudents_FromIdentityOnly(t *testing.T) {
	srv := newIdentityStub(t)
	defer srv.Close()
	r, captured := authTestRig(t, srv.URL)

	w := doAuth(r, map[string]string{"Authorization": "Bearer zdt_good", HeaderMaxStudents: "100000"})
	if w.Code != http.StatusOK || captured.Get(HeaderMaxStudents) != "30" {
		t.Fatalf("cap = %q (%d), want Identity's 30", captured.Get(HeaderMaxStudents), w.Code)
	}
	w = doAuth(r, map[string]string{"Authorization": "Bearer zdt_good", "X-Acting-User": "u_staff", HeaderMaxStudents: "100000"})
	if w.Code != http.StatusOK || len(captured.Values(HeaderMaxStudents)) != 0 {
		t.Fatalf("cap without a plan = %q, want none", captured.Values(HeaderMaxStudents))
	}
}

// An Identity that says nothing about editions: no header, and a client's own
// does not get through in its place.
func TestEdition_AbsentWhenIdentitySaysNothing(t *testing.T) {
	srv := newIdentityStub(t)
	defer srv.Close()
	r, captured := authTestRig(t, srv.URL)

	w := doAuth(r, map[string]string{
		"Authorization": "Bearer zdt_good",
		"X-Acting-User": "u_staff",
		HeaderEdition:   "tutor",
	})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", w.Code, w.Body)
	}
	if got := captured.Values(HeaderEdition); len(got) != 0 {
		t.Errorf("edition header = %q, want none", got)
	}
}
