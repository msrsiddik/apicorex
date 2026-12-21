package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/auth"
	"github.com/msrsiddik/apicorex/internal/clientaddr"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/dispatcher"
	"github.com/msrsiddik/apicorex/internal/middleware"
	"github.com/msrsiddik/apicorex/internal/openapi"
	"github.com/msrsiddik/apicorex/internal/protection"
	"github.com/msrsiddik/apicorex/internal/registry"
)

// stubPlatform resolves console sessions from a fixed table, by hash, and
// answers the break-glass question as told.
type stubPlatform struct {
	ids   map[string]*auth.Identity
	err   error
	calls int

	bgClosed    bool
	bgNotBefore int64
	bgErr       error
	bgUses      []bool // each question asked: true when it reported a use
}

func (s *stubPlatform) BreakGlass(_ context.Context, use bool, ip, ua string) (*auth.BreakGlassAnswer, error) {
	s.bgUses = append(s.bgUses, use)
	if s.bgErr != nil {
		return nil, s.bgErr
	}
	if ip == "" {
		return nil, errors.New("no address passed on")
	}
	return &auth.BreakGlassAnswer{Open: !s.bgClosed, Mode: "auto", Reason: "test", SessionsNotBefore: s.bgNotBefore}, nil
}

func (s *stubPlatform) Resolve(_ context.Context, hash, acting string) (*auth.Identity, error) {
	s.calls++
	if acting != "" {
		return nil, errors.New("a console session never has an acting user")
	}
	if s.err != nil {
		return nil, s.err
	}
	if id, ok := s.ids[hash]; ok {
		return id, nil
	}
	return nil, auth.ErrInvalidToken
}

func platformAdmin(userID, name string, perms ...string) *auth.Identity {
	return &auth.Identity{UserID: userID, FullName: name, UserType: "platform_admin", Permissions: perms,
		StepUpAt: time.Now().Unix()}
}

type consoleRig struct {
	h    *Handlers
	e    *gin.Engine
	stub *stubPlatform
}

// newConsoleRig is the dashboard with a key and console sign-in, and four
// console sessions: an owner, a security admin (gateway:read), a viewer (no
// gateway permission) and a school's staff member who somehow holds a zpa_.
func newConsoleRig(t *testing.T) *consoleRig {
	t.Helper()
	gin.SetMode(gin.TestMode)
	reg := registry.New()
	disp := dispatcher.New(reg, protection.NewCircuitBreaker(5, 0), protection.NewBulkhead(10), config.Defaults())
	h := New(reg, disp, openapi.NewInjector(), "plugin-key", nil, "plugin-key", "dashboard-secret")
	stub := &stubPlatform{ids: map[string]*auth.Identity{
		auth.HashToken("zpa_owner"):    platformAdmin("u-owner", "Rahim Uddin", "*:*"),
		auth.HashToken("zpa_security"): platformAdmin("u-sec", "", "platform.audit:read", PermGatewayRead),
		auth.HashToken("zpa_viewer"):   platformAdmin("u-view", "", "platform.tenants:read", "platform.metrics:read"),
		auth.HashToken("zpa_staff"):    {UserID: "u-staff", UserType: "staff", Permissions: []string{"*:*"}},
		// An owner whose console was signed in an hour ago.
		auth.HashToken("zpa_stale"): {UserID: "u-stale", UserType: "platform_admin", Permissions: []string{"*:*"},
			StepUpAt: time.Now().Add(-time.Hour).Unix()},
	}}
	h.SetPlatformAuth(stub)
	h.MountAdmin(func(g *gin.RouterGroup) {
		g.GET("/store/snapshots", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"ok": true}) })
		g.GET("/store/snapshots/:name", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"ok": true}) })
		g.POST("/whoami", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"actor": actor(c)}) })
	})
	e := gin.New()
	e.Use((&clientaddr.Resolver{}).Resolve())
	h.Mount(e)
	e.GET("/docs", h.RequireDashboardSession, func(c *gin.Context) { c.String(http.StatusOK, "docs") })
	return &consoleRig{h: h, e: e, stub: stub}
}

type reqOpt func(*http.Request)

func bearer(tok string) reqOpt {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }
}

func cookie(tok string) reqOpt {
	return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: middleware.ConsoleCookie, Value: tok}) }
}

func header(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }

func (rig *consoleRig) do(method, path string, opts ...reqOpt) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = "203.0.113.9:1"
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	rig.e.ServeHTTP(w, r)
	return w
}

func jsonOf(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("body %q: %v", w.Body.String(), err)
	}
	return m
}

// Who may do what on the dashboard with a console session.
func TestDashboardConsoleRoles(t *testing.T) {
	rig := newConsoleRig(t)
	console := header(middleware.HeaderConsoleRequest, "1")
	for _, c := range []struct {
		name         string
		method, path string
		opts         []reqOpt
		want         int
		wantPerm     string
	}{
		{"owner reads", "GET", "/_core/admin/session", []reqOpt{bearer("zpa_owner")}, 200, ""},
		{"owner writes", "POST", "/_core/admin/plugins/none/reset-breaker", []reqOpt{bearer("zpa_owner")}, 404, ""},
		{"security reads", "GET", "/_core/admin/store/snapshots", []reqOpt{bearer("zpa_security")}, 200, ""},
		{"security cannot write", "POST", "/_core/admin/plugins/none/reset-breaker", []reqOpt{bearer("zpa_security")}, 403, PermGatewayWrite},
		{"a snapshot is a write", "GET", "/_core/admin/store/snapshots/s1", []reqOpt{bearer("zpa_security")}, 403, PermGatewayWrite},
		{"owner downloads a snapshot", "GET", "/_core/admin/store/snapshots/s1", []reqOpt{bearer("zpa_owner")}, 200, ""},
		{"viewer cannot even look", "GET", "/_core/admin/session", []reqOpt{bearer("zpa_viewer")}, 403, PermGatewayRead},
		{"a school's staff is not a platform admin", "GET", "/_core/admin/session", []reqOpt{bearer("zpa_staff")}, 403, ""},
		{"unknown session", "GET", "/_core/admin/session", []reqOpt{bearer("zpa_nobody")}, 401, ""},
		{"no credential", "GET", "/_core/admin/session", nil, 401, ""},
		{"a school device token is no dashboard session", "GET", "/_core/admin/session", []reqOpt{bearer("zdt_school")}, 401, ""},

		// The cookie: reads ride on it, writes must be the console page's own.
		{"cookie reads", "GET", "/_core/admin/session", []reqOpt{cookie("zpa_security")}, 200, ""},
		{"cookie write without the console header", "POST", "/_core/admin/plugins/none/reset-breaker", []reqOpt{cookie("zpa_owner")}, 403, ""},
		{"cookie write from another site", "POST", "/_core/admin/plugins/none/reset-breaker",
			[]reqOpt{cookie("zpa_owner"), console, header("Sec-Fetch-Site", "cross-site")}, 403, ""},
		{"cookie write from a sibling site", "POST", "/_core/admin/plugins/none/reset-breaker",
			[]reqOpt{cookie("zpa_owner"), console, header("Sec-Fetch-Site", "same-site")}, 403, ""},
		{"cookie write, the console's own", "POST", "/_core/admin/plugins/none/reset-breaker",
			[]reqOpt{cookie("zpa_owner"), console, header("Sec-Fetch-Site", "same-origin")}, 404, ""},
		{"a cookie that is not a console session", "GET", "/_core/admin/session", []reqOpt{cookie("zdt_school")}, 401, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := rig.do(c.method, c.path, c.opts...)
			if w.Code != c.want {
				t.Fatalf("%s %s: %d %s, want %d", c.method, c.path, w.Code, w.Body.String(), c.want)
			}
			if c.wantPerm != "" {
				if got := jsonOf(t, w)["permission"]; got != c.wantPerm {
					t.Fatalf("refusal names %v, want %s", got, c.wantPerm)
				}
			}
		})
	}
}

// The key keeps working, and a key session is not taken over by a console
// cookie the same browser holds.
func TestDashboardKeyStillWorks(t *testing.T) {
	rig := newConsoleRig(t)
	key := rig.h.sessionSigner.issue("dashboard")
	w := rig.do("POST", "/_core/admin/plugins/none/reset-breaker", bearer(key), cookie("zpa_viewer"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("key session beside a viewer's cookie: %d %s", w.Code, w.Body.String())
	}
	if rig.stub.calls != 0 {
		t.Fatalf("the console session was looked up %d times for a key session", rig.stub.calls)
	}
	m := jsonOf(t, rig.do("GET", "/_core/admin/session", bearer(key)))
	if m["via"] != "key" || m["can_write"] != true {
		t.Fatalf("key session: %v", m)
	}
	if w := rig.do("GET", "/_core/admin/session", bearer("forged.token")); w.Code != http.StatusUnauthorized {
		t.Fatalf("forged key session: %d", w.Code)
	}
}

// The page learns who is signed in and whether they can change anything.
func TestDashboardSessionInfo(t *testing.T) {
	rig := newConsoleRig(t)
	m := jsonOf(t, rig.do("GET", "/_core/admin/session", bearer("zpa_owner")))
	if m["via"] != "console" || m["user_id"] != "u-owner" || m["full_name"] != "Rahim Uddin" || m["can_write"] != true {
		t.Fatalf("owner: %v", m)
	}
	m = jsonOf(t, rig.do("GET", "/_core/admin/session", cookie("zpa_security")))
	if m["via"] != "console" || m["can_write"] != false {
		t.Fatalf("security: %v", m)
	}
	m = jsonOf(t, rig.do("GET", "/_core/admin/login-required"))
	if m["required"] != true || m["console"] != true {
		t.Fatalf("login-required: %v", m)
	}
}

// Changes are put down to the person who made them, not to "dashboard".
func TestDashboardActorIsThePerson(t *testing.T) {
	rig := newConsoleRig(t)
	m := jsonOf(t, rig.do("POST", "/_core/admin/whoami", bearer("zpa_owner")))
	if m["actor"] != "console:Rahim Uddin (u-owner)@203.0.113.9" {
		t.Fatalf("owner actor: %v", m["actor"])
	}
	key := rig.h.sessionSigner.issue("dashboard")
	m = jsonOf(t, rig.do("POST", "/_core/admin/whoami", bearer(key)))
	if m["actor"] != "dashboard@203.0.113.9" {
		t.Fatalf("key actor: %v", m["actor"])
	}
}

// Identity down: the dashboard says so instead of calling the session bad.
func TestDashboardConsoleIdentityDown(t *testing.T) {
	rig := newConsoleRig(t)
	rig.stub.err = errors.New("connection refused")
	if w := rig.do("GET", "/_core/admin/session", bearer("zpa_owner")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("identity down: %d", w.Code)
	}
	// The key does not depend on Identity: that is what it is for.
	key := rig.h.sessionSigner.issue("dashboard")
	if w := rig.do("GET", "/_core/admin/session", bearer(key)); w.Code != http.StatusOK {
		t.Fatalf("key with identity down: %d", w.Code)
	}
}

// Without console sign-in wired, a console session gets nowhere.
func TestDashboardConsoleNotWired(t *testing.T) {
	rig := newConsoleRig(t)
	rig.h.platform = nil
	w := rig.do("GET", "/_core/admin/session", bearer("zpa_owner"))
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "console_unavailable") {
		t.Fatalf("not wired: %d %s", w.Code, w.Body.String())
	}
}

// /docs: the key's cookie or a console admin with gateway:read.
func TestDocsConsoleCookie(t *testing.T) {
	rig := newConsoleRig(t)
	keyCookie := func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: rig.h.sessionSigner.issue("dashboard")})
	}
	for _, c := range []struct {
		name string
		opts []reqOpt
		want int
	}{
		{"key cookie", []reqOpt{keyCookie}, 200},
		{"security console cookie", []reqOpt{cookie("zpa_security")}, 200},
		{"viewer console cookie", []reqOpt{cookie("zpa_viewer")}, 403},
		{"expired console session", []reqOpt{cookie("zpa_gone")}, 401},
		{"nothing", nil, 401},
	} {
		if w := rig.do("GET", "/docs", c.opts...); w.Code != c.want {
			t.Errorf("%s: %d %s, want %d", c.name, w.Code, w.Body.String(), c.want)
		}
	}
}

func (rig *consoleRig) keyLogin(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/_core/admin/login", bytes.NewReader([]byte(`{"key":"dashboard-secret"}`)))
	r.RemoteAddr = "203.0.113.9:1"
	r.Header.Set("User-Agent", "Firefox")
	w := httptest.NewRecorder()
	rig.e.ServeHTTP(w, r)
	return w
}

// The dashboard key is break-glass: Identity says whether it still lets
// anyone in, and hears of every use.
func TestDashboardKeyIsBreakGlass(t *testing.T) {
	rig := newConsoleRig(t)
	if w := rig.keyLogin(t); w.Code != http.StatusOK {
		t.Fatalf("key while open = %d %s", w.Code, w.Body)
	}
	if len(rig.stub.bgUses) != 1 || !rig.stub.bgUses[0] {
		t.Fatalf("Identity was told %v, want one use", rig.stub.bgUses)
	}

	rig.stub.bgClosed = true
	w := rig.keyLogin(t)
	if w.Code != http.StatusForbidden || jsonOf(t, w)["code"] != "break_glass_closed" {
		t.Fatalf("key while closed = %d %s", w.Code, w.Body)
	}
	if len(rig.stub.bgUses) != 2 || !rig.stub.bgUses[1] {
		t.Fatalf("a refused key was not reported as a use: %v", rig.stub.bgUses)
	}
	// A wrong key is not a use: Identity is not bothered with guesses.
	r := httptest.NewRequest(http.MethodPost, "/_core/admin/login", bytes.NewReader([]byte(`{"key":"guess"}`)))
	r.RemoteAddr = "203.0.113.9:1"
	ww := httptest.NewRecorder()
	rig.e.ServeHTTP(ww, r)
	if ww.Code != http.StatusUnauthorized || len(rig.stub.bgUses) != 2 {
		t.Fatalf("wrong key = %d, Identity asked %d times", ww.Code, len(rig.stub.bgUses))
	}

	// Identity down: the key works, since that is what it is kept for.
	rig.stub.bgErr = errors.New("connection refused")
	w = rig.keyLogin(t)
	if w.Code != http.StatusOK {
		t.Fatalf("key with Identity down = %d", w.Code)
	}
	// ...and the session it got works straight away, not refused by the
	// "closed" heard just before.
	tok, _ := jsonOf(t, w)["token"].(string)
	if w := rig.do("GET", "/_core/admin/session", bearer(tok)); w.Code != http.StatusOK {
		t.Fatalf("session from a login with Identity down = %d", w.Code)
	}
}

// A key session signed in while the key was open ends when it closes (within
// a minute: the answer is cached that long).
func TestDashboardKeySessionEndsWhenClosed(t *testing.T) {
	rig := newConsoleRig(t)
	key := rig.h.sessionSigner.issue("dashboard")
	for i := 0; i < 3; i++ {
		if w := rig.do("GET", "/_core/admin/session", bearer(key)); w.Code != http.StatusOK {
			t.Fatalf("open: %d", w.Code)
		}
	}
	if len(rig.stub.bgUses) != 1 || rig.stub.bgUses[0] {
		t.Fatalf("asked %v, want one question that is not a use (then cached)", rig.stub.bgUses)
	}

	rig.stub.bgClosed = true
	if w := rig.do("GET", "/_core/admin/session", bearer(key)); w.Code != http.StatusOK {
		t.Fatalf("within the cache: %d, want 200", w.Code)
	}
	rig.h.bgUntil = time.Time{}
	w := rig.do("GET", "/_core/admin/session", bearer(key))
	if w.Code != http.StatusUnauthorized || jsonOf(t, w)["code"] != "break_glass_closed" {
		t.Fatalf("after closing: %d %s", w.Code, w.Body)
	}
	keyCookie := func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: key}) }
	if w := rig.do("GET", "/docs", keyCookie); w.Code != http.StatusUnauthorized {
		t.Fatalf("docs on a key cookie after closing: %d", w.Code)
	}
	// Console admins are not affected by the key's state.
	if w := rig.do("GET", "/_core/admin/session", bearer("zpa_owner")); w.Code != http.StatusOK {
		t.Fatalf("console admin while the key is closed: %d", w.Code)
	}

	// Identity down: the session keeps working.
	rig.h.bgUntil = time.Time{}
	rig.stub.bgErr = errors.New("connection refused")
	if w := rig.do("GET", "/_core/admin/session", bearer(key)); w.Code != http.StatusOK {
		t.Fatalf("Identity down: %d, want 200", w.Code)
	}
}

// Signing everyone out in Identity ends the key sessions issued before it,
// once the cached answer runs out; one issued after goes on, and so does a
// sign-out already heard of while Identity is down.
func TestDashboardKeySessionEndsWithEveryoneSignedOut(t *testing.T) {
	rig := newConsoleRig(t)
	old := rig.h.sessionSigner.issue("dashboard")
	if w := rig.do("GET", "/_core/admin/session", bearer(old)); w.Code != http.StatusOK {
		t.Fatalf("before: %d", w.Code)
	}
	rig.stub.bgNotBefore = time.Now().Unix()
	if w := rig.do("GET", "/_core/admin/session", bearer(old)); w.Code != http.StatusOK {
		t.Fatalf("within the cache: %d, want 200", w.Code)
	}
	rig.h.bgUntil = time.Time{}
	w := rig.do("GET", "/_core/admin/session", bearer(old))
	if w.Code != http.StatusUnauthorized || jsonOf(t, w)["code"] != "signed_out" {
		t.Fatalf("after everyone signed out: %d %s", w.Code, w.Body)
	}
	keyCookie := func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: old}) }
	if w := rig.do("GET", "/docs", keyCookie); w.Code != http.StatusUnauthorized {
		t.Fatalf("docs on an old key cookie: %d", w.Code)
	}

	// Issued after the sign-out: goes on.
	rig.stub.bgNotBefore = time.Now().Add(-time.Hour).Unix()
	rig.h.bgUntil = time.Time{}
	fresh := rig.h.sessionSigner.issue("dashboard")
	if w := rig.do("GET", "/_core/admin/session", bearer(fresh)); w.Code != http.StatusOK {
		t.Fatalf("a session issued after: %d", w.Code)
	}
	if w := rig.do("GET", "/_core/admin/session", bearer(old)); w.Code != http.StatusOK {
		t.Fatalf("issued after an older sign-out: %d", w.Code)
	}

	// Identity down: the last sign-out heard of still holds.
	rig.stub.bgNotBefore = time.Now().Unix()
	rig.h.bgUntil = time.Time{}
	rig.do("GET", "/_core/admin/session", bearer(old))
	rig.h.bgUntil = time.Time{}
	rig.stub.bgErr = errors.New("connection refused")
	if w := rig.do("GET", "/_core/admin/session", bearer(old)); w.Code != http.StatusUnauthorized {
		t.Fatalf("Identity down after a sign-out: %d, want 401", w.Code)
	}
}

func TestKeySessionIssuedAt(t *testing.T) {
	s := newTokenSigner("k", 12*time.Hour)
	before := time.Now().Add(-time.Second)
	at := s.issuedAt(s.issue("dashboard"))
	if at.Before(before) || at.After(time.Now().Add(time.Second)) {
		t.Errorf("issued at %v, want about now", at)
	}
	for _, bad := range []string{"", "!!", "YS5i", "YS5iLmM"} {
		if !s.issuedAt(bad).IsZero() {
			t.Errorf("%q read as issued", bad)
		}
	}
}

// Changing Core needs a recent proof, as Identity's sensitive changes do;
// looking does not.
func TestDashboardConsoleWritesNeedStepUp(t *testing.T) {
	rig := newConsoleRig(t)
	if w := rig.do("GET", "/_core/admin/session", bearer("zpa_stale")); w.Code != http.StatusOK {
		t.Fatalf("stale owner reads = %d", w.Code)
	}
	for _, c := range []struct{ method, path string }{
		{"POST", "/_core/admin/plugins/none/reset-breaker"},
		{"GET", "/_core/admin/store/snapshots/s1"},
	} {
		w := rig.do(c.method, c.path, bearer("zpa_stale"))
		if w.Code != http.StatusForbidden || jsonOf(t, w)["code"] != "step_up_required" {
			t.Errorf("stale owner %s %s = %d %s, want 403 step_up_required", c.method, c.path, w.Code, w.Body)
		}
	}
	now := time.Now()
	for _, c := range []struct {
		at   int64
		want bool
	}{
		{0, false},
		{now.Unix(), true},
		{now.Add(-9 * time.Minute).Unix(), true},
		{now.Add(-11 * time.Minute).Unix(), false},
		{now.Add(10 * time.Minute).Unix(), false}, // a clock far ahead is no proof
	} {
		if got := freshProof(&auth.Identity{StepUpAt: c.at}, now); got != c.want {
			t.Errorf("freshProof(%d) = %v, want %v", c.at, got, c.want)
		}
	}
}
