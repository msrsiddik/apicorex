package snapshots

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeStore writes a small file, or fails.
type fakeStore struct{ err error }

func (f fakeStore) Backup(_ context.Context, dest string) error {
	if f.err != nil {
		os.WriteFile(dest, []byte("half"), 0o600) // as a crashed copy would
		return f.err
	}
	return os.WriteFile(dest, []byte("sqlite"), 0o600)
}

// fakeRemote is a directory of names, with an optional failure.
type fakeRemote struct {
	mu     sync.Mutex
	files  map[string]bool
	copied []string
	fail   error
}

func (r *fakeRemote) Copy(_ context.Context, local, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		return r.fail
	}
	if _, err := os.Stat(local); err != nil {
		return err
	}
	r.files[name] = true
	r.copied = append(r.copied, name)
	return nil
}

func (r *fakeRemote) List(context.Context) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for n := range r.files {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

func (r *fakeRemote) Delete(_ context.Context, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.files, name)
	return nil
}

func (r *fakeRemote) String() string { return "fake:core-store" }

func manager(t *testing.T, store Backer, remote Remote, keep int) *Manager {
	t.Helper()
	m, err := New(Config{Dir: t.TempDir(), Keep: keep, RemoteDaily: 30, RemoteMonthly: 12}, store, remote)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.bg.Wait) // before the directory goes
	return m
}

// at pins the clock, so names — which carry the time to the second — differ.
func at(m *Manager, ts string) {
	tm, _ := time.Parse(time.RFC3339, ts)
	m.now = func() time.Time { return tm }
}

func TestTakeListOpen(t *testing.T) {
	m := manager(t, fakeStore{}, nil, 7)
	at(m, "2026-10-10T02:30:00Z")
	s, err := m.Take(context.Background())
	if err != nil || s.Name != "core-default-20261010T023000Z.db" || s.Size == 0 || s.Environment != "default" || s.Legacy {
		t.Fatalf("%+v %v", s, err)
	}
	f, err := m.Open(s.Name)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	for _, bad := range []string{"../core.db", "core.db", "core-default-20261010T023000Z.db.uploaded", "core--20261010T023000Z.db", "core-Prod-20261010T023000Z.db", "x"} {
		if _, err := m.Open(bad); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q opened: %v", bad, err)
		}
	}
	if st := m.Status(); st.LastSnapshot == nil || st.RemoteConfigured {
		t.Errorf("%+v", st)
	}
}

func TestFailedSnapshotLeavesNothing(t *testing.T) {
	m := manager(t, fakeStore{err: errors.New("disk full")}, nil, 7)
	if _, err := m.Take(context.Background()); err == nil {
		t.Fatal("no error")
	}
	entries, _ := os.ReadDir(m.cfg.Dir)
	if len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
	if st := m.Status(); !strings.Contains(st.LastError, "disk full") {
		t.Errorf("error not shown: %+v", st)
	}
}

func TestNewRemovesPartials(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "core-20261010T023000Z.db.partial"), []byte("half"), 0o600)
	if _, err := New(Config{Dir: dir}, fakeStore{}, nil); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("partial kept: %v", entries)
	}
}

func TestKeepsNewestLocally(t *testing.T) {
	m := manager(t, fakeStore{}, nil, 2)
	for _, ts := range []string{"2026-10-08T02:30:00Z", "2026-10-09T02:30:00Z", "2026-10-10T02:30:00Z"} {
		at(m, ts)
		if _, err := m.Take(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := m.List()
	if len(list) != 2 || list[0].Name != "core-default-20261010T023000Z.db" || list[1].Name != "core-default-20261009T023000Z.db" {
		t.Fatalf("%+v", list)
	}
}

func TestUploadOldestFirstRetriesAndMarks(t *testing.T) {
	r := &fakeRemote{files: map[string]bool{}, fail: errors.New("token expired")}
	m := manager(t, fakeStore{}, r, 7)
	ctx := context.Background()
	m.Take(ctx) // the background upload fails
	at(m, "2026-10-09T02:30:00Z")
	m.Take(ctx)
	at(m, "2026-10-10T02:30:00Z")
	m.Take(ctx)
	m.Upload(ctx) // runs after the background ones: the lock serialises them
	if st := m.Status(); !strings.Contains(st.LastUploadError, "token expired") {
		t.Fatalf("failure not shown: %+v", st)
	}

	r.mu.Lock()
	r.fail = nil
	r.mu.Unlock()
	m.Upload(ctx)
	list, _ := m.List()
	for _, s := range list {
		if !s.Uploaded || s.UploadedAt == nil {
			t.Errorf("%s not marked uploaded", s.Name)
		}
	}
	if st := m.Status(); st.LastUploadError != "" || st.LastUpload == nil {
		t.Errorf("recovered upload not shown: %+v", st)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !sort.StringsAreSorted(r.copied) {
		t.Errorf("not oldest first: %v", r.copied)
	}
}

func TestRemoteKeepsDailyAndMonthly(t *testing.T) {
	var names []string
	// Three per day for 40 days, then one a month back across a year.
	start := time.Date(2026, 10, 10, 2, 30, 0, 0, time.UTC)
	for d := 0; d < 40; d++ {
		for h := 0; h < 3; h++ {
			names = append(names, "core-prod-"+start.AddDate(0, 0, -d).Add(time.Duration(h)*time.Hour).Format(stampFmt)+".db")
		}
	}
	for mo := 2; mo < 15; mo++ {
		names = append(names, "core-prod-"+start.AddDate(0, -mo, 0).Format(stampFmt)+".db")
	}
	keep := keepRemote(names, 30, 12)
	days, months := map[string]bool{}, map[string]bool{}
	for n := range keep {
		ts := stampOf(n)
		days[ts.Format("2006-01-02")] = true
		months[ts.Format("2006-01")] = true
	}
	if len(keep) > 30+12 {
		t.Errorf("kept %d, more than one per day and month", len(keep))
	}
	if !keep["core-prod-20261010T043000Z.db"] {
		t.Error("the newest was not kept")
	}
	if len(months) != 12 {
		t.Errorf("months kept: %d", len(months))
	}
}

// A Core restarted more often than the interval still takes its snapshots:
// the wait is counted from this environment's newest one, not from the start.
func TestRunCatchesUpAfterARestart(t *testing.T) {
	runs := func(m *Manager) (names []string) {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		m.Run(ctx)
		m.bg.Wait()
		list, err := m.List()
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range list {
			names = append(names, s.Name)
		}
		return names
	}
	m := managerIn(t, "prod", nil, 7, 30, 12)
	m.cfg.Interval = 24 * time.Hour
	// Another deployment's, newer than anything here, is not this one's.
	os.WriteFile(filepath.Join(m.cfg.Dir, "core-staging-20261010T023000Z.db"), []byte("x"), 0o600)
	set := pinnedClock(m)
	for _, step := range []struct {
		at    string
		taken int
	}{
		{"2026-10-10T02:30:00Z", 1}, // none yet: at once
		{"2026-10-10T20:00:00Z", 1}, // restarted, not a day old
		{"2026-10-11T03:00:00Z", 2}, // restarted, a day old
		{"2026-10-11T03:00:05Z", 2},
	} {
		set(step.at)
		if got := runs(m); len(got) != step.taken+1 {
			t.Fatalf("at %s: %v, want %d of prod's", step.at, got, step.taken)
		}
	}
	set("2026-10-11T02:00:00Z") // the clock was put back
	if w := m.firstWait(); w != m.cfg.Interval {
		t.Errorf("a snapshot from the future holds up %v, want one interval", w)
	}
}

func TestNoRemoteNoUpload(t *testing.T) {
	m := manager(t, fakeStore{}, nil, 7)
	m.Upload(context.Background()) // must not panic
	m.Take(context.Background())
	list, _ := m.List()
	if list[0].Uploaded {
		t.Fatal("marked uploaded with no remote")
	}
}

// pinnedClock is at for tests whose background uploads read the clock while
// the test moves it.
func pinnedClock(m *Manager) func(ts string) {
	var ns atomic.Int64
	m.now = func() time.Time { return time.Unix(0, ns.Load()).UTC() }
	return func(ts string) {
		tm, _ := time.Parse(time.RFC3339, ts)
		ns.Store(tm.UnixNano())
	}
}

func managerIn(t *testing.T, env string, remote Remote, keep, daily, monthly int) *Manager {
	t.Helper()
	m, err := New(Config{Dir: t.TempDir(), Environment: env, Keep: keep, RemoteDaily: daily, RemoteMonthly: monthly}, fakeStore{}, remote)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.bg.Wait) // before the directory goes
	return m
}

func TestNamesCarryTheEnvironment(t *testing.T) {
	m := managerIn(t, "staging", nil, 7, 30, 12)
	at(m, "2026-10-10T02:30:00Z")
	s, err := m.Take(context.Background())
	if err != nil || s.Name != "core-staging-20261010T023000Z.db" || s.Environment != "staging" {
		t.Fatalf("%+v %v", s, err)
	}
	if st := m.Status(); st.Environment != "staging" {
		t.Errorf("status environment %q", st.Environment)
	}
	if got := stampOf(s.Name); !got.Equal(time.Date(2026, 10, 10, 2, 30, 0, 0, time.UTC)) {
		t.Errorf("time read back as %v", got)
	}
	for _, bad := range []string{"Prod", "-prod", "prod-", "pr od", "a/b", strings.Repeat("a", 33)} {
		if _, err := New(Config{Dir: t.TempDir(), Environment: bad, Keep: 1}, fakeStore{}, nil); err == nil {
			t.Errorf("environment %q accepted", bad)
		}
	}
}

// Local pruning counts and deletes only this environment's snapshots. A
// legacy name (no environment) and another environment's are left alone.
func TestLocalPruneOnlyThisEnvironment(t *testing.T) {
	m := managerIn(t, "prod", nil, 2, 30, 12)
	others := []string{"core-20261001T000000Z.db", "core-20261002T000000Z.db", "core-staging-20261003T000000Z.db"}
	for _, n := range others {
		os.WriteFile(filepath.Join(m.cfg.Dir, n), []byte("x"), 0o600)
	}
	for _, ts := range []string{"2026-10-08T02:30:00Z", "2026-10-09T02:30:00Z", "2026-10-10T02:30:00Z"} {
		at(m, ts)
		if _, err := m.Take(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := m.List()
	got := map[string]bool{}
	for _, s := range list {
		got[s.Name] = true
	}
	for _, n := range append(others, "core-prod-20261010T023000Z.db", "core-prod-20261009T023000Z.db") {
		if !got[n] {
			t.Errorf("%s was pruned", n)
		}
	}
	if got["core-prod-20261008T023000Z.db"] || len(list) != 5 {
		t.Errorf("prod kept more than 2: %v", got)
	}
	for _, s := range list {
		if (s.Environment == "") != s.Legacy {
			t.Errorf("%s: environment %q legacy %v", s.Name, s.Environment, s.Legacy)
		}
	}
}

// Two deployments sharing a remote path: each prunes only its own copies,
// and neither ever deletes a legacy copy.
func TestRemotePruneOnlyThisEnvironment(t *testing.T) {
	r := &fakeRemote{files: map[string]bool{}}
	start := time.Date(2026, 10, 10, 2, 30, 0, 0, time.UTC)
	for d := 0; d < 5; d++ {
		stamp := start.AddDate(0, 0, -d).Format(stampFmt)
		r.files["core-staging-"+stamp+".db"] = true
		r.files["core-"+stamp+".db"] = true
	}
	m := managerIn(t, "prod", r, 7, 1, 1)
	set := pinnedClock(m)
	for _, ts := range []string{"2026-10-08T02:30:00Z", "2026-10-09T02:30:00Z", "2026-10-10T02:30:00Z"} {
		set(ts)
		m.Take(context.Background())
	}
	m.Upload(context.Background())

	r.mu.Lock()
	defer r.mu.Unlock()
	prod, staging, legacy := 0, 0, 0
	for n := range r.files {
		switch env, _, _ := parseName(n); env {
		case "prod":
			prod++
		case "staging":
			staging++
		case "":
			legacy++
		}
	}
	if prod != 1 || !r.files["core-prod-20261010T023000Z.db"] {
		t.Errorf("prod copies %d, want only the newest: %v", prod, r.files)
	}
	if staging != 5 || legacy != 5 {
		t.Errorf("another environment's or legacy copies pruned: staging %d legacy %d", staging, legacy)
	}
}

// A retention of 0 or less would keep nothing — on the remote, delete every
// copy. Each is raised to 1.
func TestRetentionFloorIsOne(t *testing.T) {
	r := &fakeRemote{files: map[string]bool{}}
	m := managerIn(t, "", r, 0, 0, -3)
	if m.cfg.Keep != 1 || m.cfg.RemoteDaily != 1 || m.cfg.RemoteMonthly != 1 || m.cfg.Environment != DefaultEnvironment {
		t.Fatalf("%+v", m.cfg)
	}
	set := pinnedClock(m)
	set("2026-10-09T02:30:00Z")
	m.Take(context.Background())
	set("2026-10-10T02:30:00Z")
	m.Take(context.Background())
	m.Upload(context.Background())
	if list, _ := m.List(); len(list) != 1 {
		t.Errorf("local kept %d, want 1", len(list))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.files) != 1 {
		t.Errorf("remote kept %d, want 1: %v", len(r.files), r.files)
	}
}
