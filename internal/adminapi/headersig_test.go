package adminapi

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/headersig"
	"github.com/msrsiddik/apicorex/internal/registry"
	"github.com/msrsiddik/apicorex/internal/store"
)

type signingRegistry struct {
	fakeRegistry
	sig map[string]registry.SigningState
}

func (f signingRegistry) SigningByName(name string) (registry.SigningState, bool) {
	st, ok := f.sig[name]
	return st, ok
}

func newSigningHarness(t *testing.T, writable, withKey bool, sig map[string]registry.SigningState) (*harness, *headersig.Holder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	var key []byte
	if withKey {
		key = make([]byte, 32)
		for i := range key {
			key[i] = byte(i)
		}
	}
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "core.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	names := make([]string, 0, len(sig))
	state := map[string][]any{}
	for n := range sig {
		names = append(names, n)
		state[n] = []any{"core", int64(1)}
	}
	reg := signingRegistry{fakeRegistry: fakeRegistry{names: names, state: state}, sig: sig}
	h := New(st, reg, writable, &fakeProber{})
	holder := &headersig.Holder{}
	if withKey {
		s, info, err := st.HeaderSigner(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		holder.Set(s)
		h.SetHeaderSigning(holder, info, true)
	} else {
		priv, _ := headersig.GenerateKey()
		s, _ := headersig.NewSigner(priv)
		holder.Set(s)
		h.SetHeaderSigning(holder, store.SigningKeyInfo{KID: s.KID()}, false)
	}
	e := gin.New()
	h.Mount(e.Group("/_core/admin"))
	return &harness{engine: e, store: st}, holder
}

func TestHeaderSigningScreen(t *testing.T) {
	h, holder := newSigningHarness(t, true, true, map[string]registry.SigningState{
		"schoolyze":  {Mode: "report", Verified: 10},
		"accounting": {},
	})
	code, out, body := h.do(t, http.MethodGet, "/_core/admin/header-signing", nil)
	if code != http.StatusOK || out["mode"] != "report" || out["persisted"] != true {
		t.Fatalf("%d %s", code, body)
	}
	if key, _ := out["key"].(map[string]any); key["kid"] != holder.Get().KID() {
		t.Fatalf("key = %v", out["key"])
	}
	plugins, _ := out["plugins"].([]any)
	if len(plugins) != 2 {
		t.Fatalf("plugins = %v", plugins)
	}
	acc := plugins[0].(map[string]any)
	if acc["plugin"] != "accounting" || acc["verifies"] != false {
		t.Fatalf("a plugin that reports nothing must show as not verifying: %v", acc)
	}
}

func TestEnforceRefusedWhilePluginsFail(t *testing.T) {
	h, _ := newSigningHarness(t, true, true, map[string]registry.SigningState{
		"schoolyze": {Mode: "report", Verified: 10, Failed: 2, LastFailure: "bad signature"},
	})
	code, out, _ := h.do(t, http.MethodPut, "/_core/admin/header-signing/mode", map[string]any{"mode": "enforce"})
	if code != http.StatusConflict {
		t.Fatalf("enforce with a failing plugin: %d %v", code, out)
	}
	if code, _, _ := h.do(t, http.MethodPut, "/_core/admin/header-signing/mode", map[string]any{"mode": "enforce", "force": true}); code != http.StatusOK {
		t.Fatalf("forced: %d", code)
	}
	if m, _ := h.store.HeaderSigningMode(context.Background()); m != headersig.ModeEnforce {
		t.Fatalf("mode = %s", m)
	}
	if code, _, _ := h.do(t, http.MethodPut, "/_core/admin/header-signing/mode", map[string]any{"mode": "off"}); code != http.StatusBadRequest {
		t.Fatalf("invalid mode: %d", code)
	}
}

func TestRotateSwapsTheSigner(t *testing.T) {
	h, holder := newSigningHarness(t, true, true, map[string]registry.SigningState{})
	before := holder.Get().KID()
	code, out, body := h.do(t, http.MethodPost, "/_core/admin/header-signing/rotate", nil)
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	after := holder.Get().KID()
	key, _ := out["key"].(map[string]any)
	if after == before || key["kid"] != after || key["previous_kid"] != before {
		t.Fatalf("before %s after %s reply %v", before, after, key)
	}
}

func TestRotateRefusedForMemoryKey(t *testing.T) {
	h, _ := newSigningHarness(t, true, false, map[string]registry.SigningState{})
	if code, _, _ := h.do(t, http.MethodPost, "/_core/admin/header-signing/rotate", nil); code != http.StatusConflict {
		t.Fatalf("rotate an in-memory key: %d", code)
	}
}

func TestSigningWritesNeedLogin(t *testing.T) {
	h, _ := newSigningHarness(t, false, true, map[string]registry.SigningState{})
	if code, _, _ := h.do(t, http.MethodPut, "/_core/admin/header-signing/mode", map[string]any{"mode": "enforce", "force": true}); code != http.StatusForbidden {
		t.Fatalf("mode without login: %d", code)
	}
	if code, _, _ := h.do(t, http.MethodPost, "/_core/admin/header-signing/rotate", nil); code != http.StatusForbidden {
		t.Fatalf("rotate without login: %d", code)
	}
}

type callsRegistry struct {
	fakeRegistry
	calls map[string]map[string]int64
}

func (f callsRegistry) InternalCallsByName(name string) (map[string]int64, bool) {
	c, ok := f.calls[name]
	return c, ok
}

func TestSharedKeyOffBlockedByInternalUse(t *testing.T) {
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "core.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	reg := callsRegistry{
		fakeRegistry: fakeRegistry{names: []string{"identity", "accounting"}, state: map[string][]any{
			"identity": {"core", int64(1), "own"}, "accounting": {"core", int64(1), "own"},
		}},
		calls: map[string]map[string]int64{
			"identity":   {"schoolyze": 3},      // never had Core's signed introspection
			"accounting": {"shared": 4, "x": 1}, // still called with the shared key
		},
	}
	gin.SetMode(gin.TestMode)
	e := gin.New()
	New(st, reg, true, &fakeProber{}).Mount(e.Group("/_core/admin"))
	h := &harness{engine: e, store: st}
	code, out, body := h.do(t, http.MethodPut, "/_core/admin/shared-key", map[string]any{"accept": false})
	if code != http.StatusConflict {
		t.Fatalf("%d %s", code, body)
	}
	got := fmt.Sprint(out["still_on_shared"])
	for _, want := range []string{"accounting's internal routes were called with it 4 times", "identity has not yet accepted Core's signed introspection"} {
		if !strings.Contains(got, want) {
			t.Errorf("blockers %s lack %q", got, want)
		}
	}
	reg.calls["identity"]["core"] = 9
	reg.calls["accounting"]["shared"] = 0
	if code, _, body := h.do(t, http.MethodPut, "/_core/admin/shared-key", map[string]any{"accept": false}); code != http.StatusOK {
		t.Fatalf("nothing in the way: %d %s", code, body)
	}
}
