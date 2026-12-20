package controlplane

import (
	"context"
	"net/http"
	"testing"

	"github.com/msrsiddik/apicorex/internal/headersig"
)

func TestRegisterAndHeartbeatAdvertiseSigning(t *testing.T) {
	h := newCPHarness(t, nil, true)
	priv, _ := headersig.GenerateKey()
	s, _ := headersig.NewSigner(priv)
	holder := &headersig.Holder{}
	holder.Set(s)
	h.cp.SetHeaderSigner(holder)

	code, out := h.registerWith("schoolyze", "plugin-key")
	if code != http.StatusOK {
		t.Fatalf("register: %d %v", code, out)
	}
	adv, _ := out["header_signing"].(map[string]any)
	if adv == nil || adv["mode"] != headersig.ModeReport {
		t.Fatalf("register advert = %v", out["header_signing"])
	}
	keys, _ := adv["keys"].([]any)
	if len(keys) != 1 || keys[0].(map[string]any)["kid"] != s.KID() {
		t.Fatalf("advertised keys = %v", keys)
	}

	if err := h.store.SetHeaderSigningMode(context.Background(), headersig.ModeEnforce, "ops"); err != nil {
		t.Fatal(err)
	}
	code, hb := h.post("/_core/heartbeat", map[string]any{
		"plugin_id": out["plugin_id"], "plugin_token": out["plugin_token"],
		"header_signing": map[string]any{"mode": "report", "verified": 12, "failed": 1, "last_failure": "bad signature"},
	})
	if code != http.StatusOK {
		t.Fatalf("heartbeat: %d %v", code, hb)
	}
	if adv, _ := hb["header_signing"].(map[string]any); adv == nil || adv["mode"] != headersig.ModeEnforce {
		t.Fatalf("heartbeat advert = %v", hb["header_signing"])
	}
	st, ok := h.reg.SigningByName("schoolyze")
	if !ok || st.Verified != 12 || st.Failed != 1 || st.LastFailure != "bad signature" || st.Mode != "report" {
		t.Fatalf("recorded = %+v %v", st, ok)
	}
}

func TestNoSignerNoAdvert(t *testing.T) {
	h := newCPHarness(t, nil, true)
	_, out := h.registerWith("schoolyze", "plugin-key")
	if _, ok := out["header_signing"]; ok {
		t.Fatalf("advert without a signer: %v", out["header_signing"])
	}
}

func TestRepliesCarryAcceptSharedAndRecordInternalCalls(t *testing.T) {
	h := newCPHarness(t, nil, true)
	_, out := h.registerWith("identity", "plugin-key")
	if out["accept_shared_key"] != true {
		t.Fatalf("register reply accept_shared_key = %v", out["accept_shared_key"])
	}
	if err := h.store.SetAcceptSharedKey(context.Background(), false, "ops"); err != nil {
		t.Fatal(err)
	}
	_, hb := h.post("/_core/heartbeat", map[string]any{
		"plugin_id": out["plugin_id"], "plugin_token": out["plugin_token"],
		"internal_calls": map[string]any{"core": 5, "shared": 2},
	})
	if hb["accept_shared_key"] != false {
		t.Fatalf("heartbeat reply accept_shared_key = %v", hb["accept_shared_key"])
	}
	calls, _ := h.reg.InternalCallsByName("identity")
	if calls["core"] != 5 || calls["shared"] != 2 {
		t.Fatalf("recorded = %v", calls)
	}
}
