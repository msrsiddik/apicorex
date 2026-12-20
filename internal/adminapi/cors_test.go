package adminapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/middleware"
	"github.com/msrsiddik/apicorex/internal/store"
)

func newCORSHarness(t *testing.T, writable bool, env []string) (*harness, *middleware.CORSPolicy) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "core.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h := New(st, fakeRegistry{state: map[string][]any{}}, writable, &fakeProber{})
	policy := middleware.NewCORSPolicy(env)
	h.SetCORS(policy, env)
	e := gin.New()
	h.Mount(e.Group("/_core/admin"))
	return &harness{engine: e, store: st}, policy
}

func allowed(p *middleware.CORSPolicy, origin string) string {
	e := gin.New()
	e.Use(middleware.CORS(p))
	e.GET("/x", func(c *gin.Context) {})
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.Header.Set("Origin", origin)
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	return w.Header().Get("Access-Control-Allow-Origin")
}

// Origins saved on the dashboard join the deployment's and apply at once;
// the deployment's stay whatever the dashboard saves.
func TestCORSScreenSavesAndApplies(t *testing.T) {
	h, policy := newCORSHarness(t, true, []string{"http://localhost:8081"})
	code, out, body := h.do(t, http.MethodGet, "/_core/admin/cors", nil)
	if code != http.StatusOK || len(out["effective"].([]any)) != 1 || out["any"] != false {
		t.Fatalf("%d %s", code, body)
	}
	code, out, body = h.do(t, http.MethodPut, "/_core/admin/cors", map[string]any{
		"origins": []string{"HTTPS://Panel.Example.com/", "https://panel.example.com", ""},
	})
	if code != http.StatusOK {
		t.Fatalf("save: %d %s", code, body)
	}
	if saved := out["saved"].([]any); len(saved) != 1 || saved[0] != "https://panel.example.com" {
		t.Fatalf("saved = %v", saved)
	}
	if allowed(policy, "https://panel.example.com") == "" || allowed(policy, "http://localhost:8081") == "" {
		t.Fatal("the saved list did not reach the policy, or dropped the deployment's")
	}
	// Removing everything the dashboard added keeps the deployment's.
	if code, _, _ := h.do(t, http.MethodPut, "/_core/admin/cors", map[string]any{"origins": []string{}}); code != http.StatusOK {
		t.Fatalf("clear: %d", code)
	}
	if allowed(policy, "https://panel.example.com") != "" || allowed(policy, "http://localhost:8081") == "" {
		t.Fatal("after clearing")
	}
	if got, _ := h.store.CORSOrigins(context.Background()); len(got) != 0 {
		t.Fatalf("store = %v", got)
	}
}

// A typo is refused whole, naming it, and changes nothing.
func TestCORSScreenRefusesWhatIsNotAnOrigin(t *testing.T) {
	h, policy := newCORSHarness(t, true, nil)
	code, out, _ := h.do(t, http.MethodPut, "/_core/admin/cors", map[string]any{
		"origins": []string{"https://ok.example", "https://bad.example/app", "null"},
	})
	msg, _ := out["error"].(string)
	if code != http.StatusBadRequest || !strings.Contains(msg, "bad.example/app") || !strings.Contains(msg, "null") {
		t.Fatalf("%d %v", code, out)
	}
	if allowed(policy, "https://ok.example") != "" {
		t.Fatal("a refused save still applied part of the list")
	}
}

func TestCORSWritesNeedLogin(t *testing.T) {
	h, _ := newCORSHarness(t, false, nil)
	if code, _, _ := h.do(t, http.MethodPut, "/_core/admin/cors", map[string]any{"origins": []string{"*"}}); code != http.StatusForbidden {
		t.Fatalf("save without login: %d", code)
	}
}
