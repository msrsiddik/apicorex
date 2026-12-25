package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/msrsiddik/apicorex/internal/appversion"
	"github.com/msrsiddik/apicorex/internal/auth"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/controlplane"
	"github.com/msrsiddik/apicorex/internal/dispatcher"
	"github.com/msrsiddik/apicorex/internal/openapi"
	"github.com/msrsiddik/apicorex/internal/protection"
	"github.com/msrsiddik/apicorex/internal/registry"
)

// deployRig is the real chain with an Identity and a school plugin that
// register and stop through the control plane, as their SDK does.
type deployRig struct {
	t *testing.T
	e *gin.Engine
	d *dispatcher.Dispatcher
}

func newDeployRig(t *testing.T) *deployRig {
	gin.SetMode(gin.TestMode)
	reg := registry.New()
	disp := dispatcher.New(reg, protection.NewCircuitBreaker(5, time.Minute), protection.NewBulkhead(10), config.Defaults())
	injector := openapi.NewInjector()
	cp := controlplane.New(reg, disp, injector, "k", nil, "k", "") // no secret: the dashboard is open
	s := NewHTTP(reg, disp, injector, auth.NewIntrospector(reg, "k"), auth.NewDomainResolver(reg, "k"), cp, nil, ":0",
		nil, nil, nil, nil, nil, appversion.New())
	return &deployRig{t: t, e: s.engine, d: disp}
}

func (r *deployRig) do(method, path string, body any, h map[string]string) *httptest.ResponseRecorder {
	r.t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequestWithContext(r.t.Context(), method, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range h {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.e.ServeHTTP(w, req)
	return w
}

// start registers a plugin with these routes and returns its goodbye.
func (r *deployRig) start(name, routes string) (id string, stop func()) {
	r.t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/_apicorex/manifest":
			fmt.Fprintf(w, `{"name":%q,"version":"1.0.0","routes":[%s]}`, name, routes)
		case "/internal/introspect":
			var in struct {
				TokenHash string `json:"token_hash"`
			}
			json.NewDecoder(q.Body).Decode(&in)
			if in.TokenHash != auth.HashToken("zdt_staff") {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"invalid token"}`)
				return
			}
			json.NewEncoder(w).Encode(auth.Identity{TenantID: "t", UserID: "u", UserType: "tenant_user", Permissions: []string{"*:*"}})
		default:
			fmt.Fprint(w, name+" served")
		}
	}))
	r.t.Cleanup(srv.Close)
	w := r.do("POST", "/_core/register", map[string]string{"base_url": srv.URL, "api_key": "k"}, nil)
	var out struct {
		ID    string `json:"plugin_id"`
		Token string `json:"plugin_token"`
	}
	json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusOK || out.ID == "" {
		r.t.Fatalf("register %s: %d %s", name, w.Code, w.Body)
	}
	return out.ID, func() {
		r.t.Helper()
		if w := r.do("POST", "/_core/deregister", map[string]string{"plugin_id": out.ID, "plugin_token": out.Token}, nil); w.Code != http.StatusOK {
			r.t.Fatalf("deregister %s: %d %s", name, w.Code, w.Body)
		}
	}
}

const (
	schoolRoutes   = `{"method":"GET","path":"/portal/me","public":true},{"method":"GET","path":"/school/students"}`
	identityRoutes = `{"method":"POST","path":"/accounts/refresh","public":true},{"method":"GET","path":"/me"}`
)

// A deploy must sign nobody out: from a plugin's goodbye until it is back,
// its routes answer 503, whoever asks and whatever they carry.
func TestADeploySignsNobodyOut(t *testing.T) {
	r := newDeployRig(t)
	_, stopIdentity := r.start("identity", identityRoutes)
	_, stopSchool := r.start("school", schoolRoutes)

	bearer := func(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }
	asked := []struct {
		name, method, path string
		h                  map[string]string
		up                 int
	}{
		{"a guardian's portal token", "GET", "/portal/me", bearer("szp_x"), 200},
		{"staff", "GET", "/school/students", bearer("zdt_staff"), 200},
		{"staff no longer signed in", "GET", "/school/students", bearer("zdt_old"), 401},
		{"nobody", "GET", "/school/students", nil, 401},
	}
	check := func(when string, down bool) {
		t.Helper()
		for _, q := range asked {
			w := r.do(q.method, q.path, nil, q.h)
			want := q.up
			if down {
				want = http.StatusServiceUnavailable
			}
			if w.Code != want {
				t.Errorf("%s, %s: %d %s, want %d", when, q.name, w.Code, w.Body, want)
			}
			if down && (w.Header().Get("Retry-After") != "30" || !strings.Contains(w.Body.String(), `"code":"updating"`)) {
				t.Errorf("%s, %s: %v %s", when, q.name, w.Header(), w.Body)
			}
		}
	}
	check("running", false)
	stopSchool()
	check("stopped", true)
	schoolID, _ := r.start("school", schoolRoutes)
	check("back", false)

	// Identity's own deploy: the refresh carries no Authorization header.
	if w := r.do("POST", "/accounts/refresh", nil, nil); w.Code != 200 {
		t.Fatalf("refresh: %d %s", w.Code, w.Body)
	}
	stopIdentity()
	if w := r.do("POST", "/accounts/refresh", nil, nil); w.Code != 503 || !strings.Contains(w.Body.String(), `"code":"updating"`) {
		t.Fatalf("refresh while Identity restarts: %d %s", w.Code, w.Body)
	}
	if w := r.do("GET", "/school/students", nil, bearer("zdt_unseen")); w.Code != 503 {
		t.Fatalf("a session nobody can check: %d %s", w.Code, w.Body)
	}
	r.start("identity", identityRoutes)

	// Uninstalled from the dashboard: nobody's path, at once.
	dash := func(id string) {
		t.Helper()
		if w := r.do("POST", "/_core/admin/plugins/"+id+"/deregister", nil, nil); w.Code >= 300 {
			t.Fatalf("uninstall: %d %s", w.Code, w.Body)
		}
	}
	dash(schoolID)
	if w := r.do("GET", "/school/students", nil, bearer("zdt_staff")); w.Code != http.StatusNotFound {
		t.Fatalf("uninstalled: %d %s", w.Code, w.Body)
	}
	id, stop := r.start("school", schoolRoutes)
	stop()
	dash(id)
	if w := r.do("GET", "/school/students", nil, bearer("zdt_staff")); w.Code != http.StatusNotFound {
		t.Fatalf("uninstalled after it stopped: %d %s", w.Code, w.Body)
	}
}

// A crash says no goodbye: the next start evicts the old instance, and the
// path is served all along or refused as the plugin's, never as nobody's.
func TestAPluginThatCrashedIsReplaced(t *testing.T) {
	r := newDeployRig(t)
	r.start("identity", identityRoutes)
	first, _ := r.start("school", schoolRoutes)
	second, _ := r.start("school", schoolRoutes)
	if first == second {
		t.Fatal("same instance")
	}
	if w := r.do("GET", "/portal/me", nil, nil); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
