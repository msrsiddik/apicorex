package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/msrsiddik/apicorex/internal/auth"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/dispatcher"
)

type oneURL string

func (u oneURL) GetBaseURL(string) (string, bool) { return string(u), true }

// A login closed by somebody else is refused on its next request, not when
// Core's 30 second cache runs out: the plugin names the person on its answer.
func TestForgetUser_TheNextRequestAsksIdentityAgain(t *testing.T) {
	var closed atomic.Bool
	var asked atomic.Int32
	identity := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if closed.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid token"})
			return
		}
		_ = json.NewEncoder(w).Encode(auth.Identity{TenantID: "t_1", UserID: "u_teacher", UserType: "tenant_user"})
	}))
	defer identity.Close()
	intro := auth.NewIntrospector(oneURL(identity.URL), "k")
	resolve := func() error { _, err := intro.Resolve(t.Context(), "hash"); return err }

	name := "u_teacher"
	plugin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(dispatcher.HeaderForgetUser, name)
	}))
	defer plugin.Close()
	d := dispatcher.New(nil, nil, nil, config.Config{})
	d.SetForgetUser(intro.ForgetUser)
	target, _ := url.Parse(plugin.URL)
	gin.SetMode(gin.ReleaseMode)
	through := func() *http.Response {
		w := httptest.NewRecorder()
		d.ProxyFor(target).ServeHTTP(w, httptest.NewRequest("POST", "/staff/s1/status", nil))
		return w.Result()
	}

	if err := resolve(); err != nil {
		t.Fatal(err)
	}
	closed.Store(true)
	if err := resolve(); err != nil || asked.Load() != 1 {
		t.Fatalf("the cache should still answer: %v, asked %d", err, asked.Load())
	}
	name = "u_somebody_else"
	through()
	if err := resolve(); err != nil {
		t.Fatalf("another person's change ended this session's answer: %v", err)
	}
	name = "u_teacher"
	if got := through().Header.Get(dispatcher.HeaderForgetUser); got != "" {
		t.Errorf("the header went out to the browser: %q", got)
	}
	if err := resolve(); err == nil {
		t.Error("a closed login still opens Core")
	}
}

// An answer Identity gave before the change, arriving after it, is not kept.
func TestForgetUser_ALateAnswerIsNotKept(t *testing.T) {
	var intro *auth.Introspector
	var n atomic.Int32
	identity := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			intro.ForgetUser("u_teacher") // closed while this answer is on its way
			_ = json.NewEncoder(w).Encode(auth.Identity{UserID: "u_teacher"})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid token"})
	}))
	defer identity.Close()
	intro = auth.NewIntrospector(oneURL(identity.URL), "k")
	_, _ = intro.Resolve(t.Context(), "hash")
	if _, err := intro.Resolve(t.Context(), "hash"); err == nil {
		t.Error("the answer from before the change was remembered")
	}
}
