package server

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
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

// The log names what was asked by its route, and holds nothing a person sent:
// not in the address, not in a header, however the request ends. Core runs in
// a process of its own, and the test reads all that process wrote.
func TestLogHoldsNothingSent(t *testing.T) {
	const child = "APICOREX_TEST_LOG_CHILD"
	if os.Getenv(child) != "" {
		sendAll(t)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestLogHoldsNothingSent$")
	cmd.Env = append(os.Environ(), child+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if i := bytes.Index(bytes.ToLower(out), []byte("zqsent")); i >= 0 {
		t.Errorf("the log holds what was sent: …%s", out[max(0, i-200):min(len(out), i+60)])
	}
	for _, want := range []string{
		"[http] GET /panel/people/:x: the answer was broken off",
		`"path":"/open/:token","status":200`,
		`"path":"/panel/:x/edit","status":200`,
		"[proxy] error proxying GET /cut/:token: ",
		"[http] GET /zz/:id: panic recovered: ",
		"[http] GET (no route): panic recovered: ",
	} {
		if !bytes.Contains(out, []byte(want)) {
			t.Errorf("no line %q in\n%s", want, out)
		}
	}
}

func sendAll(t *testing.T) {
	plugin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.URL.Path == "/_apicorex/manifest":
			fmt.Fprint(w, `{"name":"p","version":"1","routes":[{"method":"GET","path":"/panel/*","public":true},`+
				`{"method":"GET","path":"/open/:token","public":true},{"method":"GET","path":"/cut/:token","public":true}]}`)
		case strings.HasPrefix(q.URL.Path, "/cut/"):
			panic(http.ErrAbortHandler)
		case q.URL.Path == "/panel/people/zqsent-3":
			for range 400 {
				if _, err := w.Write(bytes.Repeat([]byte("x"), 1<<16)); err != nil {
					return
				}
				time.Sleep(time.Millisecond)
			}
		}
	}))
	defer plugin.Close()

	reg := registry.New()
	disp := dispatcher.New(reg, protection.NewCircuitBreaker(5, time.Minute), protection.NewBulkhead(5), config.Defaults())
	injector := openapi.NewInjector()
	s := NewHTTP(reg, disp, injector, auth.NewIntrospector(reg, "k"), auth.NewDomainResolver(reg, "k"),
		controlplane.New(reg, disp, injector, "k", nil, "k", "dashboard-key"), nil, ":0", nil, nil, nil, nil, nil, appversion.New())
	done := make(chan struct{})
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/panel/people/zqsent-3" {
			defer close(done)
		}
		s.engine.ServeHTTP(w, q)
	}))
	defer core.Close()
	res, err := http.Post(core.URL+"/_core/register", "application/json", strings.NewReader(fmt.Sprintf(`{"base_url":%q,"api_key":"k"}`, plugin.URL)))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("register: %v %v", res, err)
	}
	res.Body.Close()

	to := core
	send := func(path string, leave bool) {
		t.Helper()
		conn, err := net.Dial("tcp", to.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(conn, "GET %s?q=zqsent-search HTTP/1.1\r\nHost: zqsent.example\r\nCookie: session=zqsent-session\r\n"+
			"DPoP: zqsent-proof\r\nX-Other: zqsent-other\r\nUser-Agent: zqsent-agent\r\nConnection: close\r\n\r\n", path)
		if leave {
			if _, err := io.ReadFull(conn, make([]byte, 1<<17)); err != nil {
				t.Fatal(err)
			}
			return
		}
		if _, err := io.Copy(io.Discard, conn); err != nil {
			t.Fatal(err)
		}
	}
	send("/panel/people/zqsent-3", true)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Core did not end the answer nobody reads")
	}
	send("/open/zqsent-token-1", false)
	send("/panel/zqsent@example.com/edit", false)
	send("/cut/zqsent-token-2", false)

	// A fault of Core's own, in a route and outside any.
	e := gin.New()
	e.Use(recovered)
	e.GET("/zz/:id", func(*gin.Context) { panic("a fault in Core") })
	e.NoRoute(func(*gin.Context) { panic("another") })
	to = httptest.NewServer(e)
	defer to.Close()
	send("/zz/zqsent-id", false)
	send("/zqsent-nowhere", false)
}
