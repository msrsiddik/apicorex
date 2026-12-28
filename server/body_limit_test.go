package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/msrsiddik/apicorex/internal/appversion"
	"github.com/msrsiddik/apicorex/internal/auth"
	"github.com/msrsiddik/apicorex/internal/bodylimit"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/controlplane"
	"github.com/msrsiddik/apicorex/internal/dispatcher"
	"github.com/msrsiddik/apicorex/internal/openapi"
	"github.com/msrsiddik/apicorex/internal/protection"
	"github.com/msrsiddik/apicorex/internal/registry"
)

// endless is a body of n bytes that is never held anywhere.
func endless(n int64) io.Reader { return io.LimitReader(ones{}, n) }

type ones struct{}

func (ones) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = '1'
	}
	return len(p), nil
}

// bodyRig is Core listening on a real port, with one plugin that says how much
// it was sent (Identity, which Core also asks who a token is). The breaker opens at the first failure.
func bodyRig(t *testing.T) (addr string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	reg := registry.New()
	disp := dispatcher.New(reg, protection.NewCircuitBreaker(1, time.Minute), protection.NewBulkhead(1), config.Defaults())
	injector := openapi.NewInjector()
	s := NewHTTP(reg, disp, injector, auth.NewIntrospector(reg, "k"), auth.NewDomainResolver(reg, "k"),
		controlplane.New(reg, disp, injector, "k", nil, "k", ""), nil, ":0", nil, nil, nil, nil, nil, appversion.New())

	plugin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/_apicorex/manifest":
			fmt.Fprint(w, `{"name":"identity","version":"1","routes":[{"method":"POST","path":"/open","public":true},{"method":"POST","path":"/in"},{"method":"POST","path":"/long"}]}`)
		case "/internal/introspect":
			var in struct {
				TokenHash string `json:"token_hash"`
			}
			_ = json.NewDecoder(q.Body).Decode(&in)
			id := auth.Identity{TenantID: "t", UserID: "u", UserType: "tenant_user", Permissions: []string{"*:*"}}
			switch in.TokenHash {
			case auth.HashToken("zdt_staff"):
			case auth.HashToken("zdt_admin"):
				id = auth.Identity{UserID: "a", UserType: "platform_admin"}
			default:
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"invalid token"}`)
				return
			}
			_ = json.NewEncoder(w).Encode(id)
		default:
			n, err := io.Copy(io.Discard, q.Body)
			if err != nil {
				panic(http.ErrAbortHandler)
			}
			if q.URL.Path == "/long" {
				select {
				case <-time.After(600 * time.Millisecond):
				case <-q.Context().Done():
					return
				}
			}
			fmt.Fprintf(w, "got %d", n)
		}
	}))
	t.Cleanup(plugin.Close)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.httpSrv.Serve(l) }()
	t.Cleanup(func() { _ = s.httpSrv.Close() })
	addr = l.Addr().String()
	res, err := http.Post("http://"+addr+"/_core/register", "application/json", strings.NewReader(fmt.Sprintf(`{"base_url":%q,"api_key":"k"}`, plugin.URL)))
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("register: %v %v", res, err)
	}
	res.Body.Close()
	return addr
}

func TestBodyLimits(t *testing.T) {
	addr := bodyRig(t)
	const form = "multipart/form-data; boundary=x"
	send := func(path, token, ctype string, size int64, chunked bool) (int, string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), "POST", "http://"+addr+path, endless(size))
		if !chunked {
			req.ContentLength = size
		}
		req.Header.Set("Content-Type", ctype)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			// The server may hang up on the rest of a body it refused.
			return 0, err.Error()
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	anon, staff, upload := bodylimit.Anonymous.Bytes, bodylimit.SignedIn.Bytes, bodylimit.Upload.Bytes
	for _, c := range []struct {
		name, path, token, ctype string
		size                     int64
		status                   int
	}{
		{"anonymous, at the limit", "/open", "", "application/json", anon, 200},
		{"anonymous, one over", "/open", "", "application/json", anon + 1, 413},
		{"anonymous file", "/open", "", form, anon + 1, 413},
		{"made-up token", "/open", "zdt_no", "application/json", anon + 1, 413},
		{"signed in, at the limit", "/in", "zdt_staff", "application/json", staff, 200},
		{"signed in, one over", "/in", "zdt_staff", "application/json", staff + 1, 413},
		{"upload, at the limit", "/in", "zdt_staff", form, upload, 200},
		{"upload, one over", "/in", "zdt_staff", form, upload + 1, 413},
		{"upload on a public route", "/open", "zdt_staff", form, upload, 200},
		{"operator's file", "/in", "zdt_admin", form, 3 * upload, 200},
		{"operator's json", "/in", "zdt_admin", "application/json", staff + 1, 413},
		{"nobody, on a closed route", "/in", "", "application/json", anon + 1, 401},
		{"Core's own", "/_core/register", "", "application/json", bodylimit.Own.Bytes + 1, 413},
	} {
		for _, chunked := range []bool{false, true} {
			got, body := send(c.path, c.token, c.ctype, c.size, chunked)
			if got == 0 && c.status == 413 && chunked {
				t.Logf("%s, chunked: hung up on (%s)", c.name, body)
				continue
			}
			if got != c.status {
				t.Errorf("%s, chunked %v: %d %s, want %d", c.name, chunked, got, body, c.status)
			}
			if got == 200 && body != fmt.Sprintf("got %d", c.size) {
				t.Errorf("%s, chunked %v: the plugin %s of %d", c.name, chunked, body, c.size)
			}
			if got == 413 && !strings.Contains(body, `"code":"body_too_large"`) {
				t.Errorf("%s: 413 says %s", c.name, body)
			}
		}
	}
	if got, _ := send("/open", "", "application/json", 2, false); got != 200 {
		t.Errorf("after the refusals: %d. The breaker counted the callers' bodies", got)
	}
}

// The attack itself: many large bodies at once, from nobody, cost next to
// nothing.
func TestBodyLimits_AFloodOfLargeBodiesCostsLittle(t *testing.T) {
	addr := bodyRig(t)
	var a, z runtime.MemStats
	runtime.ReadMemStats(&a)
	done := make(chan struct{})
	for range 20 {
		go func() {
			defer func() { done <- struct{}{} }()
			req, _ := http.NewRequest("POST", "http://"+addr+"/open", endless(100<<20))
			if res, err := http.DefaultClient.Do(req); err == nil {
				if res.StatusCode != http.StatusRequestEntityTooLarge {
					t.Errorf("answer %d", res.StatusCode)
				}
				res.Body.Close()
			}
		}()
	}
	for range 20 {
		<-done
	}
	runtime.ReadMemStats(&z)
	if mb := (z.TotalAlloc - a.TotalAlloc) >> 20; mb > 100 {
		t.Errorf("20 bodies of 100 MB allocated %d MB", mb)
	} else {
		t.Logf("20 bodies of 100 MB allocated %d MB", mb)
	}
}

func TestBodyLimits_SlowSenders(t *testing.T) {
	anon, up := bodylimit.Anonymous, bodylimit.Upload
	defer func() { bodylimit.Anonymous, bodylimit.Upload = anon, up }()
	bodylimit.Anonymous.Within, bodylimit.Upload.Within = 300*time.Millisecond, 300*time.Millisecond
	addr := bodyRig(t)

	begin := func(head string) net.Conn {
		t.Helper()
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		fmt.Fprint(conn, head)
		return conn
	}
	status := func(conn net.Conn) int {
		t.Helper()
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode
	}
	slow := begin("POST /open HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nab")
	// The plugin has room for one: a dawdling body must not be holding it.
	res, err := http.Post("http://"+addr+"/open", "application/json", strings.NewReader("{}"))
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("beside a slow sender: %v %v", res, err)
	}
	res.Body.Close()
	if got := status(slow); got != http.StatusRequestTimeout {
		t.Errorf("a body that never ends: %d", got)
	}
	// A streamed one that stops is the caller's doing too: 408, and the
	// plugin's breaker stays closed.
	file := begin("POST /in HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer zdt_staff\r\nContent-Type: multipart/form-data; boundary=x\r\nContent-Length: 100\r\n\r\nab")
	if got := status(file); got != http.StatusRequestTimeout {
		t.Errorf("an upload that never ends: %d", got)
	}
	// Answers that take longer than the body was given.
	for _, ctype := range []string{"application/json", "multipart/form-data; boundary=x"} {
		req, _ := http.NewRequest("POST", "http://"+addr+"/long", strings.NewReader("{}"))
		req.Header.Set("Content-Type", ctype)
		req.Header.Set("Authorization", "Bearer zdt_staff")
		res, err := http.DefaultClient.Do(req)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("a long answer to %s: %v %v", ctype, res, err)
		}
		res.Body.Close()
	}
}

// A connection that never finishes its headers is closed.
func TestUnfinishedHeadersAreHungUpOn(t *testing.T) {
	s := NewHTTP(registry.New(), dispatcher.New(registry.New(), protection.NewCircuitBreaker(1, time.Minute), protection.NewBulkhead(1), config.Defaults()),
		openapi.NewInjector(), nil, nil, controlplane.New(registry.New(), nil, openapi.NewInjector(), "k", nil, "k", ""), nil, ":0", nil, nil, nil, nil, nil, nil)
	if s.httpSrv.ReadHeaderTimeout <= 0 || s.httpSrv.IdleTimeout <= 2*time.Minute {
		t.Errorf("header timeout %v, idle timeout %v", s.httpSrv.ReadHeaderTimeout, s.httpSrv.IdleTimeout)
	}
}
