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
	"sync"
	"sync/atomic"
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
		controlplane.New(reg, disp, injector, "k", nil, "k", "dashboard-key"), nil, ":0", nil, nil, nil, nil, nil, appversion.New())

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
	anon, small, staff, upload := bodylimit.Anonymous.Bytes, bodylimit.Small.Bytes, bodylimit.SignedIn.Bytes, bodylimit.Upload.Bytes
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
		// Core's own: small where anybody may send one, left unread where
		// there is nothing to send. (An answer of 401 or 404 took the body.)
		{"a plugin's registration, at the limit", "/_core/register", "", "application/json", small, 400},
		{"a plugin's registration, one over", "/_core/register", "", "application/json", small + 1, 413},
		{"a browser's report", "/_core/csp-report", "", "application/json", small, 204},
		{"a browser's report, one over", "/_core/csp-report", "", "application/json", small + 1, 413},
		{"a token is no help there", "/_core/heartbeat", "zdt_staff", "application/json", small + 1, 413},
		{"the dashboard's sign-in", "/_core/admin/login", "", "application/json", small + 1, 413},
		{"health", "/health", "", "application/json", 1, 0},
		{"health, with a token", "/health", "zdt_admin", form, 1, 0},
		{"the plugin list", "/plugins", "", "application/json", 1, 0},
		{"metrics", "/metrics", "", "application/json", 1, 0},
		{"the dashboard", "/dashboard/", "", "application/json", 1, 0},
		// The session first, then the body: refused without reading it.
		{"an admin route, nobody", "/_core/admin/plugins/x/reset-breaker", "", "application/json", staff + 1, 401},
	} {
		for _, chunked := range []bool{false, true} {
			got, body := send(c.path, c.token, c.ctype, c.size, chunked)
			if c.status == 0 { // answered, or no such POST; the body is nobody's business
				if got == 0 || got == 413 || got >= 500 {
					t.Errorf("%s, chunked %v: %d %s", c.name, chunked, got, body)
				}
				continue
			}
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

// Senders who stop one byte short hold what they sent until their time runs
// out, and the flood guard, which counts a request when it ends, sees none of
// them. What one address holds has a limit of its own, on every path; the
// others there are refused, and once they let go it is as before.
func TestBodyLimits_BodiesHeldAtOnce(t *testing.T) {
	addr := bodyRig(t)
	const n = 400
	for _, path := range []string{"/open", "/health", "/_core/csp-report", "/_core/register"} {
		runtime.GC()
		var a, z runtime.MemStats
		runtime.ReadMemStats(&a)
		size := int(bodylimit.Anonymous.Bytes)
		conns := make([]net.Conn, n)
		var sent sync.WaitGroup
		for i := range conns {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			conns[i] = conn
			sent.Go(func() {
				fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n", path, size)
				_, _ = io.Copy(conn, endless(int64(size-1)))
			})
		}
		sent.Wait()
		time.Sleep(300 * time.Millisecond)
		runtime.GC()
		runtime.ReadMemStats(&z)
		// Unlimited it is 100 MB of bodies for these 400.
		if mb := (int64(z.HeapAlloc) - int64(a.HeapAlloc)) >> 20; mb > 25 {
			t.Errorf("%s: %d senders who never finish hold %d MB", path, n, mb)
		} else {
			t.Logf("%s: %d senders who never finish hold %d MB", path, n, mb)
		}
		if path == "/open" {
			// The plugin's one place is free: nobody reached it. A stranger
			// there is told to wait, and somebody signed in is not.
			res, err := http.Post("http://"+addr+path, "application/json", strings.NewReader(strings.Repeat("x", size)))
			if err != nil || res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" {
				t.Errorf("one more from that address: %v %v", res, err)
			}
			req, _ := http.NewRequest("POST", "http://"+addr+"/in", strings.NewReader(strings.Repeat("x", size)))
			req.Header.Set("Authorization", "Bearer zdt_staff")
			if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != http.StatusOK {
				t.Errorf("somebody signed in, meanwhile: %v %v", res, err)
			}
		}
		for _, conn := range conns {
			conn.Close()
		}
		time.Sleep(300 * time.Millisecond)
		// The flood guard has counted them now, so it may say wait first.
		for try := 0; path == "/open"; try++ {
			res, err := http.Post("http://"+addr+path, "application/json", strings.NewReader(strings.Repeat("x", size)))
			if err == nil && res.StatusCode == http.StatusOK {
				break
			}
			if try == 20 {
				t.Fatalf("after they let go: %v %v", res, err)
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
}

// An answer that did not read the body does not wait for the rest of it: not
// before it is given, and not after, when net/http would read on to use the
// connection again.
func TestBodyLimits_NobodyWaitsForABodyNotRead(t *testing.T) {
	addr := bodyRig(t)
	for _, head := range []string{
		"GET /health HTTP/1.1\r\nContent-Length: 1000",
		"GET /health HTTP/1.1\r\nTransfer-Encoding: chunked",
		"GET /docs HTTP/1.1\r\nContent-Length: 1000",
		"POST /_core/register HTTP/1.1\r\nContent-Length: 100000",
		"POST /_core/admin/plugins/x/reset-breaker HTTP/1.1\r\nContent-Length: 1000",
		"POST /in HTTP/1.1\r\nContent-Length: 1000",
	} {
		t.Run(strings.ReplaceAll(head, "\r\n", " "), func(t *testing.T) {
			t.Parallel()
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
			fmt.Fprintf(conn, "%s\r\nHost: x\r\nContent-Type: application/json\r\n\r\n", head)
			res, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("no answer: %v", err)
			}
			if strings.HasPrefix(head, "GET /health") && res.StatusCode != http.StatusOK {
				t.Errorf("answer %d", res.StatusCode)
			}
			if _, err := io.Copy(io.Discard, res.Body); err != nil {
				t.Fatalf("the answer's end: %v", err)
			}
			if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
				t.Errorf("the connection is still held: %v", err)
			}
		})
	}
}

// A school's morning: three hundred phones behind one address, all in the
// middle of sending at the same moment, each a big class's register. Nobody
// is refused; the limit is on what is held, not on how many ask. The same for
// three hundred sign-in forms.
func TestBodyLimits_ASchoolBehindOneAddress(t *testing.T) {
	addr := bodyRig(t)
	const n = 300
	for _, c := range []struct {
		name, path, auth string
		size             int
	}{
		{"registers", "/in", "Authorization: Bearer zdt_staff\r\n", 20 << 10}, // about 120 students
		{"sign-ins", "/open", "", 2 << 10},
	} {
		conns := make([]net.Conn, n)
		var sent sync.WaitGroup
		for i := range conns {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
			conns[i] = conn
			sent.Go(func() {
				fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\n%sContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", c.path, c.auth, c.size)
				_, _ = io.Copy(conn, endless(int64(c.size-1)))
			})
		}
		sent.Wait()
		time.Sleep(200 * time.Millisecond) // every one is held, a byte short
		var refused atomic.Int64
		for _, conn := range conns {
			// Not in the same instant: how many a plugin is asked at once is
			// the bulkhead's business (100, and 100 in line), whoever asks.
			time.Sleep(time.Millisecond)
			sent.Go(func() {
				_, _ = conn.Write([]byte("x"))
				res, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil || res.StatusCode != http.StatusOK {
					refused.Add(1)
					t.Logf("%s: %v %v", c.name, res, err)
				}
			})
		}
		sent.Wait()
		if k := refused.Load(); k != 0 {
			t.Errorf("%s: %d of %d honest senders at one address refused", c.name, k, n)
		}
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
