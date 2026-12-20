package clientaddr

import (
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func req(remote string, xff ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = remote
	for _, v := range xff {
		r.Header.Add("X-Forwarded-For", v)
	}
	return r
}

// With nothing in front of Core the socket is the caller, whatever the header
// says; with proxies, the entry they wrote — never one further left.
func TestIPReadsOnlyWhatTrustedProxiesWrote(t *testing.T) {
	cases := []struct {
		hops   int
		remote string
		xff    []string
		want   string
	}{
		{0, "203.0.113.5:4000", []string{"1.2.3.4"}, "203.0.113.5"},
		{1, "127.0.0.1:5000", []string{"1.2.3.4, 198.51.100.7"}, "198.51.100.7"},
		{1, "127.0.0.1:5000", []string{"1.2.3.4", "198.51.100.7"}, "198.51.100.7"},
		{2, "127.0.0.1:5000", []string{"9.9.9.9, 198.51.100.8, 10.0.0.2"}, "198.51.100.8"},
		{2, "127.0.0.1:5000", []string{"10.0.0.2"}, "127.0.0.1"},            // too short: the socket
		{1, "127.0.0.1:5000", []string{"not-an-ip"}, "127.0.0.1"},           // nothing parsed
		{1, "127.0.0.1:5000", []string{"[2001:db8::1]:443"}, "2001:db8::1"}, // bracketed v6 with port
		{1, "[::1]:5000", nil, "::1"},
	}
	for _, c := range cases {
		r := &Resolver{Hops: c.hops}
		if got := r.IP(req(c.remote, c.xff...)); got != c.want {
			t.Errorf("hops %d, remote %s, xff %v: got %q, want %q", c.hops, c.remote, c.xff, got, c.want)
		}
	}
}

func TestParseHops(t *testing.T) {
	for in, want := range map[string]int{"": 0, "0": 0, " 1 ": 1, "2": 2} {
		if got, err := ParseHops(in); err != nil || got != want {
			t.Errorf("ParseHops(%q) = %d, %v", in, got, err)
		}
	}
	for _, bad := range []string{"-1", "x", "6", "1.5"} {
		if _, err := ParseHops(bad); err == nil {
			t.Errorf("ParseHops(%q) accepted", bad)
		}
	}
}

const sample = "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.\n" +
	"1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n" +
	"37.111.192.0\t37.111.208.255\t24389\tBD\tGRAMEENPHONE-AS-AP - GrameenPhone Ltd.\n" +
	"2001:db8::\t2001:db8::ffff\t64500\tZZ\tEXAMPLE-V6\n"

func writeTable(t *testing.T, gz bool, body string) string {
	t.Helper()
	dir := t.TempDir()
	if !gz {
		p := filepath.Join(dir, "ip2asn.tsv")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := filepath.Join(dir, "ip2asn.tsv.gz")
	f, _ := os.Create(p)
	w := gzip.NewWriter(f)
	_, _ = w.Write([]byte(body))
	_ = w.Close()
	_ = f.Close()
	return p
}

func TestTableLookup(t *testing.T) {
	for _, gz := range []bool{false, true} {
		tb, err := Load(writeTable(t, gz, sample))
		if err != nil {
			t.Fatal(err)
		}
		for ip, want := range map[string]uint32{
			"37.111.200.9": 24389, "1.0.0.1": 13335, "1.0.2.1": 0, "8.8.8.8": 0,
			"2001:db8::42": 64500, "2001:db9::1": 0, "nonsense": 0,
		} {
			if got, _ := tb.Lookup(ip); got != want {
				t.Errorf("gz=%v Lookup(%s) = %d, want %d", gz, ip, got, want)
			}
		}
		if _, name := tb.Lookup("37.111.192.0"); !strings.Contains(name, "GrameenPhone") {
			t.Errorf("name %q", name)
		}
	}
	if _, err := Load(writeTable(t, false, "garbage\n")); err == nil {
		t.Error("loaded a file with no ranges")
	}
	var nilTable *Table
	if asn, _ := nilTable.Lookup("1.0.0.1"); asn != 0 {
		t.Error("nil table answered")
	}
}

func TestWatchReloadsAChangedFile(t *testing.T) {
	p := writeTable(t, false, sample)
	tb, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tb.Watch(ctx, p, 20*time.Millisecond)
	_ = os.WriteFile(p, []byte("8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n"), 0o600)
	future := time.Now().Add(time.Minute)
	_ = os.Chtimes(p, future, future)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if asn, _ := tb.Lookup("8.8.8.8"); asn == 15169 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("changed file not reloaded")
}

// The plugin gets the caller under Core's headers; whatever the client sent
// in those names is replaced.
func TestMiddlewareSetsTheHeadersAndContext(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tb, _ := Load(writeTable(t, false, sample))
	r := &Resolver{Hops: 1, ASNs: tb}
	e := gin.New()
	var seen http.Header
	var addr Addr
	e.Use(r.Resolve(), PassHeaders())
	e.GET("/", func(c *gin.Context) { seen = c.Request.Header.Clone(); addr = Of(c) })
	rq := req("127.0.0.1:1", "6.6.6.6, 37.111.200.9")
	rq.Header.Set(HeaderASN, "13335")
	e.ServeHTTP(httptest.NewRecorder(), rq)
	if seen.Get(HeaderIP) != "37.111.200.9" || seen.Get(HeaderASN) != "24389" {
		t.Errorf("headers %q %q", seen.Get(HeaderIP), seen.Get(HeaderASN))
	}
	if addr.IP != "37.111.200.9" || addr.ASN != 24389 {
		t.Errorf("context %+v", addr)
	}
	rq = req("127.0.0.1:1", "8.8.8.8")
	rq.Header.Set(HeaderASN, "13335")
	e.ServeHTTP(httptest.NewRecorder(), rq)
	if seen.Get(HeaderASN) != "" {
		t.Errorf("a caller's ASN header survived: %q", seen.Get(HeaderASN))
	}
}

func TestEngineStopsClientIPTrustingTheHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)
	e := gin.New()
	Engine(e)
	var got string
	e.GET("/", func(c *gin.Context) { got = c.ClientIP() })
	e.ServeHTTP(httptest.NewRecorder(), req("203.0.113.9:1", "1.2.3.4"))
	if got != "203.0.113.9" {
		t.Errorf("c.ClientIP() = %q", got)
	}
}

// The real file, when present (data/asn is git-ignored): loads, and finds a
// Bangladeshi operator.
func TestRealDataWhenPresent(t *testing.T) {
	p := filepath.Join("..", "..", "data", "asn", "ip2asn-combined.tsv.gz")
	if _, err := os.Stat(p); err != nil {
		t.Skip("no ASN data file")
	}
	tb, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if asn, _ := tb.Lookup("37.111.200.9"); asn != 24389 {
		t.Errorf("Grameenphone address → AS%d", asn)
	}
	n4, n6 := tb.Size()
	t.Logf("%d IPv4, %d IPv6 ranges", n4, n6)
}

// Behind a proxy Core was not told about, every caller arrives from the
// proxy's address; that is flagged rather than treated as one caller. A
// public peer with the header is just a caller who sent one.
func TestUnattributedWhenAProxyWasNotConfigured(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		hops   int
		remote string
		xff    string
		want   bool
	}{
		{0, "172.17.0.1:1", "203.0.113.9", true},
		{0, "127.0.0.1:1", "203.0.113.9", true},
		{0, "172.17.0.1:1", "", false},
		{0, "203.0.113.50:1", "1.2.3.4", false},
		{1, "172.17.0.1:1", "203.0.113.9", false},
	}
	for _, cs := range cases {
		e := gin.New()
		var a Addr
		e.Use((&Resolver{Hops: cs.hops}).Resolve())
		e.GET("/", func(c *gin.Context) { a = Of(c) })
		var xff []string
		if cs.xff != "" {
			xff = []string{cs.xff}
		}
		e.ServeHTTP(httptest.NewRecorder(), req(cs.remote, xff...))
		if a.Unattributed != cs.want {
			t.Errorf("hops %d remote %s xff %q: unattributed %v", cs.hops, cs.remote, cs.xff, a.Unattributed)
		}
	}
}
