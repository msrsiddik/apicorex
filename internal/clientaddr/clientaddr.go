// Package clientaddr is who a request came from, as far as Core can know it:
// the caller's address, read only from what a proxy Core trusts wrote, and the
// network (ASN) that address belongs to.
//
// # The address
//
// X-Forwarded-For is whatever the caller sent, with each proxy appending the
// address it saw on the right. Only entries written by a proxy we run mean
// anything, so the address is read from the right, as many places left as
// there are proxies in front of Core (TRUSTED_PROXY_HOPS; 0 = Core faces the
// network and the socket is the caller). A chain shorter than that did not
// come through those proxies, and the socket is used instead — short is never
// a reason to reach further left.
//
// gin's own c.ClientIP() trusts every proxy and hands back the leftmost entry,
// which the caller chooses; Core turns that off (see Engine) so it reports the
// socket, and everything that counts or logs by address reads Of(c).
//
// # Handing it on
//
// Plugins get both in Core's signed headers, X-ApiCoreX-Client-IP and
// X-ApiCoreX-Client-ASN, so they need no proxy arithmetic of their own and a
// lane that wants a per-network limit (an SMS sent to whoever asks) has the
// network to key it on. A limit on whole networks belongs on such lanes only:
// one mobile operator's ASN is millions of people.
package clientaddr

import (
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	HeaderIP  = "X-ApiCoreX-Client-IP"
	HeaderASN = "X-ApiCoreX-Client-ASN"

	ctxKey = "apicorex.client_addr"
)

// Addr is a request's caller.
type Addr struct {
	IP      string // canonical form; "" if nothing parsed
	ASN     uint32 // 0 when unknown or not routed
	ASNName string
	// Unattributed: Core is told nothing stands in front of it
	// (TRUSTED_PROXY_HOPS=0), yet the request came from a private or
	// loopback address carrying X-Forwarded-For — a proxy Core was not told
	// about. IP is then the proxy's, shared by everyone behind it, so nothing
	// should count against it as if it were one caller.
	Unattributed bool
}

// Resolver reads callers. Hops is the number of proxies in front of Core;
// ASNs may be nil (no ASN data).
type Resolver struct {
	Hops int
	ASNs *Table
}

// IP is the caller's address for r.
func (r *Resolver) IP(req *http.Request) string {
	peer := peerIP(req)
	if r == nil || r.Hops <= 0 {
		return peer
	}
	chain := forwardedChain(req)
	i := len(chain) - r.Hops
	if i < 0 || i >= len(chain) {
		return peer
	}
	return chain[i]
}

// Resolve reads the caller once and keeps it on the context for Of. Use it
// before anything that counts or logs by address.
func (r *Resolver) Resolve() gin.HandlerFunc {
	return func(c *gin.Context) {
		a := Addr{IP: r.IP(c.Request)}
		if (r == nil || r.Hops <= 0) && len(c.Request.Header.Values("X-Forwarded-For")) > 0 && privateIP(a.IP) {
			a.Unattributed = true
		}
		if r != nil && r.ASNs != nil {
			a.ASN, a.ASNName = r.ASNs.Lookup(a.IP)
		}
		c.Set(ctxKey, a)
		c.Next()
	}
}

// PassHeaders sets the headers the plugin receives, under Core's signature.
// Run it after StripSpoofedHeaders, so these can only be Core's.
func PassHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		a := Of(c)
		c.Request.Header.Del(HeaderIP)
		c.Request.Header.Del(HeaderASN)
		if a.IP != "" {
			c.Request.Header.Set(HeaderIP, a.IP)
		}
		if a.ASN != 0 {
			c.Request.Header.Set(HeaderASN, strconv.FormatUint(uint64(a.ASN), 10))
		}
		c.Next()
	}
}

// Of is the caller Resolve read; before it runs (or without it), the
// socket address.
func Of(c *gin.Context) Addr {
	if v, ok := c.Get(ctxKey); ok {
		if a, ok := v.(Addr); ok {
			return a
		}
	}
	return Addr{IP: peerIP(c.Request)}
}

// IPOf is Of(c).IP.
func IPOf(c *gin.Context) string { return Of(c).IP }

// Engine makes gin's c.ClientIP() report the socket instead of trusting every
// proxy's X-Forwarded-For.
func Engine(e *gin.Engine) {
	_ = e.SetTrustedProxies(nil)
	e.ForwardedByClientIP = false
}

// ParseHops reads TRUSTED_PROXY_HOPS: empty is 0; anything that is not a small
// non-negative number is an error, since guessing would either trust the
// caller's own header or ignore the real one.
func ParseHops(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 5 {
		return 0, &hopsError{s}
	}
	return n, nil
}

type hopsError struct{ v string }

func (e *hopsError) Error() string {
	return "TRUSTED_PROXY_HOPS must be 0–5 (the number of proxies in front of Core), got " + strconv.Quote(e.v)
}

func peerIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return canonical(host)
}

// forwardedChain is X-Forwarded-For as addresses that parse; anything else is
// dropped, not passed on.
func forwardedChain(r *http.Request) []string {
	var out []string
	for _, h := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(h, ",") {
			part = strings.TrimSpace(part)
			if host, _, err := net.SplitHostPort(part); err == nil {
				part = host
			}
			part = strings.TrimSuffix(strings.TrimPrefix(part, "["), "]")
			if ip := canonical(part); ip != "" {
				out = append(out, ip)
			}
		}
	}
	return out
}

// privateIP is a loopback, private, link-local or carrier-grade-NAT address:
// where a proxy on the same host or network connects from.
func privateIP(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	_, cgnat, _ := net.ParseCIDR("100.64.0.0/10")
	return cgnat.Contains(ip)
}

func canonical(s string) string {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}
