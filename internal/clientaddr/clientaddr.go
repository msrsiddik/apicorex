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
// # A proxy that names the caller (CF-Connecting-IP)
//
// Cloudflare's edge writes the caller's address in CF-Connecting-IP and
// replaces any the caller sent; cloudflared passes it on. Core reads it only
// from a peer it is told is that proxy (TRUSTED_PROXIES, addresses or CIDRs:
// the cloudflared container, a Caddy on the same network). From any other
// peer the header is the caller's own word and is ignored. With
// TRUSTED_PROXIES set, X-Forwarded-For is read only from those peers too, and
// a request from anywhere else is its socket — which closes the way round the
// proxy as well: someone reaching Core directly cannot name an address.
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
	"net/netip"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	HeaderIP  = "X-ApiCoreX-Client-IP"
	HeaderASN = "X-ApiCoreX-Client-ASN"

	// HeaderConnectingIP is where Cloudflare's edge names the caller. Read
	// only from a peer in Resolver.Proxies.
	HeaderConnectingIP = "CF-Connecting-IP"

	ctxKey = "apicorex.client_addr"
)

// Addr is a request's caller.
type Addr struct {
	IP      string // canonical form; "" if nothing parsed
	ASN     uint32 // 0 when unknown or not routed
	ASNName string
	// Unattributed: the request came from a private or loopback address
	// carrying X-Forwarded-For or CF-Connecting-IP, from a proxy Core was not
	// told about (TRUSTED_PROXY_HOPS=0 and no TRUSTED_PROXIES, or a peer
	// outside TRUSTED_PROXIES). IP is then the proxy's, shared by everyone
	// behind it, so nothing should count against it as if it were one caller.
	Unattributed bool
}

// Counted is the address a limit should count under: the IP, or for IPv6 its
// /64. That is what one connection is given, so whoever has it can call from
// any of its addresses. "" for a caller nothing can be counted against.
func (a Addr) Counted() string {
	if a.Unattributed {
		return ""
	}
	ip, err := netip.ParseAddr(a.IP)
	if err != nil || ip.Unmap().Is4() {
		return a.IP
	}
	net64, err := ip.WithZone("").Prefix(64)
	if err != nil {
		return a.IP
	}
	return net64.String()
}

// Resolver reads callers. Hops is the number of proxies in front of Core;
// ASNs may be nil (no ASN data). Proxies, when set, are the only peers whose
// CF-Connecting-IP or X-Forwarded-For is read; empty keeps the old rule (any
// peer's X-Forwarded-For, Hops places from the right; CF-Connecting-IP never).
type Resolver struct {
	Hops    int
	ASNs    *Table
	Proxies []*net.IPNet
}

// IP is the caller's address for r.
func (r *Resolver) IP(req *http.Request) string {
	peer := peerIP(req)
	if r == nil {
		return peer
	}
	if len(r.Proxies) > 0 {
		if !r.trusted(peer) {
			return peer
		}
		if ip := connectingIP(req); ip != "" {
			return ip
		}
	}
	if r.Hops <= 0 {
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
		if r.unattributed(c.Request, a.IP) {
			a.Unattributed = true
		}
		if r != nil && r.ASNs != nil {
			a.ASN, a.ASNName = r.ASNs.Lookup(a.IP)
		}
		c.Set(ctxKey, a)
		c.Next()
	}
}

// unattributed: the address is a private peer's that carried a header naming
// someone else, which Core was not set up to read from it.
func (r *Resolver) unattributed(req *http.Request, ip string) bool {
	named := len(req.Header.Values("X-Forwarded-For")) > 0 || len(req.Header.Values(HeaderConnectingIP)) > 0
	if !named || ip != peerIP(req) || !privateIP(ip) {
		return false
	}
	switch {
	case r == nil:
		return true
	case len(r.Proxies) > 0:
		return !r.trusted(ip)
	default:
		return r.Hops <= 0
	}
}

// trusted: peer is one of the proxies allowed to name the caller.
func (r *Resolver) trusted(peer string) bool {
	ip := net.ParseIP(peer)
	if ip == nil {
		return false
	}
	for _, n := range r.Proxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// connectingIP is CF-Connecting-IP when it is exactly one address. Two of
// them, or one that does not parse, is not something the edge wrote.
func connectingIP(req *http.Request) string {
	v := req.Header.Values(HeaderConnectingIP)
	if len(v) != 1 {
		return ""
	}
	return canonical(v[0])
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

// ParseProxies reads TRUSTED_PROXIES: comma-separated addresses or CIDRs of
// the proxies allowed to name the caller. Empty is none. Anything that does
// not parse is an error, and so is a range wider than /8 (IPv4) or /32 (IPv6),
// or a public address: trusting a stranger's header is the hole this closes.
func ParseProxies(s string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var n *net.IPNet
		if strings.Contains(part, "/") {
			_, cidr, err := net.ParseCIDR(part)
			if err != nil {
				return nil, &proxiesError{part, "not an address or CIDR"}
			}
			n = cidr
		} else {
			ip := net.ParseIP(part)
			if ip == nil {
				return nil, &proxiesError{part, "not an address or CIDR"}
			}
			bits := 128
			if v4 := ip.To4(); v4 != nil {
				ip, bits = v4, 32
			}
			n = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
		}
		ones, bits := n.Mask.Size()
		if (bits == 32 && ones < 8) || (bits == 128 && ones < 32) {
			return nil, &proxiesError{part, "too wide a range"}
		}
		if !privateIP(n.IP.String()) {
			return nil, &proxiesError{part, "not a private or loopback address (the proxy must be on Core's own network)"}
		}
		out = append(out, n)
	}
	return out, nil
}

type proxiesError struct{ v, why string }

func (e *proxiesError) Error() string {
	return "TRUSTED_PROXIES: " + strconv.Quote(e.v) + ": " + e.why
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
