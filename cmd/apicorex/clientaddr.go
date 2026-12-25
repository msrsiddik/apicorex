package main

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"time"

	"github.com/msrsiddik/apicorex/internal/clientaddr"
	"github.com/msrsiddik/apicorex/internal/floodguard"
	"github.com/msrsiddik/apicorex/internal/store"
)

// clientAddrs reads how many proxies stand in front of Core
// (TRUSTED_PROXY_HOPS), which peers may name the caller (TRUSTED_PROXIES)
// and, if ASN_DB_PATH names an ip2asn file, which network each address
// belongs to. A bad hop count or proxy list stops start-up: guessing either
// trusts the caller's own header or ignores the real one.
func clientAddrs(ctx context.Context) *clientaddr.Resolver {
	hops, err := clientaddr.ParseHops(os.Getenv("TRUSTED_PROXY_HOPS"))
	if err != nil {
		log.Fatalf("[core] %v", err)
	}
	proxies, err := clientaddr.ParseProxies(os.Getenv("TRUSTED_PROXIES"))
	if err != nil {
		log.Fatalf("[core] %v", err)
	}
	r := &clientaddr.Resolver{Hops: hops, Proxies: proxies}
	switch {
	case len(proxies) > 0:
		log.Printf("[core] client address: CF-Connecting-IP, else %d hop(s) back in X-Forwarded-For, from %d trusted proxy range(s) only (TRUSTED_PROXIES); any other peer is its socket", hops, len(proxies))
	case hops == 0:
		log.Printf("[core] client address: the socket (TRUSTED_PROXY_HOPS=0 — nothing in front of Core)")
	default:
		log.Printf("[core] client address: %d proxy hop(s) back in X-Forwarded-For (TRUSTED_PROXY_HOPS)", hops)
	}
	path := os.Getenv("ASN_DB_PATH")
	if path == "" {
		log.Printf("[core] ASN data: none (ASN_DB_PATH unset) — plugins get no X-ApiCoreX-Client-ASN")
		return r
	}
	t, err := clientaddr.Load(path)
	if err != nil {
		log.Printf("[error] ASN data %s: %v — plugins get no X-ApiCoreX-Client-ASN", path, err)
		return r
	}
	n4, n6 := t.Size()
	log.Printf("[core] ASN data: %d IPv4 + %d IPv6 ranges from %s (re-read when the file changes)", n4, n6, path)
	r.ASNs = t
	go t.Watch(ctx, path, 10*time.Minute)
	return r
}

// floodGuard starts the per-address limits with what the dashboard saved,
// or the defaults.
func floodGuard(ctx context.Context, st *store.Store) *floodguard.Guard {
	s := floodguard.Defaults
	if st != nil {
		v, ok, err := st.SecurityHeaderSetting(ctx, store.FloodGuardKey)
		switch {
		case err != nil:
			log.Printf("[error] address limits could not be read: %v — using the defaults", err)
		case ok:
			var saved floodguard.Settings
			if err := json.Unmarshal([]byte(v), &saved); err != nil || saved.Validate() != nil {
				log.Printf("[error] saved address limits are not valid — using the defaults")
			} else {
				s = saved
			}
		}
	}
	g := floodguard.New(s)
	go g.SweepEvery(time.Minute, ctx.Done())
	state := "on"
	if !s.Enabled {
		state = "OFF"
	}
	log.Printf("[core] address limits: anonymous requests %s (%.0f/s, burst %.0f); dashboard login %d wrong keys per %s",
		state, s.Rate, s.Burst, s.LoginFailures, s.LoginWindow)
	return g
}
