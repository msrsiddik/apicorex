package main

import (
	"context"
	"log"
	"os"
	"strings"

	"github.com/msrsiddik/apicorex/internal/adminapi"
	"github.com/msrsiddik/apicorex/internal/middleware"
	"github.com/msrsiddik/apicorex/internal/secheaders"
	"github.com/msrsiddik/apicorex/internal/store"
)

// corsPolicy builds the browser-origin allowlist: CORS_ALLOWED_ORIGINS (fixed
// by the deployment) plus whatever the dashboard saved. An entry that is not
// an origin is skipped and named, rather than stopping Core. It returns the
// environment's part separately so the dashboard can show it as fixed.
func corsPolicy(ctx context.Context, st *store.Store) (*middleware.CORSPolicy, []string) {
	env, bad := middleware.ParseOrigins(os.Getenv("CORS_ALLOWED_ORIGINS"))
	for _, err := range bad {
		log.Printf("[error] CORS_ALLOWED_ORIGINS: %v — skipped", err)
	}
	var saved []string
	if st != nil {
		var err error
		if saved, err = st.CORSOrigins(ctx); err != nil {
			log.Printf("[error] CORS origins saved on the dashboard could not be read: %v — using CORS_ALLOWED_ORIGINS only", err)
		}
	}
	all := adminapi.MergeOrigins(env, saved)
	switch {
	case len(all) == 0:
		log.Println("[core] CORS: no browser origin may call Core cross-origin (add origins on the dashboard or in CORS_ALLOWED_ORIGINS)")
	default:
		log.Printf("[core] CORS: allowing %s", strings.Join(all, ", "))
	}
	return middleware.NewCORSPolicy(all), env
}

// securityHeaders loads the CSP mode and HSTS value saved on the dashboard:
// report-only CSP and two-year HSTS until someone changes them there.
func securityHeaders(ctx context.Context, st *store.Store) (*secheaders.Headers, *secheaders.Reports) {
	s := secheaders.Settings{CSPMode: secheaders.ModeReport, HSTS: secheaders.DefaultHSTS}
	if st != nil {
		if v, ok, err := st.SecurityHeaderSetting(ctx, store.CSPModeKey); err != nil {
			log.Printf("[error] CSP mode could not be read: %v — report only", err)
		} else if ok {
			s.CSPMode = v
		}
		if v, ok, err := st.SecurityHeaderSetting(ctx, store.HSTSKey); err != nil {
			log.Printf("[error] HSTS setting could not be read: %v — using the default", err)
		} else if ok {
			s.HSTS = v
		}
	}
	h := secheaders.New(s)
	log.Printf("[core] security headers: CSP %s, HSTS %q", h.Get().CSPMode, h.Get().HSTS)
	return h, secheaders.NewReports()
}
