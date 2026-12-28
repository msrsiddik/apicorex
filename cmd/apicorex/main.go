package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/joho/godotenv"
	"github.com/msrsiddik/apicorex/internal/adminapi"
	"github.com/msrsiddik/apicorex/internal/appversion"
	"github.com/msrsiddik/apicorex/internal/auth"
	"github.com/msrsiddik/apicorex/internal/config"
	"github.com/msrsiddik/apicorex/internal/controlplane"
	"github.com/msrsiddik/apicorex/internal/dispatcher"
	"github.com/msrsiddik/apicorex/internal/openapi"
	"github.com/msrsiddik/apicorex/internal/protection"
	"github.com/msrsiddik/apicorex/internal/registry"
	"github.com/msrsiddik/apicorex/internal/tracing"
	"github.com/msrsiddik/apicorex/server"
	"golang.org/x/sync/errgroup"
)

func main() {
	godotenv.Load()

	if len(os.Args) > 1 && os.Args[1] == "store" {
		os.Exit(runStoreCommand(os.Args[2:]))
	}

	httpAddr := envOr("HTTP_PORT", ":8080")
	pluginAPIKey := envOr("PLUGIN_API_KEY", "")
	allowlist := splitCSV(envOr("PLUGIN_ALLOWLIST", "")) // empty = allow any (dev)
	apicorexSecret := envOr("APICOREX_SECRET", "")       // empty = dashboard login disabled (dev)

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	ctx0 := context.Background()
	traceShutdown, tracingOn, err := tracing.Init(ctx0)
	if err != nil {
		log.Fatalf("init tracing: %v", err)
	}
	if tracingOn {
		log.Printf("[core] distributed tracing enabled (OTLP)")
		defer traceShutdown(ctx0)
	}

	st := openStore(ctx0)
	defer st.Close()
	seedDefaultDBConfig(ctx0, st)
	seedProtectionLimits(ctx0, st, cfg)

	reg := registry.New()
	cb := protection.NewCircuitBreaker(cfg.Default.CBThreshold, cfg.Default.CBResetTimeout)
	bh := protection.NewBulkhead(cfg.Default.BulkheadMax)

	injector := openapi.NewInjector()
	disp := dispatcher.New(reg, cb, bh, cfg)
	// Plugins find out that Core restarted by a refused heartbeat, every 15 s.
	disp.ExpectPlugins(time.Minute)
	disp.SetLimitsSource(storeLimits(st, cfg))
	sigHolder, sigInfo, sigPersisted := headerSigner(ctx0, st)
	disp.SetHeaderSigner(sigHolder)

	// Device tokens are resolved via Identity's /internal/introspect, and
	// custom domains via /internal/resolve-domain. Core proves itself there by
	// its header signature; the shared PLUGIN_API_KEY goes along only while
	// the dashboard still accepts it, for an Identity that cannot check the
	// signature yet. Auth is therefore on whether or not PLUGIN_API_KEY is
	// set — it used to be off without it, and retiring the shared key must not
	// quietly open every route.
	callAuth := &auth.CallAuth{Signer: sigHolder, SharedKey: pluginAPIKey, SharedOK: func() bool {
		accept, err := st.AcceptSharedKey(context.Background())
		return err != nil || accept
	}}
	introspector := auth.NewIntrospector(reg, pluginAPIKey)
	introspector.SetCallAuth(callAuth)
	disp.SetForgetUser(introspector.ForgetUser)
	// Custom-domain routing (a tenant's own domain, no path prefix) shares the
	// same trust as introspection — see resolveCustomDomain in server/http.go.
	domainResolver := auth.NewDomainResolver(reg, pluginAPIKey)
	domainResolver.SetCallAuth(callAuth)

	if apicorexSecret == "" {
		log.Println("[warn] APICOREX_SECRET not set — gateway dashboard login disabled")
	}
	cpHandlers := controlplane.New(reg, disp, injector, pluginAPIKey, allowlist, pluginAPIKey, apicorexSecret)
	cpHandlers.SetStore(st)
	cpHandlers.SetHeaderSigner(sigHolder)
	// Personal platform admins sign in to the dashboard with their console
	// session; APICOREX_SECRET stays as the break-glass.
	cpHandlers.SetPlatformAuth(introspector)
	snaps := newSnapshots(st)
	admin := adminapi.New(st, reg, cpHandlers.LoginEnabled(), adminapi.PgxProber{})
	if snaps != nil {
		admin.SetSnapshots(snaps)
	}
	admin.SetProtection(cfg.Default, disp)
	admin.SetHeaderSigning(sigHolder, sigInfo, sigPersisted)
	corsPolicy, corsEnv := corsPolicy(ctx0, st)
	admin.SetCORS(corsPolicy, corsEnv)
	secHeaders, cspReports := securityHeaders(ctx0, st)
	admin.SetSecurityHeaders(secHeaders, cspReports)
	addrs := clientAddrs(ctx0)
	flood := floodGuard(ctx0, st)
	admin.SetFloodGuard(flood, addrs)
	cpHandlers.MountAdmin(admin.Mount)
	// Minimum app versions, set in Identity's console: read every half
	// minute, enforced before auth (see internal/appversion).
	appVersions := appversion.New()
	httpSrv := server.NewHTTP(reg, disp, injector, introspector, domainResolver, cpHandlers, serveDashboard, httpAddr, corsPolicy, secHeaders, cspReports, addrs, flood, appVersions)

	// The gate a reverse proxy asks before issuing a certificate for a hostname
	// nobody configured — see server/ondemand.go. Empty (the default) means the
	// listener never starts, which is every deployment that does not serve
	// tenant-owned domains.
	onDemandSrv := server.NewOnDemandTLS(domainResolver, os.Getenv("ONDEMAND_TLS_ADDR"))

	healthMon := protection.NewHealthMonitor(reg, cb, cfg.HealthInterval)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	g, gCtx := errgroup.WithContext(ctx)

	g.Go(func() error { return httpSrv.Start(gCtx) })
	g.Go(func() error {
		appVersions.Run(gCtx, introspector.AppVersions, 30*time.Second)
		return nil
	})
	g.Go(func() error { return server.RunOnDemandTLS(gCtx, onDemandSrv) })
	g.Go(func() error {
		healthMon.Run(gCtx)
		return nil
	})
	g.Go(func() error {
		// 5min sweep / 30min idle cutoff: generous enough that no tenant's
		// legitimate token bucket gets wiped mid-use, tight enough that a
		// gateway with a long tail of one-time/inactive tenants doesn't grow
		// its per-tenant rate-limiter maps unbounded.
		disp.RunTenantLimiterSweep(gCtx, 5*time.Minute, 30*time.Minute)
		return nil
	})
	g.Go(func() error {
		admin.RunSettingReverts(gCtx, 30*time.Second)
		return nil
	})
	if snaps != nil {
		g.Go(func() error {
			snaps.Run(gCtx)
			return nil
		})
	}
	g.Go(func() error {
		<-gCtx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutCtx)
	})

	if err := g.Wait(); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatalf("server error: %v", err)
	}
	log.Println("shutdown complete")
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
