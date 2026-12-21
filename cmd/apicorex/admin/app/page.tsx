"use client";

import { useCallback, useEffect, useState } from "react";
import Sidebar, { type SectionId } from "@/components/Sidebar";
import OverviewPanel from "@/components/OverviewPanel";
import PluginsPanel from "@/components/PluginsPanel";
import DatabasePanel from "@/components/DatabasePanel";
import ProtectionPanel from "@/components/ProtectionPanel";
import AuditPanel from "@/components/AuditPanel";
import SettingsPanel from "@/components/SettingsPanel";
import KeysPanel from "@/components/KeysPanel";
import BackupsPanel from "@/components/BackupsPanel";
import LoginForm from "@/components/LoginForm";
import StepUpDialog from "@/components/StepUpDialog";
import {
  checkSession,
  fetchMetrics,
  fetchPlugins,
  loginOptions,
  type MetricFamilies,
  type Plugin,
  type SessionInfo,
} from "@/lib/api";

const POLL_MS = 10_000;

type AuthState = "checking" | "authenticated" | "unauthenticated";

// The dashboard is a statically exported SPA served under basePath
// "/dashboard" (see cmd/apicorex/dashboard.go). Every screen lives under
// /dashboard/: the root of the URL space belongs to plugin routes, and a
// plugin could own /database or /plugin. Go's /dashboard/* handler serves
// index.html for any path it has no file for, so a screen needs no route of
// its own. The plugins screen used to sit at /plugin; that now redirects
// here (server/http.go) so an old bookmark still lands.
const SECTION_PATHS: Record<SectionId, string> = {
  overview: "/dashboard",
  plugins: "/dashboard/plugin",
  database: "/dashboard/database",
  protection: "/dashboard/protection",
  settings: "/dashboard/settings",
  keys: "/dashboard/keys",
  backups: "/dashboard/backups",
  audit: "/dashboard/audit",
};

function sectionFromPath(pathname: string): SectionId {
  const p = pathname.replace(/\/+$/, "");
  const hit = (Object.keys(SECTION_PATHS) as SectionId[]).find((id) => SECTION_PATHS[id] === p);
  return hit ?? "overview";
}

const SIDEBAR_KEY = "apicorex_dashboard_sidebar";

export default function Home() {
  const [auth, setAuth] = useState<AuthState>("checking");
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [consoleOffered, setConsoleOffered] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  // The rail is remembered per browser, so a reload does not undo it.
  const [collapsed, setCollapsed] = useState(false);
  useEffect(() => {
    try {
      setCollapsed(localStorage.getItem(SIDEBAR_KEY) === "collapsed");
    } catch {
      /* storage blocked: start expanded */
    }
  }, []);
  const toggleCollapsed = useCallback(() => {
    setCollapsed((c) => {
      try {
        localStorage.setItem(SIDEBAR_KEY, c ? "expanded" : "collapsed");
      } catch {
        /* storage blocked: the choice lasts until reload */
      }
      return !c;
    });
  }, []);
  const [section, setSectionState] = useState<SectionId>("overview");

  useEffect(() => {
    setSectionState(sectionFromPath(window.location.pathname));
    const onPopState = () => setSectionState(sectionFromPath(window.location.pathname));
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const setSection = useCallback((id: SectionId) => {
    setSectionState(id);
    const path = SECTION_PATHS[id];
    if (window.location.pathname.replace(/\/+$/, "") !== path) {
      window.history.pushState(null, "", path);
    }
  }, []);
  const [plugins, setPlugins] = useState<Plugin[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [metrics, setMetrics] = useState<MetricFamilies | null>(null);
  const [metricsError, setMetricsError] = useState<string | null>(null);

  const resume = useCallback(async () => {
    const opts = await loginOptions().catch(() => ({ required: false, console: false }));
    setConsoleOffered(opts.console);
    if (!opts.required) {
      setSession(null);
      setAuth("authenticated");
      return;
    }
    const check = await checkSession();
    if (check.state === "ok") {
      setSession(check.session);
      setNotice(null);
      setAuth("authenticated");
      return;
    }
    setNotice(check.state === "forbidden" ? check.message : null);
    setAuth("unauthenticated");
  }, []);

  useEffect(() => {
    resume();
  }, [resume]);

  const load = useCallback(async () => {
    try {
      const data = await fetchPlugins();
      setPlugins(data);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }

    try {
      const m = await fetchMetrics();
      setMetrics(m);
      setMetricsError(null);
    } catch (e) {
      setMetricsError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    if (auth !== "authenticated") return;
    load();
    const id = setInterval(load, POLL_MS);
    return () => clearInterval(id);
  }, [auth, load]);

  if (auth === "checking") {
    return <div className="h-screen bg-background" />;
  }

  if (auth === "unauthenticated") {
    return <LoginForm onSuccess={resume} console={consoleOffered} notice={notice} />;
  }

  return (
    <div className="flex h-screen">
      {session?.via === "console" && <StepUpDialog />}
      <Sidebar
        active={section}
        onNavigate={setSection}
        onLogout={() => {
          setSession(null);
          setNotice(null);
          setAuth("unauthenticated");
        }}
        session={session}
        collapsed={collapsed}
        onToggleCollapse={toggleCollapsed}
      />
      <main className="flex-1 overflow-y-auto p-6">
        {section === "overview" ? (
          <OverviewPanel
            plugins={plugins}
            loading={loading}
            error={error}
            metrics={metrics}
            metricsError={metricsError}
          />
        ) : section === "plugins" ? (
          <PluginsPanel plugins={plugins} loading={loading} error={error} onRefresh={load} />
        ) : section === "database" ? (
          <DatabasePanel />
        ) : section === "protection" ? (
          <ProtectionPanel />
        ) : section === "settings" ? (
          <SettingsPanel />
        ) : section === "keys" ? (
          <KeysPanel />
        ) : section === "backups" ? (
          <BackupsPanel />
        ) : (
          <AuditPanel />
        )}
      </main>
    </div>
  );
}
