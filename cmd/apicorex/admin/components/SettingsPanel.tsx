"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  decideSettingsRequest,
  fetchSettings,
  fetchSettingsHistory,
  fetchSettingsRequests,
  queueCommand,
  restoreSetting,
  saveSettings,
  type PluginSettings,
  type SettingChange,
  type SettingRevert,
  type SettingsRequest,
  type SettingsSaveResult,
  type SettingView,
} from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { EmptyState } from "@/components/ui/empty-state";
import { cn, relativeTime, timeUntil } from "@/lib/utils";
import { Clock, History, Power, Search, ShieldAlert, SlidersHorizontal, Undo2, X } from "lucide-react";

// How long a change lasts: for good, or until Core puts it back.
const DURATIONS: { label: string; value: string }[] = [
  { label: "For good", value: "" },
  { label: "For 30 minutes", value: "30m" },
  { label: "For 1 hour", value: "1h" },
  { label: "For 4 hours", value: "4h" },
  { label: "For 1 day", value: "24h" },
  { label: "For 7 days", value: "168h" },
];

type Filter = "all" | "changed" | "secrets";
type Drafts = Record<string, Record<string, string>>;

// The allowed range and unit, as the plugin's code declares them.
function bounds(s: SettingView): string | null {
  const unit = s.unit ? ` ${s.unit}` : "";
  if (s.min && s.max) return `${s.min}–${s.max}${unit}`;
  if (s.min) return `at least ${s.min}${unit}`;
  if (s.max) return `at most ${s.max}${unit}`;
  if (s.allowed?.length) return `one of: ${s.allowed.join(", ")}`;
  return s.unit ? `in ${s.unit}` : null;
}

function riskHint(s: SettingView): string {
  if (s.safer === "lower") return "Raising it waits for a second admin's approval.";
  if (s.safer === "higher") return s.type === "bool" ? "Turning it off waits for a second admin's approval." : "Lowering it waits for a second admin's approval.";
  return "Any change waits for a second admin's approval.";
}

function pendingText(r: SettingsSaveResult): string {
  return `${r.message ?? "Waiting for a second admin."} Affects: ${(r.lowers ?? []).join(", ")}.`;
}

// A setting someone has touched: saved on this dashboard, or overridden by
// the plugin's environment.
function isChanged(s: SettingView): boolean {
  return s.set || s.from_env;
}

function matches(s: SettingView, q: string): boolean {
  if (!q) return true;
  return s.key.toLowerCase().includes(q) || (s.description ?? "").toLowerCase().includes(q);
}

// Settings come in families by their name's first word (SMS_*, BACKUP_*,
// PDF_*). A word only one key uses is no family: those go under General. The
// families are worked out from every setting, not the filtered ones, so a
// search does not move a key to another heading.
function familyOf(settings: SettingView[]): (key: string) => string {
  const count = new Map<string, number>();
  for (const s of settings) {
    const w = s.key.split("_")[0];
    count.set(w, (count.get(w) ?? 0) + 1);
  }
  return (key) => {
    const w = key.split("_")[0];
    return (count.get(w) ?? 0) >= 2 ? w : "General";
  };
}

function groupSettings(all: SettingView[], shown: SettingView[]): { name: string; items: SettingView[] }[] {
  const family = familyOf(all);
  const groups: { name: string; items: SettingView[] }[] = [];
  const byName = new Map<string, SettingView[]>();
  for (const s of shown) {
    const name = family(s.key);
    let items = byName.get(name);
    if (!items) {
      items = [];
      byName.set(name, items);
      groups.push({ name, items });
    }
    items.push(s);
  }
  return groups;
}

// The first sentence of a description; the rest waits behind "more". A
// sentence ends at . ! ? before a capital letter or the end — not at "e.g."
// or a domain name.
function firstSentence(text: string): string {
  const m = text.match(/^.*?(?<!\be\.g|\bi\.e)[.!?](?=\s+[A-Z(]|$)/);
  return m ? m[0].trim() : text;
}

// The location hash picks the tab: #identity, or #identity/KEY for one setting
// (the console links here for the settings that moved out of it).
function readHash(): { plugin: string; key: string } {
  const raw = decodeURIComponent(window.location.hash.slice(1));
  const [plugin, key] = raw.split("/", 2);
  return { plugin: plugin ?? "", key: key ?? "" };
}

function settingAnchor(plugin: string, key: string): string {
  return `setting-${plugin}-${key}`;
}

export default function SettingsPanel() {
  const [data, setData] = useState<PluginSettings[] | null>(null);
  const [requests, setRequests] = useState<{ requests: SettingsRequest[]; you: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [active, setActive] = useState("");
  const [focusKey, setFocusKey] = useState("");
  // Unsaved edits, per plugin, so moving between tabs keeps them.
  const [drafts, setDrafts] = useState<Drafts>({});

  const load = useCallback(async () => {
    try {
      const [settings, reqs] = await Promise.all([fetchSettings(), fetchSettingsRequests()]);
      setData(settings);
      setRequests(reqs);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  // Open the tab the hash names, else the first plugin with settings.
  const loaded = data !== null;
  useEffect(() => {
    if (!data) return;
    const pick = () => {
      const { plugin, key } = readHash();
      if (data.some((p) => p.plugin === plugin)) {
        setActive(plugin);
        setFocusKey(key);
        return;
      }
      setActive((cur) => cur || (data.find((p) => p.settings.length > 0) ?? data[0])?.plugin || "");
    };
    pick();
    window.addEventListener("hashchange", pick);
    return () => window.removeEventListener("hashchange", pick);
    // Re-run only when the list first arrives; a reload keeps the tab.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loaded]);

  function openTab(plugin: string) {
    setActive(plugin);
    setFocusKey("");
    window.history.replaceState(null, "", `#${encodeURIComponent(plugin)}`);
  }

  const current = data?.find((p) => p.plugin === active) ?? null;

  return (
    <div className="flex min-h-full flex-col gap-4">
      <div className="flex flex-col gap-1">
        <h1 className="text-lg font-semibold">Settings</h1>
        <div className="text-sm text-muted-foreground">
          Each plugin's options, set here instead of in its environment.{" "}
          <details className="inline [&[open]>summary]:mb-2">
            <summary className="inline cursor-pointer text-foreground underline decoration-dotted underline-offset-2">
              How it works
            </summary>
            <ul className="mt-2 list-disc space-y-1 pl-5">
              <li>A variable set in the plugin's environment still wins — that is the way back if this screen is ever unavailable.</li>
              <li>A change applies when the plugin restarts, or within seconds for a setting marked "no restart".</li>
              <li>Secrets are sealed and never shown again; a plugin gets them only with its own API key.</li>
              <li>Every change needs a reason. One that can weaken security waits for a second admin.</li>
            </ul>
          </details>
        </div>
      </div>

      {requests && requests.requests.length > 0 && (
        <PendingRequests list={requests.requests} you={requests.you} onDecided={load} />
      )}

      {error && (
        <div className="rounded-xl border bg-card px-4 py-3.5 text-sm text-danger">Failed to load settings: {error}</div>
      )}

      {!data ? (
        <div className="flex flex-col gap-2">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-64 w-full" />
        </div>
      ) : data.length === 0 ? (
        <EmptyState icon={SlidersHorizontal} title="No plugins registered" description="Plugins appear here as they register." />
      ) : (
        <>
          <Tabs
            plugins={data}
            active={active}
            drafts={drafts}
            requests={requests?.requests ?? []}
            onOpen={openTab}
          />
          {current && (
            <PluginTab
              key={current.plugin}
              p={current}
              focusKey={focusKey}
              draft={drafts[current.plugin] ?? {}}
              setDraft={(d) => setDrafts((all) => ({ ...all, [current.plugin]: d }))}
              onSaved={load}
            />
          )}
        </>
      )}
    </div>
  );
}

function Tabs({
  plugins,
  active,
  drafts,
  requests,
  onOpen,
}: {
  plugins: PluginSettings[];
  active: string;
  drafts: Drafts;
  requests: SettingsRequest[];
  onOpen: (plugin: string) => void;
}) {
  return (
    <div role="tablist" aria-label="Plugins" className="flex gap-1 overflow-x-auto border-b">
      {plugins.map((p) => {
        const on = p.plugin === active;
        const unsaved = Object.keys(drafts[p.plugin] ?? {}).length;
        const behind = p.loads_settings && p.running_version !== p.version;
        const waiting = requests.filter((r) => r.plugin === p.plugin).length;
        return (
          <button
            key={p.plugin}
            role="tab"
            aria-selected={on}
            onClick={() => onOpen(p.plugin)}
            className={cn(
              "-mb-px flex shrink-0 items-center gap-2 border-b-2 px-3 py-2 text-sm transition-colors",
              on
                ? "border-primary font-semibold text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground",
              !p.registered && "opacity-60",
            )}
          >
            {p.plugin}
            <span className="rounded-full bg-secondary px-1.5 text-xs font-normal text-secondary-foreground">
              {p.settings.length}
            </span>
            {unsaved > 0 && (
              <span className="size-2 rounded-full bg-primary" title={`${unsaved} unsaved change(s)`} aria-label="unsaved changes" />
            )}
            {behind && <Power className="size-3.5 text-warn-foreground" aria-label="restart to apply" />}
            {waiting > 0 && <ShieldAlert className="size-3.5 text-warn-foreground" aria-label="waiting for approval" />}
          </button>
        );
      })}
    </div>
  );
}

function PluginTab({
  p,
  focusKey,
  draft,
  setDraft,
  onSaved,
}: {
  p: PluginSettings;
  focusKey: string;
  draft: Record<string, string>;
  setDraft: (d: Record<string, string>) => void;
  onSaved: () => void;
}) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [note, setNote] = useState("");
  const [temporary, setTemporary] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [showHistory, setShowHistory] = useState(false);

  const dirtyKeys = Object.keys(draft);
  // A plugin built before settings cannot be behind: it never loads them.
  const behind = p.loads_settings && p.running_version !== p.version;

  const counts = useMemo(
    () => ({
      all: p.settings.length,
      changed: p.settings.filter(isChanged).length,
      secrets: p.settings.filter((s) => s.secret).length,
    }),
    [p.settings],
  );

  const q = query.trim().toLowerCase();
  const shown = p.settings.filter(
    (s) =>
      matches(s, q) &&
      (filter === "all" || (filter === "changed" && (isChanged(s) || s.key in draft)) || (filter === "secrets" && s.secret)),
  );
  const groups = groupSettings(p.settings, shown);

  // A link to one setting scrolls to it and marks it for a moment.
  useEffect(() => {
    if (!focusKey) return;
    document.getElementById(settingAnchor(p.plugin, focusKey))?.scrollIntoView({ block: "center" });
  }, [focusKey, p.plugin]);

  function edit(key: string, value: string) {
    const s = p.settings.find((x) => x.key === key);
    const next = { ...draft };
    // Typing a value back to what is saved is no change. A secret's field
    // starts empty, so for a secret only an empty field is no change.
    if (s && (s.secret ? value === "" : value === s.value)) delete next[key];
    else next[key] = value;
    setDraft(next);
  }

  function undo(key: string) {
    const next = { ...draft };
    delete next[key];
    setDraft(next);
  }

  async function save() {
    if (!note.trim()) {
      setErr("Say why you are making this change.");
      return;
    }
    setBusy(true);
    setErr(null);
    setInfo(null);
    try {
      const values: Record<string, string | null> = {};
      for (const [k, v] of Object.entries(draft)) values[k] = v === "" ? null : v;
      // A set-once value that is already set — an encryption or signing key —
      // is replaced only after saying what that breaks, by name.
      const confirm: string[] = [];
      for (const k of Object.keys(values)) {
        const s = p.settings.find((x) => x.key === k);
        if (!s?.set_once || !s.set) continue;
        const typed = window.prompt(
          `${k} is set-once. Replacing or clearing it breaks what was encrypted or signed with the current value.\n\n${s.description ?? ""}\n\nType ${k} to go ahead.`,
        );
        if (typed !== k) {
          setBusy(false);
          return;
        }
        confirm.push(k);
      }
      const r = await saveSettings(p.plugin, values, note.trim(), confirm, temporary);
      if (r.pending) setInfo(pendingText(r));
      setDraft({});
      setNote("");
      setTemporary("");
      onSaved();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function restart() {
    if (!window.confirm(`Restart "${p.plugin}" so it loads its new settings? Callers get 503 "restarting" for a few seconds.`)) return;
    if (p.plugin === "identity" && !window.confirm("Identity handles every login. While it restarts, nobody can sign in.\n\nGo ahead?")) return;
    try {
      await queueCommand(p.plugin, "restart");
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  }

  return (
    <div role="tabpanel" aria-label={p.plugin} className="flex flex-1 flex-col gap-4">
      {(behind || !p.registered || !p.loads_settings) && (
        <div
          className={cn(
            "flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-sm",
            behind ? "border-warn-foreground/30 bg-warn-surface/50" : "bg-card",
          )}
        >
          <span className={behind ? "text-warn-foreground" : "text-muted-foreground"}>
            {!p.registered
              ? "Not registered — start the plugin to see its current settings."
              : !p.loads_settings
                ? "This plugin's build does not report loading settings from Core yet."
                : `Saved changes wait for a restart: running v${p.running_version}, saved v${p.version}.`}
          </span>
          {behind && (
            <Button size="sm" variant="outline" onClick={restart}>
              <Power /> Restart {p.plugin}
            </Button>
          )}
        </div>
      )}

      {info && <p className="rounded-xl border bg-warn-surface/50 px-4 py-3 text-sm text-warn-foreground">{info}</p>}

      {p.settings.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          {p.registered ? "This plugin declares no settings." : "Start the plugin to see its settings."}
        </p>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[14rem] flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                className="pl-8"
                placeholder={`Search ${p.plugin}'s settings`}
                aria-label="Search settings"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
              {query && (
                <button
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  aria-label="Clear search"
                  onClick={() => setQuery("")}
                >
                  <X className="size-4" />
                </button>
              )}
            </div>
            <div className="flex rounded-md border bg-background p-0.5 text-sm" role="group" aria-label="Show">
              {(
                [
                  ["all", "All"],
                  ["changed", "Changed"],
                  ["secrets", "Secrets"],
                ] as [Filter, string][]
              ).map(([f, label]) => (
                <button
                  key={f}
                  aria-pressed={filter === f}
                  onClick={() => setFilter(f)}
                  className={cn(
                    "rounded px-2.5 py-1 transition-colors",
                    filter === f ? "bg-secondary font-medium text-foreground" : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {label} <span className="text-xs text-muted-foreground">{counts[f]}</span>
                </button>
              ))}
            </div>
            <Button size="sm" variant={showHistory ? "outline" : "ghost"} onClick={() => setShowHistory(!showHistory)}>
              <History /> History
            </Button>
          </div>

          {showHistory && (
            <div className="rounded-xl border bg-card p-5">
              <SettingsHistory plugin={p.plugin} onRestored={onSaved} />
            </div>
          )}

          {groups.length > 3 && !q && (
            <nav aria-label="Sections" className="flex flex-wrap gap-1.5">
              {groups.map((g) => (
                <a
                  key={g.name}
                  href={`#${encodeURIComponent(p.plugin)}`}
                  onClick={(e) => {
                    e.preventDefault();
                    document.getElementById(`group-${p.plugin}-${g.name}`)?.scrollIntoView({ block: "start", behavior: "smooth" });
                  }}
                  className="rounded-full border bg-card px-2.5 py-0.5 text-xs text-muted-foreground hover:text-foreground"
                >
                  {g.name} <span className="opacity-70">{g.items.length}</span>
                </a>
              ))}
            </nav>
          )}

          {groups.length === 0 ? (
            <p className="py-6 text-center text-sm text-muted-foreground">
              {filter === "changed" && !q ? "Everything here is on its default." : "No setting matches."}
            </p>
          ) : (
            <div className="flex flex-col gap-4">
              {groups.map((g) => (
                <section
                  key={g.name}
                  id={`group-${p.plugin}-${g.name}`}
                  aria-label={g.name}
                  className="scroll-mt-4 rounded-xl border bg-card"
                >
                  {groups.length > 1 && (
                    <h2 className="border-b px-5 py-2.5 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                      {g.name} <span className="font-normal">· {g.items.length}</span>
                    </h2>
                  )}
                  <div className="divide-y">
                    {g.items.map((s) => (
                      <SettingRow
                        key={s.key}
                        plugin={p.plugin}
                        s={s}
                        focused={s.key === focusKey}
                        revert={p.reverts?.find((r) => r.key === s.key)}
                        draft={draft[s.key]}
                        onChange={(v) => edit(s.key, v)}
                        onClear={() => setDraft({ ...draft, [s.key]: "" })}
                        onUndo={() => undo(s.key)}
                      />
                    ))}
                  </div>
                </section>
              ))}
            </div>
          )}

          {p.undeclared.length > 0 && (
            <p className="text-xs text-muted-foreground">
              Set here but no longer declared by the plugin: {p.undeclared.map((u) => u.key).join(", ")}.{" "}
              <button
                className="underline"
                onClick={() => setDraft({ ...draft, ...Object.fromEntries(p.undeclared.map((u) => [u.key, ""])) })}
              >
                Clear them
              </button>
            </p>
          )}
        </>
      )}

      {err && dirtyKeys.length === 0 && <p className="text-xs text-danger">{err}</p>}

      {dirtyKeys.length > 0 && (
        <div className="sticky bottom-0 z-10 -mx-6 -mb-6 mt-auto border-t bg-card/95 px-6 py-3 shadow-[0_-4px_12px_-6px_rgb(0_0_0/0.12)] backdrop-blur">
          <div className="mb-2 text-sm">
            <span className="font-medium">
              {dirtyKeys.length} unsaved {dirtyKeys.length === 1 ? "change" : "changes"} in {p.plugin}:
            </span>{" "}
            <span className="font-mono text-xs text-muted-foreground">{dirtyKeys.join(", ")}</span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="min-w-[16rem] flex-1"
              placeholder="Why? (required — kept with the history)"
              aria-label="Reason for the change"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && note.trim() && !busy) save();
              }}
            />
            <select
              className="h-9 rounded-md border border-input bg-background px-2 text-sm"
              aria-label="How long the change lasts"
              value={temporary}
              onChange={(e) => setTemporary(e.target.value)}
            >
              {DURATIONS.map((d) => (
                <option key={d.value} value={d.value}>
                  {d.label}
                </option>
              ))}
            </select>
            <Button size="sm" disabled={busy || !note.trim()} onClick={save}>
              Save
            </Button>
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => setDraft({})}>
              Discard
            </Button>
          </div>
          {err && <p className="mt-2 text-xs text-danger">{err}</p>}
        </div>
      )}
    </div>
  );
}

function Description({ text }: { text: string }) {
  const [open, setOpen] = useState(false);
  const short = firstSentence(text);
  const more = short.length < text.length;
  return (
    <div className="text-xs text-muted-foreground">
      {open || !more ? text : short}{" "}
      {more && (
        <button className="text-foreground/70 underline decoration-dotted underline-offset-2" onClick={() => setOpen(!open)}>
          {open ? "less" : "more"}
        </button>
      )}
    </div>
  );
}

function SettingRow({
  plugin,
  s,
  focused,
  revert,
  draft,
  onChange,
  onClear,
  onUndo,
}: {
  plugin: string;
  s: SettingView;
  focused: boolean;
  revert?: SettingRevert;
  draft: string | undefined;
  onChange: (v: string) => void;
  onClear: () => void;
  onUndo: () => void;
}) {
  const edited = draft !== undefined;
  const value = draft ?? s.value;
  const placeholder = s.default ? `default: ${s.default}` : "not set";
  const range = bounds(s);
  const selectClass = "h-9 w-full rounded-md border border-input bg-background px-2 text-sm";

  return (
    <div
      id={settingAnchor(plugin, s.key)}
      className={cn(
        "grid scroll-mt-4 gap-x-6 gap-y-2 border-l-2 px-5 py-3 lg:grid-cols-[minmax(0,1fr)_minmax(14rem,24rem)]",
        edited ? "border-l-primary bg-accent/40" : focused ? "border-l-warn bg-warn-surface/40" : "border-l-transparent",
      )}
    >
      <div className="flex min-w-0 flex-col gap-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="break-all font-mono text-[13px] font-medium">{s.key}</span>
          {s.secret && <Badge variant="outline">secret</Badge>}
          {s.set_once && <Badge variant="warn">set-once</Badge>}
          {s.live && <Badge>no restart</Badge>}
          {s.from_env && <Badge variant="warn">environment overrides</Badge>}
        </div>
        {s.description && <Description text={s.description} />}
        {range && <div className="text-xs text-muted-foreground">Allowed: {range}</div>}
        {s.risk === "security" && (
          <div className="flex items-center gap-1 text-xs text-warn-foreground">
            <ShieldAlert className="size-3 shrink-0" /> {riskHint(s)}
          </div>
        )}
        {revert && (
          <div className="flex items-center gap-1 text-xs text-muted-foreground">
            <Clock className="size-3 shrink-0" /> Temporary: goes back {timeUntil(revert.revert_at)}
          </div>
        )}
      </div>

      <div className="flex flex-col gap-1">
        <div className="flex items-center gap-1">
          {s.secret ? (
            // The value is never sent back; the field only ever takes a new one.
            <Input
              type="password"
              autoComplete="new-password"
              className="font-mono"
              aria-label={s.key}
              placeholder={draft === "" ? "will be cleared" : s.set ? "set — type to replace" : "not set"}
              value={draft ?? ""}
              onChange={(e) => onChange(e.target.value)}
            />
          ) : s.type === "bool" ? (
            <select className={selectClass} aria-label={s.key} value={value} onChange={(e) => onChange(e.target.value)}>
              <option value="">{placeholder}</option>
              <option value="true">true</option>
              <option value="false">false</option>
            </select>
          ) : s.type === "enum" ? (
            <select className={selectClass} aria-label={s.key} value={value} onChange={(e) => onChange(e.target.value)}>
              <option value="">{placeholder}</option>
              {(s.enum ?? []).map((o) => (
                <option key={o} value={o}>
                  {o}
                </option>
              ))}
            </select>
          ) : (
            <Input
              className="font-mono"
              aria-label={s.key}
              inputMode={s.type === "int" ? "numeric" : undefined}
              placeholder={placeholder}
              value={value}
              onChange={(e) => onChange(e.target.value)}
            />
          )}
          {edited && (
            <Button size="icon" variant="ghost" className="size-9 shrink-0" aria-label={`Undo ${s.key}`} title="Undo" onClick={onUndo}>
              <Undo2 />
            </Button>
          )}
        </div>
        {s.set && s.updated_at && (
          <div className="text-xs text-muted-foreground">
            set {relativeTime(s.updated_at)} by {s.updated_by}
            {s.secret && !edited && (
              <>
                {" · "}
                <button className="underline" onClick={onClear}>
                  clear
                </button>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function SettingsHistory({ plugin, onRestored }: { plugin: string; onRestored: () => void }) {
  const [items, setItems] = useState<SettingChange[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const load = useCallback(() => {
    fetchSettingsHistory(plugin).then(setItems, (e) => setErr(e instanceof Error ? e.message : String(e)));
  }, [plugin]);
  useEffect(() => {
    load();
  }, [load]);

  async function restore(c: SettingChange) {
    const what = c.cleared ? "cleared" : c.secret ? "the secret value it had" : c.value;
    const reason = window.prompt(
      `Make ${c.key} ${what} again (version ${c.version})? Saved as a new version; applies at the next restart.\n\nWhy? (required)`,
    );
    if (reason === null) return;
    if (!reason.trim()) {
      setErr("A restore needs a reason.");
      return;
    }
    try {
      const r = await restoreSetting(plugin, c.version, reason.trim());
      if (r.pending) window.alert(pendingText(r));
      load();
      onRestored();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  }
  if (err) return <p className="text-xs text-danger">{err}</p>;
  if (!items) return <Skeleton className="h-16 w-full" />;
  if (items.length === 0) return <p className="text-xs text-muted-foreground">No changes recorded yet.</p>;
  return (
    <table className="w-full text-xs">
      <tbody>
        {items.map((c) => (
          <tr key={c.version} className="border-t border-border/50 first:border-t-0">
            <td className="py-1 pr-3 font-mono">v{c.version}</td>
            <td className="py-1 pr-3 font-mono">{c.key}</td>
            <td className="py-1 pr-3 font-mono">
              {c.cleared ? (
                <span className="text-muted-foreground">cleared</span>
              ) : c.secret ? (
                <span className="text-muted-foreground">secret set</span>
              ) : c.previous !== null && c.previous !== undefined ? (
                <>
                  <span className="text-muted-foreground line-through">{c.previous}</span> → {c.value}
                </>
              ) : (
                c.value
              )}
            </td>
            <td className="py-1 pr-3 text-muted-foreground">{c.note}</td>
            <td className="py-1 pr-3 text-right text-muted-foreground">
              {relativeTime(c.saved_at)} · {c.saved_by}
            </td>
            <td className="py-1 text-right">
              <button className="underline" onClick={() => restore(c)}>
                restore
              </button>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// PendingRequests lists changes waiting for a second admin. The admin who
// asked can withdraw theirs; anyone else signed in personally can approve or
// reject it. The dashboard key can reject, never approve.
function PendingRequests({ list, you, onDecided }: { list: SettingsRequest[]; you: string; onDecided: () => void }) {
  const [busy, setBusy] = useState<number | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function decide(r: SettingsRequest, approve: boolean) {
    const verb = approve ? "Approve" : r.requested_user === (you || "dashboard-key") ? "Withdraw" : "Reject";
    if (!window.confirm(`${verb} request #${r.id} for ${r.plugin}?`)) return;
    setBusy(r.id);
    setErr(null);
    try {
      await decideSettingsRequest(r.id, approve);
      onDecided();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
      onDecided();
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="rounded-xl border border-warn-foreground/30 bg-card p-5">
      <div className="mb-2 flex items-center gap-2 font-semibold">
        <ShieldAlert className="size-4 text-warn-foreground" /> Waiting for approval
      </div>
      <ul className="flex flex-col gap-3">
        {list.map((r) => {
          // A key session asks as "dashboard-key" (see adminapi keyUser).
          const mine = r.requested_user === (you || "dashboard-key");
          const temp = r.temporary_s ? ` for ${Math.round(r.temporary_s / 60)} min` : "";
          return (
            <li key={r.id} className="flex flex-wrap items-start justify-between gap-3 border-t pt-3 first:border-t-0 first:pt-0">
              <div className="flex flex-col gap-0.5 text-sm">
                <span>
                  <span className="font-semibold">{r.plugin}</span>{" "}
                  {Object.entries(r.values).map(([k, v]) => (
                    <span key={k} className="mr-2 font-mono text-xs">
                      {k}={v === null ? "(secret)" : v}
                      {r.lowers.includes(k) && <Badge variant="warn" className="ml-1">weakens security</Badge>}
                    </span>
                  ))}
                  {r.cleared.map((k) => (
                    <span key={k} className="mr-2 font-mono text-xs">
                      {k} cleared
                      {r.lowers.includes(k) && <Badge variant="warn" className="ml-1">weakens security</Badge>}
                    </span>
                  ))}
                  {temp}
                </span>
                <span className="text-xs text-muted-foreground">
                  “{r.note}” — {r.requested_by}, {relativeTime(r.requested_at)}; lapses {timeUntil(r.expires_at)}
                </span>
              </div>
              <div className="flex gap-2">
                {!mine && you && (
                  <Button size="sm" disabled={busy === r.id} onClick={() => decide(r, true)}>
                    Approve
                  </Button>
                )}
                <Button size="sm" variant="ghost" disabled={busy === r.id} onClick={() => decide(r, false)}>
                  {mine ? "Withdraw" : "Reject"}
                </Button>
              </div>
            </li>
          );
        })}
      </ul>
      {!you && (
        <p className="mt-3 text-xs text-muted-foreground">Approving needs your own console sign-in; the dashboard key can only reject.</p>
      )}
      {err && <p className="mt-2 text-xs text-danger">{err}</p>}
    </div>
  );
}
