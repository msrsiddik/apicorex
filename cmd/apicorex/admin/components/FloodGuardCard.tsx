"use client";

import { useCallback, useEffect, useState } from "react";
import { clearFloodRefusals, fetchFloodGuard, saveFloodGuard, type FloodGuardSettings, type FloodGuardView } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { relativeTime } from "@/lib/utils";
import { Gauge } from "lucide-react";

// Core's per-address limits: anonymous requests (a flood guard — one address
// is often a whole office or a mobile operator's NAT, so it is generous), and
// wrong dashboard keys. Signed-in traffic counts against plugin and tenant
// limits instead.
export default function FloodGuardCard() {
  const [data, setData] = useState<FloodGuardView | null>(null);
  const [form, setForm] = useState<FloodGuardSettings | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const load = useCallback(async () => {
    try {
      const d = await fetchFloodGuard();
      setData(d);
      setForm(d.settings);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function save(next: FloodGuardSettings) {
    if (!next.enabled && data?.settings.enabled && !window.confirm("Stop limiting anonymous requests per address? The dashboard login limit stays on.")) return;
    try {
      await saveFloodGuard(next);
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
      load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function clear() {
    try {
      await clearFloodRefusals();
      load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  if (!data || !form) return error ? <div className="rounded-xl border bg-card px-4 py-3.5 text-sm text-danger">{error}</div> : <Skeleton className="h-28 w-full" />;

  const s = data.settings;
  const changed = JSON.stringify(form) !== JSON.stringify(s);
  const num = (k: keyof FloodGuardSettings) => (e: React.ChangeEvent<HTMLInputElement>) => setForm({ ...form, [k]: Number(e.target.value) });
  const asnLoaded = data.asn_ranges_v4 > 0;

  return (
    <div className="rounded-xl border bg-card">
      <div className="flex flex-wrap items-start justify-between gap-3 p-5">
        <div className="flex flex-col gap-1">
          <div className="flex items-center gap-2 font-semibold">
            <Gauge className="h-4 w-4" />
            Address limits: anonymous requests {s.enabled ? "limited" : "not limited"}
          </div>
          <span className="text-sm text-muted-foreground">
            {s.enabled
              ? `An address may send ${s.rate} requests a second (bursts of ${s.burst}) without signing in. `
              : "Anonymous requests are not limited per address. "}
            Wrong dashboard keys: {s.login_failures} per {s.login_window.replace(/0s$/, "").replace(/m$/, " min")} from one address.
          </span>
          <span className="text-xs text-muted-foreground">
            Caller address read {data.proxy_hops === 0 ? "from the socket (nothing in front of Core)" : `${data.proxy_hops} proxy hop${data.proxy_hops === 1 ? "" : "s"} back in X-Forwarded-For`}
            {" · "}
            {asnLoaded ? `network (ASN) data: ${data.asn_ranges_v4.toLocaleString()} IPv4 + ${data.asn_ranges_v6.toLocaleString()} IPv6 ranges` : "no network (ASN) data loaded"}
            {" · "}you: <span className="font-mono">{data.your_ip}</span>
            {data.your_asn > 0 && ` (AS${data.your_asn} ${data.your_asn_name})`}
          </span>
          {data.unattributed > 0 && (
            <span className="text-sm text-danger">
              {data.unattributed.toLocaleString()} anonymous request{data.unattributed === 1 ? "" : "s"} came through a proxy Core was not told about, so they were not limited:
              every caller looked like the proxy&apos;s address. Set TRUSTED_PROXY_HOPS to the number of proxies in front of Core.
            </span>
          )}
        </div>
        <Button size="sm" variant={s.enabled ? "destructive" : "outline"} onClick={() => save({ ...s, enabled: !s.enabled })}>
          {s.enabled ? "Turn off" : "Turn on"}
        </Button>
      </div>

      <form
        className="flex flex-wrap items-center gap-2 border-t px-5 py-3 text-sm"
        onSubmit={(e) => {
          e.preventDefault();
          save(form);
        }}
      >
        <label className="flex items-center gap-1.5">
          Rate/s
          <Input type="number" min={1} value={form.rate} onChange={num("rate")} className="w-20" />
        </label>
        <label className="flex items-center gap-1.5">
          Burst
          <Input type="number" min={1} value={form.burst} onChange={num("burst")} className="w-24" />
        </label>
        <label className="flex items-center gap-1.5">
          Wrong keys
          <Input type="number" min={3} value={form.login_failures} onChange={num("login_failures")} className="w-20" />
        </label>
        <label className="flex items-center gap-1.5">
          per
          <Input value={form.login_window} onChange={(e) => setForm({ ...form, login_window: e.target.value })} className="w-24 font-mono" aria-label="Login window, e.g. 15m" />
        </label>
        <Button size="sm" variant="outline" type="submit" disabled={!changed}>
          {saved ? "Saved" : "Save"}
        </Button>
        {JSON.stringify(s) !== JSON.stringify(data.defaults) && (
          <Button size="sm" variant="ghost" type="button" onClick={() => setForm(data.defaults)}>
            Defaults
          </Button>
        )}
      </form>

      {data.refusals.length > 0 && (
        <>
          <div className="flex items-center justify-between border-t px-5 py-2">
            <span className="text-xs text-muted-foreground">
              Turned away since Core started{data.dropped > 0 && ` · ${data.dropped} more not kept`}
            </span>
            <Button size="sm" variant="ghost" onClick={clear}>
              Clear
            </Button>
          </div>
          <table className="w-full border-t text-sm">
            <thead>
              <tr className="text-left text-xs text-muted-foreground">
                <th className="px-5 py-2 font-medium">Address</th>
                <th className="py-2 pr-3 font-medium">Network</th>
                <th className="py-2 pr-3 font-medium">Limit</th>
                <th className="py-2 pr-5 font-medium">Refused</th>
              </tr>
            </thead>
            <tbody>
              {data.refusals.map((r) => (
                <tr key={`${r.kind}|${r.ip}`} className="border-t align-top">
                  <td className="px-5 py-2.5 font-mono text-xs">{r.ip}</td>
                  <td className="py-2.5 pr-3 text-xs text-muted-foreground">{r.asn ? `AS${r.asn} ${r.asn_name ?? ""}` : "—"}</td>
                  <td className="py-2.5 pr-3">
                    <Badge variant={r.kind === "login" ? "danger" : "outline"}>{r.kind === "login" ? "dashboard login" : "requests"}</Badge>
                  </td>
                  <td className="py-2.5 pr-5 text-xs text-muted-foreground">
                    <span className="tabular-nums">{r.count}</span>× · {relativeTime(r.last)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {error && <div className="border-t px-5 py-2.5 text-sm text-danger">{error}</div>}
    </div>
  );
}
