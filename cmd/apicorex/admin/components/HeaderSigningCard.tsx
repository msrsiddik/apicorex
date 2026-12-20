"use client";

import { useCallback, useEffect, useState } from "react";
import { fetchHeaderSigning, rotateHeaderSigningKey, setHeaderSigningMode, type HeaderSigningView } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { relativeTime } from "@/lib/utils";
import { RefreshCw, ShieldCheck, ShieldAlert } from "lucide-react";

// Core signs the X-ApiCoreX-* headers it injects; plugins that verify can refuse
// a request that did not come through Core. This card shows which plugins
// verify, switches between report and enforce, and rotates the key.
export default function HeaderSigningCard() {
  const [data, setData] = useState<HeaderSigningView | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setData(await fetchHeaderSigning());
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function setMode(mode: "report" | "enforce") {
    try {
      await setHeaderSigningMode(mode);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (mode === "enforce" && msg.includes("would turn them away")) {
        if (!window.confirm(`${msg}.\n\nEnforce anyway?`)) return;
        try {
          await setHeaderSigningMode(mode, true);
        } catch (e2) {
          setError(e2 instanceof Error ? e2.message : String(e2));
          return;
        }
      } else {
        setError(msg);
        return;
      }
    }
    load();
  }

  async function rotate() {
    if (
      !window.confirm(
        "Rotate the signing key? The new key is sent to plugins now and signs in 45 seconds; the old one stops being accepted about 45 seconds after that.",
      )
    )
      return;
    try {
      await rotateHeaderSigningKey();
      load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  if (!data) return error ? <div className="rounded-xl border bg-card px-4 py-3.5 text-sm text-danger">{error}</div> : <Skeleton className="h-28 w-full" />;

  const notVerifying = data.plugins.filter((p) => !p.verifies).map((p) => p.plugin);
  const enforced = data.mode === "enforce";

  return (
    <div className="rounded-xl border bg-card">
      <div className="flex flex-wrap items-start justify-between gap-3 p-5">
        <div className="flex flex-col gap-1">
          <div className="flex items-center gap-2 font-semibold">
            {enforced ? <ShieldCheck className="h-4 w-4" /> : <ShieldAlert className="h-4 w-4" />}
            Header signing: {enforced ? "enforced" : "report only"}
          </div>
          <span className="text-sm text-muted-foreground">
            {!data.signing
              ? "Core has no signing key."
              : enforced
                ? "Plugins that verify refuse a request that did not come through Core."
                : "Plugins check Core's signature and count failures, but still serve. Enforce once no plugin reports failures."}
            {notVerifying.length > 0 && ` Not verifying (unprotected): ${notVerifying.join(", ")}.`}
          </span>
          {data.key && (
            <span className="text-xs text-muted-foreground">
              Key <span className="font-mono">{data.key.kid}</span>, made {relativeTime(data.key.created_at)}
              {data.key.grace_until && data.key.previous_kid && (
                <>
                  {" "}
                  · rotating from <span className="font-mono">{data.key.previous_kid}</span>, switches {relativeTime(data.key.grace_until)}
                </>
              )}
              {!data.persisted && " · in memory only (set CORE_MASTER_KEY to keep it)"}
            </span>
          )}
        </div>
        <div className="flex gap-2">
          <Button size="sm" variant="outline" onClick={rotate} disabled={!data.persisted}>
            <RefreshCw /> Rotate key
          </Button>
          <Button size="sm" variant={enforced ? "outline" : "default"} onClick={() => setMode(enforced ? "report" : "enforce")} disabled={!data.signing}>
            {enforced ? "Back to report only" : "Enforce"}
          </Button>
        </div>
      </div>
      {error && <div className="border-t px-5 py-2.5 text-sm text-danger">{error}</div>}
      {data.plugins.length > 0 && (
        <table className="w-full border-t text-sm">
          <thead>
            <tr className="text-left text-xs text-muted-foreground">
              <th className="px-5 py-2 font-medium">Plugin</th>
              <th className="py-2 pr-3 font-medium">Checks</th>
              <th className="py-2 pr-3 font-medium">Verified</th>
              <th className="py-2 pr-5 font-medium">Refused / failed</th>
            </tr>
          </thead>
          <tbody>
            {data.plugins.map((p) => (
              <tr key={p.plugin} className="border-t align-top">
                <td className="px-5 py-2.5 font-medium">{p.plugin}</td>
                <td className="py-2.5 pr-3">
                  {!p.verifies ? <Badge variant="warn">does not verify</Badge> : p.mode === "enforce" ? <Badge variant="ok">enforce</Badge> : <Badge variant="outline">report</Badge>}
                </td>
                <td className="py-2.5 pr-3 tabular-nums">{p.verifies ? p.verified : "—"}</td>
                <td className="py-2.5 pr-5">
                  {p.verifies ? (
                    <span className={p.failed > 0 ? "text-danger" : undefined}>
                      <span className="tabular-nums">{p.failed}</span>
                      {p.last_failure && <span className="text-xs text-muted-foreground"> · last: {p.last_failure}</span>}
                    </span>
                  ) : (
                    "—"
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
