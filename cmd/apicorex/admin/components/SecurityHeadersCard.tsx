"use client";

import { useCallback, useEffect, useState } from "react";
import { clearCSPReports, fetchSecurityHeaders, saveSecurityHeaders, type SecurityHeadersView } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { relativeTime } from "@/lib/utils";
import { ShieldCheck, ShieldAlert } from "lucide-react";

// Core's browser security headers. The Content-Security-Policy starts as
// report-only: browsers say what it would have blocked, listed here, and it is
// enforced once that list stays empty. HSTS goes on https responses.
export default function SecurityHeadersCard() {
  const [data, setData] = useState<SecurityHeadersView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [hsts, setHsts] = useState("");

  const load = useCallback(async () => {
    try {
      const d = await fetchSecurityHeaders();
      setData(d);
      setHsts(d.hsts);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function save(body: { csp_mode?: string; hsts?: string; force?: boolean }) {
    try {
      const d = await saveSecurityHeaders(body);
      setData(d);
      setHsts(d.hsts);
      setError(null);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (body.csp_mode === "enforce" && !body.force && msg.includes("would break")) {
        if (window.confirm(`${msg}.\n\nEnforce anyway?`)) save({ ...body, force: true });
        return;
      }
      setError(msg);
    }
  }

  async function saveHSTS() {
    const v = hsts.trim();
    if (/preload/i.test(v) && !data?.hsts.match(/preload/i)) {
      if (
        !window.confirm(
          "Adding preload lets browsers ship this domain as https-only. Once it is on their list, every subdomain must serve https, and getting off the list takes months. Continue?",
        )
      )
        return;
    }
    if (v === "" && !window.confirm("Stop sending HSTS?")) return;
    save({ hsts: v });
  }

  async function clear() {
    try {
      await clearCSPReports();
      load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  if (!data) return error ? <div className="rounded-xl border bg-card px-4 py-3.5 text-sm text-danger">{error}</div> : <Skeleton className="h-28 w-full" />;

  const enforced = data.csp_mode === "enforce";

  return (
    <div className="rounded-xl border bg-card">
      <div className="flex flex-wrap items-start justify-between gap-3 p-5">
        <div className="flex flex-col gap-1">
          <div className="flex items-center gap-2 font-semibold">
            {enforced ? <ShieldCheck className="h-4 w-4" /> : <ShieldAlert className="h-4 w-4" />}
            Content-Security-Policy: {enforced ? "enforced" : data.csp_mode === "off" ? "off" : "report only"}
          </div>
          <span className="text-sm text-muted-foreground">
            {enforced
              ? "Browsers refuse scripts without the page's nonce, and report what they refused."
              : data.csp_mode === "off"
                ? "No policy is sent. The other headers (nosniff, no framing, referrer and permissions policies) still are."
                : data.recent > 0
                  ? `Browsers reported ${data.recent} violation${data.recent === 1 ? "" : "s"} in the last hour — pages below would break if enforced.`
                  : "Nothing reported in the last hour. Enforce when every screen has been used without a report."}
          </span>
        </div>
        <div className="flex gap-2">
          {data.csp_mode !== "report" && (
            <Button size="sm" variant="outline" onClick={() => save({ csp_mode: "report" })}>
              Report only
            </Button>
          )}
          {!enforced && (
            <Button size="sm" onClick={() => save({ csp_mode: "enforce" })}>
              Enforce
            </Button>
          )}
          {data.csp_mode !== "off" && (
            <Button size="sm" variant="destructive" onClick={() => window.confirm("Stop sending a Content-Security-Policy?") && save({ csp_mode: "off" })}>
              Turn off
            </Button>
          )}
        </div>
      </div>

      <form
        className="flex flex-wrap items-center gap-2 border-t px-5 py-3"
        onSubmit={(e) => {
          e.preventDefault();
          saveHSTS();
        }}
      >
        <span className="text-sm font-medium">HSTS</span>
        <Input value={hsts} onChange={(e) => setHsts(e.target.value)} placeholder="empty: none" className="max-w-md font-mono" aria-label="Strict-Transport-Security value" />
        <Button size="sm" variant="outline" type="submit" disabled={hsts.trim() === data.hsts}>
          Save
        </Button>
        {data.hsts !== data.default_hsts && (
          <Button size="sm" variant="ghost" type="button" onClick={() => setHsts(data.default_hsts)}>
            Default
          </Button>
        )}
        <span className="text-xs text-muted-foreground">Sent on https responses only.</span>
      </form>

      {data.violations.length > 0 && (
        <>
          <div className="flex items-center justify-between border-t px-5 py-2">
            <span className="text-xs text-muted-foreground">
              Reported by browsers since Core started{data.dropped > 0 && ` · ${data.dropped} more not kept`}
            </span>
            <Button size="sm" variant="ghost" onClick={clear}>
              Clear
            </Button>
          </div>
          <table className="w-full border-t text-sm">
            <thead>
              <tr className="text-left text-xs text-muted-foreground">
                <th className="px-5 py-2 font-medium">Page</th>
                <th className="py-2 pr-3 font-medium">Blocked</th>
                <th className="py-2 pr-3 font-medium">Rule</th>
                <th className="py-2 pr-5 font-medium">Seen</th>
              </tr>
            </thead>
            <tbody>
              {data.violations.map((v) => (
                <tr key={`${v.directive}|${v.blocked}|${v.page}`} className="border-t align-top">
                  <td className="px-5 py-2.5 font-mono text-xs">{v.page}</td>
                  <td className="py-2.5 pr-3">
                    <span className="font-mono text-xs">{v.blocked}</span>
                    {v.sample && <div className="text-xs text-muted-foreground">{v.sample}</div>}
                  </td>
                  <td className="py-2.5 pr-3">
                    <Badge variant="outline">{v.directive}</Badge>
                  </td>
                  <td className="py-2.5 pr-5 text-xs text-muted-foreground">
                    <span className="tabular-nums">{v.count}</span>× · {relativeTime(v.last_seen)}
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
