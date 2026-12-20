"use client";

import { useCallback, useEffect, useState } from "react";
import { fetchCORS, saveCORS, type CORSView } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Globe, Plus, X } from "lucide-react";

// Which browser origins may call Core from another site. The deployment's
// list (CORS_ALLOWED_ORIGINS) is fixed; origins added here join it and apply
// at once. Nothing listed means no other site can read Core's responses.
export default function CORSCard() {
  const [data, setData] = useState<CORSView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setData(await fetchCORS());
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function save(origins: string[]) {
    setBusy(true);
    try {
      setData(await saveCORS(origins));
      setError(null);
      return true;
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function add() {
    const origin = draft.trim();
    if (!data || !origin) return;
    if (
      origin === "*" &&
      !window.confirm(
        "Let every site read Core's responses? Never with cookies or credentials — a signed-in panel stays protected — but any page can call the API with a token it holds.",
      )
    )
      return;
    if (await save([...data.saved, origin])) setDraft("");
  }

  async function remove(origin: string) {
    if (!data) return;
    if (!window.confirm(`Stop letting ${origin} call Core from the browser?`)) return;
    save(data.saved.filter((o) => o !== origin));
  }

  if (!data) return error ? <div className="rounded-xl border bg-card px-4 py-3.5 text-sm text-danger">{error}</div> : <Skeleton className="h-28 w-full" />;

  const none = data.effective.length === 0;

  return (
    <div className="rounded-xl border bg-card">
      <div className="flex flex-col gap-1 p-5">
        <div className="flex items-center gap-2 font-semibold">
          <Globe className="h-4 w-4" />
          Browser origins (CORS)
        </div>
        <span className="text-sm text-muted-foreground">
          {none
            ? "No other site can read Core's responses. Add an origin for a web app served from somewhere else."
            : data.any
              ? "Any site may read Core's responses, without cookies or credentials; the origins listed by name also get credentials."
              : "Only these sites may call Core from the browser, with credentials."}
        </span>
      </div>
      {data.effective.length > 0 && (
        <ul className="border-t">
          {data.effective.map((o) => {
            const fixed = data.env.includes(o);
            return (
              <li key={o} className="flex items-center justify-between gap-3 border-b px-5 py-2 text-sm last:border-b-0">
                <span className="flex items-center gap-2">
                  <span className="font-mono">{o}</span>
                  {o === "*" && <Badge variant="warn">any site, no credentials</Badge>}
                  {fixed && <Badge variant="outline">set by deployment</Badge>}
                </span>
                {!fixed && data.saved.includes(o) && (
                  <Button size="sm" variant="ghost" onClick={() => remove(o)} disabled={busy} aria-label={`Remove ${o}`}>
                    <X />
                  </Button>
                )}
              </li>
            );
          })}
        </ul>
      )}
      <form
        className="flex gap-2 border-t px-5 py-3"
        onSubmit={(e) => {
          e.preventDefault();
          add();
        }}
      >
        <Input value={draft} onChange={(e) => setDraft(e.target.value)} placeholder="https://app.example.com" className="font-mono" aria-label="Origin to allow" />
        <Button size="sm" type="submit" disabled={busy || !draft.trim()}>
          <Plus /> Allow
        </Button>
      </form>
      {error && <div className="border-t px-5 py-2.5 text-sm text-danger">{error}</div>}
    </div>
  );
}
