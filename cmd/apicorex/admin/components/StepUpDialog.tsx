"use client";

import { useEffect, useRef, useState } from "react";
import { Fingerprint } from "lucide-react";
import { identityJSON, setStepUpHandler } from "@/lib/api";
import { getPasskey, passkeyError, passkeysSupported } from "@/lib/webauthn";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

// What Identity's step-up start answers (auth.PlatformLoginStart).
interface StepUpStart {
  challenge: string;
  methods: ("passkey" | "totp")[];
  passkey?: Record<string, any>;
}

// StepUpDialog asks a console admin to confirm it is them when Core refuses a
// change with step_up_required: their passkey or an authenticator code, checked
// by Identity (the same step-up the console uses). The refused request is then
// sent again by lib/api. Mounted once, beside the dashboard.
export default function StepUpDialog() {
  const [open, setOpen] = useState(false);
  const [start, setStart] = useState<StepUpStart | null>(null);
  const [code, setCode] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const resolver = useRef<(ok: boolean) => void>(() => {});

  async function begin() {
    setErr("");
    setCode("");
    setStart(null);
    try {
      setStart(await identityJSON<StepUpStart>("/auth/platform/step-up/start"));
    } catch (e: any) {
      setErr(
        e?.code === "no_second_factor"
          ? "Your account has no passkey or authenticator to confirm with. Ask an owner to reset it."
          : e.message,
      );
    }
  }

  useEffect(() => {
    setStepUpHandler(
      () =>
        new Promise<boolean>((resolve) => {
          resolver.current = resolve;
          setOpen(true);
          begin();
        }),
    );
    return () => setStepUpHandler(null);
  }, []);

  function finish(ok: boolean) {
    setOpen(false);
    resolver.current(ok);
    resolver.current = () => {};
  }

  async function verify(body: Record<string, unknown>) {
    if (!start) return;
    setErr("");
    setBusy(true);
    try {
      await identityJSON("/auth/platform/step-up/verify", { challenge: start.challenge, ...body });
      finish(true);
    } catch (e: any) {
      if (e?.code === "challenge_expired") {
        await begin();
        setErr("That took too long. Try again.");
      } else {
        setErr(e.message);
      }
    } finally {
      setBusy(false);
    }
  }

  async function withPasskey() {
    if (!start?.passkey) return;
    let credential;
    try {
      credential = await getPasskey(start.passkey);
    } catch (e) {
      setErr(passkeyError(e));
      return;
    }
    await verify({ credential });
  }

  if (!open) return null;
  const passkey = !!start?.methods.includes("passkey") && passkeysSupported();
  const totp = !!start?.methods.includes("totp");

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-background/80 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="stepup-title"
      onKeyDown={(e) => e.key === "Escape" && finish(false)}
    >
      <Card className="w-full max-w-sm">
        <CardHeader>
          <CardTitle id="stepup-title">Confirm it&apos;s you</CardTitle>
          <CardDescription>This change needs a fresh confirmation. It lasts ten minutes.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {passkey && (
            <Button onClick={withPasskey} disabled={busy}>
              <Fingerprint />
              Use passkey
            </Button>
          )}
          {totp && (
            <form
              className="flex flex-col gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                verify({ code: code.trim() });
              }}
            >
              <label htmlFor="stepup-code" className="text-sm text-muted-foreground">
                {passkey ? "Or a code from your authenticator" : "Code from your authenticator"}
              </label>
              <Input
                id="stepup-code"
                inputMode="numeric"
                autoComplete="one-time-code"
                autoFocus={!passkey}
                maxLength={6}
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
                placeholder="123456"
              />
              <Button type="submit" variant={passkey ? "outline" : "default"} disabled={busy || code.length !== 6}>
                {busy ? "Checking…" : "Confirm"}
              </Button>
            </form>
          )}
          {!start && !err && <p className="text-sm text-muted-foreground">One moment…</p>}
          {err && <p className="text-sm text-danger">{err}</p>}
          <Button variant="ghost" onClick={() => finish(false)}>
            Cancel
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
