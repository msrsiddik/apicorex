"use client";

import { useState } from "react";
import { consoleSignInURL, login } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { KeyRound, UserRound } from "lucide-react";

// The way in is a console account: a person, with their own second factor and
// a role that says what they may do here. The shared dashboard key stays as a
// break-glass for when Identity is down, tucked behind a link so nobody uses
// it by habit.
export default function LoginForm({
  onSuccess,
  console: consoleOffered,
  notice,
}: {
  onSuccess: () => void;
  console: boolean;
  notice?: string | null;
}) {
  const [key, setKey] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [useKey, setUseKey] = useState(!consoleOffered);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(key);
      onSuccess();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex h-screen items-center justify-center">
      <Card className="w-full max-w-sm">
        <CardHeader>
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-accent text-accent-foreground">
            <KeyRound className="h-5 w-5" />
          </div>
          <CardTitle className="pt-2">ApiCoreX Gateway</CardTitle>
          <CardDescription>
            {consoleOffered ? "Sign in with your console account to continue." : "Enter the dashboard key to continue."}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {notice && <p className="text-sm text-danger">{notice}</p>}
          {consoleOffered && (
            <Button onClick={() => (window.location.href = consoleSignInURL())}>
              <UserRound />
              Sign in with console account
            </Button>
          )}
          {consoleOffered && !useKey && (
            <button
              type="button"
              onClick={() => setUseKey(true)}
              className="self-center text-xs text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
            >
              Emergency: use the dashboard key
            </button>
          )}
          {useKey && (
            <form onSubmit={submit} className="flex flex-col gap-3">
              {consoleOffered && (
                <p className="text-xs text-muted-foreground">
                  The key is for when the console is unavailable. Changes made with it are not tied to a person.
                </p>
              )}
              <Input
                type="password"
                autoFocus
                value={key}
                onChange={(e) => setKey(e.target.value)}
                placeholder="Dashboard key"
              />
              {error && <p className="text-sm text-danger">{error}</p>}
              <Button type="submit" variant={consoleOffered ? "outline" : "default"} disabled={busy || !key}>
                {busy ? "Checking…" : "Enter"}
              </Button>
            </form>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
