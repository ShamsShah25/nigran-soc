"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import useSWR, { useSWRConfig } from "swr";
import { useSession } from "@/lib/session";
import { Brand } from "./shell";
import { Labelled } from "./ui";

export function SignIn() {
  const s = useSession(), router = useRouter(), { mutate } = useSWRConfig();
  const [creating, setCreating] = useState(false), [busy, setBusy] = useState(false), [error, setError] = useState("");
  const health = useSWR<{ accounts: string }>("health", () => fetch("/api/health").then((r) => r.json()));
  const enabled = health.data?.accounts === "configured";
  const signedIn = s.mode === "account" && !!s.actor;
  useEffect(() => { if (signedIn) router.replace("/dashboard"); }, [signedIn, router]);

  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setBusy(true); setError("");
    const res = await fetch(`/api/auth/${creating ? "sign-up" : "sign-in"}`, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(Object.fromEntries(new FormData(e.currentTarget))),
    }).catch(() => null);
    const data = await res?.json().catch(() => null);
    if (res?.ok) { s.set({ mode: "account" }); await mutate("session"); router.push("/dashboard"); }
    else setError(data?.error ?? "Can't reach the server. Check your connection and try again.");
    setBusy(false);
  }

  return (
    <main className="mx-auto grid min-h-dvh max-w-5xl content-center gap-10 px-5 py-10 md:grid-cols-[1.2fr_1fr] md:items-center">
      <div>
        <Brand />
        <h1 className="mt-6 max-w-[18ch] text-4xl leading-tight font-semibold">Find the attack in the logs, then close it out.</h1>
        <p className="mt-4 max-w-[52ch] text-base text-soft">Import SSH, web or JSON logs. Nine detection rules turn them into alerts your team can triage, escalate to incidents and report on.</p>
        <button className="btn btn-primary mt-6 px-5" onClick={() => { s.set({ mode: "demo" }); router.push("/dashboard"); }}>Open the demo</button>
        <p className="mt-2 max-w-[52ch] text-soft">No account needed. The demo uses a week of simulated events and keeps your changes in this browser.</p>
      </div>
      <section className="panel p-5" aria-label={creating ? "Create account" : "Sign in"}>
        <h2 className="mb-4 text-lg font-semibold">{creating ? "Create account" : "Sign in"}</h2>
        {health.data && !enabled && <p className="mb-4 border-l-2 border-medium pl-3 text-soft">Accounts aren&apos;t set up on this deployment yet. The demo works without one.</p>}
        <form onSubmit={submit} className="space-y-3">
          {creating && <Labelled text="Name"><input name="name" className="field" required minLength={2} maxLength={80} autoComplete="name" /></Labelled>}
          <Labelled text="Email"><input name="email" type="email" className="field" required autoComplete="email" /></Labelled>
          <Labelled text={creating ? "Password (at least 10 characters)" : "Password"}><input name="password" type="password" className="field" required minLength={creating ? 10 : 1} autoComplete={creating ? "new-password" : "current-password"} /></Labelled>
          {error && <p role="alert" className="text-critical">{error}</p>}
          <button className="btn w-full" disabled={busy || !enabled}>{busy ? "Checking" : creating ? "Create account" : "Sign in"}</button>
        </form>
        <button className="mt-4 text-accent underline underline-offset-4" onClick={() => { setCreating(!creating); setError(""); }}>{creating ? "I already have an account" : "Create an account"}</button>
      </section>
    </main>
  );
}
