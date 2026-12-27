"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { useSWRConfig } from "swr";
import { request, useSession } from "@/lib/session";
import { Brand } from "./shell";
import { Labelled } from "./ui";

export function SignIn() {
  const { actor } = useSession(), router = useRouter(), { mutate } = useSWRConfig();
  const [creating, setCreating] = useState(false), [busy, setBusy] = useState(false), [error, setError] = useState("");
  useEffect(() => { if (actor) router.replace("/dashboard"); }, [actor, router]);

  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fields = Object.fromEntries(new FormData(e.currentTarget));
    setBusy(true); setError("");
    try {
      await request("POST", `auth/${creating ? "sign-up" : "sign-in"}/email`, fields);
      await mutate("session");
      router.push("/dashboard");
    } catch (x) { setError(x instanceof Error ? x.message : "That didn't work. Try again."); }
    setBusy(false);
  }

  return (
    <main className="mx-auto grid min-h-dvh max-w-5xl content-center gap-10 px-5 py-10 md:grid-cols-[1.2fr_1fr] md:items-center">
      <div>
        <Brand />
        <h1 className="mt-6 max-w-[18ch] text-4xl leading-tight font-semibold">Find the attack in the logs, then close it out.</h1>
        <p className="mt-4 max-w-[52ch] text-base text-soft">Nigran collects findings from Wazuh on your Windows and Linux machines, joins the ones that belong to the same attack, and gives your team one place to investigate them.</p>
      </div>
      <section className="panel p-5" aria-label={creating ? "Create account" : "Sign in"}>
        <h2 className="mb-4 text-lg font-semibold">{creating ? "Create account" : "Sign in"}</h2>
        <form onSubmit={submit} className="space-y-3">
          {creating && <Labelled text="Name"><input name="name" className="field" required minLength={2} maxLength={80} autoComplete="name" /></Labelled>}
          <Labelled text="Email"><input name="email" type="email" className="field" required autoComplete="email" /></Labelled>
          <Labelled text={creating ? "Password (at least 10 characters)" : "Password"}><input name="password" type="password" className="field" required minLength={creating ? 10 : 1} maxLength={200} autoComplete={creating ? "new-password" : "current-password"} /></Labelled>
          {creating && <p className="text-soft">An admin has to approve new accounts before they can see anything.</p>}
          {error && <p role="alert" className="text-critical">{error}</p>}
          <button className="btn btn-primary w-full" disabled={busy}>{busy ? "Checking" : creating ? "Create account" : "Sign in"}</button>
        </form>
        <button className="mt-4 text-accent underline underline-offset-4" onClick={() => { setCreating(!creating); setError(""); }}>{creating ? "I already have an account" : "Create an account"}</button>
      </section>
    </main>
  );
}
