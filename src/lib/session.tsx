"use client";

import { createContext, useCallback, useContext, useMemo, useState, useSyncExternalStore } from "react";
import useSWR, { useSWRConfig } from "swr";
import { can, type Permission } from "@/core/permissions";
import type { Actor, OriginFilter } from "@/core/service";
import { PERSONAS, demoRequest } from "./demo";

type DemoRole = keyof typeof PERSONAS;
type Prefs = { mode: "demo" | "account"; role: DemoRole; origin: OriginFilter };
const DEFAULTS: Prefs = { mode: "account", role: "admin", origin: "all" };
const KEY = "nigran-prefs";

let prefs: Prefs | null = null;
const listeners = new Set<() => void>();
const read = (): Prefs => {
  if (prefs) return prefs;
  try { prefs = { ...DEFAULTS, ...JSON.parse(localStorage.getItem(KEY) ?? "{}") }; } catch { prefs = DEFAULTS; }
  return prefs!;
};
function write(next: Partial<Prefs>) {
  prefs = { ...read(), ...next };
  try { localStorage.setItem(KEY, JSON.stringify(prefs)); } catch { /* kept in memory */ }
  listeners.forEach((l) => l());
}
const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l); }; };

export class RequestError extends Error { constructor(public status: number, message: string) { super(message); } }

async function serverRequest(method: string, path: string, body?: unknown) {
  let res: Response;
  try {
    res = await fetch(`/api/${path}`, { method, ...(body !== undefined && { body: JSON.stringify(body), headers: { "content-type": "application/json" } }) });
  } catch { throw new RequestError(0, "Can't reach the server. Check your connection and try again."); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new RequestError(res.status, data.error ?? "The server returned an error.");
  return data;
}

type Toast = { id: number; text: string; bad: boolean };
type Session = Prefs & {
  mounted: boolean; set: typeof write; actor: Actor | null; loading: boolean; error: RequestError | null;
  request: (method: string, path: string, body?: unknown) => Promise<unknown>;
  toasts: Toast[]; toast: (text: string, bad?: boolean) => void;
};
const Context = createContext<Session | null>(null);

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const p = useSyncExternalStore(subscribe, read, () => DEFAULTS);
  const mounted = useSyncExternalStore(subscribe, () => true, () => false);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const account = useSWR<Actor, RequestError>(mounted && p.mode === "account" ? "session" : null, () => serverRequest("GET", "session"), {
    shouldRetryOnError: false, revalidateOnFocus: false,
  });
  const toast = useCallback((text: string, bad = false) => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t.slice(-2), { id, text, bad }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), bad ? 8000 : 4500);
  }, []);
  const request = useCallback(
    (method: string, path: string, body?: unknown) => (p.mode === "demo" ? demoRequest(p.role, method, path, body) : serverRequest(method, path, body)),
    [p.mode, p.role],
  );
  const value = useMemo<Session>(() => ({
    ...p, mounted, set: write, request, toasts, toast,
    actor: p.mode === "demo" ? PERSONAS[p.role] : account.data ?? null,
    loading: !mounted || (p.mode === "account" && account.isLoading), error: account.error ?? null,
  }), [p, mounted, request, toasts, toast, account.data, account.isLoading, account.error]);
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function useSession() {
  const s = useContext(Context);
  if (!s) throw new Error("useSession needs SessionProvider");
  return s;
}

export const useCan = (p: Permission) => { const { actor } = useSession(); return !!actor && can(actor.role, p); };

export function useApi<T>(path: string | null) {
  const { mode, role, actor, request } = useSession();
  return useSWR<T, Error>(path && actor ? [mode, mode === "demo" ? role : actor.id, path] : null, () => request("GET", path!) as Promise<T>, {
    keepPreviousData: true, refreshInterval: mode === "demo" ? 0 : 120_000, revalidateOnFocus: false,
  });
}

/** Runs a change, says what happened, then refreshes everything on screen. */
export function useAction() {
  const { request, toast } = useSession();
  const { mutate } = useSWRConfig();
  const [busy, setBusy] = useState(false);
  const run = useCallback(async <T,>(method: string, path: string, body: unknown, done: string | ((r: T) => string)) => {
    setBusy(true);
    try {
      const result = (await request(method, path, body)) as T;
      toast(typeof done === "string" ? done : done(result));
      await mutate((k) => Array.isArray(k));
      return result;
    } catch (e) {
      toast(e instanceof Error ? e.message : "That didn't work.", true);
      return null;
    } finally { setBusy(false); }
  }, [request, toast, mutate]);
  return { run, busy };
}
