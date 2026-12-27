"use client";

import { createContext, useCallback, useContext, useMemo, useState, useSyncExternalStore } from "react";
import useSWR, { useSWRConfig } from "swr";
import { can, type Permission } from "@/core/permissions";
import { ORIGINS, type Actor, type Origin } from "@/core/types";

export type OriginFilter = Origin | "all";
const KEY = "nigran-origin";

let origin: OriginFilter | null = null;
const listeners = new Set<() => void>();
const readOrigin = (): OriginFilter => {
  if (origin) return origin;
  try { const v = localStorage.getItem(KEY); origin = ORIGINS.includes(v as Origin) ? (v as Origin) : "all"; } catch { origin = "all"; }
  return origin;
};
function setOrigin(next: OriginFilter) {
  origin = next;
  try { localStorage.setItem(KEY, next); } catch { /* kept in memory */ }
  listeners.forEach((l) => l());
}
const subscribe = (l: () => void) => { listeners.add(l); return () => { listeners.delete(l); }; };

export class RequestError extends Error { constructor(public status: number, message: string) { super(message); } }

export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api/${path}`, { method, ...(body !== undefined && { body: JSON.stringify(body), headers: { "content-type": "application/json" } }) });
  } catch { throw new RequestError(0, "Can't reach the server. Check your connection and try again."); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new RequestError(res.status, data.error ?? data.message ?? (res.status === 429 ? "Too many attempts. Wait a minute, then try again." : "The server returned an error."));
  return data;
}

type Toast = { id: number; text: string; bad: boolean };
type Session = {
  origin: OriginFilter; setOrigin: typeof setOrigin; actor: Actor | null; loading: boolean; error: RequestError | null; retry: () => void;
  toasts: Toast[]; toast: (text: string, bad?: boolean) => void;
};
const Context = createContext<Session | null>(null);

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const chosen = useSyncExternalStore(subscribe, readOrigin, () => "all" as const);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const account = useSWR<Actor, RequestError>("session", () => request<Actor>("GET", "session"), { shouldRetryOnError: false, revalidateOnFocus: true });
  const toast = useCallback((text: string, bad = false) => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t.slice(-2), { id, text, bad }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), bad ? 8000 : 4500);
  }, []);
  const { data, error, isLoading, mutate } = account;
  const value = useMemo<Session>(() => ({
    origin: chosen, setOrigin, toasts, toast, actor: error?.status === 401 ? null : data ?? null, loading: isLoading, error: error ?? null, retry: () => { void mutate(); },
  }), [chosen, toasts, toast, data, error, isLoading, mutate]);
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function useSession() {
  const s = useContext(Context);
  if (!s) throw new Error("useSession needs SessionProvider");
  return s;
}

export const useCan = (p: Permission) => { const { actor } = useSession(); return !!actor && can(actor.role, p); };

/** Loads data and keeps it fresh. Polling stops while the tab is hidden, so an unattended tab costs nothing. */
export function useApi<T>(path: string | null, seconds = 60) {
  const { actor } = useSession();
  return useSWR<T, Error>(path && actor ? [actor.id, path] : null, () => request<T>("GET", path!), {
    keepPreviousData: true, refreshInterval: seconds * 1000, revalidateOnFocus: true, focusThrottleInterval: 10_000,
  });
}

/** Runs a change, says what happened, then refreshes everything on screen. */
export function useAction() {
  const { toast } = useSession();
  const { mutate } = useSWRConfig();
  const [busy, setBusy] = useState(false);
  const run = useCallback(async <T,>(method: string, path: string, body: unknown, done: string | ((r: T) => string)) => {
    setBusy(true);
    try {
      const result = await request<T>(method, path, body);
      toast(typeof done === "string" ? done : done(result));
      await mutate((k) => Array.isArray(k));
      return result;
    } catch (e) {
      toast(e instanceof Error ? e.message : "That didn't work.", true);
      return null;
    } finally { setBusy(false); }
  }, [toast, mutate]);
  return { run, busy };
}
