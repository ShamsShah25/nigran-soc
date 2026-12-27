import { MemoryStore, emptyState, type MemoryState } from "@/core/memory-store";
import { dispatch } from "@/core/router";
import { SocService, type Actor } from "@/core/service";
import type { Role } from "@/core/types";

const KEY = "nigran-demo-1";

export const PERSONAS: Record<Exclude<Role, "pending">, Actor> = {
  admin: { id: "demo-admin", name: "Sana Malik", email: "sana@demo.example", role: "admin" },
  analyst: { id: "demo-analyst", name: "Hamza Raza", email: "hamza@demo.example", role: "analyst" },
  viewer: { id: "demo-viewer", name: "Ayesha Khan", email: "ayesha@demo.example", role: "viewer" },
};

let ready: Promise<MemoryStore> | null = null;

function save(state: MemoryState) {
  try { localStorage.setItem(KEY, JSON.stringify(state)); } catch { /* storage is full or blocked: the demo still works until reload */ }
}

async function open() {
  let state: MemoryState | null = null;
  try { state = JSON.parse(localStorage.getItem(KEY) ?? "null"); } catch { /* start fresh */ }
  // Samples are relative to when they were made. After a day the charts would be empty, so make new ones.
  const newest = state?.events?.reduce((m, e) => (e.ts > m ? e.ts : m), "") ?? "";
  if (state && (!newest || Date.now() - Date.parse(newest) < 86_400_000)) return new MemoryStore(state, save);
  const store = new MemoryStore(emptyState());
  await store.insert("profiles", Object.values(PERSONAS).map((p) => ({ ...p, created_at: new Date().toISOString() })));
  await new SocService(store, PERSONAS.admin).loadSample();
  save(store.state);
  return new MemoryStore(store.state, save);
}

export function resetDemo() {
  try { localStorage.removeItem(KEY); } catch { /* nothing to clear */ }
  ready = null;
}

/** Runs the same service and router as the server, against data that never leaves this browser. */
export async function demoRequest(role: keyof typeof PERSONAS, method: string, path: string, body?: unknown) {
  const store = await (ready ??= open());
  // Round-trip the body as JSON so the demo sees exactly what the server would.
  const sent = body === undefined ? undefined : JSON.parse(JSON.stringify(body));
  return dispatch(new SocService(store, PERSONAS[role]), method, new URL(`/api/${path}`, location.origin), sent);
}
