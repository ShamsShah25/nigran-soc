import "server-only";
import { cookies, headers } from "next/headers";
import { ApiError, type Actor } from "@/core/service";
import type { Profile } from "@/core/types";
import { FirestoreStore, refreshTokens, verifyIdToken, type Tokens } from "./firebase";

const ID = "nigran_id", REFRESH = "nigran_refresh";
const options = { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "lax" as const, path: "/" };

export async function setSession(t: Tokens) {
  const jar = await cookies();
  jar.set(ID, t.idToken, { ...options, maxAge: 3600 });
  jar.set(REFRESH, t.refreshToken, { ...options, maxAge: 14 * 86_400 });
}

export async function clearSession() {
  const jar = await cookies();
  jar.delete(ID);
  jar.delete(REFRESH);
}

/** Resolves the caller from a Bearer token (log collectors) or the session cookies (browsers). */
export async function requireSession(): Promise<{ actor: Actor; store: FirestoreStore }> {
  const bearer = (await headers()).get("authorization")?.match(/^Bearer (.+)$/)?.[1];
  const jar = await cookies();
  let token = bearer ?? jar.get(ID)?.value;
  let who = token ? await verifyIdToken(token).catch(() => null) : null;
  if (!who && !bearer) {
    const refresh = jar.get(REFRESH)?.value;
    const fresh = refresh ? await refreshTokens(refresh) : null;
    if (fresh) {
      who = await verifyIdToken(fresh.idToken).catch(() => null);
      if (who) { token = fresh.idToken; await setSession(fresh); }
    }
  }
  if (!who || !token) throw new ApiError(401, "Sign in to continue.");
  const store = new FirestoreStore(token);
  const profile = await ensureProfile(store, who.uid, who.email);
  return { store, actor: { id: profile.id, name: profile.name, email: profile.email, role: profile.role } };
}

export async function ensureProfile(store: FirestoreStore, uid: string, email: string, name?: string): Promise<Profile> {
  const found = (await store.select("profiles", { eq: { id: uid } })).rows[0];
  if (found) return found;
  const [made] = await store.insert("profiles", [{
    id: uid, email, name: (name?.trim() || email.split("@")[0] || "New user").slice(0, 80), role: "pending", created_at: new Date().toISOString(),
  }]);
  return made;
}
