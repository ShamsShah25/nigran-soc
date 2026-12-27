import "server-only";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { applyQuery } from "@/core/memory-store";
import { ApiError } from "@/core/service";
import type { Query, Store } from "@/core/store";
import type { LogEvent, Tables } from "@/core/types";

/**
 * Firebase over its REST APIs. There is no service account: every database call carries the signed-in
 * person's own token, so Firestore's security rules check it again whatever this server does.
 */
export const firebaseConfig = () => {
  const apiKey = process.env.FIREBASE_API_KEY, projectId = process.env.FIREBASE_PROJECT_ID;
  return apiKey && projectId ? { apiKey, projectId } : null;
};

const config = () => {
  const c = firebaseConfig();
  if (!c) throw new ApiError(503, "Accounts aren't set up on this deployment. Use the demo instead.");
  return c;
};

const jwks = createRemoteJWKSet(new URL("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"));

export async function verifyIdToken(token: string) {
  const { projectId } = config();
  const { payload } = await jwtVerify(token, jwks, {
    issuer: `https://securetoken.google.com/${projectId}`, audience: projectId, algorithms: ["RS256"],
  });
  if (!payload.sub) throw new Error("Token has no subject");
  return { uid: payload.sub, email: String(payload.email ?? "") };
}

export type Tokens = { idToken: string; refreshToken: string; localId: string };

const AUTH_ERRORS: Record<string, [number, string]> = {
  EMAIL_EXISTS: [409, "An account with this email already exists. Sign in instead."],
  INVALID_LOGIN_CREDENTIALS: [401, "Wrong email or password."],
  EMAIL_NOT_FOUND: [401, "Wrong email or password."],
  INVALID_PASSWORD: [401, "Wrong email or password."],
  USER_DISABLED: [403, "This account has been disabled."],
  TOO_MANY_ATTEMPTS_TRY_LATER: [429, "Too many attempts. Wait a few minutes, then try again."],
  OPERATION_NOT_ALLOWED: [503, "Email sign-in isn't turned on in Firebase yet."],
  CONFIGURATION_NOT_FOUND: [503, "Authentication isn't turned on in Firebase yet."],
};

export async function passwordAuth(kind: "signInWithPassword" | "signUp", email: string, password: string): Promise<Tokens> {
  const res = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:${kind}?key=${config().apiKey}`, {
    method: "POST", headers: { "content-type": "application/json" }, cache: "no-store",
    body: JSON.stringify({ email, password, returnSecureToken: true }),
  });
  const data = await res.json();
  if (res.ok) return data;
  const code = String(data?.error?.message ?? "").split(" ")[0];
  const [status, message] = AUTH_ERRORS[code] ?? [502, "Firebase refused the request. Try again shortly."];
  throw new ApiError(status, code === "WEAK_PASSWORD" ? "Choose a longer password." : message);
}

export async function refreshTokens(refreshToken: string): Promise<Tokens | null> {
  const res = await fetch(`https://securetoken.googleapis.com/v1/token?key=${config().apiKey}`, {
    method: "POST", cache: "no-store", body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: refreshToken }),
  });
  if (!res.ok) return null;
  const d = await res.json();
  return { idToken: d.id_token, refreshToken: d.refresh_token, localId: d.user_id };
}

// Firestore value encoding

type Value = Record<string, unknown>;
type Doc = { name: string; fields?: Record<string, Value> };

const encode = (v: unknown): Value =>
  v === null || v === undefined ? { nullValue: null }
  : typeof v === "string" ? { stringValue: v }
  : typeof v === "boolean" ? { booleanValue: v }
  : typeof v === "number" ? (Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v })
  : { arrayValue: { values: (v as unknown[]).map(encode) } };

const decode = (v: Value): unknown =>
  "nullValue" in v ? null
  : "integerValue" in v ? Number(v.integerValue)
  : "arrayValue" in v ? ((v.arrayValue as { values?: Value[] }).values ?? []).map(decode)
  : Object.values(v)[0];

export const encodeFields = (o: object) => Object.fromEntries(Object.entries(o).filter(([k]) => k !== "id").map(([k, v]) => [k, encode(v)]));
export const decodeDoc = (d: Doc) =>
  ({ id: d.name.split("/").at(-1)!, ...Object.fromEntries(Object.entries(d.fields ?? {}).map(([k, v]) => [k, decode(v)])) });

/** Events share documents, 200 to each, so opening the dashboard costs a handful of reads instead of a thousand. */
const BATCH = 200;
type EventBatch = { id: string; origin: string; min_ts: string; max_ts: string; count: number; data: string };

export class FirestoreStore implements Store {
  private root: string;
  constructor(private token: string, private fetcher: typeof fetch = fetch, projectId = config().projectId) {
    this.root = `projects/${projectId}/databases/(default)/documents`;
  }

  private async call(verb: "runQuery" | "commit", body: object) {
    const res = await this.fetcher(`https://firestore.googleapis.com/v1/${this.root}:${verb}`, {
      method: "POST", cache: "no-store", body: JSON.stringify(body),
      headers: { "content-type": "application/json", authorization: `Bearer ${this.token}` },
    });
    if (res.ok) return res.json();
    console.error("Firestore", verb, res.status, (await res.text()).slice(0, 500));
    if (res.status === 403) throw new ApiError(403, "The database's security rules refused this.");
    if (res.status === 409) throw new ApiError(409, "Someone else changed this at the same time. Try again.");
    if (res.status === 429) throw new ApiError(429, "The database has reached its daily limit. It resets at midnight Pacific time.");
    throw new ApiError(502, "The database didn't respond properly. Try again shortly.");
  }

  private async query<T>(collectionId: string, filters: [string, string, unknown][] = []): Promise<T[]> {
    const parts = filters.map(([field, op, value]) => ({ fieldFilter: { field: { fieldPath: field }, op, value: encode(value) } }));
    const rows: { document?: Doc }[] = await this.call("runQuery", {
      structuredQuery: {
        from: [{ collectionId }], limit: 2000,
        ...(parts.length && { where: parts.length === 1 ? parts[0] : { compositeFilter: { op: "AND", filters: parts } } }),
      },
    });
    return rows.filter((r) => r.document).map((r) => decodeDoc(r.document!) as T);
  }

  private async commit(writes: object[]) {
    for (let i = 0; i < writes.length; i += 400) await this.call("commit", { writes: writes.slice(i, i + 400) });
  }

  async select<K extends keyof Tables>(table: K, q: Query = {}) {
    if (table === "events") {
      const batches = await this.query<EventBatch>("event_batches", q.gte?.ts ? [["max_ts", "GREATER_THAN_OR_EQUAL", q.gte.ts]] : []);
      const events = batches.flatMap((b) => JSON.parse(b.data) as LogEvent[]);
      return applyQuery(events as Tables[K][], q);
    }
    // One equality filter goes to Firestore, which needs no composite index. The rest is applied here.
    const [first] = Object.entries(q.eq ?? {}).filter(([k]) => k !== "id");
    if (q.eq?.id !== undefined) return applyQuery(await this.byId<Tables[K]>(table, String(q.eq.id)), q);
    return applyQuery(await this.query<Tables[K]>(table, first ? [[first[0], "EQUAL", first[1]]] : []), q);
  }

  private async byId<T>(table: string, id: string) {
    if (id.includes("/")) return [];
    const res = await this.fetcher(`https://firestore.googleapis.com/v1/${this.root}/${table}/${encodeURIComponent(id)}`, {
      cache: "no-store", headers: { authorization: `Bearer ${this.token}` },
    });
    if (res.status === 404) return [];
    if (res.status === 403) throw new ApiError(403, "The database's security rules refused this.");
    if (!res.ok) throw new ApiError(502, "The database didn't respond properly. Try again shortly.");
    return [decodeDoc(await res.json()) as T];
  }

  private create = (table: string, row: { id: string }) => ({
    update: { name: `${this.root}/${table}/${row.id}`, fields: encodeFields(row) }, currentDocument: { exists: false },
  });

  async insert<K extends keyof Tables>(table: K, input: Partial<Tables[K]>[]) {
    const rows = input.map((r) => ({ id: crypto.randomUUID(), ...r })) as Tables[K][];
    if (table === "events") {
      const events = (rows as LogEvent[]).sort((a, b) => a.ts.localeCompare(b.ts)), batches: EventBatch[] = [];
      for (let i = 0; i < events.length; i += BATCH) {
        const part = events.slice(i, i + BATCH);
        batches.push({ id: crypto.randomUUID(), origin: part[0].origin, min_ts: part[0].ts, max_ts: part.at(-1)!.ts, count: part.length, data: JSON.stringify(part) });
      }
      // A batch can approach 1 MB, so send them one at a time.
      for (const b of batches) await this.commit([this.create("event_batches", b)]);
      return rows;
    }
    if (table === "incidents") {
      // The number is the document ID, so two people can't be given the same one: the second create fails and retries.
      for (let attempt = 0; ; attempt++) {
        const all = await this.query<{ number: number }>("incidents");
        const next = all.reduce((m, x) => Math.max(m, x.number), 1000) + 1;
        const numbered = (rows as Tables["incidents"][]).map((r, i) => ({ ...r, id: String(next + i), number: next + i }));
        try {
          await this.commit(numbered.map((r) => this.create(table, r)));
          return numbered as unknown as Tables[K][];
        } catch (e) {
          if (!(e instanceof ApiError && e.status === 409) || attempt >= 3) throw e;
        }
      }
    }
    await this.commit(rows.map((r) => this.create(table, r)));
    return rows;
  }

  async update<K extends keyof Tables>(table: K, id: string, patch: Partial<Tables[K]>) {
    const fields = encodeFields(Object.fromEntries(Object.entries(patch).filter(([, v]) => v !== undefined)));
    await this.commit([{ update: { name: `${this.root}/${table}/${id}`, fields }, updateMask: { fieldPaths: Object.keys(fields) }, currentDocument: { exists: true } }]);
    return (await this.byId<Tables[K]>(table, id))[0] ?? null;
  }

  async remove<K extends keyof Tables>(table: K, eq: Record<string, string>) {
    const collection = table === "events" ? "event_batches" : table;
    const [field, value] = Object.entries(eq)[0];
    const rows = await this.query<{ id: string }>(collection, [[field, "EQUAL", value]]);
    await this.commit(rows.map((r) => ({ delete: `${this.root}/${collection}/${r.id}` })));
  }
}
