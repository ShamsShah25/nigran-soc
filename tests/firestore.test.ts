import { expect, it } from "vitest";
import { dispatch } from "@/core/router";
import { SocService } from "@/core/service";
import { FirestoreStore } from "@/server/firebase";

/** A tiny in-memory stand-in for Firestore's REST API. It checks the adapter, not the security rules. */
function fakeFirestore() {
  const docs = new Map<string, Record<string, Record<string, unknown>>>();
  let reads = 0;
  const reply = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
  const plain = (v?: Record<string, unknown>) => (v ? Object.values(v)[0] : undefined);
  const fetcher = (async (url: string, init?: RequestInit) => {
    const path = decodeURIComponent(url.split("/v1/")[1]);
    if (path.endsWith(":runQuery")) {
      const { structuredQuery: s } = JSON.parse(init!.body as string);
      const f = s.where?.fieldFilter;
      const hits = [...docs].filter(([name, d]) => name.split("/").at(-2) === s.from[0].collectionId && (!f
        || (f.op === "EQUAL" ? plain(d[f.field.fieldPath]) === plain(f.value) : String(plain(d[f.field.fieldPath])) >= String(plain(f.value)))));
      reads += hits.length;
      return reply(hits.length ? hits.map(([name, fields]) => ({ document: { name, fields } })) : [{ readTime: "x" }]);
    }
    if (path.endsWith(":commit")) {
      for (const w of JSON.parse(init!.body as string).writes) {
        if (w.delete) { docs.delete(w.delete); continue; }
        const { name, fields } = w.update, exists = docs.has(name);
        if (w.currentDocument.exists !== exists) return reply({}, exists ? 409 : 404);
        docs.set(name, { ...(w.updateMask && docs.get(name)), ...fields });
      }
      return reply({});
    }
    return docs.has(path) ? reply({ name: path, fields: docs.get(path) }) : reply({}, 404);
  }) as typeof fetch;
  return { fetcher, docs, reads: () => reads, reset: () => { reads = 0; } };
}

it("runs the full workflow through the Firestore adapter, cheaply", async () => {
  const db = fakeFirestore(), store = new FirestoreStore("t", db.fetcher, "p");
  await store.insert("profiles", [{ id: "u1", name: "Ada", email: "a@x.example", role: "admin", created_at: "" }]);
  const s = new SocService(store, { id: "u1", name: "Ada", email: "", role: "admin" });
  const call = (m: string, p: string, b?: unknown) => dispatch(s, m, new URL(`http://x/api/${p}`), b) as Promise<Record<string, never>>;
  await call("POST", "sample");
  db.reset();
  const o = await call("GET", "overview?hours=168") as unknown as { events: number };
  expect(o.events).toBeGreaterThan(900);
  expect(db.reads()).toBeLessThan(80);
  const a = await call("POST", "incidents", { title: "First", priority: "P3" }) as unknown as { id: string; number: number };
  const b = await call("POST", "incidents", { title: "Second", priority: "P3" }) as unknown as { number: number };
  expect(b.number).toBe(a.number + 1);
  await call("PATCH", `incidents/${a.id}`, { status: "resolved", resolution: "Done" });
  expect((await call("GET", `incidents/${a.id}`) as unknown as { incident: object }).incident).toMatchObject({ status: "resolved", title: "First", resolution: "Done" });
  await call("DELETE", "sample");
  expect([...db.docs.keys()].filter((k) => k.includes("event_batches"))).toHaveLength(0);
});
