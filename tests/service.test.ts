import { beforeEach, describe, expect, it } from "vitest";
import { MemoryStore } from "@/core/memory-store";
import { dispatch } from "@/core/router";
import { SocService, type Actor } from "@/core/service";
import type { Role } from "@/core/types";

const NOW = Date.UTC(2026, 11, 20, 12);
let store: MemoryStore, clock: number;
const actor = (role: Role): Actor => ({ id: role, name: role, email: `${role}@x.example`, role });
const call = (role: Role, method: string, path: string, body?: unknown) =>
  dispatch(new SocService(store, actor(role), () => clock), method, new URL(`http://x/api/${path}`), body) as Promise<never>;
const status = (p: Promise<unknown>) => p.then(() => 200, (e) => e.status);

beforeEach(async () => {
  clock = NOW;
  store = new MemoryStore();
  await store.insert("profiles", (["pending", "viewer", "analyst", "admin"] as Role[]).map((r) => ({ ...actor(r), created_at: "" })));
});

const ssh = (n: number, from = 0) => Array.from({ length: n }, (_, i) =>
  `Dec 20 11:00:${String(from + i).padStart(2, "0")} srv sshd[1]: Failed password for root from 192.0.2.9 port 22 ssh2`).join("\n");

describe("authorization", () => {
  it("applies the role matrix", async () => {
    await call("admin", "POST", "sample");
    const cases: [string, string, unknown, number, number, number, number][] = [
      ["GET", "overview", undefined, 403, 200, 200, 200], ["GET", "events", undefined, 403, 200, 200, 200],
      ["GET", "people", undefined, 403, 200, 200, 200], ["GET", "report", undefined, 403, 200, 200, 200],
      ["POST", "simulate", { scenario: "port_scan" }, 403, 403, 200, 200], ["POST", "events", { content: ssh(1) }, 403, 403, 200, 200],
      ["POST", "incidents", { title: "Test", priority: "P3" }, 403, 403, 200, 200],
      ["PATCH", "people/viewer", { role: "viewer" }, 403, 403, 403, 200], ["DELETE", "sample", undefined, 403, 403, 403, 200],
    ];
    for (const [m, p, b, ...want] of cases) {
      const got = [];
      for (const r of ["pending", "viewer", "analyst", "admin"] as Role[]) got.push(await status(call(r, m, p, b)));
      expect([m, p, ...got]).toEqual([m, p, ...want]);
    }
  });
  it("stops admins changing their own role and hides emails from others", async () => {
    expect(await status(call("admin", "PATCH", "people/admin", { role: "viewer" }))).toBe(422);
    expect((await call("viewer", "GET", "people") as { email: string }[]).every((p) => p.email === "")).toBe(true);
  });
});

describe("ingestion", () => {
  it("raises one alert and extends it when the attack continues", async () => {
    expect(await call("analyst", "POST", "events", { content: ssh(6) })).toMatchObject({ events: 6, alerts: 1 });
    expect(await call("analyst", "POST", "events", { content: ssh(5, 10) })).toMatchObject({ alerts: 0 });
    const { rows } = await store.select("alerts", { eq: { rule_id: "brute_force" } });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ event_count: 11, origin: "collected" });
  });
  it("never lets sample indicators flag collected logs", async () => {
    await call("admin", "POST", "sample");
    const line = JSON.stringify({ ts: "2026-12-20T11:00:00Z", source: "dns", action: "dns_query", domain: "sync-telemetry.example", message: "q" });
    expect(await call("analyst", "POST", "events", { content: line })).toMatchObject({ alerts: 0 });
  });
  it("clears sample data but keeps collected logs", async () => {
    await call("admin", "POST", "sample"); await call("analyst", "POST", "events", { content: ssh(6) });
    await call("admin", "DELETE", "sample");
    expect((await store.select("events")).total).toBe(6);
    expect((await store.select("incident_entries")).total).toBe(0);
  });
  it("a new indicator searches past events", async () => {
    await call("analyst", "POST", "events", { content: ssh(1) });
    expect(await call("analyst", "POST", "indicators", { type: "ip", value: "192.0.2.9", score: 90, classification: "scanner" })).toMatchObject({ alerts: 1 });
    expect(await status(call("analyst", "POST", "indicators", { type: "ip", value: "192.0.2.9", score: 90, classification: "scanner" }))).toBe(409);
    expect(await status(call("analyst", "POST", "indicators", { type: "ip", value: "not-an-ip", score: 90, classification: "scanner" }))).toBe(400);
  });
});

it("walks an incident from alert to resolution", async () => {
  await call("analyst", "POST", "events", { content: ssh(6) });
  const alert = (await store.select("alerts")).rows[0];
  const inc = await call("analyst", "POST", "incidents", { title: "SSH guessing", priority: "P2", alert_id: alert.id }) as { id: string };
  expect(await status(call("analyst", "POST", "incidents", { title: "Again", priority: "P2", alert_id: alert.id }))).toBe(409);
  await call("analyst", "POST", `incidents/${inc.id}/notes`, { body: "Blocked" });
  expect(await status(call("analyst", "PATCH", `incidents/${inc.id}`, { status: "resolved" }))).toBe(422);
  expect(await status(call("analyst", "PATCH", `incidents/${inc.id}`, { assignee_id: "viewer" }))).toBe(422);
  clock += 60_000;
  await call("analyst", "PATCH", `incidents/${inc.id}`, { status: "resolved", resolution: "IP blocked" });
  const d = await call("viewer", "GET", `incidents/${inc.id}`) as { entries: { kind: string }[]; alerts: { status: string }[] };
  expect(d.entries.map((e) => e.kind)).toEqual(["created", "note", "status"]);
  expect(d.alerts[0].status).toBe("resolved");
});

it("filters, searches and pages events", async () => {
  await call("admin", "POST", "sample");
  const r = await call("viewer", "GET", "events?source=auth&action=login_failure&q=203.0.113&hours=168") as { rows: { action: string }[]; total: number };
  expect(r.total).toBeGreaterThan(0);
  expect(r.rows.every((e) => e.action === "login_failure")).toBe(true);
  const all = await call("viewer", "GET", "events?hours=168") as { rows: unknown[]; pages: number };
  expect(all.rows).toHaveLength(50); expect(all.pages).toBeGreaterThan(10);
  expect(await status(call("viewer", "GET", "events?source=nope"))).toBe(400);
});
