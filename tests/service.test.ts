import { readFile, readdir } from "node:fs/promises";
import pg from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Role } from "@/core/types";
import { authenticateCollector, expire, receivePush, type Push } from "@/server/ingest";
import { isPublicIp, reputation } from "@/server/intel";
import { dispatch } from "@/server/router";
import { SocService } from "@/server/service";
import { T0, finding } from "./helpers";

const url = process.env.TEST_DATABASE_URL;
if (url && !new URL(url).pathname.includes("test")) throw new Error("TEST_DATABASE_URL must name a database with 'test' in it, because it is wiped.");

describe.skipIf(!url)("against a real Postgres", () => {
  const db = new pg.Pool({ connectionString: url, max: 8 });
  let collector: { id: string; token: string };
  const call = <T = Record<string, never>>(role: Role, method: string, path: string, body?: unknown) =>
    dispatch(new SocService(db, { id: role, name: role, email: `${role}@x.example`, role }), method, new URL(`http://x/api/${path}`), body) as Promise<T>;
  const status = (p: Promise<unknown>) => p.then(() => 200, (e) => e.status);
  const push = (p: Partial<Push>) => receivePush(db, collector, { kind: "events", items: [], ...p });
  const burst = (n: number, from = 0, over = {}) => Array.from({ length: n }, (_, i) => finding({ at: from + i * 5, ...over }));
  type AlertRow = { id: string; rule_id: string; status: string; event_count: number; severity: string; detector: string };
  const alerts = async (q = "") => (await call<{ rows: AlertRow[] }>("viewer", "GET", `alerts?${q}`)).rows;

  beforeAll(async () => {
    await db.query("drop schema public cascade; create schema public; create table schema_migrations (name text)");
    for (const f of (await readdir("db/migrations")).sort()) await db.query(await readFile(`db/migrations/${f}`, "utf8"));
  });
  afterAll(() => db.end());
  beforeEach(async () => {
    await db.query('truncate "user", collectors, agents, events, incidents, alerts, alert_events, incident_entries, audit_log, vulnerabilities, indicators, intel_cache, intel_calls restart identity cascade');
    for (const r of ["pending", "viewer", "analyst", "admin"]) await db.query('insert into "user" (id, name, email, "emailVerified", role) values ($1,$1,$2,false,$1)', [r, `${r}@x.example`]);
    collector = await call("admin", "POST", "collectors", { name: "lab" });
  });

  it("applies the role matrix", async () => {
    const cases: [string, string, unknown, number, number, number, number][] = [
      ["GET", "overview", undefined, 403, 200, 200, 200], ["GET", "events", undefined, 403, 200, 200, 200], ["GET", "agents", undefined, 403, 200, 200, 200],
      ["GET", "vulnerabilities", undefined, 403, 200, 200, 200], ["GET", "report", undefined, 403, 200, 200, 200], ["GET", "people", undefined, 403, 200, 200, 200],
      ["POST", "events", { content: "Dec 20 11:00:00 srv sshd[1]: Failed password for root from 192.0.2.9 port 22 ssh2" }, 403, 403, 200, 200],
      ["POST", "incidents", { title: "Test", priority: "P3", severity: "low" }, 403, 403, 200, 200], ["POST", "lookup", { value: "192.0.2.1" }, 403, 403, 200, 200],
      ["PATCH", "people/viewer", { role: "viewer" }, 403, 403, 403, 200], ["GET", "collectors", undefined, 403, 403, 403, 200], ["GET", "history", undefined, 403, 403, 403, 200],
    ];
    for (const [m, p, b, ...want] of cases) {
      const got = [];
      for (const r of ["pending", "viewer", "analyst", "admin"] as Role[]) got.push(await status(call(r, m, p, b)));
      expect([m, p, ...got]).toEqual([m, p, ...want]);
    }
    expect(await status(call("admin", "PATCH", "people/admin", { role: "viewer" }))).toBe(422);
    expect((await call<{ email: string }[]>("viewer", "GET", "people")).every((p) => p.email === "")).toBe(true);
  });

  it("accepts only a live collector token and never lists it again", async () => {
    expect(await status(authenticateCollector(db, `Bearer ${collector.token}`))).toBe(200);
    for (const h of [null, "Bearer nope", `Bearer nig_${"a".repeat(43)}`]) expect(await status(authenticateCollector(db, h))).toBe(401);
    expect(JSON.stringify(await call("admin", "GET", "collectors"))).not.toContain(collector.token.slice(4));
    await call("admin", "DELETE", `collectors/${collector.id}`);
    expect(await status(authenticateCollector(db, `Bearer ${collector.token}`))).toBe(401);
  });

  it("stores each finding once, even when batches overlap or arrive together", async () => {
    const batch = burst(6);
    const both = await Promise.all([push({ items: batch }), push({ items: batch }), push({ items: [...batch, ...batch] })]);
    expect(both.reduce((n, r) => n + r.stored, 0)).toBe(6);
    expect(await alerts("rule=brute_force")).toMatchObject([{ event_count: 6, severity: "high" }]);
    expect((await alerts()).filter((a) => a.detector === "wazuh")).toMatchObject([{ event_count: 6, severity: "low" }]);
  });

  it("extends an open alert, and opens a new one when an attack continues after it was closed", async () => {
    await push({ items: burst(6) });
    await push({ items: burst(4, 40) });
    let [a] = await alerts("rule=brute_force");
    expect(a.event_count).toBe(10);
    await call("analyst", "PATCH", `alerts/${a.id}`, { status: "resolved" });
    await push({ items: burst(1, 45, { id: "late" }) });
    expect(await alerts("rule=brute_force")).toHaveLength(1);
    await push({ items: burst(3, 70) });
    [a] = await alerts("rule=brute_force&status=new");
    expect(a).toBeDefined();
  });

  it("keeps informational findings out of the alert list and counts unreadable ones", async () => {
    expect(await push({ items: [finding({ level: "informational", action: "logged-in", outcome: "success" }), { junk: true }] })).toMatchObject({ stored: 1, rejected: 1, alerts: 0 });
  });

  it("dashboard numbers match the database", async () => {
    await push({ items: [...burst(6), finding({ level: "critical", rule: "m", title: "Rootkit", category: ["malware"], action: "detected", ip: "", at: 100 })] });
    await push({ kind: "agents", items: [{ id: "001", name: "a", status: "active" }, { id: "002", name: "b", status: "disconnected" }], complete: true });
    const o = await call<{ events: number; failed_logins: number; open_by_severity: object; buckets: { normal: number; suspicious: number }[]; agents: object; connection: { state: string } }>("viewer", "GET", "overview");
    expect(o).toMatchObject({ events: 7, failed_logins: 6, open_by_severity: { critical: 1, high: 1, medium: 0, low: 1 }, agents: { active: 1, disconnected: 1 }, connection: { state: "live" } });
    expect(o.buckets.reduce((n, b) => n + b.normal + b.suspicious, 0)).toBe(7);
    const r = await call<{ total_alerts: number; total_events: number; by_severity: object }>("viewer", "GET", "report?days=7");
    expect(r).toMatchObject({ total_alerts: 3, total_events: 7, by_severity: { critical: 1, high: 1, low: 1 } });
  });

  it("only claims to be live while a collector reports", async () => {
    const state = async () => (await call<{ connection: { state: string } }>("viewer", "GET", "overview")).connection.state;
    expect(await state()).toBe("never");
    await push({ kind: "heartbeat", interval_seconds: 30 }); expect(await state()).toBe("live");
    await push({ kind: "heartbeat", error: "Can't reach the Wazuh indexer" }); expect(await state()).toBe("degraded");
    await db.query("update collectors set last_seen_at = now() - interval '10 minutes'"); expect(await state()).toBe("lost");
  });

  it("tracks removed agents and fixed vulnerabilities", async () => {
    await push({ kind: "agents", items: [{ id: "1", name: "a", status: "active" }, { id: "2", name: "b", status: "active" }], complete: true });
    await push({ kind: "agents", items: [{ id: "1", name: "a", status: "disconnected" }], complete: true });
    expect((await call<{ rows: object[] }>("viewer", "GET", "agents")).rows).toMatchObject([{ id: "1", status: "disconnected" }]);
    const v = (id: string) => ({ _source: { vulnerability: { id, severity: "Critical" }, package: { name: "p", version: "1" }, agent: { id: "1", name: "a" } } });
    await push({ kind: "vulnerabilities", items: [v("CVE-1"), v("CVE-2")], sync_id: "scan-one", complete: true });
    await push({ kind: "vulnerabilities", items: [v("CVE-2")], sync_id: "scan-two", complete: true });
    expect((await call<{ rows: object[] }>("viewer", "GET", "vulnerabilities")).rows).toMatchObject([{ cve: "CVE-2" }]);
  });

  it("walks an incident from alert to resolution with a history nobody can rewrite", async () => {
    await push({ items: burst(6) });
    await push({ kind: "agents", items: [{ id: "001", name: "host-001", status: "active" }], complete: true });
    const [bf] = await alerts("rule=brute_force"), other = (await alerts()).find((a) => a.detector === "wazuh")!;
    await call("analyst", "PATCH", `alerts/${bf.id}`, { severity: "critical" });
    const i = await call<{ id: number }>("analyst", "POST", "incidents", { title: "SSH guessing", priority: "P2", severity: "high", alert_id: bf.id });
    expect(await status(call("analyst", "POST", "incidents", { title: "Again", priority: "P2", severity: "high", alert_id: bf.id }))).toBe(409);
    await call("analyst", "POST", `incidents/${i.id}/alerts`, { alert_id: other.id });
    await call("analyst", "POST", `incidents/${i.id}/notes`, { body: "Blocked" });
    await call("analyst", "PATCH", `incidents/${i.id}`, { severity: "critical", assignee_id: "admin" });
    expect(await status(call("analyst", "PATCH", `incidents/${i.id}`, { status: "resolved" }))).toBe(422);
    expect(await status(call("analyst", "PATCH", `incidents/${i.id}`, { assignee_id: "viewer" }))).toBe(422);
    await call("analyst", "PATCH", `incidents/${i.id}`, { status: "resolved", resolution: "IP blocked" });
    const d = await call<{ entries: { kind: string }[]; alerts: AlertRow[]; agents: object[]; total_events: number }>("viewer", "GET", `incidents/${i.id}`);
    expect(d.entries.map((e) => e.kind)).toEqual(["created", "alert", "note", "severity", "assignment", "status"]);
    expect(d.alerts.every((a) => a.status === "resolved")).toBe(true);
    expect(d).toMatchObject({ agents: [{ id: "001" }], total_events: 6 });
    const h = (await call<{ history: { action: string; detail: string }[] }>("viewer", "GET", `alerts/${bf.id}`)).history;
    expect(h.map((x) => x.action)).toEqual(expect.arrayContaining(["severity changed", "added to incident", "status changed"]));
    await expect(db.query("update incident_entries set body = 'x'")).rejects.toThrow("append-only");
    await expect(db.query("delete from audit_log")).rejects.toThrow("append-only");
  });

  it("treats search text as text", async () => {
    await push({ items: burst(2) });
    for (const q of ["%", "_", "' or 1=1 --", "\\"]) expect((await call<{ total: number }>("viewer", "GET", `events?hours=48&q=${encodeURIComponent(q)}`)).total).toBe(0);
    expect((await call<{ total: number }>("viewer", "GET", "events?hours=48&q=203.0.113")).total).toBe(2);
    expect(await status(call("viewer", "GET", "alerts/not-a-uuid"))).toBe(400);
  });

  it("a new indicator finds past contact, and imports are not stored twice", async () => {
    await push({ items: burst(1) });
    const body = { type: "ip", value: "203.0.113.77", score: 90, classification: "scanner" };
    expect(await call("analyst", "POST", "indicators", body)).toMatchObject({ alerts: 1 });
    expect(await status(call("analyst", "POST", "indicators", body))).toBe(409);
    expect(await status(call("analyst", "POST", "indicators", { ...body, value: "nope" }))).toBe(400);
    const content = `${new Date(T0).toISOString()} srv sshd[1]: Failed password for root from 192.0.2.9 port 22 ssh2`;
    expect(await call("analyst", "POST", "events", { content })).toMatchObject({ stored: 1 });
    expect(await call("analyst", "POST", "events", { content })).toMatchObject({ stored: 0, duplicates: 1 });
  });

  it("deletes old events but keeps evidence", async () => {
    await push({ items: [finding({ level: "informational", at: -40 * 86_400 }), finding({ level: "high", at: -40 * 86_400 })] });
    expect(await expire(db, 30)).toBe(1);
  });

  it("asks outside services within their limits, caches answers, and never sends private addresses", async () => {
    vi.stubEnv("VIRUSTOTAL_API_KEY", "k"); vi.stubEnv("ABUSEIPDB_API_KEY", "k");
    const f = vi.fn(async (u: string | URL | Request) => String(u).includes("abuseipdb")
      ? Response.json({ data: { abuseConfidenceScore: 87, totalReports: 12, countryCode: "NL" } })
      : Response.json({ data: { attributes: { last_analysis_stats: { malicious: 5, suspicious: 1, harmless: 60, undetected: 20 } } } }));
    expect(await reputation(db, "10.0.0.5", true, f)).toMatchObject([{ unavailable: expect.any(String) }, { unavailable: expect.any(String) }]);
    expect(await reputation(db, "8.8.8.8", false, f)).toMatchObject([{ unavailable: "Not checked in the last day." }, {}]);
    expect(f).not.toHaveBeenCalled();
    expect(await reputation(db, "8.8.8.8", true, f)).toMatchObject([{ provider: "abuseipdb", score: 87 }, { provider: "virustotal", score: 64, summary: "5 of 86 security vendors call this malicious." }]);
    await reputation(db, "8.8.8.8", true, f);
    expect(f).toHaveBeenCalledTimes(2);
    const many = await Promise.all(["a.com", "b.com", "c.com", "d.com", "e.com"].map((d) => reputation(db, d, true, f)));
    expect(many.filter(([r]) => "score" in r)).toHaveLength(3); // four a minute, one already used
    expect(["172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.169.254", "::1", "fd00::1"].some(isPublicIp)).toBe(false);
    vi.unstubAllEnvs();
  });
});
