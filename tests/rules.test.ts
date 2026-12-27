import { describe, expect, it } from "vitest";
import { detect } from "@/core/rules";
import { SCENARIOS, sampleWeek, scenarioEvents, seededRandom, sampleIndicators, type Scenario } from "@/core/simulator";
import type { Indicator, LogEvent } from "@/core/types";

const NOW = Date.UTC(2026, 11, 20, 12);
const withIds = (list: Omit<LogEvent, "id">[]) => list.map((e, i) => ({ ...e, id: String(i) }));
const iocs = sampleIndicators(NOW).map((i, n) => ({ ...i, id: String(n) })) as Indicator[];
const fail = (offset: number, over: Partial<LogEvent> = {}): LogEvent => ({
  id: String(offset), ts: new Date(NOW + offset * 1000).toISOString(), origin: "collected", source: "auth", host: "h", action: "login_failure",
  user_name: "bob", src_ip: "192.0.2.1", country: null, dest_port: null, domain: null, message: "", raw: "", ...over,
});
const ids = (list: ReturnType<typeof detect>) => list.map((d) => d.rule_id);

describe("detection rules", () => {
  it.each(Object.keys(SCENARIOS) as Scenario[])("%s scenario raises its own rule for any seed", (name) => {
    for (let seed = 1; seed < 40; seed++) expect(ids(detect(withIds(scenarioEvents(name, NOW, seededRandom(seed))), iocs))).toContain(name);
  });
  it("needs five failures for brute force", () => {
    expect(ids(detect([0, 10, 20, 30].map((s) => fail(s)), []))).toEqual([]);
    expect(ids(detect([0, 10, 20, 30, 40].map((s) => fail(s)), []))).toEqual(["brute_force"]);
  });
  it("splits failures separated by a long gap", () => {
    expect(ids(detect([0, 10, 20, 400, 410, 420].map((s) => fail(s)), []))).toEqual([]);
  });
  it("only calls a success a breach when it is soon after and from the same IP", () => {
    const burst = [0, 10, 20, 30, 40].map((s) => fail(s));
    expect(ids(detect([...burst, fail(60, { action: "login_success" })], []))).toContain("brute_force_success");
    expect(ids(detect([...burst, fail(60, { action: "login_success", src_ip: "192.0.2.9" })], []))).not.toContain("brute_force_success");
    expect(ids(detect([...burst, fail(3600, { action: "login_success" })], []))).not.toContain("brute_force_success");
  });
  it("ignores inactive indicators", () => {
    const e = fail(0, { action: "dns_query", domain: "sync-telemetry.example" });
    expect(ids(detect([e], iocs))).toEqual(["ioc_match"]);
    expect(detect([e], iocs.map((i) => ({ ...i, active: false })))).toEqual([]);
  });
  it("does not flag normal requests as web attacks", () => {
    for (const message of ["GET /union-street 200", "GET /order?or=1 200", "GET /a..b 200"]) expect(detect([fail(0, { action: "http_request", source: "web", message })], [])).toEqual([]);
  });
  it("keeps the sample week's alert count realistic at any hour", () => {
    for (let h = 0; h < 24; h += 3) {
      const n = detect(withIds(sampleWeek(NOW + h * 3_600_000)), iocs).length;
      expect(n).toBeGreaterThan(14); expect(n).toBeLessThan(45);
    }
  });
});
