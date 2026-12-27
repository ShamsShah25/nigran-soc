import { describe, expect, it } from "vitest";
import { detect } from "@/core/rules";
import type { Indicator, LogEvent } from "@/core/types";

const NOW = Date.UTC(2026, 11, 20, 12);
const ioc = { id: "1", type: "domain", value: "bad.example", score: 95, classification: "malware", note: "", active: true, created_at: "" } as Indicator;
const ev = (offset: number, over: Partial<LogEvent> = {}): LogEvent => ({
  id: offset, source_id: String(offset), received_at: "", ts: new Date(NOW + offset * 1000).toISOString(), origin: "wazuh", source: "auth", host: "h", action: "login_failure", severity: "low",
  rule_id: null, rule_title: null, mitre: [], agent_id: "001", user_name: "bob", src_ip: "192.0.2.1", country: null, dest_ip: null, dest_port: null, domain: null,
  process_name: null, file_path: null, file_hash: null, message: "", raw: null, ...over,
});
const ids = (events: LogEvent[], iocs: Indicator[] = []) => detect(events, iocs).map((d) => d.rule_id);
const times = (n: number, step: number, make: (i: number) => Partial<LogEvent> = () => ({})) => Array.from({ length: n }, (_, i) => ev(i * step, make(i)));

describe("correlation rules", () => {
  it("needs five close failures for brute force", () => {
    expect(ids(times(4, 10))).toEqual([]);
    expect(ids(times(5, 10))).toEqual(["brute_force"]);
    expect(ids([0, 10, 20, 400, 410, 420].map((s) => ev(s)))).toEqual([]);
  });
  it("only calls a success a breach when it is soon after and from the same IP", () => {
    const burst = times(5, 10);
    expect(ids([...burst, ev(60, { action: "login_success" })])).toContain("brute_force_success");
    expect(ids([...burst, ev(60, { action: "login_success", src_ip: "192.0.2.9" })])).not.toContain("brute_force_success");
    expect(ids([...burst, ev(3600, { action: "login_success" })])).not.toContain("brute_force_success");
  });
  it("finds password spray, port scans, denied access and two-country sign-ins", () => {
    expect(ids(times(5, 45, (i) => ({ user_name: `u${i}` })))).toEqual(["password_spray"]);
    expect(ids(times(10, 2, (i) => ({ action: "conn_blocked", dest_port: 20 + i })))).toEqual(["port_scan"]);
    expect(ids(times(3, 40, () => ({ action: "access_denied" })))).toEqual(["access_denied"]);
    expect(ids([ev(0, { action: "login_success", country: "PK" }), ev(1800, { action: "login_success", country: "RO" })])).toEqual(["impossible_travel"]);
  });
  it("finds web attacks without flagging ordinary requests", () => {
    const web = (message: string) => ids([ev(0, { action: "http_request", message })]);
    expect(web("GET /a?id=1 UNION SELECT 1")).toEqual(["web_attack"]);
    for (const m of ["GET /union-street 200", "GET /order?or=1 200", "GET /a..b 200"]) expect(web(m)).toEqual([]);
  });
  it("matches active indicators only", () => {
    const e = ev(0, { action: "dns_query", domain: "bad.example" });
    expect(detect([e], [ioc])[0]).toMatchObject({ rule_id: "ioc_match", severity: "critical" });
    expect(ids([e], [{ ...ioc, active: false }])).toEqual([]);
  });
});
