import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { levelToSeverity, normalizeAgent, normalizeVulnerability, normalizeWazuh } from "@/core/normalize";
import { finding } from "./helpers";

describe("Wazuh 5 findings", () => {
  it("reads the sample finding from Wazuh's documentation", () => {
    const hit = JSON.parse(readFileSync(new URL("./fixtures/finding-v5-sudo.json", import.meta.url), "utf8"));
    expect(normalizeWazuh(hit)).toMatchObject({
      source_id: "wazuh:lLMqOa0Wyqi5jb0AmqiyIQ", ts: "2026-10-13T16:01:22.000Z", severity: "low", action: "privilege_change", source: "auth",
      rule_title: "Sudo command executed - vagrant", mitre: ["T1548", "T1548.003"], agent_id: "001", host: "agent-aio", user_name: "vagrant",
    });
  });
  it("reads a failed SSH sign-in", () => {
    expect(normalizeWazuh(finding())).toMatchObject({ action: "login_failure", src_ip: "203.0.113.77", user_name: "root", severity: "low" });
  });
  it("reads file, process and malware findings", () => {
    const f = (category: string[], extra: object, action = "modified", title = "x") => normalizeWazuh(finding({ category, action, outcome: "success", ip: "", title, extra }));
    expect(f(["file"], { file: { path: "/etc/passwd", hash: { sha256: "ab" } } })).toMatchObject({ action: "file_change", source: "file", file_path: "/etc/passwd", file_hash: "ab", src_ip: null });
    expect(f(["process"], { process: { executable: "C:\\x.exe" } }, "started")).toMatchObject({ action: "process_start", process_name: "C:\\x.exe" });
    expect(f(["file"], {}, "x", "Rootkit detected")).toMatchObject({ action: "malware" });
  });
  it("handles flat keys, junk and hostile text", () => {
    expect(normalizeWazuh({ _id: "a", _source: { "@timestamp": "2026-12-20T00:00:00Z", "wazuh.rule.level": "critical", "wazuh.rule.title": "T", "source.ip": "192.0.2.1", message: "a\u0000b" } })).toMatchObject({ severity: "critical", src_ip: "192.0.2.1", message: "ab" });
    for (const junk of [null, 5, {}, { _id: "x" }, { _id: "x", _source: {} }, { _id: "x", _source: { "@timestamp": "nope" } }, { _id: "x", _source: { "@timestamp": "2026-12-20T00:00:00Z" } }]) expect(normalizeWazuh(junk)).toBeNull();
  });
});

it("reads a Wazuh 4 alert and maps its numeric level", () => {
  const hit = { _id: "4", _source: { timestamp: "2026-12-20T09:50:15.000+0000", rule: { level: 10, id: "5763", description: "sshd: brute force", groups: ["syslog", "sshd", "authentication_failures"], mitre: { id: ["T1110"] } }, agent: { id: "004", name: "db" }, data: { srcip: "192.168.1.10", dstuser: "admin" }, full_log: "Failed password" } };
  expect(normalizeWazuh(hit)).toMatchObject({ severity: "high", action: "login_failure", src_ip: "192.168.1.10", user_name: "admin", rule_id: "5763", host: "db" });
  expect([0, 3, 4, 6, 7, 9, 10, 13, 14, 16].map(levelToSeverity)).toEqual(["informational", "informational", "low", "low", "medium", "medium", "high", "high", "critical", "critical"]);
});

it("reads agents and vulnerabilities", () => {
  expect(normalizeAgent({ id: "002", name: "win", status: "active", ip: "10.0.0.4", os: { platform: "windows", name: "Windows 11" }, group: ["default"], lastKeepAlive: "9999-12-31T23:59:59+00:00" })).toMatchObject({ status: "active", os_platform: "windows", last_keepalive: null });
  expect(normalizeAgent({ id: "1", name: "x", status: "weird" })).toBeNull();
  const v = { _source: { vulnerability: { id: "CVE-2026-1", severity: "High", score: { base: 8.1 }, scanner: { reference: "javascript:alert(1)" } }, package: { name: "openssl", version: "3" }, wazuh: { agent: { id: "001", name: "a" } } } };
  expect(normalizeVulnerability(v)).toMatchObject({ severity: "high", score: 8.1, reference: null });
});
