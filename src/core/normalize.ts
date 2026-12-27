import { createHash } from "node:crypto";
import type { Action, AgentStatus, EventSeverity, LogSource, NewEvent } from "./types";

type Doc = Record<string, unknown>;

/** Reads a dotted path. Wazuh documents can hold "a.b" as nested objects or as one flat key. */
export function at(doc: unknown, path: string): unknown {
  if (doc === null || typeof doc !== "object") return undefined;
  const o = doc as Doc;
  if (Object.hasOwn(o, path)) return o[path];
  for (let i = path.indexOf("."); i > 0; i = path.indexOf(".", i + 1)) {
    const head = path.slice(0, i);
    if (Object.hasOwn(o, head)) { const v = at(o[head], path.slice(i + 1)); if (v !== undefined) return v; }
  }
  return undefined;
}
const first = (v: unknown) => (Array.isArray(v) ? v[0] : v);
const str = (doc: unknown, max: number, ...paths: string[]) => {
  for (const p of paths) {
    const v = first(at(doc, p));
    // Postgres text can't hold NUL, and Windows writes "-" for "no value".
    if (typeof v === "string" || typeof v === "number") { const s = String(v).replaceAll("\u0000", "").trim(); if (s && s !== "-") return s.slice(0, max); }
  }
  return null;
};
const list = (doc: unknown, path: string) => {
  const v = at(doc, path);
  return (Array.isArray(v) ? v : v === undefined || v === null ? [] : [v]).map(String).slice(0, 20);
};
const time = (v: unknown) => { const t = typeof v === "string" ? Date.parse(v) : NaN; return Number.isNaN(t) ? null : t; };
const port = (v: string | null) => { const n = Number(v); return v && Number.isInteger(n) && n > 0 && n < 65536 ? n : null; };

/** The numeric 4.x levels, mapped with the table in Wazuh's own 4.x to 5.x migration guide. */
export const levelToSeverity = (level: number): EventSeverity =>
  level >= 14 ? "critical" : level >= 10 ? "high" : level >= 7 ? "medium" : level >= 4 ? "low" : "informational";
const WORDS: EventSeverity[] = ["critical", "high", "medium", "low", "informational"];

const SOURCE: Partial<Record<Action, LogSource>> = {
  login_success: "auth", login_failure: "auth", privilege_change: "auth", file_change: "file", malware: "malware", http_request: "web",
  dns_query: "dns", conn_allowed: "firewall", conn_blocked: "firewall", process_start: "endpoint", vulnerability: "endpoint", access_denied: "endpoint",
};

function classifyV5(d: Doc, title: string): Action {
  const action = (str(d, 100, "event.action") ?? "").toLowerCase(), outcome = str(d, 20, "event.outcome"), cat = list(d, "event.category");
  const auth = cat.includes("authentication");
  if (/^sudo$|privilege|(added|add).*(admin|sudo|wheel)/.test(action)) return "privilege_change";
  if (/authentication[-_ ]failure|login[-_ ]?fail|logon[-_ ]?fail/.test(action) || (auth && outcome === "failure")) return "login_failure";
  if (/^logged[-_ ]in$|authentication[-_ ]success|log[oi]n[-_ ]success/.test(action) || (auth && outcome === "success")) return "login_success";
  if (cat.includes("malware") || /malware|rootkit|trojan|ransomware/i.test(title)) return "malware";
  if (/access[-_ ]denied|unauthori[sz]ed/.test(action)) return "access_denied";
  if (cat.includes("vulnerability")) return "vulnerability";
  if (cat.includes("file") || cat.includes("registry") || str(d, 9, "registry.path")) return "file_change";
  if (str(d, 9, "dns.question.name")) return "dns_query";
  if (cat.includes("web") || at(d, "http.response.status_code") !== undefined) return "http_request";
  if (cat.includes("network")) return /den(y|ied)|block|drop|reject/.test(action) || outcome === "failure" ? "conn_blocked" : "conn_allowed";
  if (cat.includes("process")) return "process_start";
  return "other";
}

function classifyV4(d: Doc): Action {
  const g = new Set(list(d, "rule.groups"));
  const has = (...names: string[]) => names.some((n) => g.has(n));
  if (has("vulnerability-detector")) return "vulnerability";
  if (has("syscheck")) return "file_change";
  if (has("rootcheck", "virustotal", "yara", "malware")) return "malware";
  if (has("authentication_failed", "authentication_failures", "win_authentication_failed", "invalid_login")) return "login_failure";
  if (has("sudo", "adduser", "account_changed")) return "privilege_change";
  if (has("authentication_success")) return "login_success";
  if (has("access_denied")) return "access_denied";
  if (has("firewall_drop", "firewall_block")) return "conn_blocked";
  if (has("firewall")) return "conn_allowed";
  if (has("web", "accesslog", "attack")) return "http_request";
  if (has("sysmon_event1", "process_creation", "audit_command")) return "process_start";
  return "other";
}

const MAX_RAW = 24_000;
const keepRaw = (d: Doc) => {
  const text = JSON.stringify(d).replaceAll("\\u0000", "");
  return text.length <= MAX_RAW ? JSON.parse(text) : { truncated: true, start: text.slice(0, MAX_RAW) };
};

/** Turns one hit from the Wazuh indexer (5.x finding or 4.x alert) into an event, or null if it is neither. */
export function normalizeWazuh(hit: unknown): NewEvent | null {
  const id = str(hit, 200, "_id"), d = at(hit, "_source") as Doc | undefined;
  if (!id || !d || typeof d !== "object") return null;
  const received = time(at(d, "@timestamp")) ?? time(at(d, "timestamp"));
  if (received === null) return null;
  const v5 = at(d, "wazuh.rule.level") !== undefined;
  if (!v5 && at(d, "rule.level") === undefined) return null;

  // A 5.x finding keeps the log's own time in event.start; @timestamp is when Wazuh received it.
  const start = v5 ? time(at(d, "event.start")) : null;
  const ts = start !== null && start <= received + 60_000 && received - start < 7 * 86_400_000 ? start : received;
  const agentName = str(d, 200, "wazuh.agent.name", "agent.name");
  const common = { source_id: `wazuh:${id}`, origin: "wazuh" as const, ts: new Date(ts).toISOString(), raw: keepRaw(d) };

  if (v5) {
    const title = str(d, 300, "wazuh.rule.title") ?? "Wazuh finding";
    const level = (str(d, 20, "wazuh.rule.level") ?? "").toLowerCase() as EventSeverity;
    const action = classifyV5(d, title);
    return {
      ...common, action,
      source: SOURCE[action] ?? (str(d, 40, "wazuh.integration.category") === "cloud-services" ? "cloud" : "other"),
      severity: WORDS.includes(level) ? level : "informational",
      rule_id: str(d, 100, "wazuh.rule.id"), rule_title: title,
      mitre: [...new Set([...list(d, "wazuh.rule.mitre.technique.id"), ...list(d, "wazuh.rule.mitre.subtechnique.id")])],
      agent_id: str(d, 50, "wazuh.agent.id"), host: agentName ?? str(d, 200, "host.name", "host.hostname") ?? "unknown",
      user_name: action === "login_failure" || action === "login_success" ? str(d, 200, "user.target.name", "user.name") : str(d, 200, "user.name"),
      src_ip: str(d, 64, "source.ip"), country: str(d, 60, "source.geo.country_iso_code", "source.geo.country_name"),
      dest_ip: str(d, 64, "destination.ip"), dest_port: port(str(d, 6, "destination.port")),
      domain: str(d, 253, "dns.question.name", "url.domain", "destination.domain")?.toLowerCase() ?? null,
      process_name: str(d, 300, "process.executable", "process.name"), file_path: str(d, 1000, "file.path", "registry.path"),
      file_hash: str(d, 128, "file.hash.sha256", "process.hash.sha256", "file.hash.sha1", "file.hash.md5"),
      message: str(d, 2000, "message", "event.original") ?? title,
    };
  }

  const title = str(d, 300, "rule.description") ?? "Wazuh alert";
  const action = classifyV4(d);
  return {
    ...common, action, source: SOURCE[action] ?? "other", severity: levelToSeverity(Number(at(d, "rule.level"))),
    rule_id: str(d, 100, "rule.id"), rule_title: title, mitre: list(d, "rule.mitre.id"),
    agent_id: str(d, 50, "agent.id"), host: agentName ?? "unknown",
    user_name: str(d, 200, "data.dstuser", "data.win.eventdata.targetUserName", "data.srcuser", "data.win.eventdata.user", "syscheck.uname_after"),
    src_ip: str(d, 64, "data.srcip", "data.win.eventdata.ipAddress", "data.src_ip"), country: str(d, 60, "GeoLocation.country_name"),
    dest_ip: str(d, 64, "data.dstip", "data.win.eventdata.destinationIp"), dest_port: port(str(d, 6, "data.dstport", "data.win.eventdata.destinationPort")),
    domain: str(d, 253, "data.dns.question.name", "data.win.eventdata.queryName", "data.hostname")?.toLowerCase() ?? null,
    process_name: str(d, 300, "data.win.eventdata.image", "data.audit.exe", "predecoder.program_name"),
    file_path: str(d, 1000, "syscheck.path", "data.virustotal.source.file"),
    file_hash: str(d, 128, "syscheck.sha256_after", "syscheck.sha1_after", "syscheck.md5_after"),
    message: str(d, 2000, "full_log", "data.win.system.message") ?? title,
  };
}

export type NewAgent = {
  id: string; name: string; ip: string | null; os_platform: string | null; os_name: string | null; os_version: string | null;
  version: string | null; status: AgentStatus; groups: string[]; enrolled_at: string | null; last_keepalive: string | null;
};

/** One item from the manager API's GET /agents. Agent 000 in 4.x is the manager itself. */
export function normalizeAgent(a: unknown): NewAgent | null {
  const id = str(a, 50, "id"), name = str(a, 200, "name"), status = str(a, 30, "status");
  if (!id || !name || !["active", "disconnected", "pending", "never_connected"].includes(status ?? "")) return null;
  const when = (p: string) => { const t = time(at(a, p)); return t && t < Date.now() + 86_400_000 ? new Date(t).toISOString() : null; };
  return {
    id, name, status: status as AgentStatus, ip: str(a, 64, "ip"), os_platform: str(a, 50, "os.platform"), os_name: str(a, 200, "os.name"),
    os_version: str(a, 100, "os.version"), version: str(a, 50, "version"), groups: list(a, "group"),
    enrolled_at: when("dateAdd"), last_keepalive: when("lastKeepAlive"),
  };
}

export type NewVulnerability = {
  agent_id: string; agent_name: string; cve: string; severity: string; score: number | null; package: string; package_version: string;
  description: string; reference: string | null; detected_at: string | null;
};

/** One document from wazuh-states-vulnerabilities*, which 4.8+ and 5.x lay out almost identically. */
export function normalizeVulnerability(hit: unknown): NewVulnerability | null {
  const d = at(hit, "_source"), cve = str(d, 60, "vulnerability.id"), agent_id = str(d, 50, "wazuh.agent.id", "agent.id");
  if (!cve || !agent_id) return null;
  const severity = (str(d, 20, "vulnerability.severity") ?? "").toLowerCase(), t = time(at(d, "vulnerability.detected_at"));
  const score = Number(at(d, "vulnerability.score.base")), reference = str(d, 500, "vulnerability.scanner.reference", "vulnerability.reference");
  return {
    agent_id, agent_name: str(d, 200, "wazuh.agent.name", "agent.name") ?? agent_id, cve,
    severity: ["critical", "high", "medium", "low"].includes(severity) ? severity : "unrated", score: score > 0 && score <= 10 ? score : null,
    package: str(d, 300, "package.name") ?? "unknown", package_version: str(d, 200, "package.version") ?? "",
    description: str(d, 1500, "vulnerability.description") ?? "", reference: reference && /^https?:\/\//.test(reference) ? reference : null,
    detected_at: t ? new Date(t).toISOString() : null,
  };
}

export const lineId = (line: string) => `import:${createHash("sha256").update(line).digest("hex")}`;
