import type { Indicator, LogEvent, Severity } from "./types";

/**
 * Correlation rules: patterns across several events. Wazuh 5 judges each event alone, so an SSH brute force
 * arrives as a run of low-severity findings. These rules are what turn that run into one alert.
 */

const MIN = 60_000;

export type Rule = {
  id: string;
  name: string;
  short: string;
  severity: Severity;
  technique: { id: string; name: string };
  logic: string;
  response: string[];
};

export const RULES: Rule[] = [
  {
    id: "brute_force_success", name: "Sign-in succeeded after brute force", short: "Brute force, then access", severity: "critical",
    technique: { id: "T1110.001", name: "Password guessing" },
    logic: "5 or more failed sign-ins from one IP in 5 minutes, followed by a success from the same IP within 15 minutes.",
    response: ["Disable the account and end its sessions", "Block the source IP", "Review everything the account did after the sign-in"],
  },
  {
    id: "brute_force", name: "Brute-force sign-in attempts", short: "Brute force", severity: "high",
    technique: { id: "T1110.001", name: "Password guessing" },
    logic: "5 or more failed sign-ins against one account from one IP, with no gap longer than 5 minutes.",
    response: ["Confirm no attempt succeeded", "Block or rate-limit the source IP", "Check that the account has multi-factor sign-in"],
  },
  {
    id: "password_spray", name: "Password spray across accounts", short: "Password spray", severity: "high",
    technique: { id: "T1110.003", name: "Password spraying" },
    logic: "One IP fails to sign in to 5 or more different accounts, with no gap longer than 10 minutes.",
    response: ["Block the source IP", "Search for any success from the same IP", "Force a reset on accounts with weak passwords"],
  },
  {
    id: "impossible_travel", name: "Sign-ins from two countries", short: "Impossible travel", severity: "high",
    technique: { id: "T1078", name: "Valid accounts" },
    logic: "One account signs in from two different countries within 2 hours. Needs events that carry a country.",
    response: ["Ask the user whether both sign-ins were theirs", "End active sessions", "Reset credentials if unconfirmed"],
  },
  {
    id: "off_hours_admin", name: "Privileged sign-in outside working hours", short: "Off-hours admin", severity: "medium",
    technique: { id: "T1078", name: "Valid accounts" },
    logic: "root, admin or an adm- account signs in between 00:00 and 05:00 UTC.",
    response: ["Check for an approved change window", "Confirm with the account owner"],
  },
  {
    id: "access_denied", name: "Repeated unauthorized access attempts", short: "Unauthorized access", severity: "medium",
    technique: { id: "T1083", name: "File and directory discovery" },
    logic: "One user is denied access 3 or more times, with no gap longer than 10 minutes.",
    response: ["Compare the request with the user's role", "Look for other unusual activity by the user"],
  },
  {
    id: "port_scan", name: "Port scan", short: "Port scan", severity: "medium",
    technique: { id: "T1046", name: "Network service discovery" },
    logic: "One IP is blocked on 10 or more different ports, with no gap longer than 5 minutes.",
    response: ["Block the source IP", "Check whether any probed port accepted a connection"],
  },
  {
    id: "web_attack", name: "Web attack pattern in request", short: "Web attack", severity: "medium",
    technique: { id: "T1190", name: "Exploit public-facing application" },
    logic: "A web request contains a SQL injection, path traversal or script injection pattern.",
    response: ["Check the response code and size", "Confirm the endpoint validates input", "Block the source if it repeats"],
  },
  {
    id: "ioc_match", name: "Traffic to or from a known indicator", short: "Indicator match", severity: "high",
    technique: { id: "T1071", name: "Application layer protocol" },
    logic: "An event's IP or domain is on the active indicator list. A score of 90 or more raises it to critical.",
    response: ["Isolate the host if the connection was allowed", "Search the logs for other hosts contacting it"],
  },
];

export const RULE_BY_ID = Object.fromEntries(RULES.map((r) => [r.id, r])) as Record<string, Rule>;

export type Detection = {
  rule_id: string; title: string; severity: Severity; entity: string; events: LogEvent[];
};

const WEB_ATTACK =
  /(union(\s|\+|%20)+select|('|%27)(\s|\+|%20)*or(\s|\+|%20)|\.\.(\/|%2f)|<script|%3cscript|\/etc\/passwd)/i;
const PRIVILEGED = /^(root|admin|administrator|adm-.+)$/i;

const t = (e: LogEvent) => Date.parse(e.ts);

function groupBy(events: LogEvent[], key: (e: LogEvent) => string | null) {
  const map = new Map<string, LogEvent[]>();
  for (const e of events) {
    const k = key(e);
    if (!k) continue;
    const list = map.get(k);
    if (list) list.push(e);
    else map.set(k, [e]);
  }
  return map;
}

/** Splits a time-ordered list wherever the gap between neighbours is longer than `gap`. */
function bursts(events: LogEvent[], gap: number) {
  const out: LogEvent[][] = [];
  for (const e of events) {
    const current = out.at(-1);
    if (current && t(e) - t(current.at(-1)!) <= gap) current.push(e);
    else out.push([e]);
  }
  return out;
}

const distinct = <T,>(items: T[]) => new Set(items).size;

/** True when `count` items fall inside any window of length `span`. */
function dense(events: LogEvent[], count: number, span: number) {
  return events.some((e, i) => i + count <= events.length && t(events[i + count - 1]) - t(e) <= span);
}

/** Pure function: the same events and indicators always give the same detections. */
export function detect(input: LogEvent[], indicators: Indicator[]): Detection[] {
  const events = [...input].sort((a, b) => a.ts.localeCompare(b.ts));
  const found: Detection[] = [];
  const add = (rule_id: string, entity: string, list: LogEvent[], severity?: Severity) =>
    found.push({ rule_id, title: RULE_BY_ID[rule_id].name, severity: severity ?? RULE_BY_ID[rule_id].severity, entity, events: list });

  const failures = events.filter((e) => e.action === "login_failure");
  const successes = events.filter((e) => e.action === "login_success");

  for (const [key, list] of groupBy(failures, (e) => e.src_ip && e.user_name && `${e.user_name} from ${e.src_ip}`)) {
    for (const burst of bursts(list, 5 * MIN)) if (burst.length >= 5) add("brute_force", key, burst);
  }

  for (const [ip, list] of groupBy(failures, (e) => e.src_ip)) {
    for (const burst of bursts(list, 10 * MIN)) {
      if (distinct(burst.map((e) => e.user_name)) >= 5) add("password_spray", ip, burst);
    }
    for (const burst of bursts(list, 5 * MIN)) {
      if (!dense(burst, 5, 5 * MIN)) continue;
      const end = t(burst.at(-1)!);
      const hit = successes.find((s) => s.src_ip === ip && t(s) >= end && t(s) - end <= 15 * MIN);
      if (hit) add("brute_force_success", `${hit.user_name ?? "unknown"} from ${ip}`, [...burst, hit]);
    }
  }

  for (const [user, list] of groupBy(successes.filter((e) => e.country), (e) => e.user_name)) {
    for (let i = 1; i < list.length; i++) {
      const a = list[i - 1], b = list[i];
      if (a.country !== b.country && t(b) - t(a) <= 120 * MIN) {
        add("impossible_travel", user, [a, b]);
        i++; // the return sign-in is the same story, not a second one
      }
    }
  }

  for (const [user, list] of groupBy(successes, (e) => e.user_name)) {
    if (!PRIVILEGED.test(user)) continue;
    const night = list.filter((e) => new Date(e.ts).getUTCHours() < 5);
    for (const burst of bursts(night, 60 * MIN)) add("off_hours_admin", user, burst);
  }

  for (const [user, list] of groupBy(events.filter((e) => e.action === "access_denied"), (e) => e.user_name)) {
    for (const burst of bursts(list, 10 * MIN)) if (burst.length >= 3) add("access_denied", user, burst);
  }

  for (const [ip, list] of groupBy(events.filter((e) => e.action === "conn_blocked"), (e) => e.src_ip)) {
    for (const burst of bursts(list, 5 * MIN)) {
      if (distinct(burst.map((e) => e.dest_port)) >= 10) add("port_scan", ip, burst);
    }
  }

  const web = events.filter((e) => e.action === "http_request" && WEB_ATTACK.test(e.message));
  for (const [ip, list] of groupBy(web, (e) => e.src_ip)) {
    for (const burst of bursts(list, 30 * MIN)) add("web_attack", ip, burst);
  }

  const active = new Map(indicators.filter((i) => i.active).map((i) => [i.value.toLowerCase(), i]));
  if (active.size) {
    const hit = (e: LogEvent) =>
      active.get(e.domain?.toLowerCase() ?? "") ?? active.get(e.src_ip?.toLowerCase() ?? "");
    for (const [value, list] of groupBy(events, (e) => hit(e)?.value ?? null)) {
      const score = active.get(value.toLowerCase())!.score;
      const severity: Severity = score >= 90 ? "critical" : score >= 60 ? "high" : "medium";
      for (const burst of bursts(list, 60 * MIN)) add("ioc_match", value, burst, severity);
    }
  }

  return found;
}
