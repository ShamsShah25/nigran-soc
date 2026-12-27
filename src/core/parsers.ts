import { lineId } from "./normalize";
import { ACTIONS, LOG_SOURCES, type Action, type LogSource, type NewEvent } from "./types";

type ParsedEvent = NewEvent;
export type ParseResult = { events: ParsedEvent[]; skipped: number; total: number };

const base = (over: Partial<ParsedEvent> & Pick<ParsedEvent, "ts" | "source" | "action" | "message"> & { raw: string }): ParsedEvent => ({
  source_id: lineId(`${over.ts} ${over.raw}`), origin: "import", severity: "informational", rule_id: null, rule_title: null, mitre: [], agent_id: null,
  host: "unknown", user_name: null, src_ip: null, country: null, dest_ip: null, dest_port: null, domain: null,
  process_name: null, file_path: null, file_hash: null, ...over, raw: { line: over.raw },
});

const MONTHS = "JanFebMarAprMayJunJulAugSepOctNovDec";

/** Classic syslog has no year or zone: assume UTC and the most recent year that isn't in the future. */
function syslogTime(text: string, now: Date) {
  const iso = Date.parse(text);
  if (/^\d{4}-/.test(text)) return Number.isNaN(iso) ? null : new Date(iso).toISOString();
  const m = /^(\w{3})\s+(\d+)\s+(\d+):(\d+):(\d+)$/.exec(text);
  const month = m ? MONTHS.indexOf(m[1]) / 3 : -1;
  if (!m || month < 0 || month % 1) return null;
  const at = (year: number) => Date.UTC(year, month, +m[2], +m[3], +m[4], +m[5]);
  const year = now.getUTCFullYear();
  return new Date(at(year) > now.getTime() + 86_400_000 ? at(year - 1) : at(year)).toISOString();
}

const SYSLOG = /^(\w{3}\s+\d+\s[\d:]{8}|\d{4}-\d\d-\d\dT\S+)\s+(\S+)\s+([\w./()-]+?)(?:\[\d+\])?:\s+(.*)$/;
const ACCESS = /^(\S+) \S+ (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+)/;

function parseSyslog(line: string, now: Date): ParsedEvent | null {
  const m = SYSLOG.exec(line);
  if (!m) return null;
  const ts = syslogTime(m[1], now);
  if (!ts) return null;
  const [, , host, program, message] = m;
  let action: Action = "other", user: string | null = null, ip: string | null = null;
  let hit = /^Failed \S+ for (?:invalid user )?(\S*) from (\S+)/.exec(message);
  if (hit) [action, user, ip] = ["login_failure", hit[1], hit[2]];
  else if ((hit = /^Accepted \S+ for (\S+) from (\S+)/.exec(message))) [action, user, ip] = ["login_success", hit[1], hit[2]];
  else if (/sudo/.test(program)) {
    hit = /^\s*(\S+) :/.exec(message);
    user = hit?.[1] ?? null;
    action = /NOT in sudoers|incorrect password/.test(message) ? "access_denied" : /COMMAND=/.test(message) ? "privilege_change" : "other";
  }
  return base({ ts, host, source: "auth", action, user_name: user || null, src_ip: ip, message: `${program}: ${message}`, raw: line });
}

function parseAccess(line: string): ParsedEvent | null {
  const m = ACCESS.exec(line);
  if (!m) return null;
  const d = /^(\d+)\/(\w{3})\/(\d{4}):([\d:]+) ([+-]\d{2})(\d{2})$/.exec(m[3]);
  const time = d ? Date.parse(`${d[2]} ${d[1]} ${d[3]} ${d[4]} GMT${d[5]}${d[6]}`) : NaN;
  if (Number.isNaN(time)) return null;
  const denied = m[5] === "401" || m[5] === "403";
  return base({
    ts: new Date(time).toISOString(), source: "web", host: "web",
    action: denied && m[2] !== "-" ? "access_denied" : "http_request",
    user_name: m[2] === "-" ? null : m[2], src_ip: m[1], message: `${m[4]} ${m[5]}`, raw: line,
  });
}

const text = (v: unknown, max = 200) => (typeof v === "string" && v ? v.replaceAll("\u0000", "").slice(0, max) : typeof v === "number" ? String(v) : null);

/** Accepts this app's own field names. Unknown sources and actions are kept, but filed as "other". */
export function normalizeJson(o: Record<string, unknown>, raw: string): ParsedEvent | null {
  const time = Date.parse(String(o.ts ?? o.timestamp ?? ""));
  if (Number.isNaN(time)) return null;
  const port = Number(o.dest_port);
  return base({
    ts: new Date(time).toISOString(),
    source: LOG_SOURCES.includes(o.source as LogSource) ? (o.source as LogSource) : "other",
    action: ACTIONS.includes(o.action as Action) ? (o.action as Action) : "other",
    host: text(o.host) ?? "unknown",
    user_name: text(o.user_name ?? o.user),
    src_ip: text(o.src_ip, 64),
    country: text(o.country, 2)?.toUpperCase() ?? null,
    dest_port: Number.isInteger(port) && port > 0 && port < 65536 ? port : null,
    domain: text(o.domain, 253),
    message: text(o.message, 1000) ?? "No message",
    raw,
  });
}

export function parseLogs(content: string, now = new Date()): ParseResult {
  const lines = content.split(/\r?\n/).filter((l) => l.trim());
  const events: ParsedEvent[] = [];
  for (const full of lines) {
    const line = full.replaceAll("\u0000", "").slice(0, 4000);
    let event: ParsedEvent | null = null;
    if (line.startsWith("{")) {
      try { event = normalizeJson(JSON.parse(line), line); } catch { /* counted as skipped */ }
    } else event = parseSyslog(line, now) ?? parseAccess(line);
    if (event) events.push(event);
  }
  return { events, skipped: lines.length - events.length, total: lines.length };
}
