import type { Indicator, LogEvent } from "./types";

/**
 * Generates sample telemetry. Every address is from a range reserved for documentation (RFC 5737)
 * and every domain ends in .example, so nothing here points at a real host.
 */
export type NewEvent = Omit<LogEvent, "id">;

export const SCENARIOS = {
  brute_force_success: "Brute force that succeeds",
  password_spray: "Password spray",
  impossible_travel: "Impossible travel",
  port_scan: "Port scan",
  web_attack: "SQL injection attempts",
  ioc_match: "Beacon to a known bad domain",
  access_denied: "Repeated unauthorized access",
  off_hours_admin: "Off-hours admin sign-in",
} as const;
export type Scenario = keyof typeof SCENARIOS;

export function seededRandom(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const STAFF = ["a.khan", "s.malik", "h.raza", "f.iqbal", "z.ahmed", "m.tariq", "n.shah", "r.butt"];
const ATTACKERS = ["203.0.113.24", "203.0.113.77", "198.51.100.14", "198.51.100.203", "192.0.2.146"];
const PAGES = ["/", "/login", "/accounts", "/api/transfers", "/statements", "/static/app.js"];
const SITES = ["updates.example", "mail.example", "cdn.example", "docs.example"];

const event = (at: number, e: Partial<NewEvent> & Pick<NewEvent, "source" | "action" | "host" | "message">): NewEvent => {
  const ts = new Date(at).toISOString();
  return {
    ts, origin: "simulated", user_name: null, src_ip: null, country: null, dest_port: null, domain: null,
    raw: `${ts} ${e.host} ${e.source}: ${e.message}`, ...e,
  };
};

const signIn = (at: number, ok: boolean, user: string, ip: string, country: string, host = "vpn-01") =>
  event(at, {
    source: "auth", host, action: ok ? "login_success" : "login_failure", user_name: user, src_ip: ip, country,
    message: `${ok ? "Accepted" : "Failed"} password for ${user} from ${ip}`,
  });

export function scenarioEvents(scenario: Scenario, start: number, rand: () => number): NewEvent[] {
  const pick = <T,>(list: readonly T[]) => list[Math.floor(rand() * list.length)];
  const ip = pick(ATTACKERS), user = pick(STAFF), s = 1000;
  const repeat = (n: number, step: number, make: (at: number, i: number) => NewEvent) =>
    Array.from({ length: n }, (_, i) => make(start + i * step + Math.floor(rand() * 900), i));

  switch (scenario) {
    case "brute_force_success": {
      const n = 14 + Math.floor(rand() * 12);
      return [
        ...repeat(n, 7 * s, (at) => signIn(at, false, user, ip, "NL")),
        signIn(start + n * 7 * s + 20 * s, true, user, ip, "NL"),
        event(start + n * 7 * s + 95 * s, {
          source: "endpoint", host: "vpn-01", action: "privilege_change", user_name: user,
          message: `${user} added to group remote-admins`,
        }),
      ];
    }
    case "password_spray":
      return repeat(STAFF.length, 45 * s, (at, i) => signIn(at, false, STAFF[i], ip, "BR", "mail-01"));
    case "impossible_travel":
      return [signIn(start, true, user, "192.0.2.10", "PK"), signIn(start + 38 * 60 * s, true, user, ip, "RO")];
    case "port_scan": {
      const ports = [21, 22, 23, 25, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 5432, 8080];
      return repeat(ports.length, 2 * s, (at, i) => event(at, {
        source: "firewall", host: "fw-edge", action: "conn_blocked", src_ip: ip, dest_port: ports[i],
        message: `Blocked TCP ${ip} to 192.0.2.10 port ${ports[i]}`,
      }));
    }
    case "web_attack": {
      const attempts = [
        "GET /accounts?id=1' OR '1'='1 403", "GET /accounts?id=1 UNION SELECT null,version() 500",
        "GET /static/../../etc/passwd 404", "GET /search?q=<script>alert(1)</script> 400",
      ];
      return repeat(attempts.length, 11 * s, (at, i) => event(at, {
        source: "web", host: "web-02", action: "http_request", src_ip: ip, message: attempts[i],
      }));
    }
    case "ioc_match":
      return repeat(6, 60 * s, (at) => event(at, {
        source: "dns", host: "ws-114", action: "dns_query", user_name: user, domain: "sync-telemetry.example",
        message: "Query A sync-telemetry.example from ws-114",
      }));
    case "access_denied":
      return repeat(5, 40 * s, (at) => event(at, {
        source: "endpoint", host: "file-01", action: "access_denied", user_name: user,
        message: `Access denied: ${user} to \\\\file-01\\payroll`,
      }));
    case "off_hours_admin": {
      const night = new Date(start);
      night.setUTCHours(2, 17, 0, 0);
      const at = night.getTime() > start ? night.getTime() - 86_400_000 : night.getTime();
      return [signIn(at, true, "adm-backup", "192.0.2.31", "PK", "db-01")];
    }
  }
}

function background(from: number, to: number, count: number, rand: () => number): NewEvent[] {
  const pick = <T,>(list: readonly T[]) => list[Math.floor(rand() * list.length)];
  return Array.from({ length: count }, () => {
    let at = from;
    // Rejection sampling: quieter at night, busiest around midday in Lahore (07:00 UTC).
    for (let i = 0; i < 6; i++) {
      at = from + rand() * (to - from);
      const hour = new Date(at).getUTCHours();
      if (rand() < 0.25 + 0.75 * Math.max(0, Math.cos(((hour - 8) / 24) * 2 * Math.PI))) break;
    }
    const user = pick(STAFF), roll = rand();
    const lan = `192.0.2.${10 + STAFF.indexOf(user)}`;
    if (roll < 0.22) return signIn(at, true, user, lan, "PK");
    if (roll < 0.25) return signIn(at, false, user, lan, "PK");
    if (roll < 0.5) return event(at, { source: "web", host: pick(["web-01", "web-02"]), action: "http_request", src_ip: lan, message: `GET ${pick(PAGES)} 200` });
    if (roll < 0.68) return event(at, { source: "firewall", host: "fw-edge", action: "conn_allowed", src_ip: lan, dest_port: 443, message: `Allowed TCP ${lan} port 443` });
    if (roll < 0.74) {
      const src = `198.51.100.${1 + Math.floor(rand() * 250)}`, port = pick([22, 23, 445, 3389]);
      return event(at, { source: "firewall", host: "fw-edge", action: "conn_blocked", src_ip: src, dest_port: port, message: `Blocked TCP ${src} port ${port}` });
    }
    if (roll < 0.9) { const d = pick(SITES); return event(at, { source: "dns", host: `ws-1${10 + STAFF.indexOf(user)}`, action: "dns_query", user_name: user, domain: d, message: `Query A ${d}` }); }
    const app = pick(["excel.exe", "chrome.exe", "teams.exe", "powershell.exe"]);
    return event(at, { source: "endpoint", host: `ws-1${10 + STAFF.indexOf(user)}`, action: "process_start", user_name: user, message: `Process started: ${app}` });
  });
}

export function sampleWeek(now: number, seed = 7): NewEvent[] {
  const rand = seededRandom(seed), H = 3_600_000;
  const plan: [Scenario, number][] = [
    ["port_scan", 160], ["password_spray", 141], ["web_attack", 126], ["access_denied", 118], ["brute_force_success", 97],
    ["port_scan", 88], ["impossible_travel", 73], ["off_hours_admin", 66], ["web_attack", 51], ["password_spray", 45],
    ["ioc_match", 30], ["port_scan", 21], ["access_denied", 16], ["web_attack", 9], ["impossible_travel", 6],
    ["brute_force_success", 3], ["ioc_match", 1.5],
  ];
  const events = [
    ...background(now - 168 * H, now - 60_000, 900, rand),
    ...plan.flatMap(([name, hoursAgo]) => scenarioEvents(name, now - hoursAgo * H, rand)),
  ];
  return events.filter((e) => Date.parse(e.ts) <= now).sort((a, b) => a.ts.localeCompare(b.ts));
}

export function sampleIndicators(now: number): Omit<Indicator, "id">[] {
  const base = { origin: "simulated" as const, active: true, created_at: new Date(now - 9 * 86_400_000).toISOString() };
  return [
    { ...base, type: "domain", value: "sync-telemetry.example", score: 95, classification: "command_and_control", note: "Sample beacon domain used by the simulator." },
    { ...base, type: "domain", value: "secure-login-verify.example", score: 82, classification: "phishing", note: "Sample credential-harvesting page." },
    { ...base, type: "ip", value: "192.0.2.200", score: 64, classification: "anonymizer", note: "Sample anonymizing proxy." },
    { ...base, type: "ip", value: "198.51.100.254", score: 71, classification: "scanner", note: "Sample mass scanner." },
    { ...base, type: "hash", value: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", score: 40, classification: "malware", note: "SHA-256 of the EICAR antivirus test file, which is harmless." },
  ];
}
