import { can, type Permission } from "./permissions";
import { parseLogs, type ParsedEvent } from "./parsers";
import { RULES, detect } from "./rules";
import { sampleIndicators, sampleWeek, scenarioEvents, seededRandom, type Scenario } from "./simulator";
import type { Query, Store } from "./store";
import {
  LOG_SOURCES, SEVERITIES, type Alert, type AlertStatus, type Classification, type Incident, type IncidentEntry,
  type IncidentStatus, type IndicatorType, type LogEvent, type Origin, type Priority, type Role, type Severity,
} from "./types";

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export type Actor = { id: string; name: string; email: string; role: Role };
export type OriginFilter = Origin | "all";

const HOUR = 3_600_000;
const MAX_IMPORT = 2000;
const iso = (ms: number) => new Date(ms).toISOString();
const mean = (list: number[]) => (list.length ? list.reduce((a, b) => a + b, 0) / list.length : null);
const byOrigin = (origin: OriginFilter): Query["eq"] => (origin === "all" ? {} : { origin });
const tally = <T extends string>(items: (T | null)[]) => {
  const map = new Map<T, number>();
  for (const i of items) if (i) map.set(i, (map.get(i) ?? 0) + 1);
  return [...map].sort((a, b) => b[1] - a[1]).map(([key, count]) => ({ key, count }));
};
const isOpen = (a: Alert) => a.status === "new" || a.status === "investigating";
const severityCounts = (alerts: Alert[]) =>
  Object.fromEntries(SEVERITIES.map((s) => [s, alerts.filter((a) => a.severity === s).length])) as Record<Severity, number>;

/** All business rules live here. It runs on the server for accounts and in the browser for the demo. */
export class SocService {
  constructor(private store: Store, private actor: Actor, private now: () => number = Date.now) {}

  private need(permission: Permission) {
    if (!can(this.actor.role, permission)) {
      throw new ApiError(403, this.actor.role === "pending"
        ? "Your account is waiting for an admin to give it a role."
        : `Your role (${this.actor.role}) can't do this.`);
    }
  }

  private async one<K extends "alerts" | "incidents" | "indicators" | "profiles">(table: K, id: string) {
    const row = (await this.store.select(table, { eq: { id }, limit: 1 })).rows[0];
    if (!row) throw new ApiError(404, "That record doesn't exist or was deleted.");
    return row;
  }

  private log(incident_id: string, kind: IncidentEntry["kind"], body: string) {
    return this.store.insert("incident_entries", [{
      incident_id, kind, body, actor_id: this.actor.id, actor_name: this.actor.name, ts: iso(this.now()),
    }]);
  }

  // Overview and reports

  async overview(hours: number, origin: OriginFilter) {
    this.need("read");
    const now = this.now(), from = iso(now - hours * HOUR);
    const [events, alerts, incidents] = await Promise.all([
      this.store.select("events", { eq: byOrigin(origin), gte: { ts: from } }),
      this.store.select("alerts", { eq: byOrigin(origin), order: { column: "last_seen", ascending: false } }),
      this.store.select("incidents", { eq: byOrigin(origin), order: { column: "created_at", ascending: false } }),
    ]);
    const size = hours <= 24 ? HOUR : (hours / 28) * HOUR;
    const count = Math.ceil((hours * HOUR) / size), start = now - hours * HOUR;
    const buckets = Array.from({ length: count }, (_, i) => ({ ts: iso(start + i * size), normal: 0, suspicious: 0 }));
    for (const e of events.rows) {
      const b = buckets[Math.min(count - 1, Math.floor((Date.parse(e.ts) - start) / size))];
      if (!b) continue;
      if (["login_failure", "access_denied", "conn_blocked"].includes(e.action)) b.suspicious++;
      else b.normal++;
    }
    const recent = alerts.rows.filter((a) => a.last_seen >= from);
    const open = alerts.rows.filter(isOpen);
    return {
      from, to: iso(now), events: events.total, buckets,
      failed_logins: events.rows.filter((e) => e.action === "login_failure").length,
      open_by_severity: severityCounts(open),
      open_alerts: open.length,
      unassigned: open.filter((a) => !a.assignee_id).length,
      open_incidents: incidents.rows.filter((i) => i.status !== "resolved"),
      lanes: RULES.map((r) => ({
        rule_id: r.id, name: r.short,
        alerts: recent.filter((a) => a.rule_id === r.id).map((a) => ({
          id: a.id, ts: a.last_seen, severity: a.severity, entity: a.entity, status: a.status, origin: a.origin,
        })),
      })),
      queue: open.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.last_seen.localeCompare(a.last_seen)).slice(0, 7),
      top_sources: tally(events.rows.filter((e) => ["login_failure", "conn_blocked"].includes(e.action)).map((e) => e.src_ip)).slice(0, 6),
      sources: LOG_SOURCES.map((source) => {
        const mine = events.rows.filter((e) => e.source === source);
        return { source, count: mine.length, last: mine.reduce<string | null>((m, e) => (!m || e.ts > m ? e.ts : m), null) };
      }),
    };
  }

  async report(days: number, origin: OriginFilter) {
    this.need("read");
    const now = this.now(), from = iso(now - days * 24 * HOUR);
    const [events, alertPage, incidentPage] = await Promise.all([
      this.store.select("events", { eq: byOrigin(origin), gte: { ts: from } }),
      this.store.select("alerts", { eq: byOrigin(origin), gte: { last_seen: from } }),
      this.store.select("incidents", { eq: byOrigin(origin), gte: { created_at: from } }),
    ]);
    const alerts = alertPage.rows, incidents = incidentPage.rows;
    const daily = Array.from({ length: days + 1 }, (_, i) => iso(now - (days - i) * 24 * HOUR).slice(0, 10)).map((day) => ({
      day, ...severityCounts(alerts.filter((a) => a.last_seen.startsWith(day))),
      events: events.rows.filter((e) => e.ts.startsWith(day)).length,
    }));
    const minutes = (a: string, b: string) => (Date.parse(b) - Date.parse(a)) / 60_000;
    const closed = alerts.filter((a) => !isOpen(a));
    return {
      days, daily, total_alerts: alerts.length, total_events: events.total, total_incidents: incidents.length,
      by_severity: severityCounts(alerts),
      by_rule: RULES.map((r) => ({ rule_id: r.id, name: r.short, count: alerts.filter((a) => a.rule_id === r.id).length }))
        .filter((r) => r.count).sort((a, b) => b.count - a.count),
      by_status: tally(alerts.map((a) => a.status)),
      incidents_by_status: tally(incidents.map((i) => i.status)),
      incidents_by_priority: tally(incidents.map((i) => i.priority)),
      minutes_to_acknowledge: mean(alerts.filter((a) => a.acknowledged_at).map((a) => minutes(a.last_seen, a.acknowledged_at!))),
      minutes_to_resolve: mean(alerts.filter((a) => a.resolved_at).map((a) => minutes(a.last_seen, a.resolved_at!))),
      false_positive_rate: closed.length ? closed.filter((a) => a.status === "false_positive").length / closed.length : null,
    };
  }

  // Events

  async events(f: { q?: string; source?: string; action?: string; origin: OriginFilter; hours: number; ids?: string[]; page: number }) {
    this.need("read");
    const eq = { ...byOrigin(f.origin), ...(f.source && { source: f.source }), ...(f.action && { action: f.action }) };
    const size = 50;
    const page = await this.store.select("events", {
      eq, gte: { ts: iso(this.now() - f.hours * HOUR) }, order: { column: "ts", ascending: false },
      search: f.q ? { columns: ["message", "host", "user_name", "src_ip", "domain", "country"], term: f.q } : undefined,
      limit: size, offset: (f.page - 1) * size,
    });
    return { ...page, page: f.page, pages: Math.max(1, Math.ceil(page.total / size)) };
  }

  /** Stores events, then runs detection over them plus recent events of the same origin. */
  private async ingest(events: Omit<LogEvent, "id">[], origin: Origin) {
    if (!events.length) return { events: 0, alerts: 0 };
    const rows = await this.store.insert("events", events);
    const times = rows.map((e) => e.ts).sort();
    const context = await this.store.select("events", {
      eq: { origin }, gte: { ts: iso(Date.parse(times[0]) - 2 * HOUR) }, lte: { ts: iso(Date.parse(times.at(-1)!) + 2 * HOUR) },
    });
    return { events: rows.length, alerts: await this.reconcile(context.rows, origin) };
  }

  /** Turns detections into alerts. A detection that overlaps an existing alert extends it instead of duplicating it. */
  private async reconcile(events: LogEvent[], origin: Origin) {
    const [indicators, existing] = await Promise.all([
      this.store.select("indicators", { eq: { active: true } }),
      this.store.select("alerts", { eq: { origin } }),
    ]);
    const fresh: Partial<Alert>[] = [];
    // Sample indicators must never raise alerts on collected logs.
    const usable = indicators.rows.filter((i) => origin === "simulated" || i.origin === "collected");
    for (const d of detect(events, usable)) {
      const first_seen = d.events[0].ts, last_seen = d.events.at(-1)!.ts;
      const match = existing.rows.find((a) =>
        a.rule_id === d.rule_id && a.entity === d.entity && a.first_seen <= last_seen && a.last_seen >= first_seen);
      const evidence_ids = d.events.slice(-50).map((e) => e.id);
      if (match) {
        if (d.events.length > match.event_count) {
          await this.store.update("alerts", match.id, { event_count: d.events.length, first_seen, last_seen, evidence_ids });
        }
        continue;
      }
      const last = d.events.at(-1)!;
      fresh.push({
        rule_id: d.rule_id, title: d.title, severity: d.severity, status: "new", origin, entity: d.entity,
        src_ip: last.src_ip, user_name: last.user_name, host: last.host, evidence_ids, event_count: d.events.length,
        first_seen, last_seen, assignee_id: null, incident_id: null, acknowledged_at: null, resolved_at: null,
      });
    }
    if (fresh.length) await this.store.insert("alerts", fresh);
    return fresh.length;
  }

  async importLogs(content: string) {
    this.need("ingest");
    const parsed = parseLogs(content, new Date(this.now()));
    if (!parsed.events.length) throw new ApiError(422, "No line matched a supported format: syslog auth.log, web access log or JSON lines.");
    if (parsed.events.length > MAX_IMPORT) throw new ApiError(413, `Import up to ${MAX_IMPORT} events at a time. This file has ${parsed.events.length}.`);
    const result = await this.ingest(parsed.events.map((e: ParsedEvent) => ({ ...e, origin: "collected" as const })), "collected");
    return { ...result, skipped: parsed.skipped };
  }

  async simulate(scenario: Scenario) {
    this.need("triage");
    const now = this.now(), rand = seededRandom(now % 2 ** 31);
    const events = scenarioEvents(scenario, now, rand);
    // Slide the scenario so its last event is happening now rather than in the future.
    const shift = Math.max(0, Date.parse(events.at(-1)!.ts) - now);
    return this.ingest(events.map((e) => {
      const ts = iso(Date.parse(e.ts) - shift);
      return { ...e, ts, raw: e.raw.replace(e.ts, ts) };
    }), "simulated");
  }

  async loadSample() {
    this.need("administer");
    await this.clearSample();
    const now = this.now();
    await this.store.insert("indicators", sampleIndicators(now));
    const result = await this.ingest(sampleWeek(now), "simulated");
    await this.sampleCasework(now);
    return result;
  }

  async clearSample() {
    this.need("administer");
    const incidents = await this.store.select("incidents", { eq: { origin: "simulated" } });
    for (const i of incidents.rows) await this.store.remove("incident_entries", { incident_id: i.id });
    for (const t of ["events", "alerts", "incidents", "indicators"] as const) await this.store.remove(t, { origin: "simulated" });
    return { ok: true };
  }

  /** Gives the older sample alerts a believable history, so reports have something to measure. */
  private async sampleCasework(now: number) {
    const rand = seededRandom(11);
    const alerts = (await this.store.select("alerts", { eq: { origin: "simulated" }, order: { column: "last_seen", ascending: true } })).rows;
    for (const a of alerts) {
      const last = Date.parse(a.last_seen);
      if (now - last < 40 * HOUR || a.rule_id.startsWith("brute_force")) continue;
      const ack = last + (6 + rand() * 50) * 60_000, done = ack + (25 + rand() * 240) * 60_000;
      await this.store.update("alerts", a.id, {
        status: rand() < 0.22 ? "false_positive" : "resolved", acknowledged_at: iso(ack), resolved_at: iso(done), assignee_id: this.actor.id,
      });
    }
    const breaches = alerts.filter((a) => a.rule_id === "brute_force_success");
    if (!breaches.length) return;
    const old = breaches[0], at = Date.parse(old.last_seen) + 9 * 60_000;
    const [incident] = await this.store.insert("incidents", [{
      title: `Account compromise: ${old.user_name}`, summary: "A VPN account was accessed after repeated password guessing, then added to remote-admins.",
      priority: "P1", status: "contained", origin: "simulated", assignee_id: this.actor.id, created_by: this.actor.id,
      created_at: iso(at), resolved_at: null, resolution: null,
    }]);
    await this.store.update("alerts", old.id, { status: "investigating", incident_id: incident.id, assignee_id: this.actor.id, acknowledged_at: iso(at) });
    const step = (kind: IncidentEntry["kind"], body: string, mins: number) =>
      ({ incident_id: incident.id, kind, body, actor_id: this.actor.id, actor_name: this.actor.name, ts: iso(at + mins * 60_000) });
    await this.store.insert("incident_entries", [
      step("created", "Opened from alert: Sign-in succeeded after brute force", 0),
      step("status", "Status changed from open to investigating", 4),
      step("note", "Sessions ended and the account disabled. Source IP blocked at fw-edge.", 21),
      step("status", "Status changed from investigating to contained", 26),
    ]);
  }

  // Alerts

  async alerts(f: { severity?: string; status?: string; rule?: string; q?: string; origin: OriginFilter; page: number }) {
    this.need("read");
    const size = 25;
    const result = await this.store.select("alerts", {
      eq: { ...byOrigin(f.origin), ...(f.severity && { severity: f.severity }), ...(f.rule && { rule_id: f.rule }) },
      in: f.status === "open" ? { status: ["new", "investigating"] } : f.status ? { status: [f.status] } : undefined,
      search: f.q ? { columns: ["title", "entity", "host", "user_name", "src_ip"], term: f.q } : undefined,
      order: { column: "last_seen", ascending: false }, limit: size, offset: (f.page - 1) * size,
    });
    return { ...result, page: f.page, pages: Math.max(1, Math.ceil(result.total / size)) };
  }

  async alert(id: string) {
    this.need("read");
    const alert = await this.one("alerts", id);
    const evidence = await this.store.select("events", {
      in: { id: alert.evidence_ids }, gte: { ts: alert.first_seen }, lte: { ts: alert.last_seen }, order: { column: "ts", ascending: false },
    });
    return { alert, evidence: evidence.rows };
  }

  async updateAlert(id: string, patch: { status?: AlertStatus; assignee_id?: string | null }) {
    this.need("triage");
    const alert = await this.one("alerts", id), now = iso(this.now());
    if (patch.assignee_id) await this.assertAssignable(patch.assignee_id);
    const closing = patch.status === "resolved" || patch.status === "false_positive";
    const row = await this.store.update("alerts", id, {
      ...patch,
      ...((patch.status || patch.assignee_id) && !alert.acknowledged_at && { acknowledged_at: now }),
      ...(patch.status && { resolved_at: closing ? now : null }),
    });
    return row!;
  }

  private async assertAssignable(id: string) {
    const person = await this.one("profiles", id);
    if (!can(person.role, "triage")) throw new ApiError(422, `${person.name} can't be assigned work with the ${person.role} role.`);
  }

  // Incidents

  async incidents(f: { status?: string; origin: OriginFilter }) {
    this.need("read");
    return this.store.select("incidents", {
      eq: { ...byOrigin(f.origin), ...(f.status && { status: f.status }) }, order: { column: "created_at", ascending: false },
    });
  }

  async incident(id: string) {
    this.need("read");
    const [incident, entries, alerts] = await Promise.all([
      this.one("incidents", id),
      this.store.select("incident_entries", { eq: { incident_id: id }, order: { column: "ts", ascending: true } }),
      this.store.select("alerts", { eq: { incident_id: id } }),
    ]);
    return { incident, entries: entries.rows, alerts: alerts.rows };
  }

  async createIncident(input: { title: string; summary: string; priority: Priority; alert_id?: string }) {
    this.need("triage");
    const alert = input.alert_id ? await this.one("alerts", input.alert_id) : null;
    if (alert?.incident_id) throw new ApiError(409, "This alert already belongs to an incident.");
    const now = iso(this.now());
    const [incident] = await this.store.insert("incidents", [{
      title: input.title, summary: input.summary, priority: input.priority, status: "open", origin: alert?.origin ?? "collected",
      assignee_id: this.actor.id, created_by: this.actor.id, created_at: now, resolved_at: null, resolution: null,
    }]);
    if (alert) {
      await this.store.update("alerts", alert.id, {
        incident_id: incident.id, status: "investigating", assignee_id: alert.assignee_id ?? this.actor.id,
        acknowledged_at: alert.acknowledged_at ?? now, resolved_at: null,
      });
    }
    await this.log(incident.id, "created", alert ? `Opened from alert: ${alert.title}` : "Opened manually");
    return incident;
  }

  async updateIncident(id: string, patch: { status?: IncidentStatus; priority?: Priority; assignee_id?: string | null; resolution?: string }) {
    this.need("triage");
    const before = await this.one("incidents", id), now = iso(this.now());
    const change: Partial<Incident> = {}, notes: [IncidentEntry["kind"], string][] = [];
    if (patch.priority && patch.priority !== before.priority) {
      change.priority = patch.priority;
      notes.push(["priority", `Priority changed from ${before.priority} to ${patch.priority}`]);
    }
    if (patch.assignee_id !== undefined && patch.assignee_id !== before.assignee_id) {
      if (patch.assignee_id) await this.assertAssignable(patch.assignee_id);
      change.assignee_id = patch.assignee_id;
      notes.push(["assignment", patch.assignee_id ? `Assigned to ${(await this.one("profiles", patch.assignee_id)).name}` : "Unassigned"]);
    }
    if (patch.status && patch.status !== before.status) {
      if (patch.status === "resolved" && !patch.resolution?.trim()) throw new ApiError(422, "Describe how the incident was resolved.");
      if (patch.status === "open") throw new ApiError(422, "An incident can't go back to open. Use investigating.");
      change.status = patch.status;
      change.resolved_at = patch.status === "resolved" ? now : null;
      change.resolution = patch.status === "resolved" ? patch.resolution!.trim() : null;
      notes.push(["status", `Status changed from ${before.status} to ${patch.status}${change.resolution ? `: ${change.resolution}` : ""}`]);
    }
    if (!notes.length) return before;
    const row = await this.store.update("incidents", id, change);
    for (const [kind, body] of notes) await this.log(id, kind, body);
    if (change.status === "resolved") {
      const linked = await this.store.select("alerts", { eq: { incident_id: id } });
      for (const a of linked.rows.filter(isOpen)) await this.store.update("alerts", a.id, { status: "resolved", resolved_at: now });
    }
    return row!;
  }

  async addNote(id: string, body: string) {
    this.need("triage");
    await this.one("incidents", id);
    return (await this.log(id, "note", body))[0];
  }

  // Threat intelligence

  async indicators(f: { q?: string; type?: string }) {
    this.need("read");
    return this.store.select("indicators", {
      eq: f.type ? { type: f.type } : {}, search: f.q ? { columns: ["value", "note", "classification"], term: f.q } : undefined,
      order: { column: "score", ascending: false },
    });
  }

  async addIndicator(input: { type: IndicatorType; value: string; score: number; classification: Classification; note: string }) {
    this.need("triage");
    const value = input.value.trim().toLowerCase();
    if ((await this.store.select("indicators", { eq: { value } })).total) throw new ApiError(409, `${value} is already on the list.`);
    const [row] = await this.store.insert("indicators", [{ ...input, value, origin: "collected", active: true, created_at: iso(this.now()) }]);
    // Look back over the last week, so a new indicator also finds past contact.
    const origins: Origin[] = ["simulated", "collected"];
    let alerts = 0;
    for (const origin of origins) {
      const past = await this.store.select("events", { eq: { origin }, gte: { ts: iso(this.now() - 168 * HOUR) } });
      alerts += await this.reconcile(past.rows, origin);
    }
    return { indicator: row, alerts };
  }

  async setIndicator(id: string, active: boolean) {
    this.need("triage");
    await this.one("indicators", id);
    return (await this.store.update("indicators", id, { active }))!;
  }

  /** Reputation is worked out only from this workspace: the indicator list and what the logs show. */
  async lookup(value: string) {
    this.need("read");
    const v = value.trim().toLowerCase();
    const [listed, events, alerts] = await Promise.all([
      this.store.select("indicators", { eq: { value: v } }),
      this.store.select("events", { gte: { ts: iso(this.now() - 720 * HOUR) }, order: { column: "ts", ascending: false } }),
      this.store.select("alerts", {}),
    ]);
    const seen = events.rows.filter((e) => e.src_ip?.toLowerCase() === v || e.domain?.toLowerCase() === v);
    const related = alerts.rows.filter((a) => a.src_ip?.toLowerCase() === v || a.entity.toLowerCase().includes(v));
    const indicator = listed.rows[0] ?? null;
    const hostile = seen.filter((e) => ["login_failure", "conn_blocked", "access_denied"].includes(e.action)).length;
    const behaviour = Math.min(80, related.filter((a) => a.status !== "false_positive").length * 25 + Math.min(30, hostile * 2));
    const score = Math.max(indicator?.active ? indicator.score : 0, behaviour);
    return {
      value: v, indicator, score,
      verdict: score >= 70 ? "malicious" : score >= 30 ? "suspicious" : seen.length || indicator ? "no evidence of harm" : "never seen",
      events: seen.length, hostile, first_seen: seen.at(-1)?.ts ?? null, last_seen: seen[0]?.ts ?? null,
      countries: tally(seen.map((e) => e.country)).map((c) => c.key), alerts: related.slice(0, 10),
    };
  }

  // People

  async people() {
    this.need("read");
    const page = await this.store.select("profiles", { order: { column: "name", ascending: true } });
    // Only admins need email addresses.
    return page.rows.map((p) => (this.actor.role === "admin" ? p : { ...p, email: "" }));
  }

  async setRole(id: string, role: Role) {
    this.need("administer");
    if (id === this.actor.id) throw new ApiError(422, "You can't change your own role. Ask another admin.");
    await this.one("profiles", id);
    return (await this.store.update("profiles", id, { role }))!;
  }
}
