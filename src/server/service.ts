import "server-only";
import { randomBytes } from "node:crypto";
import type pg from "pg";
import { can, type Permission } from "@/core/permissions";
import { parseLogs } from "@/core/parsers";
import { RULES } from "@/core/rules";
import {
  ApiError, LOG_SOURCES, SEVERITIES, type Actor, type Agent, type Alert, type AlertStatus, type AuditEntry, type Classification, type Collector,
  type Incident, type IncidentEntry, type IncidentStatus, type Indicator, type IndicatorType, type LogEvent, type Origin, type Priority, type Profile,
  type Role, type Severity, type Vulnerability,
} from "@/core/types";
import { one, rows, transaction, type Db } from "./db";
import { correlate, hashToken, ingestEvents } from "./ingest";
import { reputation } from "./intel";

export type OriginFilter = Origin | "all";
type Count = { key: string; count: number };

const MAX_IMPORT = 2000;
const OPEN = "status in ('new','investigating')";
const RANK = "array_position(array['critical','high','medium','low'], severity)";
const fill = (counts: Count[]) => Object.fromEntries(SEVERITIES.map((s) => [s, counts.find((c) => c.key === s)?.count ?? 0])) as Record<Severity, number>;
const contains = (q: string) => `%${q.replace(/[\\%_]/g, "\\$&")}%`;

/** Collects "where" conditions and their values, so no filter is ever pasted into SQL. */
class Where {
  values: unknown[] = [];
  private parts: string[] = [];
  add(sql: string, value: unknown) { this.values.push(value); this.parts.push(sql.replaceAll("?", `$${this.values.length}`)); return this; }
  if(on: unknown, sql: string, value: unknown = on) { return on ? this.add(sql, value) : this; }
  origin(o: OriginFilter) { return this.if(o !== "all", "origin = ?", o); }
  get sql() { return this.parts.length ? `where ${this.parts.join(" and ")}` : ""; }
}

/** Every business rule and permission check. Nothing reads or writes the workspace except through here. */
export class SocService {
  constructor(private db: pg.Pool, private actor: Actor) {}

  private need(permission: Permission) {
    if (!can(this.actor.role, permission)) {
      throw new ApiError(403, this.actor.role === "pending" ? "Your account is waiting for an admin to give it a role." : `Your role (${this.actor.role}) can't do this.`);
    }
  }
  private audit(db: Db, action: string, target: string, detail = "") {
    return db.query("insert into audit_log (actor_id, actor_name, action, target, detail) values ($1,$2,$3,$4,$5)", [this.actor.id, this.actor.name, action, target, detail]);
  }
  private entry(db: Db, incident: number, kind: string, body: string) {
    return one<IncidentEntry>(db, "insert into incident_entries (incident_id, actor_id, actor_name, kind, body) values ($1,$2,$3,$4,$5) returning *", [incident, this.actor.id, this.actor.name, kind, body]);
  }
  private async assignable(db: Db, id: string) {
    const p = await one<Profile>(db, 'select name, role from "user" where id = $1', [id]);
    if (!p) throw new ApiError(404, "That person doesn't have an account.");
    if (!can(p.role, "triage")) throw new ApiError(422, `${p.name} can't be assigned work with the ${p.role} role.`);
    return p.name;
  }

  // Overview and reports

  async overview(hours: number, origin: OriginFilter) {
    this.need("read");
    const now = Date.now(), step = hours <= 24 ? 3600 : Math.round((hours * 3600) / 28), from = new Date(now - hours * 3_600_000).toISOString();
    const o = origin === "all" ? null : origin;
    const [figures, buckets, open, lanes, queue, incidents, top, sources, latest, agents, vulns, collectors] = await Promise.all([
      one<{ events: number; failed: number }>(this.db, "select count(*) as events, count(*) filter (where action = 'login_failure') as failed from events where ts >= $1 and ($2::text is null or origin = $2)", [from, o]),
      rows<{ ts: string; normal: number; suspicious: number }>(this.db,
        `select b as ts, count(e.id) filter (where e.severity in ('informational','low') and e.action not in ('login_failure','access_denied','conn_blocked')) as normal,
           count(e.id) filter (where e.severity not in ('informational','low') or e.action in ('login_failure','access_denied','conn_blocked')) as suspicious
         from generate_series(0, $3::int - 1) i cross join lateral (select $1::timestamptz + make_interval(secs => i * $4::int) as b) t
         left join events e on e.ts >= b and e.ts < b + make_interval(secs => $4::int) and ($2::text is null or e.origin = $2) group by b order by b`,
        [from, o, Math.ceil((hours * 3600) / step), step]),
      rows<Count & { unassigned: number }>(this.db, `select severity as key, count(*) as count, count(*) filter (where assignee_id is null) as unassigned from alerts where ${OPEN} and ($1::text is null or origin = $1) group by 1`, [o]),
      rows<Pick<Alert, "id" | "detector" | "rule_id" | "title" | "severity" | "entity" | "status" | "origin"> & { ts: string }>(this.db,
        "select id, detector, rule_id, title, last_seen as ts, severity, entity, status, origin from alerts where last_seen >= $1 and ($2::text is null or origin = $2) order by last_seen desc limit 400", [from, o]),
      rows<Alert>(this.db, `select * from alerts where ${OPEN} and ($1::text is null or origin = $1) order by ${RANK}, last_seen desc limit 7`, [o]),
      rows<Incident>(this.db, `select * from incidents where status <> 'resolved' order by ${RANK}, created_at desc limit 6`),
      rows<Count>(this.db, "select src_ip as key, count(*) as count from events where ts >= $1 and src_ip is not null and action in ('login_failure','conn_blocked','access_denied') and ($2::text is null or origin = $2) group by 1 order by 2 desc limit 6", [from, o]),
      rows<{ source: string; count: number; last: string }>(this.db, "select source, count(*) as count, max(ts) as last from events where ts >= $1 and ($2::text is null or origin = $2) group by 1", [from, o]),
      rows<Pick<LogEvent, "id" | "ts" | "severity" | "action" | "host" | "message" | "origin">>(this.db, "select id, ts, severity, action, host, coalesce(rule_title, message) as message, origin from events where ($1::text is null or origin = $1) order by ts desc limit 12", [o]),
      rows<Count>(this.db, "select status as key, count(*) as count from agents where removed_at is null group by 1"),
      rows<Count>(this.db, "select severity as key, count(*) as count from vulnerabilities where fixed_at is null group by 1"),
      this.collectorList(),
    ]);
    // Correlation rules always get a lane. The busiest Wazuh rules fill the rest.
    const own = RULES.map((r) => ({ rule_id: r.id, name: r.short, alerts: lanes.filter((a) => a.detector === "nigran" && a.rule_id === r.id) }));
    const wazuh = new Map<string, { rule_id: string; name: string; alerts: typeof lanes }>();
    for (const a of lanes) if (a.detector === "wazuh") {
      const lane = wazuh.get(a.rule_id) ?? { rule_id: a.rule_id, name: a.title, alerts: [] };
      lane.alerts.push(a); wazuh.set(a.rule_id, lane);
    }
    const busiest = [...wazuh.values()].sort((a, b) => b.alerts.length - a.alerts.length);
    const severity = fill(open);
    return {
      from, to: new Date(now).toISOString(), events: figures!.events, failed_logins: figures!.failed, buckets, open_by_severity: severity,
      open_alerts: open.reduce((n, c) => n + c.count, 0), unassigned: open.reduce((n, c) => n + c.unassigned, 0),
      lanes: [...busiest.slice(0, 6), ...own.filter((l) => l.alerts.length || !busiest.length)], hidden_lanes: Math.max(0, busiest.length - 6),
      queue, open_incidents: incidents, top_sources: top, latest,
      sources: LOG_SOURCES.map((s) => sources.find((x) => x.source === s)).filter((x) => x !== undefined),
      agents: Object.fromEntries(agents.map((a) => [a.key, a.count])) as Partial<Record<Agent["status"], number>>,
      vulnerabilities: fill(vulns), connection: connection(collectors, now),
    };
  }

  async connection() {
    this.need("read");
    return connection(await this.collectorList(), Date.now());
  }

  async report(days: number, origin: OriginFilter) {
    this.need("read");
    const o = origin === "all" ? null : origin, args = [days, o];
    const scope = "last_seen >= date_trunc('day', now() at time zone 'utc') at time zone 'utc' - make_interval(days => $1) and ($2::text is null or origin = $2)";
    const [daily, severity, rule, status, figures, incidents, priority] = await Promise.all([
      rows<{ day: string; events: number } & Record<Severity, number>>(this.db,
        `with days as (select generate_series((now() at time zone 'utc')::date - $1::int, (now() at time zone 'utc')::date, interval '1 day')::date as d),
         a as (select (last_seen at time zone 'utc')::date as d, severity, count(*) as n from alerts where ${scope} group by 1, 2),
         e as (select (ts at time zone 'utc')::date as d, count(*) as n from events where ts >= now() - make_interval(days => $1 + 1) and ($2::text is null or origin = $2) group by 1)
         select to_char(days.d, 'YYYY-MM-DD') as day, ${SEVERITIES.map((s) => `coalesce((select n from a where a.d = days.d and a.severity = '${s}'), 0) as ${s}`).join(", ")},
           coalesce((select n from e where e.d = days.d), 0) as events from days order by 1`, args),
      rows<Count>(this.db, `select severity as key, count(*) as count from alerts where ${scope} group by 1`, args),
      rows<Count & { name: string }>(this.db, `select rule_id as key, (array_agg(title order by last_seen desc))[1] as name, count(*) as count from alerts where ${scope} group by detector, rule_id order by 3 desc limit 10`, args),
      rows<Count>(this.db, `select status as key, count(*) as count from alerts where ${scope} group by 1 order by 2 desc`, args),
      one<{ total: number; ack: number | null; resolve: number | null; closed: number; false_positive: number }>(this.db,
        `select count(*) as total, (avg(extract(epoch from acknowledged_at - created_at)) / 60)::float8 as ack, (avg(extract(epoch from resolved_at - created_at)) / 60)::float8 as resolve,
           count(*) filter (where not ${OPEN}) as closed, count(*) filter (where status = 'false_positive') as false_positive from alerts where ${scope}`, args),
      rows<Count>(this.db, "select status as key, count(*) as count from incidents where created_at >= now() - make_interval(days => $1) group by 1 order by 2 desc", [days]),
      rows<Count>(this.db, "select priority as key, count(*) as count from incidents where created_at >= now() - make_interval(days => $1) group by 1 order by 1", [days]),
    ]);
    return {
      days, daily, by_severity: fill(severity), by_rule: rule, by_status: status, incidents_by_status: incidents, incidents_by_priority: priority,
      total_alerts: figures!.total, total_events: daily.reduce((n, d) => n + d.events, 0), total_incidents: incidents.reduce((n, i) => n + i.count, 0),
      minutes_to_acknowledge: figures!.ack, minutes_to_resolve: figures!.resolve, false_positive_rate: figures!.closed ? figures!.false_positive / figures!.closed : null,
    };
  }

  // Events

  async events(f: { q?: string; source?: string; action?: string; severity?: string; agent?: string; origin: OriginFilter; hours: number; page: number }) {
    this.need("read");
    const w = new Where().add("ts >= now() - make_interval(hours => ?)", f.hours).origin(f.origin).if(f.source, "source = ?").if(f.action, "action = ?")
      .if(f.severity, "severity = ?").if(f.agent, "agent_id = ?")
      .if(f.q, "(message ilike ? or rule_title ilike ? or host ilike ? or user_name ilike ? or src_ip ilike ? or domain ilike ? or file_path ilike ? or process_name ilike ?)", f.q && contains(f.q));
    const size = 50;
    const [list, total] = await Promise.all([
      rows<LogEvent>(this.db, `select * from events ${w.sql} order by ts desc, id desc limit ${size} offset ${(f.page - 1) * size}`, w.values),
      one<{ n: number }>(this.db, `select count(*) as n from events ${w.sql}`, w.values),
    ]);
    return { rows: list, total: total!.n, page: f.page, pages: Math.max(1, Math.ceil(total!.n / size)) };
  }

  async importLogs(content: string) {
    this.need("ingest");
    const parsed = parseLogs(content);
    if (!parsed.events.length) throw new ApiError(422, "No line matched a supported format: syslog auth.log, web access log or JSON lines.");
    if (parsed.events.length > MAX_IMPORT) throw new ApiError(413, `Import up to ${MAX_IMPORT} events at a time. This file has ${parsed.events.length}.`);
    const r = await ingestEvents(this.db, parsed.events);
    await this.audit(this.db, "logs imported", "events", `${r.stored} stored, ${r.duplicates} duplicates`);
    return { ...r, skipped: parsed.skipped };
  }

  // Alerts

  async alerts(f: { severity?: string; status?: string; rule?: string; agent?: string; q?: string; origin: OriginFilter; page: number }) {
    this.need("read");
    const w = new Where().origin(f.origin).if(f.severity, "severity = ?").if(f.rule, "rule_id = ?").if(f.agent, "agent_id = ?")
      .if(f.status, "status = any(?)", f.status === "open" ? ["new", "investigating"] : [f.status])
      .if(f.q, "(title ilike ? or entity ilike ? or host ilike ? or user_name ilike ? or src_ip ilike ?)", f.q && contains(f.q));
    const size = 25;
    const [list, total] = await Promise.all([
      rows<Alert>(this.db, `select * from alerts ${w.sql} order by last_seen desc, id limit ${size} offset ${(f.page - 1) * size}`, w.values),
      one<{ n: number }>(this.db, `select count(*) as n from alerts ${w.sql}`, w.values),
    ]);
    return { rows: list, total: total!.n, page: f.page, pages: Math.max(1, Math.ceil(total!.n / size)) };
  }

  private async findAlert(db: Db, id: string, lock = false) {
    const a = await one<Alert>(db, `select * from alerts where id = $1${lock ? " for update" : ""}`, [id]);
    if (!a) throw new ApiError(404, "That alert doesn't exist.");
    return a;
  }

  async alert(id: string) {
    this.need("read");
    const alert = await this.findAlert(this.db, id);
    const [evidence, history, agents] = await Promise.all([
      rows<LogEvent>(this.db, "select e.* from events e join alert_events a on a.event_id = e.id where a.alert_id = $1 order by e.ts desc limit 100", [id]),
      rows<AuditEntry>(this.db, "select * from audit_log where target = $1 order by ts desc limit 50", [`alert:${id}`]),
      rows<Agent>(this.db, "select * from agents where id in (select e.agent_id from events e join alert_events a on a.event_id = e.id where a.alert_id = $1)", [id]),
    ]);
    return { alert, evidence, history, agents };
  }

  async updateAlert(id: string, p: { status?: AlertStatus; assignee_id?: string | null; severity?: Severity }) {
    this.need("triage");
    return transaction(this.db, async (tx) => {
      const before = await this.findAlert(tx, id, true), notes: [string, string][] = [];
      if (p.status && p.status !== before.status) notes.push(["status changed", `${before.status} to ${p.status}`]);
      if (p.severity && p.severity !== before.severity) notes.push(["severity changed", `${before.severity} to ${p.severity}`]);
      if (p.assignee_id !== undefined && p.assignee_id !== before.assignee_id) notes.push(["assigned", p.assignee_id ? await this.assignable(tx, p.assignee_id) : "nobody"]);
      if (!notes.length) return before;
      for (const [action, detail] of notes) await this.audit(tx, action, `alert:${id}`, detail);
      const closing = p.status === "resolved" || p.status === "false_positive";
      return one<Alert>(tx,
        `update alerts set status = $2, severity = $3, assignee_id = $4, acknowledged_at = coalesce(acknowledged_at, now()),
           resolved_at = case when $5::bool is null then resolved_at when $5 then now() else null end where id = $1 returning *`,
        [id, p.status ?? before.status, p.severity ?? before.severity, p.assignee_id === undefined ? before.assignee_id : p.assignee_id, p.status ? closing : null]);
    });
  }

  // Incidents

  async incidents(f: { status?: string }) {
    this.need("read");
    const w = new Where().if(f.status, "status = ?");
    return { rows: await rows<Incident>(this.db, `select * from incidents ${w.sql} order by created_at desc limit 200`, w.values) };
  }

  private async findIncident(db: Db, id: number, lock = false) {
    const i = await one<Incident>(db, `select * from incidents where id = $1${lock ? " for update" : ""}`, [id]);
    if (!i) throw new ApiError(404, "That incident doesn't exist.");
    return i;
  }

  async incident(id: number) {
    this.need("read");
    const incident = await this.findIncident(this.db, id);
    const linked = "select a.event_id from alert_events a join alerts l on l.id = a.alert_id where l.incident_id = $1";
    const [entries, alerts, agents, events, total] = await Promise.all([
      rows<IncidentEntry>(this.db, "select * from incident_entries where incident_id = $1 order by ts, id", [id]),
      rows<Alert>(this.db, "select * from alerts where incident_id = $1 order by last_seen desc", [id]),
      rows<Agent>(this.db, `select * from agents where id in (select agent_id from events where id in (${linked})) order by name`, [id]),
      rows<LogEvent>(this.db, `select * from events where id in (${linked}) order by ts desc limit 100`, [id]),
      one<{ n: number }>(this.db, `select count(*) as n from events where id in (${linked})`, [id]),
    ]);
    return { incident, entries, alerts, agents, events, total_events: total!.n };
  }

  private async attach(tx: Db, incident: number, alertId: string) {
    const alert = await this.findAlert(tx, alertId, true);
    if (alert.incident_id) throw new ApiError(409, `This alert already belongs to incident ${alert.incident_id}.`);
    await tx.query(
      `update alerts set incident_id = $2, status = 'investigating', resolved_at = null, assignee_id = coalesce(assignee_id, $3), acknowledged_at = coalesce(acknowledged_at, now()) where id = $1`,
      [alertId, incident, this.actor.id]);
    await this.audit(tx, "added to incident", `alert:${alertId}`, String(incident));
    return alert;
  }

  async createIncident(p: { title: string; summary: string; priority: Priority; severity: Severity; alert_id?: string }) {
    this.need("triage");
    return transaction(this.db, async (tx) => {
      const i = await one<Incident>(tx, "insert into incidents (title, summary, priority, severity, assignee_id, created_by) values ($1,$2,$3,$4,$5,$5) returning *", [p.title, p.summary, p.priority, p.severity, this.actor.id]);
      const alert = p.alert_id ? await this.attach(tx, i!.id, p.alert_id) : null;
      await this.entry(tx, i!.id, "created", alert ? `Opened from alert: ${alert.title}` : "Opened manually");
      return i!;
    });
  }

  async addAlert(id: number, alertId: string) {
    this.need("triage");
    return transaction(this.db, async (tx) => {
      const i = await this.findIncident(tx, id, true);
      if (i.status === "resolved") throw new ApiError(422, "This incident is resolved. Set it back to investigating first.");
      const alert = await this.attach(tx, id, alertId);
      return this.entry(tx, id, "alert", `Alert added: ${alert.title}, ${alert.entity}`);
    });
  }

  async updateIncident(id: number, p: { status?: IncidentStatus; priority?: Priority; severity?: Severity; assignee_id?: string | null; resolution?: string }) {
    this.need("triage");
    return transaction(this.db, async (tx) => {
      const b = await this.findIncident(tx, id, true), n = { ...b }, notes: [string, string][] = [];
      if (p.priority && p.priority !== b.priority) { n.priority = p.priority; notes.push(["priority", `Priority changed from ${b.priority} to ${p.priority}`]); }
      if (p.severity && p.severity !== b.severity) { n.severity = p.severity; notes.push(["severity", `Severity changed from ${b.severity} to ${p.severity}`]); }
      if (p.assignee_id !== undefined && p.assignee_id !== b.assignee_id) { n.assignee_id = p.assignee_id; notes.push(["assignment", p.assignee_id ? `Assigned to ${await this.assignable(tx, p.assignee_id)}` : "Unassigned"]); }
      if (p.status && p.status !== b.status) {
        if (p.status === "open") throw new ApiError(422, "An incident can't go back to open. Use investigating.");
        const done = p.status === "resolved", text = p.resolution?.trim();
        if (done && !text) throw new ApiError(422, "Describe how the incident was resolved.");
        Object.assign(n, { status: p.status, resolved_at: done ? new Date().toISOString() : null, resolution: done ? text : null });
        notes.push(["status", `Status changed from ${b.status} to ${p.status}${done ? `: ${text}` : ""}`]);
      }
      if (!notes.length) return b;
      for (const [kind, body] of notes) await this.entry(tx, id, kind, body);
      if (n.status === "resolved" && b.status !== "resolved") {
        const closed = await rows<{ id: string }>(tx, `update alerts set status = 'resolved', resolved_at = now() where incident_id = $1 and ${OPEN} returning id`, [id]);
        for (const a of closed) await this.audit(tx, "status changed", `alert:${a.id}`, `resolved with incident ${id}`);
      }
      return one<Incident>(tx, "update incidents set priority=$2, severity=$3, assignee_id=$4, status=$5, resolved_at=$6, resolution=$7 where id=$1 returning *", [id, n.priority, n.severity, n.assignee_id, n.status, n.resolved_at, n.resolution]);
    });
  }

  async addNote(id: number, body: string) {
    this.need("triage");
    await this.findIncident(this.db, id);
    return this.entry(this.db, id, "note", body);
  }

  // Endpoints and vulnerabilities

  async agents() {
    this.need("read");
    const [list, collectors] = await Promise.all([
      rows<Agent & { open_alerts: number; vulnerabilities: number; last_event: string | null }>(this.db,
        `select a.*, (select count(*) from alerts l where l.agent_id = a.id and ${OPEN}) as open_alerts,
           (select count(*) from vulnerabilities v where v.agent_id = a.id and v.fixed_at is null and v.severity in ('critical','high')) as vulnerabilities,
           (select max(ts) from events e where e.agent_id = a.id) as last_event from agents a where removed_at is null order by a.status = 'active', a.name`),
      this.collectorList(),
    ]);
    return { rows: list, connection: connection(collectors, Date.now()) };
  }

  async vulnerabilities(f: { q?: string; severity?: string; agent?: string; page: number }) {
    this.need("read");
    const w = new Where().add("(fixed_at is null) = ?", true).if(f.severity, "severity = ?").if(f.agent, "agent_id = ?")
      .if(f.q, "(cve ilike ? or package ilike ? or agent_name ilike ?)", f.q && contains(f.q));
    const [list, total] = await Promise.all([
      rows<Vulnerability>(this.db, `select * from vulnerabilities ${w.sql} order by ${RANK} nulls last, score desc nulls last, cve desc limit 50 offset ${(f.page - 1) * 50}`, w.values),
      one<{ n: number }>(this.db, `select count(*) as n from vulnerabilities ${w.sql}`, w.values),
    ]);
    return { rows: list, total: total!.n, page: f.page, pages: Math.max(1, Math.ceil(total!.n / 50)) };
  }

  // Threat intelligence

  async indicators(f: { q?: string; type?: string }) {
    this.need("read");
    const w = new Where().if(f.type, "type = ?").if(f.q, "(value ilike ? or note ilike ? or classification ilike ?)", f.q && contains(f.q));
    return { rows: await rows<Indicator>(this.db, `select * from indicators ${w.sql} order by active desc, score desc, value limit 500`, w.values) };
  }

  async addIndicator(p: { type: IndicatorType; value: string; score: number; classification: Classification; note: string }) {
    this.need("triage");
    return transaction(this.db, async (tx) => {
      await tx.query("select pg_advisory_xact_lock(7401)");
      const value = p.value.toLowerCase();
      const row = await one<Indicator>(tx, "insert into indicators (type, value, score, classification, note, created_by) values ($1,$2,$3,$4,$5,$6) on conflict (value) do nothing returning *", [p.type, value, p.score, p.classification, p.note, this.actor.id]);
      if (!row) throw new ApiError(409, `${value} is already on the list.`);
      await this.audit(tx, "indicator added", `indicator:${row.id}`, value);
      // Look back a week, so a new indicator also finds contact that already happened.
      let alerts = 0;
      for (const origin of ["wazuh", "import"] as const) {
        alerts += await correlate(tx, await rows<LogEvent>(tx, "select * from events where origin = $1 and (src_ip = $2 or domain = $2) and ts > now() - interval '7 days' order by ts desc limit 2000", [origin, value]), origin);
      }
      return { indicator: row, alerts };
    });
  }

  async setIndicator(id: string, active: boolean) {
    this.need("triage");
    const row = await one<Indicator>(this.db, "update indicators set active = $2 where id = $1 returning *", [id, active]);
    if (!row) throw new ApiError(404, "That indicator doesn't exist.");
    await this.audit(this.db, active ? "indicator turned on" : "indicator turned off", `indicator:${id}`, row.value);
    return row;
  }

  /** What this workspace knows, plus outside services. Only analysts can spend outside lookups. */
  async lookup(raw: string, ask: boolean) {
    this.need(ask ? "triage" : "read");
    const v = raw.trim().toLowerCase(), hostile = "('login_failure','conn_blocked','access_denied','malware')";
    const [indicator, seen, alerts, outside] = await Promise.all([
      one<Indicator>(this.db, "select * from indicators where value = $1", [v]),
      one<{ events: number; hostile: number; first: string | null; last: string | null; hosts: string[] | null }>(this.db,
        `select count(*) as events, count(*) filter (where action in ${hostile}) as hostile, min(ts) as first, max(ts) as last, (array_agg(distinct host))[1:8] as hosts
         from events where src_ip = $1 or dest_ip = $1 or domain = $1 or file_hash = $1`, [v]),
      rows<Alert>(this.db, "select * from alerts where src_ip = $1 or entity ilike $2 order by last_seen desc limit 10", [v, contains(v)]),
      reputation(this.db, v, ask),
    ]);
    const behaviour = Math.min(80, alerts.filter((a) => a.status !== "false_positive").length * 25 + Math.min(30, seen!.hostile * 2));
    const score = Math.max(indicator?.active ? indicator.score : 0, behaviour, ...outside.map((x) => ("score" in x ? x.score : 0)));
    const checked = outside.some((x) => "score" in x);
    return {
      value: v, indicator, score, outside, alerts, events: seen!.events, hostile: seen!.hostile, first_seen: seen!.first, last_seen: seen!.last, hosts: seen!.hosts ?? [],
      verdict: score >= 70 ? "malicious" : score >= 30 ? "suspicious" : checked ? "no evidence of harm" : seen!.events || indicator ? "nothing bad in your logs" : "unknown",
    };
  }

  // People, collectors and history

  async people() {
    this.need("read");
    const list = await rows<Profile>(this.db, 'select id, name, email, role, "createdAt" as created_at from "user" order by name');
    return list.map((p) => (this.actor.role === "admin" ? p : { ...p, email: "" })); // only admins need addresses
  }

  async setRole(id: string, role: Role) {
    this.need("administer");
    if (id === this.actor.id) throw new ApiError(422, "You can't change your own role. Ask another admin.");
    return transaction(this.db, async (tx) => {
      const p = await one<Profile>(tx, 'update "user" set role = $2 where id = $1 returning id, name, role', [id, role]);
      if (!p) throw new ApiError(404, "That person doesn't have an account.");
      await this.audit(tx, "role changed", `user:${id}`, `${p.name}: ${role}`);
      return p;
    });
  }

  private collectorList() {
    return rows<Collector>(this.db, "select id, name, created_at, revoked_at, last_seen_at, interval_seconds, wazuh_version, version, last_error, last_error_at, events_received from collectors order by revoked_at nulls first, name");
  }
  async collectors() { this.need("administer"); return this.collectorList(); }

  async createCollector(name: string) {
    this.need("administer");
    const token = `nig_${randomBytes(32).toString("base64url")}`;
    return transaction(this.db, async (tx) => {
      const c = await one<Collector>(tx, "insert into collectors (name, token_hash, created_by) values ($1,$2,$3) on conflict (name) do nothing returning id, name", [name, hashToken(token), this.actor.id]);
      if (!c) throw new ApiError(409, "A collector with this name already exists.");
      await this.audit(tx, "collector created", `collector:${c.id}`, name);
      return { ...c, token }; // the only time the token is ever shown
    });
  }

  async revokeCollector(id: string) {
    this.need("administer");
    const c = await one<Collector>(this.db, "update collectors set revoked_at = now() where id = $1 and revoked_at is null returning id, name", [id]);
    if (!c) throw new ApiError(404, "That collector doesn't exist or is already revoked.");
    await this.audit(this.db, "collector revoked", `collector:${id}`, c.name);
    return c;
  }

  async history() {
    this.need("administer");
    return rows<AuditEntry>(this.db, "select * from audit_log order by ts desc limit 100");
  }
}

/** "Live" is claimed only while a collector is actually reporting in. */
export function connection(collectors: Collector[], now: number) {
  const active = collectors.filter((c) => !c.revoked_at && c.last_seen_at).sort((a, b) => b.last_seen_at!.localeCompare(a.last_seen_at!));
  if (!active.length) return { state: "never" as const, last_seen_at: null, error: null, version: null };
  const c = active[0], allowed = Math.max(180, c.interval_seconds * 3) * 1000;
  return {
    state: now - Date.parse(c.last_seen_at!) > allowed ? ("lost" as const) : c.last_error ? ("degraded" as const) : ("live" as const),
    last_seen_at: c.last_seen_at, error: c.last_error, version: c.wazuh_version,
  };
}
