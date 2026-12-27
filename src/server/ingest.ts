import "server-only";
import { createHash } from "node:crypto";
import type pg from "pg";
import { normalizeAgent, normalizeVulnerability, normalizeWazuh } from "@/core/normalize";
import { RULE_BY_ID, detect } from "@/core/rules";
import { ApiError, type Alert, type Indicator, type LogEvent, type NewEvent, type Origin, type Severity } from "@/core/types";
import { one, rows, transaction, type Db } from "./db";

const HOUR = 3_600_000;
const EVENT_COLUMNS = `source_id text, origin text, ts timestamptz, source text, action text, severity text, rule_id text, rule_title text, mitre jsonb,
  agent_id text, host text, user_name text, src_ip text, country text, dest_ip text, dest_port int, domain text, process_name text, file_path text, file_hash text, message text, raw jsonb`;
const NAMES = EVENT_COLUMNS.split(",").map((c) => c.trim().split(" ")[0]);

export const hashToken = (token: string) => createHash("sha256").update(token).digest("hex");

export async function authenticateCollector(db: Db, header: string | null) {
  const token = header?.match(/^Bearer (nig_[A-Za-z0-9_-]{40,60})$/)?.[1];
  const found = token && (await one<{ id: string; name: string }>(db, "select id, name from collectors where token_hash = $1 and revoked_at is null", [hashToken(token)]));
  if (!found) throw new ApiError(401, "Unknown or revoked collector token.");
  return found;
}

/**
 * Stores events and raises alerts in one transaction. The lock makes batches take turns, so two arriving
 * together can't both open an alert for the same thing. Events already stored are ignored.
 */
export async function ingestEvents(pool: pg.Pool, events: NewEvent[]) {
  const unique = [...new Map(events.map((e) => [e.source_id, e])).values()];
  if (!unique.length) return { stored: 0, duplicates: events.length, alerts: 0 };
  return transaction(pool, async (tx) => {
    await tx.query("select pg_advisory_xact_lock(7401)");
    const stored = await rows<LogEvent>(tx,
      `insert into events (${NAMES.join(", ")})
       select ${NAMES.map((n) => (n === "mitre" ? "array(select jsonb_array_elements_text(mitre))" : n)).join(", ")}
       from jsonb_to_recordset($1::jsonb) as e(${EVENT_COLUMNS})
       on conflict (source_id) do nothing returning *`, [JSON.stringify(unique)]);
    let alerts = await alertOnFindings(tx, stored);
    for (const origin of ["wazuh", "import"] as const) alerts += await correlate(tx, stored.filter((e) => e.origin === origin), origin);
    return { stored: stored.length, duplicates: events.length - stored.length, alerts };
  });
}

const link = (tx: Db, alert: string, ids: number[]) =>
  tx.query("insert into alert_events (alert_id, event_id) select $1, unnest($2::bigint[]) on conflict do nothing", [alert, ids]);

type Draft = Pick<Alert, "detector" | "rule_id" | "title" | "entity" | "severity" | "origin" | "mitre">;
async function createAlert(tx: Db, d: Draft, events: LogEvent[]) {
  const last = events.at(-1)!;
  const a = await one<{ id: string }>(tx,
    `insert into alerts (detector, rule_id, title, entity, severity, original_severity, origin, mitre, agent_id, host, user_name, src_ip, event_count, first_seen, last_seen)
     values ($1,$2,$3,$4,$5,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) returning id`,
    [d.detector, d.rule_id, d.title, d.entity, d.severity, d.origin, d.mitre, last.agent_id, last.host, last.user_name, last.src_ip, events.length, events[0].ts, last.ts]);
  await link(tx, a!.id, events.map((e) => e.id));
}

/** Each Wazuh finding above informational belongs to an alert. Repeats within a day join the open one. */
async function alertOnFindings(tx: Db, stored: LogEvent[]) {
  const groups = new Map<string, LogEvent[]>();
  for (const e of stored) {
    if (e.origin !== "wazuh" || e.severity === "informational" || !e.rule_id) continue;
    const subject = e.file_path ?? e.src_ip ?? e.user_name;
    const entity = subject ? `${subject} on ${e.host}` : e.host;
    const key = JSON.stringify([e.rule_id, entity]);
    groups.set(key, [...(groups.get(key) ?? []), e]);
  }
  let created = 0;
  for (const [key, list] of groups) {
    const [rule_id, entity] = JSON.parse(key) as [string, string];
    list.sort((a, b) => a.ts.localeCompare(b.ts));
    const open = await one<{ id: string }>(tx,
      `select id from alerts where detector = 'wazuh' and rule_id = $1 and entity = $2 and status in ('new','investigating')
       and last_seen >= $3::timestamptz - interval '24 hours' order by last_seen desc limit 1`, [rule_id, entity, list[0].ts]);
    if (open) {
      await tx.query("update alerts set event_count = event_count + $2, first_seen = least(first_seen, $3), last_seen = greatest(last_seen, $4) where id = $1",
        [open.id, list.length, list[0].ts, list.at(-1)!.ts]);
      await link(tx, open.id, list.map((e) => e.id));
    } else {
      created++;
      const last = list.at(-1)!;
      await createAlert(tx, { detector: "wazuh", rule_id, entity, title: last.rule_title ?? "Wazuh finding", severity: last.severity as Severity, origin: "wazuh", mitre: last.mitre }, list);
    }
  }
  return created;
}

/** Runs the correlation rules over the new events plus recent ones from the same addresses and accounts. */
export async function correlate(tx: Db, fresh: LogEvent[], origin: Origin) {
  if (!fresh.length) return 0;
  const times = fresh.map((e) => e.ts).sort(), pick = (k: "src_ip" | "user_name") => [...new Set(fresh.map((e) => e[k]).filter(Boolean))];
  const context = await rows<LogEvent>(tx,
    `select id, source_id, origin, ts, received_at, source, action, severity, rule_id, rule_title, mitre, agent_id, host, user_name, src_ip, country,
       dest_ip, dest_port, domain, process_name, file_path, file_hash, message, null as raw
     from events where origin = $1 and ts between $2 and $3 and (src_ip = any($4) or user_name = any($5) or id = any($6)) order by ts limit 20000`,
    [origin, new Date(Date.parse(times[0]) - 2 * HOUR).toISOString(), new Date(Date.parse(times.at(-1)!) + 2 * HOUR).toISOString(), pick("src_ip"), pick("user_name"), fresh.map((e) => e.id)]);
  const indicators = await rows<Indicator>(tx, "select * from indicators where active");
  let created = 0;
  for (const d of detect(context, indicators)) {
    const first = d.events[0].ts, last = d.events.at(-1)!.ts;
    const match = await one<Alert>(tx,
      `select * from alerts where detector = 'nigran' and rule_id = $1 and entity = $2 and origin = $3 and first_seen <= $5 and last_seen >= $4
       order by (status in ('new','investigating')) desc, last_seen desc limit 1`, [d.rule_id, d.entity, origin, first, last]);
    const closed = match && (match.status === "resolved" || match.status === "false_positive");
    if (match && !(closed && last > match.last_seen)) {
      if (!closed && d.events.length > match.event_count) {
        await tx.query("update alerts set event_count = $2, first_seen = $3, last_seen = $4 where id = $1", [match.id, d.events.length, first, last]);
        await link(tx, match.id, d.events.map((e) => e.id));
      }
      continue;
    }
    // Either new, or the same attack carrying on after someone closed the last alert.
    created++;
    await createAlert(tx, { detector: "nigran", rule_id: d.rule_id, title: d.title, entity: d.entity, severity: d.severity, origin, mitre: [RULE_BY_ID[d.rule_id].technique.id] }, d.events);
  }
  return created;
}

export type Push = {
  kind: "events" | "agents" | "vulnerabilities" | "heartbeat"; items: unknown[]; interval_seconds?: number;
  wazuh_version?: string; version?: string; sync_id?: string; complete?: boolean; error?: string | null;
};

export async function receivePush(pool: pg.Pool, collector: { id: string }, p: Push) {
  let result: Record<string, number> = {};
  if (p.kind === "events") {
    const events = p.items.map(normalizeWazuh);
    const good = events.filter((e) => e !== null);
    result = { ...(await ingestEvents(pool, good)), rejected: events.length - good.length };
  } else if (p.kind === "agents") {
    const agents = p.items.map(normalizeAgent).filter((a) => a !== null);
    // An empty list from a working manager would wipe every endpoint, so it is only trusted when marked complete.
    await transaction(pool, async (tx) => {
      await tx.query(
        `insert into agents (id, name, ip, os_platform, os_name, os_version, version, status, groups, enrolled_at, last_keepalive)
         select id, name, ip, os_platform, os_name, os_version, version, status, array(select jsonb_array_elements_text(groups)), enrolled_at, last_keepalive
         from jsonb_to_recordset($1::jsonb) as a(id text, name text, ip text, os_platform text, os_name text, os_version text, version text, status text, groups jsonb, enrolled_at timestamptz, last_keepalive timestamptz)
         on conflict (id) do update set name = excluded.name, ip = excluded.ip, os_platform = excluded.os_platform, os_name = excluded.os_name, os_version = excluded.os_version,
           version = excluded.version, status = excluded.status, groups = excluded.groups, enrolled_at = excluded.enrolled_at, last_keepalive = excluded.last_keepalive, synced_at = now(), removed_at = null`,
        [JSON.stringify([...new Map(agents.map((a) => [a.id, a])).values()])]);
      if (p.complete) await tx.query("update agents set removed_at = now() where removed_at is null and not (id = any($1))", [agents.map((a) => a.id)]);
    });
    result = { stored: agents.length };
  } else if (p.kind === "vulnerabilities") {
    if (!p.sync_id) throw new ApiError(400, "sync_id is required.");
    const found = p.items.map(normalizeVulnerability).filter((v) => v !== null);
    const unique = [...new Map(found.map((v) => [`${v.agent_id}|${v.cve}|${v.package}|${v.package_version}`, v])).values()];
    await pool.query(
      `insert into vulnerabilities (agent_id, agent_name, cve, severity, score, package, package_version, description, reference, detected_at, sync_id)
       select agent_id, agent_name, cve, severity, score, package, package_version, description, reference, detected_at, $2
       from jsonb_to_recordset($1::jsonb) as v(agent_id text, agent_name text, cve text, severity text, score real, package text, package_version text, description text, reference text, detected_at timestamptz)
       on conflict (agent_id, cve, package, package_version) do update set agent_name = excluded.agent_name, severity = excluded.severity, score = excluded.score,
         description = excluded.description, reference = excluded.reference, sync_id = excluded.sync_id, fixed_at = null`, [JSON.stringify(unique), p.sync_id]);
    // Anything a complete scan no longer lists has been fixed or removed.
    if (p.complete) await pool.query("update vulnerabilities set fixed_at = now() where fixed_at is null and sync_id <> $1", [p.sync_id]);
    result = { stored: unique.length };
  }
  await pool.query(
    `update collectors set last_seen_at = now(), interval_seconds = coalesce($2, interval_seconds), wazuh_version = coalesce($3, wazuh_version), version = coalesce($4, version),
       events_received = events_received + $5, last_error = $6::text, last_error_at = case when $6::text is null then null else now() end where id = $1`,
    [collector.id, p.interval_seconds ?? null, p.wazuh_version ?? null, p.version ?? null, p.kind === "events" ? result.stored : 0, p.error ?? null]);
  if (Math.random() < 0.01) await expire(pool);
  return result;
}

/** Drops old events, but never one that an alert points to. */
export async function expire(db: Db, days = Math.max(1, Number(process.env.EVENT_RETENTION_DAYS) || 30)) {
  const r = await db.query(
    `delete from events where id in (select id from events e where ts < now() - make_interval(days => $1)
       and not exists (select 1 from alert_events a where a.event_id = e.id) limit 20000)`, [days]);
  await db.query("delete from intel_calls where called_at < now() - interval '2 days'");
  return r.rowCount ?? 0;
}
