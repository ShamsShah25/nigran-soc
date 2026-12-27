"use client";

import Link from "next/link";
import { useState } from "react";
import { RULE_BY_ID } from "@/core/rules";
import { ALERT_STATUSES, INCIDENT_STATUSES, PRIORITIES, SEVERITIES, type Agent, type Alert, type AuditEntry, type Incident, type LogEvent, type Severity } from "@/core/types";
import { label, plural, stamp, stampFull } from "@/lib/format";
import { useAction, useApi, useCan } from "@/lib/session";
import { Dialog, AgentTag, Failed, Labelled, Loading, OriginTag, Select, SeverityTag, usePeople } from "./ui";

const SUGGESTED: Record<Severity, string> = { critical: "P1", high: "P2", medium: "P3", low: "P4" };

export function AlertDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const { data, error, mutate } = useApi<{ alert: Alert; evidence: LogEvent[]; history: AuditEntry[]; agents: Agent[] }>(`alerts/${id}`, 20);
  const { run, busy } = useAction(), triage = useCan("triage"), { assignable, name } = usePeople();
  const [opening, setOpening] = useState(false);
  const a = data?.alert.id === id ? data.alert : null, rule = a && RULE_BY_ID[a.rule_id];
  return (
    <Dialog wide title={a?.title ?? "Alert"} onClose={onClose}>
      {error ? <Failed error={error} retry={() => mutate()} /> : !a || !data ? <Loading /> : (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2"><SeverityTag severity={a.severity} /><OriginTag origin={a.origin} /><span className="font-mono text-[13px] break-all">{a.entity}</span></div>
          <div className="flex flex-wrap items-end gap-3">
            <Labelled text="Status"><Select name="Status" value={a.status} disabled={!triage || busy} options={ALERT_STATUSES} onChange={(status) => run("PATCH", `alerts/${id}`, { status }, "Status updated")} /></Labelled>
            <Labelled text="Severity"><Select name="Severity" value={a.severity} disabled={!triage || busy} options={SEVERITIES} onChange={(severity) => run("PATCH", `alerts/${id}`, { severity }, "Severity updated")} /></Labelled>
            <Labelled text="Assignee"><Select name="Assignee" value={a.assignee_id ?? ""} disabled={!triage || busy} options={[["", "Unassigned"], ...assignable.map((p): [string, string] => [p.id, p.name])]} onChange={(v) => run("PATCH", `alerts/${id}`, { assignee_id: v || null }, v ? `Assigned to ${name(v)}` : "Unassigned")} /></Labelled>
            {a.incident_id ? <Link className="btn" href={`/incidents?id=${a.incident_id}`}>View incident</Link> : triage && <button className="btn btn-primary" onClick={() => setOpening(!opening)} aria-expanded={opening}>Add to incident</button>}
          </div>
          {opening && !a.incident_id && <ExistingIncident alertId={id} done={() => setOpening(false)} />}
          {opening && !a.incident_id && (
            <form className="space-y-3 rounded-sm border border-line p-3" onSubmit={async (e) => {
              e.preventDefault();
              const v = Object.fromEntries(new FormData(e.currentTarget));
              if (await run<Incident>("POST", "incidents", { ...v, severity: a.severity, alert_id: id }, (i) => `Incident ${i.id} opened`)) setOpening(false);
            }}>
              <Labelled text="Title"><input name="title" className="field" required minLength={3} maxLength={160} defaultValue={`${rule?.short ?? a.title}: ${a.entity}`.slice(0, 160)} /></Labelled>
              <Labelled text="What is known so far"><textarea name="summary" className="field py-2" rows={3} maxLength={4000} /></Labelled>
              <Labelled text="Priority"><select name="priority" className="field w-auto" defaultValue={SUGGESTED[a.severity]}>{PRIORITIES.map((p) => <option key={p}>{p}</option>)}</select></Labelled>
              <button className="btn btn-primary" disabled={busy}>Create incident</button>
            </form>
          )}
          <div className="grid gap-5 sm:grid-cols-2">
            <div><h3 className="mb-1 font-semibold">Why this fired</h3><p className="text-soft">{rule ? rule.logic : `Wazuh rule ${a.rule_id} matched. Repeats within a day join this alert.`}</p>{a.mitre.length > 0 && <p className="mt-2 text-soft">MITRE ATT&amp;CK {a.mitre.join(", ")}{rule && `, ${rule.technique.name}`}</p>}{a.severity !== a.original_severity && <p className="mt-2 text-soft">Raised as {a.original_severity}, changed by an analyst.</p>}<p className="mt-2 text-soft">{stampFull(a.first_seen)} to {stampFull(a.last_seen)} UTC</p></div>
            {rule ? <div><h3 className="mb-1 font-semibold">Suggested response</h3><ol className="list-decimal space-y-1 pl-5 text-soft">{rule.response.map((r) => <li key={r}>{r}</li>)}</ol></div>
              : <div><h3 className="mb-1 font-semibold">Details</h3><dl className="space-y-1 text-soft">{([["User", a.user_name], ["Source IP", a.src_ip], ["Host", a.host], ["Process", data.evidence[0]?.process_name], ["File", data.evidence[0]?.file_path]] as const).filter(([, v]) => v).map(([k, v]) => <div key={k} className="flex gap-2"><dt className="text-faint">{k}</dt><dd className="break-all">{v}</dd></div>)}</dl></div>}
          </div>
          <div className="flex flex-wrap gap-x-6 gap-y-2">{data.agents.map((x) => <Link key={x.id} href={`/logs?agent=${encodeURIComponent(x.id)}&hours=168`} className="inline-flex gap-3 hover:underline"><span>{x.name}</span><AgentTag status={x.status} /></Link>)}
            {a.src_ip && <Link className="text-accent underline underline-offset-4" href={`/intel?lookup=${encodeURIComponent(a.src_ip)}`}>Check the reputation of {a.src_ip}</Link>}</div>
          <div><h3 className="mb-1 font-semibold">Evidence</h3><p className="mb-2 text-soft">{a.event_count > data.evidence.length ? `The latest ${data.evidence.length} of ${a.event_count} events` : plural(a.event_count, "event")}</p>
            <div className="max-h-72 overflow-auto rounded-sm border border-line bg-ground font-mono text-[12.5px]" tabIndex={0} role="region" aria-label="Evidence log lines">
              {data.evidence.map((e) => <div key={e.id} className="flex gap-3 border-b border-line px-3 py-1.5 last:border-0"><span className="shrink-0 text-faint">{stampFull(e.ts)}</span><span className="break-all">{e.message}</span></div>)}</div></div>
          {data.history.length > 0 && <div><h3 className="mb-1 font-semibold">History</h3><ul className="space-y-1 text-soft">{data.history.map((h) => <li key={h.id}>{label(h.action)}: {h.detail}. {h.actor_name}, {stamp(h.ts)} UTC</li>)}</ul></div>}
          {!triage && <p className="text-soft">Your role can view alerts but not change them.</p>}
        </div>
      )}
    </Dialog>
  );
}

function ExistingIncident({ alertId, done }: { alertId: string; done: () => void }) {
  const { data } = useApi<{ rows: Incident[] }>("incidents"), { run, busy } = useAction();
  const open = (data?.rows ?? []).filter((i) => i.status !== INCIDENT_STATUSES[3]);
  if (!open.length) return null;
  return (
    <form className="flex flex-wrap items-end gap-2 rounded-sm border border-line p-3" onSubmit={async (e) => {
      e.preventDefault();
      if (await run("POST", `incidents/${new FormData(e.currentTarget).get("incident")}/alerts`, { alert_id: alertId }, "Alert added to the incident")) done();
    }}>
      <Labelled text="Add to an open incident"><select name="incident" className="field">{open.map((i) => <option key={i.id} value={i.id}>{i.id} {i.title.slice(0, 60)}</option>)}</select></Labelled>
      <button className="btn" disabled={busy}>Add alert</button><p className="w-full text-soft">Or create a new one below.</p>
    </form>
  );
}
