"use client";

import Link from "next/link";
import { useState } from "react";
import { AgentTag, Dialog, Empty, Failed, Labelled, Loading, PageHead, Select, SeverityTag, StatusTag, useFilters, usePeople } from "@/components/ui";
import { INCIDENT_STATUSES, PRIORITIES, SEVERITIES, type Agent, type Alert, type Incident, type IncidentEntry, type LogEvent } from "@/core/types";
import { label, plural, stamp, stampFull } from "@/lib/format";
import { useAction, useApi, useCan } from "@/lib/session";

export default function Incidents() {
  const f = useFilters(), triage = useCan("triage"), { name } = usePeople(), { run, busy } = useAction();
  const [creating, setCreating] = useState(false);
  const id = f.get("id"), status = f.get("status");
  const { data, error, mutate } = useApi<{ rows: Incident[] }>(id ? null : `incidents?status=${status}`);
  if (id) return <IncidentView id={id} />;
  return (
    <>
      <PageHead title="Incidents">
        <Select name="Status" value={status} onChange={(v) => f.set({ status: v })} options={[["", "Any status"], ...INCIDENT_STATUSES.map((s): [string, string] => [s, label(s)])]} />
        {triage && <button className="btn btn-primary" onClick={() => setCreating(true)}>New incident</button>}
      </PageHead>
      {error ? <Failed error={error} retry={() => mutate()} /> : !data ? <Loading /> : (
        <div className="panel">{data.rows.length ? <ul>{data.rows.map((i) => (
          <li key={i.id} className="border-line [&+li]:border-t"><Link href={`/incidents?id=${i.id}`} className="grid gap-x-4 gap-y-1 px-4 py-3 hover:bg-raised md:grid-cols-[3rem_2rem_6rem_minmax(0,1fr)_8rem_9rem_7rem]">
            <span className="text-soft tabular-nums">{i.id}</span><span className="font-semibold">{i.priority}</span><SeverityTag severity={i.severity} /><span className="min-w-0 truncate">{i.title}</span><StatusTag status={i.status} /><span className="text-soft">{name(i.assignee_id)}</span><span className="text-soft">{stamp(i.created_at)}</span></Link></li>))}</ul>
          : <Empty title={status ? "No incidents with this status" : "No incidents yet"}>Open one here or from any alert.</Empty>}</div>)}
      {creating && <Dialog title="New incident" onClose={() => setCreating(false)}>
        <form className="space-y-3" onSubmit={async (e) => {
          e.preventDefault();
          const r = await run<Incident>("POST", "incidents", Object.fromEntries(new FormData(e.currentTarget)), (i) => `Incident ${i.id} opened`);
          if (r) { setCreating(false); f.set({ id: String(r.id) }); }
        }}>
          <Labelled text="Title"><input name="title" className="field" required minLength={3} maxLength={160} /></Labelled>
          <Labelled text="What is known so far"><textarea name="summary" className="field py-2" rows={4} maxLength={4000} /></Labelled>
          <Labelled text="Priority"><select name="priority" className="field w-auto" defaultValue="P3">{PRIORITIES.map((p) => <option key={p}>{p}</option>)}</select></Labelled>
          <Labelled text="Severity"><select name="severity" className="field w-auto" defaultValue="medium">{SEVERITIES.map((p) => <option key={p} value={p}>{label(p)}</option>)}</select></Labelled>
          <button className="btn btn-primary" disabled={busy}>Create incident</button>
        </form></Dialog>}
    </>
  );
}

function IncidentView({ id }: { id: string }) {
  const { data, error, mutate } = useApi<{ incident: Incident; entries: IncidentEntry[]; alerts: Alert[]; agents: Agent[]; events: LogEvent[]; total_events: number }>(`incidents/${id}`, 20);
  const { run, busy } = useAction(), triage = useCan("triage"), { assignable, name } = usePeople();
  const [resolving, setResolving] = useState(false);
  const path = `incidents/${id}`;
  const back = <Link href="/incidents" className="text-accent underline underline-offset-4">All incidents</Link>;
  if (error) return <div className="space-y-3">{back}<Failed error={error} retry={() => mutate()} /></div>;
  if (!data || String(data.incident.id) !== id) return <Loading rows={10} />;
  const i = data.incident;
  return (
    <>
      {back}
      <div className="mt-3"><PageHead title={`${i.id} ${i.title}`}><SeverityTag severity={i.severity} /></PageHead></div>
      <div className="grid gap-4 lg:grid-cols-[1.7fr_1fr]">
        <div className="min-w-0 space-y-4"><Panelish title="Timeline">
          {triage && <form className="mb-4 space-y-2" onSubmit={async (e) => {
            e.preventDefault(); const form = e.currentTarget;
            if (await run("POST", `${path}/notes`, Object.fromEntries(new FormData(form)), "Note added")) form.reset();
          }}><Labelled text="Add a note"><textarea name="body" className="field py-2" rows={2} required maxLength={4000} /></Labelled><button className="btn" disabled={busy}>Add note</button></form>}
          <ol className="border-l border-line">{[...data.entries].reverse().map((e) => (
            <li key={e.id} className="relative pb-4 pl-5"><span aria-hidden className={`absolute top-1.5 -left-1 size-2 rounded-full ${e.kind === "note" ? "bg-accent" : "bg-faint"}`} />
              <p className="whitespace-pre-wrap break-words">{e.body}</p><p className="text-soft">{e.actor_name}, {stamp(e.ts)} UTC</p></li>))}</ol>
        </Panelish>
        <Panelish title={`Related logs (${data.events.length < data.total_events ? `latest ${data.events.length} of ` : ""}${plural(data.total_events, "event")})`}>
          {data.events.length ? <div className="max-h-96 overflow-auto rounded-sm border border-line bg-ground font-mono text-[12.5px]" tabIndex={0} role="region" aria-label="Related log lines">{data.events.map((e) => <div key={e.id} className="flex gap-3 border-b border-line px-3 py-1.5 last:border-0"><span className="shrink-0 text-faint">{stampFull(e.ts)}</span><span className="shrink-0 text-soft">{e.host}</span><span className="break-all">{e.message}</span></div>)}</div> : <p className="text-soft">Link an alert to see its logs here.</p>}
        </Panelish></div>
        <div className="space-y-4">
          <Panelish title="Case">
            <div className="space-y-3">
              <Labelled text="Status"><Select name="Status" value={i.status} disabled={!triage || busy} options={INCIDENT_STATUSES.filter((s) => s !== "open" || i.status === "open")} onChange={(v) => (v === "resolved" ? setResolving(true) : run("PATCH", path, { status: v }, "Status updated"))} /></Labelled>
              <Labelled text="Severity"><Select name="Severity" value={i.severity} disabled={!triage || busy} options={SEVERITIES} onChange={(severity) => run("PATCH", path, { severity }, "Severity updated")} /></Labelled>
              <Labelled text="Priority"><Select name="Priority" value={i.priority} disabled={!triage || busy} options={PRIORITIES} onChange={(priority) => run("PATCH", path, { priority }, "Priority updated")} /></Labelled>
              <Labelled text="Assignee"><Select name="Assignee" value={i.assignee_id ?? ""} disabled={!triage || busy} options={[["", "Unassigned"], ...assignable.map((p): [string, string] => [p.id, p.name])]} onChange={(v) => run("PATCH", path, { assignee_id: v || null }, v ? `Assigned to ${name(v)}` : "Unassigned")} /></Labelled>
              {i.summary && <div><h3 className="text-soft">Summary</h3><p className="whitespace-pre-wrap break-words">{i.summary}</p></div>}
              {i.resolution && <div><h3 className="text-soft">Resolution</h3><p className="whitespace-pre-wrap break-words">{i.resolution}</p></div>}
            </div>
          </Panelish>
          <Panelish title="Affected endpoints">{data.agents.length ? <ul className="space-y-2">{data.agents.map((x) => <li key={x.id} className="flex flex-wrap justify-between gap-2"><Link className="hover:underline" href={`/logs?agent=${encodeURIComponent(x.id)}&hours=168`}>{x.name}</Link><AgentTag status={x.status} /></li>)}</ul> : <p className="text-soft">No monitored endpoint is linked to this incident.</p>}</Panelish>
          <Panelish title="Linked alerts">{data.alerts.length ? <ul className="space-y-2">{data.alerts.map((a) => <li key={a.id}><Link href={`/alerts?id=${a.id}`} className="hover:underline"><SeverityTag severity={a.severity} /> <span className="block">{a.title}</span></Link></li>)}</ul> : <p className="text-soft">None. This incident was opened manually.</p>}</Panelish>
        </div>
      </div>
      {resolving && <Dialog title="Resolve incident" onClose={() => setResolving(false)}>
        <form className="space-y-3" onSubmit={async (e) => { e.preventDefault(); if (await run("PATCH", path, { status: "resolved", ...Object.fromEntries(new FormData(e.currentTarget)) }, "Incident resolved")) setResolving(false); }}>
          <Labelled text="How was it resolved?"><textarea name="resolution" className="field py-2" rows={4} required maxLength={2000} /></Labelled>
          <p className="text-soft">Open alerts linked to this incident will be marked resolved too.</p><button className="btn btn-primary" disabled={busy}>Resolve incident</button></form></Dialog>}
    </>
  );
}

const Panelish = ({ title, children }: { title: string; children: React.ReactNode }) => <section className="panel p-4" aria-label={title}><h2 className="mb-3 font-semibold">{title}</h2>{children}</section>;
