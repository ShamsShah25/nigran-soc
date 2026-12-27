"use client";

import Link from "next/link";
import { StackedBars, RankedBars } from "@/components/charts";
import { Lanes } from "@/components/lanes";
import { Empty, Failed, Loading, PageHead, Panel, AgentTag, Select, OriginTag, SeverityIcon, SeverityTag, StatusTag, useFilters } from "@/components/ui";
import type { SocService } from "@/server/service";
import { AGENT_STATUSES, SEVERITIES } from "@/core/types";
import { ago, clock, dayMonth, label, number, stamp, stampFull } from "@/lib/format";
import { useApi, useSession } from "@/lib/session";

type Overview = Awaited<ReturnType<SocService["overview"]>>;

export default function Dashboard() {
  const { origin } = useSession(), f = useFilters();
  const hours = Number(f.get("hours")) || 24;
  const { data, error, mutate } = useApi<Overview>(`overview?hours=${hours}&origin=${origin}`, 10);
  return (
    <>
      <PageHead title="Overview"><Select name="Period" value={String(hours)} onChange={(v) => f.set({ hours: v === "24" ? null : v })} options={[["24", "Last 24 hours"], ["72", "Last 3 days"], ["168", "Last 7 days"]]} /></PageHead>
      {error ? <Failed error={error} retry={() => mutate()} /> : !data ? <Loading rows={12} /> : (
        <div className="space-y-4">
          <div role="group" aria-label="Key figures" className="panel grid grid-cols-2 divide-line sm:grid-cols-4 xl:grid-cols-8 xl:divide-x">
            {SEVERITIES.map((s) => (
              <Link key={s} href={`/alerts?status=open&severity=${s}`} className="px-4 py-3 hover:bg-raised"><p className="flex items-center gap-1.5 text-soft"><SeverityIcon severity={s} />{label(s)}</p><p className="text-2xl font-semibold tabular-nums">{data.open_by_severity[s]}</p><p className="text-xs text-faint">open alerts</p></Link>
            ))}
            {([["Unassigned", data.unassigned, "open alerts"], ["Incidents", data.open_incidents.length, "not resolved"], ["Events", data.events, "in this period"], ["Failed sign-ins", data.failed_logins, "in this period"]] as const).map(([t, n, sub]) => (
              <div key={t} className="px-4 py-3"><p className="text-soft">{t}</p><p className="text-2xl font-semibold tabular-nums">{number(n)}</p><p className="text-xs text-faint">{sub}</p></div>
            ))}
          </div>
          <Panel title="Detections over time"><Lanes data={data} hours={hours} /></Panel>
          <div className="grid gap-4 xl:grid-cols-[1.6fr_1fr]">
            <Panel title="Open alerts, most severe first" aside={<Link className="text-accent underline underline-offset-4" href="/alerts?status=open">All {data.open_alerts}</Link>}>
              {data.queue.length ? <ul>{data.queue.map((a) => (
                <li key={a.id}><Link href={`/alerts?id=${a.id}`} className="grid grid-cols-[5.5rem_minmax(0,1fr)] gap-x-3 border-t border-line px-4 py-2 hover:bg-raised sm:grid-cols-[5.5rem_minmax(0,1fr)_7rem_5.5rem]">
                  <SeverityTag severity={a.severity} /><span className="min-w-0"><span className="block truncate">{a.title}</span><span className="block truncate text-soft">{a.entity}</span></span>
                  <span className="col-start-2 text-soft sm:col-start-auto"><StatusTag status={a.status} /></span><span className="col-start-2 text-soft sm:col-start-auto">{ago(a.last_seen)}</span></Link></li>))}</ul>
                : <Empty title="No open alerts">{data.connection.state === "never" ? "Alerts appear here once a Wazuh collector is connected or a log file is imported." : "Everything has been triaged."}</Empty>}
            </Panel>
            <div className="space-y-4">
            <Panel title="Open incidents">
              {data.open_incidents.length ? <ul>{data.open_incidents.map((i) => (
                <li key={i.id}><Link href={`/incidents?id=${i.id}`} className="flex gap-3 border-t border-line px-4 py-2 hover:bg-raised"><span className="font-semibold">{i.priority}</span><span className="min-w-0 flex-1"><span className="block truncate">{i.title}</span><span className="text-soft">Opened {stamp(i.created_at)}</span></span><StatusTag status={i.status} /></Link></li>))}</ul>
                : <Empty title="No open incidents">Open one from any alert.</Empty>}
            </Panel>
            <Panel title="Endpoints" aside={<Link className="text-accent underline underline-offset-4" href="/endpoints">All endpoints</Link>}>
              {Object.keys(data.agents).length ? <ul>{AGENT_STATUSES.filter((k) => data.agents[k]).map((k) => <li key={k} className="flex justify-between border-t border-line px-4 py-2"><AgentTag status={k} /><span className="tabular-nums">{data.agents[k]}</span></li>)}</ul>
                : <Empty title="No endpoints yet">Connect a Wazuh collector in Settings.</Empty>}
            </Panel>
            <Panel title="Log sources" aside="Last event received">
              {!data.sources.length && <Empty title="No events in this period" />}
              <ul>{data.sources.map((x) => {
                const quiet = !x.last || Date.parse(data.to) - Date.parse(x.last) > 6 * 3_600_000;
                return <li key={x.source} className="flex items-center gap-2.5 border-t border-line px-4 py-2"><span aria-hidden className={`size-2 rounded-full ${quiet ? "border border-medium" : "bg-good"}`} /><span className="flex-1">{label(x.source)}</span><span className="text-soft">{x.last ? `${quiet ? "Quiet, " : ""}${ago(x.last)}` : "No events"}</span></li>;
              })}</ul>
            </Panel>
            </div>
          </div>
          <div className="grid gap-4 xl:grid-cols-[1.6fr_1fr]">
            <Panel title="Event volume">
              <StackedBars x="ts" data={data.buckets} format={(t) => (hours <= 24 ? clock(t) : `${dayMonth(t)} ${clock(t)}`)} summary="Events per interval, split into ordinary and suspicious"
                series={[{ key: "normal", name: "Routine", color: "#338ced" }, { key: "suspicious", name: "Medium or above, or failed", color: "#e76624" }]} />
            </Panel>
            <Panel title="Top hostile sources" aside="Failed or blocked">
              {data.top_sources.length ? <RankedBars rows={data.top_sources.map((t) => ({ ...t, name: <Link className="font-mono text-[13px] hover:underline" href={`/intel?lookup=${t.key}`}>{t.key}</Link> }))} /> : <Empty title="None in this period" />}
            </Panel>
          </div>
          <Panel title="Latest events" aside={<Link className="text-accent underline underline-offset-4" href="/logs">All logs</Link>}>
            {data.latest.length ? <ul>{data.latest.map((e) => <li key={e.id} className="grid gap-x-3 border-t border-line px-4 py-1.5 sm:grid-cols-[8.5rem_8rem_9rem_minmax(0,1fr)_5.5rem]"><span className="font-mono text-[12.5px] text-soft">{stampFull(e.ts)}</span><SeverityTag severity={e.severity} /><span className="truncate text-soft">{e.host}</span><span className="break-words">{e.message}</span><span><OriginTag origin={e.origin} /></span></li>)}</ul>
              : <Empty title="No events yet" />}
          </Panel>
        </div>
      )}
    </>
  );
}
