"use client";

import { RankedBars, StackedBars } from "@/components/charts";
import { Empty, Failed, Loading, PageHead, Panel, Select, SEVERITY_COLOR, useFilters } from "@/components/ui";
import type { SocService } from "@/core/service";
import { SEVERITIES } from "@/core/types";
import { dayMonth, downloadCsv, duration, label, number } from "@/lib/format";
import { useApi, useSession } from "@/lib/session";

type Report = Awaited<ReturnType<SocService["report"]>>;

export default function Reports() {
  const { origin } = useSession(), f = useFilters(), days = f.get("days") || "7";
  const { data, error, mutate } = useApi<Report>(`report?days=${days}&origin=${origin}`);
  const metrics = data && [
    ["Alerts", number(data.total_alerts)], ["Events", number(data.total_events)], ["Incidents", number(data.total_incidents)],
    ["Average time to acknowledge", duration(data.minutes_to_acknowledge)], ["Average time to resolve", duration(data.minutes_to_resolve)],
    ["False positives among closed", data.false_positive_rate === null ? "No data" : `${Math.round(data.false_positive_rate * 100)}%`],
  ];
  return (
    <>
      <PageHead title="Reports">
        <Select name="Period" value={days} onChange={(d) => f.set({ days: d === "7" ? null : d })} options={[["7", "Last 7 days"], ["30", "Last 30 days"], ["90", "Last 90 days"]]} />
        <button className="btn" disabled={!data} onClick={() => downloadCsv(`nigran-report-${days}-days.csv`, data!.daily)}>Export daily figures</button>
      </PageHead>
      {error ? <Failed error={error} retry={() => mutate()} /> : !data ? <Loading rows={10} /> : (
        <div className="space-y-4">
          <dl className="panel grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6">{metrics!.map(([t, v]) => <div key={t} className="flex flex-col justify-between px-4 py-3"><dt className="text-soft">{t}</dt><dd className="text-xl font-semibold tabular-nums">{v}</dd></div>)}</dl>
          <Panel title="Alerts per day by severity"><StackedBars x="day" data={data.daily} format={dayMonth} summary="Alerts per day, stacked by severity" series={SEVERITIES.filter((s) => data.by_severity[s]).map((s) => ({ key: s, name: `${label(s)} (${data.by_severity[s]})`, color: SEVERITY_COLOR[s] }))} /></Panel>
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
            {([["Alerts by detection", data.by_rule.map((r) => ({ key: r.rule_id, name: r.name, count: r.count }))], ["Alerts by status", data.by_status], ["Incidents by status", data.incidents_by_status], ["Incidents by priority", data.incidents_by_priority]] as [string, { key: string; name?: string; count: number }[]][]).map(([t, rows]) => (
              <Panel key={t} title={t}>{rows.length ? <RankedBars rows={rows.map((r) => ({ ...r, name: r.name ?? label(r.key) }))} /> : <Empty title="None in this period" />}</Panel>))}
          </div>
          <p className="max-w-[80ch] text-soft">Time to acknowledge runs from an alert&apos;s last event to the first status change or assignment. Time to resolve runs from the same event until the alert is closed.{origin !== "collected" && " Sample alerts have made-up handling times."}</p>
        </div>)}
    </>
  );
}
