"use client";

import { Empty, Failed, Loading, PageHead, Pager, Search, Select, SeverityTag, useFilters } from "@/components/ui";
import { SEVERITIES, type Vulnerability } from "@/core/types";
import { label, stamp } from "@/lib/format";
import { useApi } from "@/lib/session";

export default function Vulnerabilities() {
  const f = useFilters(), page = Number(f.get("page")) || 1, filtered = ["q", "severity", "agent"].some((k) => f.get(k));
  const { data, error, mutate } = useApi<{ rows: Vulnerability[]; total: number; pages: number }>(`vulnerabilities?${new URLSearchParams({ q: f.get("q"), severity: f.get("severity"), agent: f.get("agent"), page: String(page) })}`, 120);
  return (
    <>
      <PageHead title="Vulnerabilities" note="Known flaws in installed software, found by Wazuh. One disappears after the next scan stops reporting it." />
      <div className="mb-3 flex flex-wrap gap-2">
        <Search name="Search vulnerabilities" placeholder="Search CVE, package or endpoint" value={f.get("q")} onChange={(q) => f.set({ q })} />
        <Select name="Severity" value={f.get("severity")} onChange={(severity) => f.set({ severity })} options={[["", "Any severity"], ...[...SEVERITIES, "unrated"].map((s): [string, string] => [s, label(s)])]} />
        {filtered && <button className="btn" onClick={() => f.set({ q: null, severity: null, agent: null })}>Clear filters</button>}
      </div>
      {error ? <Failed error={error} retry={() => mutate()} /> : !data ? <Loading /> : <div className="panel">
        {data.rows.length ? <ul>{data.rows.map((v) => (
          <li key={v.id} className="grid gap-x-4 gap-y-1 border-line px-4 py-3 md:grid-cols-[6.5rem_10rem_minmax(0,1fr)_10rem] [&+li]:border-t">
            <SeverityTag severity={v.severity} />
            <span>{v.reference ? <a className="text-accent underline underline-offset-4" href={v.reference} target="_blank" rel="noreferrer">{v.cve}</a> : v.cve}{v.score !== null && <span className="block text-soft">CVSS {v.score}</span>}</span>
            <span className="min-w-0"><span className="block break-all">{v.package} {v.package_version}</span><span className="line-clamp-2 text-soft">{v.description}</span></span>
            <span>{v.agent_name}{v.detected_at && <span className="block text-soft">Found {stamp(v.detected_at)}</span>}</span>
          </li>))}</ul> : <Empty title={filtered ? "Nothing matches these filters" : "No vulnerabilities reported"}>{filtered ? "Clear a filter to see more." : "They appear after a connected Wazuh server finishes its first scan."}</Empty>}
        <Pager page={page} pages={data.pages} total={data.total} noun="vulnerabilities" onPage={(p) => f.set({ page: String(p) })} /></div>}
    </>
  );
}
