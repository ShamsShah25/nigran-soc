"use client";

import { AlertDetail } from "@/components/alert-detail";
import { Empty, Failed, Loading, OriginTag, PageHead, Pager, Search, Select, SeverityTag, StatusTag, useFilters, usePeople } from "@/components/ui";
import { RULES } from "@/core/rules";
import { ALERT_STATUSES, SEVERITIES, type Alert } from "@/core/types";
import { label, stamp } from "@/lib/format";
import { useApi, useSession } from "@/lib/session";

export default function Alerts() {
  const { origin } = useSession(), f = useFilters(), { name } = usePeople();
  const page = Number(f.get("page")) || 1, id = f.get("id");
  const query = new URLSearchParams({ origin, page: String(page), q: f.get("q"), severity: f.get("severity"), status: f.get("status"), rule: f.get("rule"), agent: f.get("agent") });
  const { data, error, mutate } = useApi<{ rows: Alert[]; total: number; pages: number }>(`alerts?${query}`, 15);
  const filtered = ["q", "severity", "status", "rule", "agent"].some((k) => f.get(k));
  return (
    <>
      <PageHead title="Alerts" />
      <div className="mb-3 flex flex-wrap gap-2">
        <Search name="Search alerts" placeholder="Search user, IP or host" value={f.get("q")} onChange={(q) => f.set({ q })} />
        <Select name="Severity" value={f.get("severity")} onChange={(severity) => f.set({ severity })} options={[["", "Any severity"], ...SEVERITIES.map((s): [string, string] => [s, label(s)])]} />
        <Select name="Status" value={f.get("status")} onChange={(status) => f.set({ status })} options={[["", "Any status"], ["open", "New or investigating"], ...ALERT_STATUSES.map((s): [string, string] => [s, label(s)])]} />
        <Select name="Detection" value={f.get("rule")} onChange={(rule) => f.set({ rule })} options={[["", "Any detection"], ...RULES.map((r): [string, string] => [r.id, r.short]), ...(f.get("rule") && !RULES.some((r) => r.id === f.get("rule")) ? [[f.get("rule"), data?.rows[0]?.title ?? "Wazuh rule"] as [string, string]] : [])]} />
        {filtered && <button className="btn" onClick={() => f.set({ q: null, severity: null, status: null, rule: null, agent: null })}>Clear filters</button>}
      </div>
      {error ? <Failed error={error} retry={() => mutate()} /> : !data ? <Loading /> : (
        <div className="panel">
          {data.rows.length ? (
            <div className="overflow-x-auto"><table className="w-full">
              <thead className="hidden md:table-header-group"><tr><th className="th">Severity</th><th className="th">Alert</th><th className="th">Status</th><th className="th">Assignee</th><th className="th">Origin</th><th className="th">Last seen (UTC)</th></tr></thead>
              <tbody>{data.rows.map((a) => (
                <tr key={a.id} className="border-t border-line hover:bg-raised max-md:block max-md:py-2">
                  <td className="td max-md:block max-md:py-0.5"><SeverityTag severity={a.severity} /></td>
                  <td className="td max-md:block max-md:py-0.5"><button className="text-left hover:underline" onClick={() => f.set({ id: a.id })}>{a.title}</button><span className="block break-all text-soft">{a.entity}</span></td>
                  <td className="td max-md:inline-block max-md:py-0.5"><StatusTag status={a.status} /></td>
                  <td className={`td max-md:inline-block max-md:py-0.5 ${a.assignee_id ? "" : "text-faint"}`}>{name(a.assignee_id)}</td>
                  <td className="td max-md:inline-block max-md:py-0.5"><OriginTag origin={a.origin} /></td>
                  <td className="td whitespace-nowrap text-soft tabular-nums max-md:block max-md:py-0.5">{stamp(a.last_seen)}</td>
                </tr>))}</tbody></table></div>
          ) : <Empty title={filtered ? "No alerts match these filters" : "No alerts yet"}>{filtered ? "Clear a filter to see more." : "Alerts appear once a Wazuh collector is connected or a log file is imported."}</Empty>}
          <Pager page={page} pages={data.pages} total={data.total} noun="alerts" onPage={(p) => f.set({ page: String(p) })} />
        </div>
      )}
      {id && <AlertDetail key={id} id={id} onClose={() => f.set({ id: null })} />}
    </>
  );
}
