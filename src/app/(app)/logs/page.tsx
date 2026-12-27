"use client";

import Link from "next/link";
import { Fragment, useState } from "react";
import { Dialog, Empty, Failed, Labelled, Loading, OriginTag, PageHead, Pager, Search, Select, useFilters } from "@/components/ui";
import { ACTIONS, LOG_SOURCES, type LogEvent } from "@/core/types";
import { downloadCsv, label, plural, stampFull } from "@/lib/format";
import { useAction, useApi, useCan, useSession } from "@/lib/session";

export default function Logs() {
  const { origin, set } = useSession(), f = useFilters(), ingest = useCan("ingest");
  const [open, setOpen] = useState<string | null>(null), [importing, setImporting] = useState(false);
  const page = Number(f.get("page")) || 1, hours = f.get("hours") || "24";
  const query = new URLSearchParams({ origin, page: String(page), hours, q: f.get("q"), source: f.get("source"), action: f.get("action") });
  const { data, error, mutate } = useApi<{ rows: LogEvent[]; total: number; pages: number }>(`events?${query}`);
  const filtered = ["q", "source", "action"].some((k) => f.get(k));
  return (
    <>
      <PageHead title="Logs">
        <button className="btn" disabled={!data?.rows.length} onClick={() => downloadCsv("nigran-logs.csv", data!.rows.map((e) => ({ ...e })))}>Export this page</button>
        {ingest && <button className="btn btn-primary" onClick={() => setImporting(true)}>Import logs</button>}
      </PageHead>
      <div className="mb-3 flex flex-wrap gap-2">
        <Search name="Search logs" placeholder="Search message, user, IP, domain" value={f.get("q")} onChange={(q) => f.set({ q })} />
        <Select name="Source" value={f.get("source")} onChange={(source) => f.set({ source })} options={[["", "Any source"], ...LOG_SOURCES.map((s): [string, string] => [s, label(s)])]} />
        <Select name="Action" value={f.get("action")} onChange={(action) => f.set({ action })} options={[["", "Any action"], ...ACTIONS.map((s): [string, string] => [s, label(s)])]} />
        <Select name="Period" value={hours} onChange={(h) => f.set({ hours: h === "24" ? null : h })} options={[["1", "Last hour"], ["24", "Last 24 hours"], ["168", "Last 7 days"], ["720", "Last 30 days"], ["8760", "Last year"]]} />
        {filtered && <button className="btn" onClick={() => f.set({ q: null, source: null, action: null })}>Clear filters</button>}
      </div>
      {error ? <Failed error={error} retry={() => mutate()} /> : !data ? <Loading rows={12} /> : (
        <div className="panel">
          {data.rows.length ? <div className="overflow-x-auto"><table className="w-full">
            <thead className="max-md:hidden"><tr><th className="th">Time (UTC)</th><th className="th">Source</th><th className="th">Host</th><th className="th">Event</th><th className="th">Origin</th></tr></thead>
            <tbody>{data.rows.map((e) => (
              <Fragment key={e.id}>
                <tr className="border-t border-line hover:bg-raised max-md:block max-md:py-2">
                  <td className="td font-mono text-[12.5px] whitespace-nowrap text-soft max-md:inline-block max-md:py-0">{stampFull(e.ts)}</td>
                  <td className="td max-md:inline-block max-md:py-0">{label(e.source)}</td><td className="td whitespace-nowrap text-soft max-md:hidden">{e.host}</td>
                  <td className="td w-full max-md:block max-md:py-0.5"><button className="text-left font-mono text-[12.5px] break-all hover:underline" aria-expanded={open === e.id} onClick={() => setOpen(open === e.id ? null : e.id)}>{e.message}</button></td>
                  <td className="td max-md:block max-md:py-0.5"><OriginTag origin={e.origin} /></td>
                </tr>
                {open === e.id && <tr className="max-md:block"><td colSpan={5} className="bg-ground px-4 py-3 max-md:block">
                  <dl className="grid gap-x-6 gap-y-1 sm:grid-cols-2 lg:grid-cols-3">{([["Action", label(e.action)], ["User", e.user_name], ["Source IP", e.src_ip], ["Country", e.country], ["Port", e.dest_port], ["Domain", e.domain], ["Host", e.host]] as const).filter(([, v]) => v !== null).map(([k, v]) => <div key={k} className="flex gap-2"><dt className="text-faint">{k}</dt><dd className="break-all">{v}</dd></div>)}</dl>
                  <p className="mt-2 font-mono text-[12.5px] break-all text-soft">{e.raw}</p>
                  {(e.src_ip || e.domain) && <Link className="mt-2 inline-block text-accent underline underline-offset-4" href={`/intel?lookup=${encodeURIComponent(e.domain ?? e.src_ip!)}`}>Look up {e.domain ?? e.src_ip}</Link>}
                </td></tr>}
              </Fragment>))}</tbody></table></div>
            : <Empty title={filtered ? "No events match" : "No events in this period"}>{filtered ? "Try a wider period or clear a filter." : "Choose a longer period, or import a log file."}</Empty>}
          <Pager page={page} pages={data.pages} total={data.total} noun="events" onPage={(p) => f.set({ page: String(p) })} />
        </div>)}
      {importing && <ImportDialog onClose={() => setImporting(false)} onDone={() => { setImporting(false); set({ origin: "collected" }); f.set({ hours: "8760", q: null, source: null, action: null }); }} />}
    </>
  );
}

function ImportDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { run, busy } = useAction(), { toast, mode } = useSession();
  const [content, setContent] = useState("");
  return (
    <Dialog title="Import logs" onClose={onClose}>
      <form className="space-y-3" onSubmit={async (e) => {
        e.preventDefault();
        const r = await run<{ events: number; alerts: number; skipped: number }>("POST", "events", { content }, (x) => `Imported ${plural(x.events, "event")} and raised ${plural(x.alerts, "alert")}.${x.skipped ? ` Skipped ${plural(x.skipped, "line")} that couldn't be read.` : ""}`);
        if (r) onDone();
      }}>
        <p className="text-soft">Reads Linux auth.log, Nginx or Apache access logs and JSON lines, up to 2,000 events at a time. Imported events are marked Collected. {mode === "demo" ? "In the demo they stay in this browser." : "They're visible to everyone with a role here."}</p>
        <Labelled text="Log file"><input type="file" accept=".log,.txt,.json,.jsonl,.ndjson,text/plain" className="field py-1.5" onChange={async (e) => {
          const file = e.target.files?.[0]; if (!file) return;
          if (file.size > 3_000_000) { toast("Choose a file under 3 MB, or split it.", true); e.target.value = ""; return; }
          setContent(await file.text());
        }} /></Labelled>
        <Labelled text="Or paste log lines"><textarea className="field py-2 font-mono text-[12.5px]" rows={7} value={content} onChange={(e) => setContent(e.target.value)} placeholder="Dec 27 09:14:02 web-01 sshd[811]: Failed password for root from 203.0.113.9 port 52211 ssh2" /></Labelled>
        <button className="btn btn-primary" disabled={busy || !content.trim()}>{busy ? "Importing" : "Import logs"}</button>
      </form>
    </Dialog>
  );
}
