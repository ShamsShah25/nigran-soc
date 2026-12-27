"use client";

import Link from "next/link";
import { useState } from "react";
import { Dialog, Empty, Failed, Labelled, Loading, PageHead, Search, Select, SeverityTag, useFilters } from "@/components/ui";
import type { SocService } from "@/server/service";
import { CLASSIFICATIONS, INDICATOR_TYPES, type Indicator } from "@/core/types";
import { ago, label, plural, stamp } from "@/lib/format";
import { useAction, useApi, useCan } from "@/lib/session";

type Lookup = Awaited<ReturnType<SocService["lookup"]>>;

export default function Intel() {
  const f = useFilters(), triage = useCan("triage"), { run, busy } = useAction();
  const [adding, setAdding] = useState(false);
  const value = f.get("lookup");
  const look = useApi<Lookup>(value.length > 2 ? `lookup?value=${encodeURIComponent(value)}` : null, 300);
  const list = useApi<{ rows: Indicator[] }>(`indicators?${new URLSearchParams({ q: f.get("q"), type: f.get("type") })}`);
  return (
    <>
      <PageHead title="Threat intel" note="Your own logs and indicator list, plus VirusTotal and AbuseIPDB when their keys are set up. Only public addresses are ever sent out." />
      <section className="panel mb-4 p-4" aria-label="Look up an address">
        <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); f.set({ lookup: String(new FormData(e.currentTarget).get("value")).trim() }); }}>
          <div className="min-w-0 flex-1 sm:max-w-md"><Labelled text="IP address, domain or file hash"><input name="value" className="field font-mono" key={value} defaultValue={value} required minLength={3} maxLength={253} /></Labelled></div>
          <button className="btn btn-primary">Look up</button>
        </form>
        {value && (look.error ? <div className="mt-3"><Failed error={look.error} retry={() => look.mutate()} /></div> : look.data?.value === value.toLowerCase() && <Result r={look.data} ask={triage ? () => run("POST", "lookup", { value }, "Checked with outside services") : null} busy={busy} />)}
      </section>
      <div className="mb-3 flex flex-wrap gap-2">
        <Search name="Search indicators" placeholder="Search indicators" value={f.get("q")} onChange={(q) => f.set({ q })} />
        <Select name="Type" value={f.get("type")} onChange={(type) => f.set({ type })} options={[["", "Any type"], ["ip", "IP address"], ["domain", "Domain"], ["hash", "File hash"]]} />
        {triage && <button className="btn ml-auto" onClick={() => setAdding(true)}>Add indicator</button>}
      </div>
      {list.error ? <Failed error={list.error} retry={() => list.mutate()} /> : !list.data ? <Loading /> : <div className="panel">
        {list.data.rows.length ? <ul>{list.data.rows.map((i) => (
          <li key={i.id} className={`grid gap-x-4 gap-y-1 border-line px-4 py-3 md:grid-cols-[minmax(0,1.5fr)_9rem_4rem_minmax(0,1.5fr)_6.5rem] [&+li]:border-t ${i.active ? "" : "text-faint"}`}>
            <span className="font-mono text-[13px] break-all">{i.value}</span><span>{label(i.classification)}</span><span className="tabular-nums">{i.score}/100</span><span className="text-soft">{i.note || "No note"}</span>
            <span>{triage ? <button className="btn" disabled={busy} aria-label={`${i.active ? "Turn off" : "Turn on"} ${i.value}`} onClick={() => run("PATCH", `indicators/${i.id}`, { active: !i.active }, i.active ? "Indicator turned off" : "Indicator turned on")}>{i.active ? "Turn off" : "Turn on"}</button> : i.active ? "Active" : "Off"}</span></li>))}</ul>
          : <Empty title="No indicators">Add IPs or domains you know are hostile. Matching events will raise alerts.</Empty>}</div>}
      {adding && <Dialog title="Add indicator" onClose={() => setAdding(false)}>
        <form className="space-y-3" onSubmit={async (e) => { e.preventDefault(); if (await run<{ alerts: number }>("POST", "indicators", Object.fromEntries(new FormData(e.currentTarget)), (r) => `Indicator added. ${r.alerts ? `${plural(r.alerts, "past match", "past matches")} raised as alerts.` : "No matches in the last 7 days."}`)) setAdding(false); }}>
          <Labelled text="Type"><select name="type" className="field">{INDICATOR_TYPES.map((t) => <option key={t} value={t}>{t === "ip" ? "IP address" : t === "hash" ? "File hash" : "Domain"}</option>)}</select></Labelled>
          <Labelled text="Value"><input name="value" className="field font-mono" required minLength={3} maxLength={253} /></Labelled>
          <Labelled text="Classification"><select name="classification" className="field">{CLASSIFICATIONS.map((c) => <option key={c} value={c}>{label(c)}</option>)}</select></Labelled>
          <Labelled text="Confidence, 0 to 100 (90 or more raises critical alerts)"><input name="score" type="number" min={0} max={100} defaultValue={70} className="field" required /></Labelled>
          <Labelled text="Where it came from"><textarea name="note" className="field py-2" rows={2} maxLength={500} /></Labelled>
          <button className="btn btn-primary" disabled={busy}>Add indicator</button></form></Dialog>}
    </>
  );
}

function Result({ r, ask, busy }: { r: Lookup; ask: (() => void) | null; busy: boolean }) {
  const tone = r.verdict === "malicious" ? "text-critical" : r.verdict === "suspicious" ? "text-medium" : "text-ink";
  return (
    <div className="mt-4 grid gap-4 border-t border-line pt-4 md:grid-cols-[14rem_minmax(0,1fr)]" aria-live="polite">
      <div><p className="font-mono text-[13px] break-all text-soft">{r.value}</p><p className={`text-lg font-semibold ${tone}`}>{label(r.verdict)}</p><p className="text-soft">Risk score {r.score} of 100</p></div>
      <div className="space-y-1">
        <p>{r.indicator ? `On your indicator list as ${label(r.indicator.classification).toLowerCase()}, score ${r.indicator.score}${r.indicator.active ? "" : " (turned off)"}.` : "Not on your indicator list."}</p>
        <p>{r.events ? `Seen in ${plural(r.events, "event")}, ${r.hostile} of them failed, denied, blocked or malware. First ${stamp(r.first_seen!)}, last ${stamp(r.last_seen!)} UTC.` : "Not seen in your logs."}</p>
        {r.hosts.length > 0 && <p>Endpoints: {r.hosts.join(", ")}</p>}
        <ul className="space-y-2 py-2">{r.outside.map((x) => { const name = x.provider === "virustotal" ? "VirusTotal" : "AbuseIPDB"; return (
          <li key={x.provider}>{"score" in x ? <><a className="text-accent underline underline-offset-4" href={x.link} target="_blank" rel="noreferrer">{name}</a> {x.score}/100. {x.summary} <span className="text-soft">{x.details.map(([k, v]) => `${k}: ${v}`).join(", ")}{x.fetched_at && `. Checked ${ago(x.fetched_at)}.`}</span></> : <>{name}: <span className="text-soft">{x.unavailable}</span></>}</li>); })}</ul>
        {ask && r.outside.some((x) => "unavailable" in x && x.unavailable.startsWith("Not checked")) && <button className="btn" disabled={busy} onClick={ask}>{busy ? "Checking" : "Check outside services"}</button>}
        {r.alerts.length > 0 && <ul className="pt-2">{r.alerts.map((a) => <li key={a.id}><Link href={`/alerts?id=${a.id}`} className="inline-flex gap-3 py-0.5 hover:underline"><SeverityTag severity={a.severity} />{a.title}</Link></li>)}</ul>}
      </div>
    </div>
  );
}
