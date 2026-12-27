"use client";

import Link from "next/link";
import { PageHead, SeverityTag } from "@/components/ui";
import { RULES } from "@/core/rules";
import { SCENARIOS } from "@/core/simulator";
import { plural } from "@/lib/format";
import { useAction, useCan } from "@/lib/session";

export default function Rules() {
  const { run, busy } = useAction(), triage = useCan("triage");
  return (
    <>
      <PageHead title="Detections" note="Every rule runs each time events arrive. Simulating one adds made-up events, marked Simulated, and lets the real rule find them." />
      <div className="panel"><ul>{RULES.map((r) => (
        <li key={r.id} className="grid gap-x-6 gap-y-2 border-line px-4 py-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.6fr)_7rem] [&+li]:border-t">
          <div><h2 className="font-semibold">{r.name}</h2><p className="mt-1 flex flex-wrap gap-x-3 text-soft"><SeverityTag severity={r.severity} /><a className="underline underline-offset-4" target="_blank" rel="noreferrer" href={`https://attack.mitre.org/techniques/${r.technique.id.replace(".", "/")}/`}>{r.technique.id}</a></p></div>
          <p className="max-w-[70ch] text-soft">{r.logic} <Link href={`/alerts?rule=${r.id}`} className="text-accent underline underline-offset-4">See alerts</Link></p>
          <div>{triage && r.id in SCENARIOS && <button className="btn" disabled={busy} aria-label={`Simulate ${r.name}`} onClick={() => run<{ events: number; alerts: number }>("POST", "simulate", { scenario: r.id }, (x) => `Added ${plural(x.events, "simulated event")}. ${x.alerts ? `${plural(x.alerts, "alert")} raised.` : "An existing alert already covers this."}`)}>Simulate</button>}</div>
        </li>))}</ul></div>
    </>
  );
}
