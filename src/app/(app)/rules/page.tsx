"use client";

import Link from "next/link";
import { PageHead, SeverityTag } from "@/components/ui";
import { RULES } from "@/core/rules";

export default function Rules() {
  return (
    <>
      <PageHead title="Detections" note="Wazuh judges each event alone, using its own rules on your Wazuh server. These rules look across events for attacks that only show up as a pattern. They run each time events arrive." />
      <div className="panel"><ul>{RULES.map((r) => (
        <li key={r.id} className="grid gap-x-6 gap-y-2 border-line px-4 py-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.6fr)] [&+li]:border-t">
          <div><h2 className="font-semibold">{r.name}</h2><p className="mt-1 flex flex-wrap gap-x-3 text-soft"><SeverityTag severity={r.severity} /><a className="underline underline-offset-4" target="_blank" rel="noreferrer" href={`https://attack.mitre.org/techniques/${r.technique.id.replace(".", "/")}/`}>{r.technique.id}</a></p></div>
          <p className="max-w-[70ch] text-soft">{r.logic} <Link href={`/alerts?rule=${r.id}`} className="text-accent underline underline-offset-4">See alerts</Link></p>
        </li>))}</ul></div>
    </>
  );
}
