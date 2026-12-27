"use client";

import Link from "next/link";
import type { SocService } from "@/server/service";
import { clock, dayMonth, label, stamp } from "@/lib/format";
import { SeverityIcon } from "./ui";

type Overview = Awaited<ReturnType<SocService["overview"]>>;

/** One lane per detection rule across the chosen period. Clusters in time show as clusters on screen. */
export function Lanes({ data, hours }: { data: Overview; hours: number }) {
  const from = Date.parse(data.from), span = Date.parse(data.to) - from;
  const ticks = Array.from({ length: 5 }, (_, i) => new Date(from + (span * i) / 4).toISOString());
  return (
    <div className="px-4 pb-3">
      {data.lanes.map((lane) => (
        <div key={lane.rule_id} className="border-t border-line py-1 sm:grid sm:grid-cols-[15rem_minmax(0,1fr)] sm:items-center">
          <Link href={`/alerts?rule=${encodeURIComponent(lane.rule_id)}`} title={lane.name} className="block truncate text-soft hover:text-ink hover:underline">{lane.name}<span className="ml-1.5 text-faint tabular-nums">{lane.alerts.length || ""}</span></Link>
          <div className="relative mx-3 h-7">
            <div aria-hidden className="absolute inset-x-0 top-1/2 h-px bg-line" />
            {lane.alerts.map((a) => (
              <Link key={a.id} href={`/alerts?id=${a.id}`} title={`${label(a.severity)}, ${stamp(a.ts)} UTC\n${a.entity}\n${label(a.status)}`}
                aria-label={`${label(a.severity)} ${lane.name} alert, ${a.entity}, ${stamp(a.ts)}`}
                className={`absolute top-0 grid size-7 -translate-x-1/2 place-items-center rounded-sm hover:bg-raised ${a.status === "resolved" || a.status === "false_positive" ? "opacity-45" : ""}`}
                style={{ left: `${((Date.parse(a.ts) - from) / span) * 100}%` }}><SeverityIcon severity={a.severity} size={13} /></Link>
            ))}
          </div>
        </div>
      ))}
      <div className="border-t border-line pt-1 sm:grid sm:grid-cols-[15rem_minmax(0,1fr)]"><span className="hidden text-xs text-faint sm:block">UTC. Faded alerts are closed.{data.hidden_lanes > 0 && ` ${data.hidden_lanes} quieter rules not shown.`}</span>
        <div className="mx-3 flex justify-between text-xs text-faint tabular-nums">{ticks.map((t) => <span key={t}>{hours <= 24 ? clock(t) : dayMonth(t)}</span>)}</div></div>
    </div>
  );
}
