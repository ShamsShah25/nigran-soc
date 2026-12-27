"use client";

import Link from "next/link";
import { AgentTag, Empty, Failed, Loading, PageHead } from "@/components/ui";
import { ago, plural } from "@/lib/format";
import { useApi } from "@/lib/session";
import type { SocService } from "@/server/service";

export default function Endpoints() {
  const { data, error, mutate } = useApi<Awaited<ReturnType<SocService["agents"]>>>("agents", 15);
  return (
    <>
      <PageHead title="Endpoints" note="Machines running a Wazuh agent. Status comes from the Wazuh manager." />
      {error ? <Failed error={error} retry={() => mutate()} /> : !data ? <Loading /> : <div className="panel">
        {data.connection.state === "lost" && <p role="alert" className="border-b border-line px-4 py-3 text-medium">The collector isn&apos;t reporting, so these statuses may be out of date.</p>}
        {data.rows.length ? <ul>{data.rows.map((a) => (
          <li key={a.id} className="grid gap-x-4 gap-y-1 border-line px-4 py-3 md:grid-cols-[minmax(0,1.2fr)_9rem_minmax(0,1.3fr)_9rem_10rem] [&+li]:border-t">
            <span className="min-w-0"><span className="block font-medium break-words">{a.name}</span><span className="text-soft">ID {a.id}{a.ip && `, ${a.ip}`}</span></span>
            <span><AgentTag status={a.status} /></span>
            <span><span className="block">{[a.os_name, a.os_version].filter(Boolean).join(" ") || "Unknown system"}</span><span className="text-soft">{a.version ?? "Agent version unknown"}{a.groups.length > 0 && `, ${a.groups.join(", ")}`}</span></span>
            <span className="text-soft">{a.last_keepalive ? `Checked in ${ago(a.last_keepalive)}` : "No check-in recorded"}<span className="block">{a.last_event ? `Last event ${ago(a.last_event)}` : "No events yet"}</span></span>
            <span className="flex flex-col gap-0.5"><Link className="text-accent underline underline-offset-4" href={`/alerts?status=open&agent=${encodeURIComponent(a.id)}`}>{plural(a.open_alerts, "open alert")}</Link><Link className="text-accent underline underline-offset-4" href={`/vulnerabilities?agent=${encodeURIComponent(a.id)}`}>{plural(a.vulnerabilities, "serious vulnerability", "serious vulnerabilities")}</Link><Link className="text-accent underline underline-offset-4" href={`/logs?agent=${encodeURIComponent(a.id)}&hours=168`}>Logs</Link></span>
          </li>))}</ul> : <Empty title="No endpoints yet">Install a Wazuh agent on a Windows or Linux machine and connect a collector in Settings.</Empty>}</div>}
    </>
  );
}
