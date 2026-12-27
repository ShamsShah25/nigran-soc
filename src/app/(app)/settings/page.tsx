"use client";

import { useState } from "react";
import { useSWRConfig } from "swr";
import { Dialog, Loading, PageHead, Panel, Select, usePeople } from "@/components/ui";
import { ROLES } from "@/core/types";
import { resetDemo } from "@/lib/demo";
import { plural } from "@/lib/format";
import { useAction, useCan, useSession } from "@/lib/session";

export default function SettingsPage() {
  const { mode, actor, toast } = useSession(), admin = useCan("administer"), { people } = usePeople(), { run, busy } = useAction(), { mutate } = useSWRConfig();
  const [clearing, setClearing] = useState(false);
  return (
    <>
      <PageHead title="Settings" />
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="People and roles">
          {people.length ? <ul>{people.map((p) => <li key={p.id} className="flex flex-wrap items-center gap-3 border-t border-line px-4 py-2.5"><div className="min-w-0 flex-1"><p>{p.name}{p.id === actor?.id && " (you)"}</p>{p.email && <p className="truncate text-soft">{p.email}</p>}</div>
            <Select name={`Role for ${p.name}`} value={p.role} disabled={!admin || busy || p.id === actor?.id || mode === "demo"} options={ROLES} onChange={(role) => run("PATCH", `people/${p.id}`, { role }, `${p.name} is now ${role}`)} /></li>)}</ul> : <Loading rows={3} />}
          <p className="border-t border-line px-4 py-3 text-soft">{mode === "demo" ? "The demo's three people have fixed roles. Switch between them in the sidebar. This is only a preview of each role, not a security boundary." : "Viewers can read. Analysts can also triage, import and open incidents. Admins can also manage people and sample data. New accounts are pending until an admin gives them a role."}</p>
        </Panel>
        <div className="space-y-4">
          <Panel title="Sample data"><div className="space-y-3 px-4 pb-4"><p className="text-soft">A week of simulated events, alerts and one incident. Loading it again replaces the earlier sample. Collected logs are never touched.</p>
            {admin ? <div className="flex flex-wrap gap-2"><button className="btn" disabled={busy} onClick={() => run<{ events: number; alerts: number }>("POST", "sample", {}, (r) => `Loaded ${plural(r.events, "event")} and ${plural(r.alerts, "alert")}`)}>{busy ? "Working" : "Load sample data"}</button><button className="btn" disabled={busy} onClick={() => setClearing(true)}>Delete sample data</button></div> : <p>Only admins can change sample data.</p>}
            {mode === "demo" && <button className="btn" onClick={async () => { resetDemo(); await mutate((k) => Array.isArray(k)); toast("Demo reset"); }}>Reset the whole demo</button>}</div></Panel>
          <Panel title="Sending logs automatically"><div className="space-y-2 px-4 pb-4 text-soft"><p>{mode === "demo" ? "Not available in the demo, which has no server-side storage." : "A script can post logs to /api/events using an analyst account's Firebase ID token as a Bearer token. The README shows how."}</p><p>Nothing is collected until something sends it.</p></div></Panel>
        </div>
      </div>
      {clearing && <Dialog title="Delete sample data?" onClose={() => setClearing(false)}><p className="mb-4 text-soft">All simulated events, alerts, incidents and indicators will be deleted. Collected logs stay.</p><button className="btn border-critical" disabled={busy} onClick={async () => { await run("DELETE", "sample", undefined, "Sample data deleted"); setClearing(false); }}>Delete sample data</button></Dialog>}
    </>
  );
}
