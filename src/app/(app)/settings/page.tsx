"use client";

import { useState } from "react";
import { Dialog, Empty, Failed, Labelled, Loading, PageHead, Panel, Select, usePeople } from "@/components/ui";
import { ROLES, type AuditEntry, type Collector } from "@/core/types";
import { ago, label, number, stamp } from "@/lib/format";
import { useAction, useApi, useCan, useSession } from "@/lib/session";

export default function SettingsPage() {
  const { actor } = useSession(), admin = useCan("administer"), { people } = usePeople(), { run, busy } = useAction();
  return (
    <>
      <PageHead title="Settings" />
      <div className="grid items-start gap-4 xl:grid-cols-2">
        <Panel title="People and roles">
          {people.length ? <ul>{people.map((p) => <li key={p.id} className="flex flex-wrap items-center gap-3 border-t border-line px-4 py-2.5"><div className="min-w-0 flex-1"><p>{p.name}{p.id === actor?.id && " (you)"}</p>{p.email && <p className="truncate text-soft">{p.email}</p>}</div>
            <Select name={`Role for ${p.name}`} value={p.role} disabled={!admin || busy || p.id === actor?.id} options={ROLES} onChange={(role) => run("PATCH", `people/${p.id}`, { role }, `${p.name} is now ${role}`)} /></li>)}</ul> : <Loading rows={3} />}
          <p className="border-t border-line px-4 py-3 text-soft">Viewers can read. Analysts can also triage, import logs and run incidents. Admins can also manage people and collectors. Email addresses aren&apos;t verified, so check who someone is before giving them a role.</p>
        </Panel>
        {admin ? <div className="space-y-4"><Collectors /><History /></div> : <Panel title="Collectors"><p className="px-4 pb-4 text-soft">Only admins can manage collectors.</p></Panel>}
      </div>
    </>
  );
}

function Collectors() {
  const { data, error, mutate } = useApi<Collector[]>("collectors", 15), { run, busy } = useAction(), { toast } = useSession();
  const [adding, setAdding] = useState(false), [token, setToken] = useState(""), [revoking, setRevoking] = useState<Collector | null>(null);
  const live = data?.filter((c) => !c.revoked_at);
  return (
    <Panel title="Collectors" aside={<button className="btn" onClick={() => setAdding(true)}>Add collector</button>}>
      <p className="px-4 pb-3 text-soft">A collector is the small program that runs beside Wazuh and sends its findings here. Each one has its own token.</p>
      {error ? <Failed error={error} retry={() => mutate()} /> : !live ? <Loading rows={2} /> : live.length ? <ul>{live.map((c) => (
        <li key={c.id} className="flex flex-wrap items-center gap-3 border-t border-line px-4 py-2.5"><div className="min-w-0 flex-1"><p>{c.name}</p>
          <p className="text-soft">{c.last_seen_at ? `Reported ${ago(c.last_seen_at)}. ${number(c.events_received)} events received.${c.wazuh_version ? ` Wazuh ${c.wazuh_version}.` : ""}` : "Has never connected."}</p>{c.last_error && <p className="break-words text-medium">{c.last_error}</p>}</div>
          <button className="btn" disabled={busy} onClick={() => setRevoking(c)}>Revoke</button></li>))}</ul> : <Empty title="No collectors yet">Add one, then follow connector/README.md on your Wazuh server.</Empty>}
      {adding && <Dialog title={token ? "Copy this token now" : "Add collector"} onClose={() => { setAdding(false); setToken(""); }}>
        {token ? <div className="space-y-3"><p className="text-soft">Put it in <code className="font-mono">/etc/nigran-connector.env</code> as <code className="font-mono">NIGRAN_TOKEN</code>. It won&apos;t be shown again.</p>
          <p className="rounded-sm border border-line bg-ground p-3 font-mono text-[13px] break-all select-all">{token}</p>
          <button className="btn btn-primary" onClick={() => navigator.clipboard.writeText(token).then(() => toast("Token copied"), () => toast("Couldn't copy. Select the token and copy it.", true))}>Copy token</button></div>
          : <form className="space-y-3" onSubmit={async (e) => { e.preventDefault(); const r = await run<{ token: string }>("POST", "collectors", Object.fromEntries(new FormData(e.currentTarget)), "Collector added"); if (r) setToken(r.token); }}>
            <Labelled text="Name, such as the server it runs on"><input name="name" className="field" required minLength={2} maxLength={60} /></Labelled><button className="btn btn-primary" disabled={busy}>Create token</button></form>}
      </Dialog>}
      {revoking && <Dialog title={`Revoke ${revoking.name}?`} onClose={() => setRevoking(null)}><p className="mb-4 text-soft">Its token stops working at once and can&apos;t be restored. Events it already sent stay.</p>
        <button className="btn border-critical" disabled={busy} onClick={async () => { await run("DELETE", `collectors/${revoking.id}`, undefined, "Collector revoked"); setRevoking(null); }}>Revoke collector</button></Dialog>}
    </Panel>
  );
}

function History() {
  const { data } = useApi<AuditEntry[]>("history", 60);
  return <Panel title="Recent changes" aside="Can't be edited or deleted">{!data ? <Loading rows={3} /> : data.length ? <ul className="max-h-80 overflow-y-auto" tabIndex={0} aria-label="Recent changes">{data.map((h) => <li key={h.id} className="border-t border-line px-4 py-2"><span>{label(h.action)}{h.detail && `: ${h.detail}`}</span><span className="block text-soft">{h.actor_name}, {stamp(h.ts)} UTC</span></li>)}</ul> : <Empty title="No changes yet" />}</Panel>;
}
