"use client";

import { Activity, ChartColumn, Crosshair, LayoutDashboard, LogOut, Menu, Radar, ScrollText, Settings, ShieldAlert, Siren, X } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import type { OriginFilter } from "@/core/service";
import { label } from "@/lib/format";
import { useSession } from "@/lib/session";
import { Empty, Loading, Select } from "./ui";

const NAV = [
  ["/dashboard", "Overview", LayoutDashboard], ["/alerts", "Alerts", ShieldAlert], ["/incidents", "Incidents", Siren], ["/logs", "Logs", ScrollText],
  ["/intel", "Threat intel", Crosshair], ["/rules", "Detections", Radar], ["/reports", "Reports", ChartColumn], ["/settings", "Settings", Settings],
] as const;

export const Brand = () => <span className="inline-flex items-center gap-2 text-base font-semibold"><Activity size={18} className="text-accent" aria-hidden />Nigran SOC</span>;

export function Shell({ children }: { children: React.ReactNode }) {
  const s = useSession(), path = usePathname(), router = useRouter();
  const [open, setOpen] = useState(false);
  const signedOut = !s.loading && !s.actor;
  useEffect(() => { if (signedOut) router.replace("/"); }, [signedOut, router]);

  async function leave() {
    if (s.mode === "account") await fetch("/api/auth/sign-out", { method: "POST" }).catch(() => null);
    s.set({ mode: "account" });
    // A full load drops everything the previous person had in memory.
    // eslint-disable-next-line @next/next/no-location-assign-relative-destination
    window.location.assign("/");
  }

  if (!s.actor) return <main className="p-6"><Loading /></main>;
  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[13rem_minmax(0,1fr)]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:m-2 focus:bg-panel focus:p-2">Skip to content</a>
      <div className="border-line bg-panel max-lg:border-b lg:sticky lg:top-0 lg:flex lg:h-dvh lg:flex-col lg:border-r">
        <div className="flex h-14 items-center justify-between px-4"><Link href="/dashboard"><Brand /></Link>
          <button className="btn px-2 lg:hidden" aria-expanded={open} aria-controls="nav" aria-label="Menu" onClick={() => setOpen(!open)}>{open ? <X size={18} /> : <Menu size={18} />}</button></div>
        <nav id="nav" aria-label="Main" className={`px-2 pb-3 lg:block lg:flex-1 ${open ? "" : "hidden"}`}>
          {NAV.map(([href, text, Icon]) => {
            const here = path.startsWith(href);
            return <Link key={href} href={href} onClick={() => setOpen(false)} aria-current={here ? "page" : undefined}
              className={`mb-0.5 flex min-h-10 items-center gap-2.5 rounded-sm px-2.5 lg:min-h-9 ${here ? "bg-raised font-medium text-ink" : "text-soft hover:bg-raised hover:text-ink"}`}><Icon size={16} aria-hidden className={here ? "text-accent" : ""} />{text}</Link>;
          })}
        </nav>
        <div className={`border-t border-line p-3 lg:block ${open ? "" : "hidden"}`}>
          <p className="truncate font-medium">{s.actor.name}</p>
          {s.mode === "demo" ? (
            <div className="my-2"><Select name="Demo role" value={s.role} onChange={(role) => s.set({ role: role as typeof s.role })} options={["admin", "analyst", "viewer"]} /></div>
          ) : <p className="mb-2 text-soft">{label(s.actor.role)}</p>}
          <button className="btn w-full" onClick={leave}><LogOut size={14} aria-hidden />{s.mode === "demo" ? "Leave demo" : "Sign out"}</button>
        </div>
      </div>
      <div className="min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-line px-4 py-2 lg:px-6">
          <p className="text-soft">{s.mode === "demo" ? "Demo. Sample data, saved only in this browser. Nothing is being monitored." : "Logs are analysed when they are imported or sent in. Times are in UTC."}</p>
          <div className="flex items-center gap-2"><span className="text-soft">Data</span><Select name="Data origin" value={s.origin} onChange={(v) => s.set({ origin: v as OriginFilter })} options={["all", "simulated", "collected"]} /></div>
        </div>
        <main id="main" className="px-4 py-5 lg:px-6">
          {s.actor.role === "pending" ? <div className="panel"><Empty title="Your account needs approval">An admin has to give you a role before you can see security data. You can look around the demo meanwhile.</Empty></div> : children}
        </main>
      </div>
      <div aria-live="polite" className="fixed right-4 bottom-4 left-4 z-50 space-y-2 sm:left-auto sm:w-96">
        {s.toasts.map((t) => <div key={t.id} className={`rounded-sm border bg-raised px-4 py-3 shadow-lg ${t.bad ? "border-critical" : "border-accent"}`}>{t.text}</div>)}
      </div>
    </div>
  );
}
