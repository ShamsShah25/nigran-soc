"use client";

import { CircleAlert, X } from "lucide-react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useRef } from "react";
import type { AgentStatus, EventSeverity, Origin, Profile, Severity } from "@/core/types";
import { label } from "@/lib/format";
import { useApi } from "@/lib/session";

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "var(--color-critical)", high: "var(--color-high)", medium: "var(--color-medium)", low: "var(--color-low)",
};

/** Each severity has its own shape as well as its own colour. */
export function SeverityIcon({ severity, size = 12 }: { severity: EventSeverity | "unrated"; size?: number }) {
  if (severity === "informational" || severity === "unrated") {
    return <svg width={size} height={size} viewBox="0 0 12 12" fill="none" stroke="var(--color-faint)" strokeWidth="1.5" aria-hidden className="shrink-0"><circle cx="6" cy="6" r="4" /></svg>;
  }
  const shape = {
    critical: <path d="M4 0h4l4 4v4l-4 4H4L0 8V4z" />, high: <path d="M6 .5 12 11.5H0z" />,
    medium: <path d="M6 0l6 6-6 6-6-6z" />, low: <circle cx="6" cy="6" r="4.5" />,
  }[severity];
  return <svg width={size} height={size} viewBox="0 0 12 12" fill={SEVERITY_COLOR[severity]} aria-hidden className="shrink-0">{shape}</svg>;
}

export const SeverityTag = ({ severity }: { severity: EventSeverity | "unrated" }) => (
  <span className="inline-flex items-center gap-1.5 whitespace-nowrap"><SeverityIcon severity={severity} />{label(severity)}</span>
);

const STATUS_COLOR: Record<string, string> = {
  new: "bg-critical", open: "bg-critical", investigating: "bg-medium", contained: "bg-low", resolved: "bg-good", false_positive: "bg-faint",
};
export const StatusTag = ({ status }: { status: string }) => (
  <span className="inline-flex items-center gap-1.5 whitespace-nowrap"><span aria-hidden className={`size-1.5 rounded-full ${STATUS_COLOR[status]}`} />{label(status)}</span>
);

export const OriginTag = ({ origin }: { origin: Origin }) => (
  <span className={`inline-block whitespace-nowrap rounded-sm border px-1.5 text-xs ${origin === "import" ? "border-dashed border-faint text-soft" : "border-accent text-accent"}`}>{origin === "import" ? "Imported" : "Wazuh"}</span>
);

const AGENT: Record<AgentStatus, [string, string]> = {
  active: ["bg-good", "Active"], disconnected: ["bg-critical", "Disconnected"], pending: ["bg-medium", "Pending"], never_connected: ["border border-faint", "Never connected"],
};
export const AgentTag = ({ status }: { status: AgentStatus }) => (
  <span className="inline-flex items-center gap-1.5 whitespace-nowrap"><span aria-hidden className={`size-2 rounded-full ${AGENT[status][0]}`} />{AGENT[status][1]}</span>
);

export function PageHead({ title, children, note }: { title: string; note?: string; children?: React.ReactNode }) {
  return (
    <header className="mb-4 flex flex-wrap items-end justify-between gap-3">
      <div><h1 className="text-xl font-semibold">{title}</h1>{note && <p className="max-w-[70ch] text-soft">{note}</p>}</div>
      {children && <div className="flex flex-wrap items-center gap-2">{children}</div>}
    </header>
  );
}

export function Panel({ title, aside, children, className = "" }: { title: string; aside?: React.ReactNode; children: React.ReactNode; className?: string }) {
  return (
    <section className={`panel ${className}`} aria-label={title}>
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 pt-3 pb-2"><h2 className="font-semibold">{title}</h2>{aside && <div className="text-xs text-faint">{aside}</div>}</div>
      {children}
    </section>
  );
}

export const Empty = ({ title, children }: { title: string; children?: React.ReactNode }) => (
  <div className="px-4 py-10 text-center"><p className="font-medium">{title}</p>{children && <div className="mx-auto mt-1 max-w-[50ch] text-soft">{children}</div>}</div>
);

export const Failed = ({ error, retry }: { error: Error; retry: () => void }) => (
  <div role="alert" className="panel flex flex-wrap items-center gap-3 p-4"><CircleAlert size={18} className="text-critical" aria-hidden /><p className="flex-1">{error.message}</p><button className="btn" onClick={retry}>Try again</button></div>
);

export const Loading = ({ rows = 6 }: { rows?: number }) => (
  <div role="status" className="panel animate-pulse space-y-3 p-4"><span className="sr-only">Loading</span>
    {Array.from({ length: rows }, (_, i) => <div key={i} className="h-4 rounded-sm bg-raised" style={{ width: `${95 - ((i * 17) % 40)}%` }} />)}
  </div>
);

export function Select({ name, value, onChange, options, disabled }: {
  name: string; value: string; onChange: (v: string) => void; options: readonly (string | [string, string])[]; disabled?: boolean;
}) {
  return (
    <select aria-label={name} className="field w-auto max-w-full pr-7" value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
      {options.map((o) => { const [v, t] = typeof o === "string" ? [o, label(o)] : o; return <option key={v} value={v}>{t}</option>; })}
    </select>
  );
}

export function Search({ name, value, onChange, placeholder }: { name: string; value: string; onChange: (v: string) => void; placeholder: string }) {
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  return <input type="search" aria-label={name} className="field sm:w-72" placeholder={placeholder} defaultValue={value} key={value === "" ? "empty" : "filled"}
    autoFocus={false} onChange={(e) => { const v = e.target.value; clearTimeout(timer.current); timer.current = setTimeout(() => onChange(v), 300); }} />;
}

export function Pager({ page, pages, total, noun, onPage }: { page: number; pages: number; total: number; noun: string; onPage: (p: number) => void }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-4 py-2 text-soft">
      <span aria-live="polite">{total.toLocaleString("en-US")} {total === 1 ? noun.replace(/ies$/, "y").replace(/s$/, "") : noun}</span>
      {pages > 1 && <div className="flex items-center gap-2"><button className="btn" disabled={page <= 1} onClick={() => onPage(page - 1)}>Newer</button><span>Page {page} of {pages}</span><button className="btn" disabled={page >= pages} onClick={() => onPage(page + 1)}>Older</button></div>}
    </div>
  );
}

export function Dialog({ title, onClose, children, wide }: { title: string; onClose: () => void; children: React.ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => { const d = ref.current; if (d && !d.open) d.showModal(); return () => d?.close(); }, []);
  return (
    <dialog ref={ref} aria-label={title} onCancel={(e) => { e.preventDefault(); onClose(); }} onClick={(e) => { if (e.target === ref.current) onClose(); }}
      className={`max-h-[92dvh] w-[calc(100vw-1.5rem)] overflow-y-auto rounded-sm border border-line bg-panel ${wide ? "max-w-4xl" : "max-w-lg"}`}>
      <div className="p-4 sm:p-5"><div className="mb-3 flex items-start justify-between gap-3"><h2 className="text-lg font-semibold">{title}</h2>
        <button className="btn px-2" aria-label="Close" onClick={onClose}><X size={16} aria-hidden /></button></div>{children}</div>
    </dialog>
  );
}

export const Labelled = ({ text, children }: { text: string; children: React.ReactNode }) => <label className="block"><span className="mb-1 block text-soft">{text}</span>{children}</label>;

/** Keeps filters in the address bar, so a filtered view can be bookmarked or shared. */
export function useFilters() {
  const params = useSearchParams(), router = useRouter(), path = usePathname();
  const set = useCallback((next: Record<string, string | null>) => {
    const p = new URLSearchParams(params);
    if (!("page" in next) && !("id" in next)) p.delete("page");
    for (const [k, v] of Object.entries(next)) { if (v) p.set(k, v); else p.delete(k); }
    router.replace(`${path}${p.size ? `?${p}` : ""}`, { scroll: false });
  }, [params, router, path]);
  return { get: (k: string) => params.get(k) ?? "", set };
}

export function usePeople() {
  const { data } = useApi<Profile[]>("people");
  return { people: data ?? [], assignable: (data ?? []).filter((p) => p.role === "analyst" || p.role === "admin"), name: (id: string | null) => (id ? data?.find((p) => p.id === id)?.name ?? "Unknown" : "Unassigned") };
}
