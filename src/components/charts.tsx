"use client";

import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";

export type Series = { key: string; name: string; color: string };

/** Stacked columns with a legend, a hover tooltip and the same numbers as a table. */
export function StackedBars({ data, x, series, format, summary }: {
  data: Record<string, string | number>[]; x: string; series: Series[]; format: (v: string) => string; summary: string;
}) {
  const axis = { stroke: "var(--color-faint)", fontSize: 12, tickLine: false, axisLine: false } as const;
  return (
    <figure className="px-4 pb-3">
      <ul className="mb-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-soft">
        {series.map((s) => <li key={s.key} className="flex items-center gap-1.5"><span aria-hidden className="size-2.5 rounded-[2px]" style={{ background: s.color }} />{s.name}</li>)}
      </ul>
      <div className="h-52" role="img" aria-label={summary}>
        <ResponsiveContainer width="100%" height="100%" minWidth={0}>
          <BarChart data={data} margin={{ left: -18, right: 4, top: 4 }} barCategoryGap="22%" accessibilityLayer={false}>
            <CartesianGrid vertical={false} stroke="var(--color-line)" />
            <XAxis dataKey={x} tickFormatter={format} minTickGap={28} {...axis} />
            <YAxis allowDecimals={false} {...axis} />
            <Tooltip cursor={{ fill: "var(--color-raised)" }} labelFormatter={(v) => format(String(v))} isAnimationActive={false}
              contentStyle={{ background: "var(--color-raised)", border: "1px solid var(--color-line)", borderRadius: 3 }} itemStyle={{ color: "var(--color-ink)" }} labelStyle={{ color: "var(--color-soft)" }} />
            {series.map((s) => <Bar key={s.key} dataKey={s.key} name={s.name} stackId="a" fill={s.color} stroke="var(--color-panel)" strokeWidth={1} isAnimationActive={false} maxBarSize={28} />)}
          </BarChart>
        </ResponsiveContainer>
      </div>
      <details className="mt-1 text-xs text-soft"><summary className="cursor-pointer">Show as table</summary>
        <div className="mt-2 max-h-56 overflow-auto"><table className="w-full"><thead><tr><th className="th">Time</th>{series.map((s) => <th key={s.key} className="th">{s.name}</th>)}</tr></thead>
          <tbody>{data.map((d) => <tr key={String(d[x])} className="border-t border-line"><td className="px-3 py-1">{format(String(d[x]))}</td>{series.map((s) => <td key={s.key} className="px-3 py-1 tabular-nums">{d[s.key]}</td>)}</tr>)}</tbody></table></div>
      </details>
    </figure>
  );
}

export function RankedBars({ rows }: { rows: { key: string; name: React.ReactNode; count: number }[] }) {
  const max = Math.max(1, ...rows.map((r) => r.count));
  return (
    <ul className="space-y-2.5 px-4 pb-4">
      {rows.map((r) => <li key={r.key}><div className="mb-1 flex justify-between gap-3"><span className="min-w-0 truncate">{r.name}</span><span className="tabular-nums">{r.count}</span></div>
        <div className="h-1.5 rounded-[2px] bg-raised"><div className="h-full rounded-[2px] bg-[#338ced]" style={{ width: `${(r.count / max) * 100}%` }} /></div></li>)}
    </ul>
  );
}
