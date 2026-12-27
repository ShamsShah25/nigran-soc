const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const two = (n: number) => String(n).padStart(2, "0");

export const dayMonth = (ts: string) => { const d = new Date(ts); return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]}`; };
export const clock = (ts: string) => { const d = new Date(ts); return `${two(d.getUTCHours())}:${two(d.getUTCMinutes())}`; };
export const stamp = (ts: string) => `${dayMonth(ts)} ${clock(ts)}`;
export const stampFull = (ts: string) => `${dayMonth(ts)} ${clock(ts)}:${two(new Date(ts).getUTCSeconds())}`;
export const ago = (ts: string) => {
  const m = Math.max(0, Math.round((Date.now() - Date.parse(ts)) / 60_000));
  return m < 1 ? "just now" : m < 60 ? `${m} min ago` : m < 2880 ? `${Math.round(m / 60)} h ago` : `${Math.round(m / 1440)} days ago`;
};
export const duration = (minutes: number | null) =>
  minutes === null ? "No data" : minutes < 90 ? `${Math.round(minutes)} min` : `${(minutes / 60).toFixed(1)} h`;
export const label = (s: string) => { const t = s.replaceAll("_", " ").replace(/^dns\b/, "DNS"); return t[0].toUpperCase() + t.slice(1); };
export const number = (n: number) => n.toLocaleString("en-US");
export const plural = (n: number, one: string, many = `${one}s`) => `${number(n)} ${n === 1 ? one : many}`;

export function downloadCsv(name: string, rows: Record<string, unknown>[]) {
  if (!rows.length) return;
  const cols = Object.keys(rows[0]);
  const cell = (v: unknown) => {
    let s = v === null || v === undefined ? "" : String(v);
    if (/^[=+\-@\t]/.test(s)) s = `'${s}`; // log text is attacker-controlled: stop spreadsheets running it as a formula
    return `"${s.replaceAll('"', '""')}"`;
  };
  const url = URL.createObjectURL(new Blob([[cols.join(","), ...rows.map((r) => cols.map((c) => cell(r[c])).join(","))].join("\n")], { type: "text/csv" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  URL.revokeObjectURL(url);
}
