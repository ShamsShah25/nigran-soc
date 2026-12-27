import type { Page, Query, Store } from "./store";
import type { Tables } from "./types";

export type MemoryState = { [K in keyof Tables]: Tables[K][] };

export const emptyState = (): MemoryState => ({
  events: [], alerts: [], incidents: [], incident_entries: [], indicators: [], profiles: [],
});

type Row = Record<string, unknown>;

function matches(row: Row, q: Query) {
  for (const [k, v] of Object.entries(q.eq ?? {})) if (row[k] !== v) return false;
  for (const [k, v] of Object.entries(q.in ?? {})) if (!v.includes(row[k] as string)) return false;
  for (const [k, v] of Object.entries(q.gte ?? {})) if (String(row[k]) < v) return false;
  for (const [k, v] of Object.entries(q.lte ?? {})) if (String(row[k]) > v) return false;
  if (q.search?.term) {
    const term = q.search.term.toLowerCase();
    if (!q.search.columns.some((c) => String(row[c] ?? "").toLowerCase().includes(term))) return false;
  }
  return true;
}

/** Filtering, sorting and paging in one place, so both stores answer a query identically. */
export function applyQuery<T extends object>(all: T[], q: Query): Page<T> {
  const rows = all.filter((r) => matches(r as Row, q));
  if (q.order) {
    const { column, ascending } = q.order;
    rows.sort((a, b) => {
      const x = (a as Row)[column] as string, y = (b as Row)[column] as string;
      return (x < y ? -1 : x > y ? 1 : 0) * (ascending ? 1 : -1);
    });
  }
  const offset = q.offset ?? 0;
  return { rows: rows.slice(offset, offset + (q.limit ?? 10_000)).map((r) => ({ ...r })), total: rows.length };
}

export class MemoryStore implements Store {
  constructor(public state: MemoryState = emptyState(), private onChange?: (s: MemoryState) => void) {}

  async select<K extends keyof Tables>(table: K, q: Query = {}): Promise<Page<Tables[K]>> {
    return applyQuery(this.state[table], q);
  }

  async insert<K extends keyof Tables>(table: K, input: Partial<Tables[K]>[]) {
    const rows = input.map((r, i) => {
      const row: Row = { id: crypto.randomUUID(), ...r };
      if (table === "incidents") {
        row.number = this.state.incidents.reduce((m, x) => Math.max(m, x.number), 1000) + 1 + i;
      }
      return row as unknown as Tables[K];
    });
    this.state[table].push(...rows);
    this.onChange?.(this.state);
    return rows.map((r) => ({ ...r }));
  }

  async update<K extends keyof Tables>(table: K, id: string, patch: Partial<Tables[K]>) {
    const row = this.state[table].find((r) => r.id === id);
    if (!row) return null;
    Object.assign(row, patch);
    this.onChange?.(this.state);
    return { ...row };
  }

  async remove<K extends keyof Tables>(table: K, eq: Record<string, string>) {
    const keep = this.state[table].filter((r) => !matches(r as Row, { eq }));
    (this.state as Record<string, unknown>)[table] = keep;
    this.onChange?.(this.state);
  }
}
