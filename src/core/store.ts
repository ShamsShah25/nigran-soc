import type { Tables } from "./types";

export type Query = {
  eq?: Record<string, string | number | boolean | null>;
  in?: Record<string, readonly (string | number)[]>;
  gte?: Record<string, string>;
  lte?: Record<string, string>;
  search?: { columns: string[]; term: string };
  order?: { column: string; ascending: boolean };
  limit?: number;
  offset?: number;
};

export type Page<T> = { rows: T[]; total: number };

/** The only thing the service knows about persistence. Firestore and the browser demo both implement it. */
export interface Store {
  select<K extends keyof Tables>(table: K, query?: Query): Promise<Page<Tables[K]>>;
  insert<K extends keyof Tables>(table: K, rows: Partial<Tables[K]>[]): Promise<Tables[K][]>;
  update<K extends keyof Tables>(table: K, id: string, patch: Partial<Tables[K]>): Promise<Tables[K] | null>;
  remove<K extends keyof Tables>(table: K, eq: Record<string, string>): Promise<void>;
}
