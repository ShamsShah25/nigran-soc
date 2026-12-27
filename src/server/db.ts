import "server-only";
import { attachDatabasePool } from "@vercel/functions";
import pg from "pg";
import { ApiError } from "@/core/types";

let pool: pg.Pool | null = null;

export function getPool() {
  if (pool) return pool;
  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) throw new ApiError(503, "The database isn't configured on this deployment.");
  pool = new pg.Pool({ connectionString, max: 6, idleTimeoutMillis: 5_000, connectionTimeoutMillis: 15_000 });
  pool.on("error", (e) => console.error("Idle database connection failed", e.message));
  attachDatabasePool(pool);
  return pool;
}

// Timestamps leave as ISO strings and 64-bit counts as numbers. Set per query so sign-in keeps its own types.
const types = {
  getTypeParser: ((oid: number, format?: "text") =>
    oid === 1184 ? (v: string) => new Date(v).toISOString()
    : oid === 20 || oid === 1700 ? Number
    : pg.types.getTypeParser(oid, format)) as typeof pg.types.getTypeParser,
};

export type Db = pg.Pool | pg.PoolClient;

export async function rows<T extends object = Record<string, unknown>>(db: Db, text: string, values: unknown[] = []): Promise<T[]> {
  return (await db.query({ text, values, types })).rows as T[];
}
export const one = async <T extends object>(db: Db, text: string, values: unknown[] = []) => (await rows<T>(db, text, values))[0] ?? null;

export async function transaction<T>(db: pg.Pool, work: (tx: pg.PoolClient) => Promise<T>): Promise<T> {
  const tx = await db.connect();
  try {
    await tx.query("begin");
    const result = await work(tx);
    await tx.query("commit");
    return result;
  } catch (e) {
    await tx.query("rollback").catch(() => {});
    throw e;
  } finally { tx.release(); }
}
