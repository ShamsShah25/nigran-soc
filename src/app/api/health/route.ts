import { getPool } from "@/server/db";

export const dynamic = "force-dynamic";

/** Public, so it says only whether the site can do its job. */
export async function GET() {
  const auth = (process.env.BETTER_AUTH_SECRET?.length ?? 0) >= 32;
  const database = await (async () => { await getPool().query("select 1 from schema_migrations limit 1"); return true; })().catch(() => false);
  return Response.json({ status: auth && database ? "ok" : "unavailable", database, sign_in: auth }, { status: auth && database ? 200 : 503, headers: { "cache-control": "no-store" } });
}
