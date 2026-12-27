// Applies db/migrations/*.sql in order, once each. Usage: DATABASE_URL=... npm run db:migrate
import { readdir, readFile } from "node:fs/promises";
import pg from "pg";

const url = process.env.DATABASE_URL;
if (!url) { console.error("Set DATABASE_URL first."); process.exit(1); }
const db = new pg.Client({ connectionString: url });
await db.connect();
await db.query("create table if not exists schema_migrations (name text primary key, applied_at timestamptz not null default now())");
const done = new Set((await db.query("select name from schema_migrations")).rows.map((r) => r.name));
const dir = new URL("../db/migrations/", import.meta.url);
for (const name of (await readdir(dir)).filter((f) => f.endsWith(".sql")).sort()) {
  if (done.has(name)) continue;
  await db.query("begin");
  try {
    await db.query(await readFile(new URL(name, dir), "utf8"));
    await db.query("insert into schema_migrations (name) values ($1)", [name]);
    await db.query("commit");
    console.log(`Applied ${name}`);
  } catch (e) { await db.query("rollback"); console.error(`${name} failed: ${e.message}`); process.exit(1); }
}
await db.end();
console.log("Database is up to date.");
