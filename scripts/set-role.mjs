// Gives an existing account a role. Usage: DATABASE_URL=... npm run user:role -- someone@example.com admin
import pg from "pg";

const [email, role] = process.argv.slice(2);
if (!process.env.DATABASE_URL || !email || !["pending", "viewer", "analyst", "admin"].includes(role)) {
  console.error("Usage: DATABASE_URL=... npm run user:role -- <email> <pending|viewer|analyst|admin>");
  process.exit(1);
}
const db = new pg.Client({ connectionString: process.env.DATABASE_URL });
await db.connect();
const r = await db.query('update "user" set role = $2 where email = lower($1) returning id', [email, role]);
if (r.rowCount) await db.query("insert into audit_log (actor_name, action, target, detail) values ('Command line', 'role changed', $1, $2)", [`user:${r.rows[0].id}`, role]);
await db.end();
console.log(r.rowCount ? `${email} is now ${role}.` : `No account uses ${email}. Create it on the sign-in page first.`);
process.exit(r.rowCount ? 0 : 1);
