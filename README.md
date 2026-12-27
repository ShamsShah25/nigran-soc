# Nigran SOC

A security operations platform for real Windows and Linux machines. [Wazuh](https://wazuh.com) collects and inspects the logs. Nigran stores its findings, spots attacks that only show up across many events, and gives a team one place to investigate them. *Nigran* is Urdu for "one who keeps watch".

**Site:** https://nigran-soc.vercel.app (accounts need approval by an admin)

![Overview page](docs/dashboard.png)

*Screenshots were taken with test data sent through the real connector. The app has no built-in sample data.*

## Status

| Part | State |
| --- | --- |
| Website, database, sign-in, roles, incidents | Working and tested against Postgres |
| Connector, from Wazuh to Nigran | Tested against a stand-in that follows Wazuh's documented formats |
| A live Wazuh server and real endpoints | **Not connected yet.** Until one is, nothing is being monitored, and the site says so |
| VirusTotal and AbuseIPDB | Built and tested with stand-in answers. Needs your API keys |

## How it works

```mermaid
flowchart LR
  E1[Windows endpoints] -->|Wazuh agent| W
  E2[Linux endpoints] -->|Wazuh agent| W
  subgraph S[Your Wazuh server]
    W[Wazuh manager and indexer] --> C[Nigran connector]
  end
  C -->|HTTPS out, collector token| I[/api/ingest on Vercel/]
  I --> N[Normalize, drop duplicates, correlate]
  N --> DB[(Neon Postgres)]
  B[Analyst's browser] -->|session cookie| A[API with role checks] --> DB
  A -->|on request| T[VirusTotal and AbuseIPDB]
```

- **The connector calls out. Nothing calls in.** Wazuh stays closed to the internet, and its passwords stay on its own server.
- **Nothing is counted twice.** Each event is stored under Wazuh's own document ID, which the database keeps unique. The connector can safely resend.
- **Nothing is skipped.** The connector moves its read position only after Nigran confirms a batch, and re-reads the last 15 minutes for late findings.
- **"Connected" means connected.** The site shows it only while a collector is reporting. It says so when one stops, or when Wazuh itself is failing.

### Why correlation rules

Wazuh 5 judges each event alone: its documentation notes that an SSH brute force arrives as a run of separate `low` findings. Nigran's nine rules read across events and raise one alert for the attack: brute force, brute force followed by access, password spray, sign-ins from two countries, off-hours admin sign-in, repeated denied access, port scan, web attack patterns and indicator matches.

## What it covers

| Area | Where the data comes from |
| --- | --- |
| Failed sign-ins, suspicious processes, file integrity, malware | Wazuh findings, using the rules enabled on your Wazuh server |
| Endpoint list, health and last check-in | Wazuh manager API |
| Vulnerabilities | Wazuh's vulnerability index, re-read every 6 hours |
| Alerts | Wazuh findings from `low` up, grouped by rule and target, plus the correlation rules |
| Incidents | Your team: assign, set severity, link alerts, add notes, resolve. History can't be edited, even by the site |
| Reputation | Your logs and indicators, plus VirusTotal and AbuseIPDB |

Log files can also be imported by hand. Those events are marked **Imported**.

## Set it up

### 1. Database

Create a project on [Neon](https://neon.com), then, using the owner's connection string:

```bash
npm install
DATABASE_URL="postgres://OWNER..." npm run db:migrate
```

Run [`db/app-role.sql`](db/app-role.sql) in Neon's SQL editor with a password of your own, and use that role for the site.

### 2. Website

| Variable | Needed | Value |
| --- | --- | --- |
| `DATABASE_URL` | Yes | Neon's pooled connection string for `nigran_app` |
| `BETTER_AUTH_SECRET` | Yes | `openssl rand -base64 48` |
| `BETTER_AUTH_URL` | Outside Vercel | The site's address |
| `VIRUSTOTAL_API_KEY` | No | From your VirusTotal profile |
| `ABUSEIPDB_API_KEY` | No | From your AbuseIPDB account |
| `EVENT_RETENTION_DAYS` | No | Default 30 |

Locally, copy `.env.example` to `.env.local` and run `npm run dev`. On Vercel, add them under **Settings > Environment Variables** for **Production**, then redeploy.

### 3. First admin

Create an account on the site, then:

```bash
DATABASE_URL="postgres://..." npm run user:role -- you@example.com admin
```

After that, approve people in **Settings**.

### 4. Wazuh and the connector

Follow [`connector/README.md`](connector/README.md).

## What it costs to run

A collector that reports every 30 seconds keeps the database awake all day. Neon's free plan includes 100 compute-hours a month, and its smallest size uses a quarter of one per hour, so the allowance lasts about 400 hours, or 16 to 17 days. Choose one:

- **Free:** set `INTERVAL_SECONDS=900`. The database can sleep between reports, but events arrive up to 15 minutes late.
- **Near real time:** use Neon's paid plan. Check [its pricing](https://neon.com/pricing) first.

Free storage is 1 GB, so keep `EVENT_RETENTION_DAYS` modest.

## Development

```bash
npm run lint
npm run typecheck
TEST_DATABASE_URL=postgres://localhost/nigran_test npm test    # wipes that database
python3 -W ignore -m unittest discover connector
```

Without `TEST_DATABASE_URL`, the database tests are skipped.

| Folder | Contents |
| --- | --- |
| `connector` | The program that runs beside Wazuh, its tests and setup guide |
| `db` | Schema and database role |
| `src/core` | Types, permissions, the Wazuh normalizer, correlation rules, log parsers |
| `src/server` | Database, sign-in, ingestion, threat intelligence, business rules |
| `src/app`, `src/components`, `src/lib` | Pages, API routes and interface |

### Security

- Passwords and sessions are handled by [Better Auth](https://better-auth.com). Sign-in attempts are limited, and sessions are checked against the database on every request.
- New accounts see nothing until an admin approves them. Nobody can choose their own role.
- Collector tokens are random, stored only as hashes, shown once and can be revoked.
- The website's database role can't create tables or change the audit history.
- API keys stay on the server. Private and reserved addresses are never sent to outside services.
- All input is validated, all SQL is parameterized, log text is always shown as text, and CSV exports are guarded against formula injection.

## Known limits

- Email addresses aren't verified and there is no password reset or multi-factor sign-in yet. An admin should confirm who someone is before approving them.
- It investigates and records. It doesn't block addresses or isolate machines.
- There are no email or chat notifications.
- The two-countries rule needs events that carry a country.
- VirusTotal's free API is limited to 4 lookups a minute and 500 a day, and isn't allowed in commercial products.
- The interface refreshes every 10 to 15 seconds while a tab is open. It isn't a live stream.
