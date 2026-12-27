# Nigran SOC

A security operations workspace. It takes in logs, runs nine detection rules over them, and gives a team the tools to triage alerts, work incidents, look up indicators and report on the results. *Nigran* is Urdu for "one who keeps watch".

**Live demo:** https://nigran-soc.vercel.app (no account needed)

![Overview page with open alerts, a timeline of detections and event volume](docs/dashboard.png)

## What is real and what is simulated

Every event, alert, incident and indicator is marked **Simulated** or **Collected**, and the two never mix inside one detection.

- **Simulated** data comes from the built-in generator. It uses only addresses reserved for documentation (RFC 5737) and `.example` domains.
- **Collected** data comes from log files someone imported, or logs a script sent to the API. Incidents opened by hand and indicators people add are also marked Collected.
- The detection rules are real code and treat both the same way.

This is not a real-time monitor. Nothing is collected until something sends it, and rules run when events arrive.

## Features

| Area | What it does |
| --- | --- |
| Overview | Open alerts by severity, a timeline with one lane per rule, event volume, top hostile sources, and when each log source last reported |
| Detections | Brute force, brute force followed by access, password spray, sign-ins from two countries, off-hours admin sign-in, repeated denied access, port scan, web attack patterns, indicator matches. Mapped to MITRE ATT&CK |
| Logs | Import of Linux `auth.log`, Nginx and Apache access logs, and JSON lines. Search, filters, paging, CSV export |
| Alerts | Severity, status, assignee, evidence, the reason the rule fired and suggested response |
| Incidents | Open from an alert or by hand, prioritise, assign, add notes, contain, resolve. The timeline is append-only |
| Threat intel | Indicator list, and reputation lookup based on that list and your own logs |
| Reports | Alerts per day, by rule and by status, time to acknowledge, time to resolve, false positive rate |
| Access | Email sign-in, with pending, viewer, analyst and admin roles |

| Alert | Incident |
| --- | --- |
| ![Alert detail with evidence](docs/alert.png) | ![Incident timeline](docs/incident.png) |

## Run it

Needs Node.js 22 or later.

```bash
npm install
npm run dev
```

Open http://localhost:3000 and choose **Open the demo**. The demo needs no setup.

Checks: `npm run lint`, `npm run typecheck`, `npm test`, `npm run build`.

## Turn on accounts and a shared database

1. Create a project at [console.firebase.google.com](https://console.firebase.google.com). The free plan is enough.
2. In **Authentication**, turn on **Email/Password**.
3. In **Firestore Database**, create a database in production mode. Open its **Rules** tab, paste in [`firestore.rules`](firestore.rules) and publish.
4. In **Project settings**, add a web app. Copy `apiKey` and `projectId` into `.env.local`:

   | Variable | Value |
   | --- | --- |
   | `FIREBASE_API_KEY` | `apiKey` from the web app config |
   | `FIREBASE_PROJECT_ID` | `projectId` from the web app config |

5. Start the app and create your account. It starts as *pending*.
6. Make yourself the first admin: in Firestore, open `profiles`, find your document and change `role` to `admin`. After that, manage roles in **Settings**.

On Vercel, add the same two variables under **Settings > Environment Variables** and redeploy.

Neither value is a secret. **Never add a service account key**: the app doesn't use one.

### Send logs from a script

Create a separate account for the collector, give it the analyst role, then:

```bash
TOKEN=$(curl -s "https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=$FIREBASE_API_KEY" \
  -H 'content-type: application/json' \
  -d "{\"email\":\"$COLLECTOR_EMAIL\",\"password\":\"$COLLECTOR_PASSWORD\",\"returnSecureToken\":true}" | jq -r .idToken)

tail -n 500 /var/log/auth.log | jq -Rs '{content: .}' \
  | curl -s https://YOUR-SITE/api/events -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d @-
```

Tokens last an hour. Send only new lines each time, because sending a line twice stores it twice.

## Architecture

```mermaid
flowchart LR
  UI[React pages] -->|demo| R1[Router and SocService in the browser]
  R1 --> M[(MemoryStore and localStorage)]
  UI -->|account| API[Next.js API routes]
  API --> R2[Router and SocService on the server]
  R2 --> F[(FirestoreStore)]
  API --> A[Firebase Authentication]
  F --> DB[(Firestore with security rules)]
```

| Folder | Contents |
| --- | --- |
| `src/core` | Framework-free logic: types, detection rules, parsers, simulator, permissions, service, router |
| `src/server` | Firebase REST adapter, session cookies, HTTP helpers |
| `src/app` | Pages and API routes |
| `src/components`, `src/lib` | Interface parts and browser-side state |
| `tests` | Unit and workflow tests |

### Decisions

- **One service, two stores.** The demo and the server run the same router, validation and role checks. The demo therefore behaves like the product instead of being a mock-up.
- **No service account.** The server calls Firestore with the signed-in person's own token, so the database checks every request against `firestore.rules` even if the API has a bug. It also means there is no powerful secret to leak.
- **Events share documents, 200 at a time.** Firestore charges per document read. Batching turns a week of about 1,000 events into a handful of reads.
- **Searching happens in the API.** Firestore has no text search. This suits thousands of events, not millions.
- **Detection is a pure function.** The same events always give the same result, which makes rules easy to test.
- **New accounts start with no access.** Anyone can sign up, so an admin has to let them in.

### Security

- Tokens are kept in `HttpOnly`, `SameSite=Lax` cookies, and are `Secure` in production.
- ID tokens are verified on every request against Google's public keys.
- Writes that use cookies must come from the same site.
- All input is validated with Zod. Log text is always shown as text, and CSV exports are guarded against formula injection.
- Responses carry a Content Security Policy. It still allows inline scripts, which Next.js needs for static pages.

## Known limits

- Logs are pushed in. There is no agent, syslog listener or live stream.
- No outside threat feed or IP location service is connected. The two-countries rule only works on events that already carry a country.
- Free Firestore quotas apply, and one import is limited to 2,000 events.
- Rule thresholds are fixed in code.
- There are no email or chat notifications, no multi-factor sign-in and no password reset screen.
- Uploading the same file twice stores it twice.

## Ideas for later

A small forwarding agent, editable thresholds, threat feed import, notifications, and a log store built for search such as OpenSearch or ClickHouse.
