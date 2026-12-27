-- Accounts. Table and column names are the ones Better Auth expects.
create table "user" ("id" text not null primary key, "name" text not null, "email" text not null unique, "emailVerified" boolean not null, "image" text, "createdAt" timestamptz default CURRENT_TIMESTAMP not null, "updatedAt" timestamptz default CURRENT_TIMESTAMP not null, "role" text not null default 'pending' check ("role" in ('pending','viewer','analyst','admin')));

create table "session" ("id" text not null primary key, "expiresAt" timestamptz not null, "token" text not null unique, "createdAt" timestamptz default CURRENT_TIMESTAMP not null, "updatedAt" timestamptz not null, "ipAddress" text, "userAgent" text, "userId" text not null references "user" ("id") on delete cascade);

create table "account" ("id" text not null primary key, "accountId" text not null, "providerId" text not null, "userId" text not null references "user" ("id") on delete cascade, "accessToken" text, "refreshToken" text, "idToken" text, "accessTokenExpiresAt" timestamptz, "refreshTokenExpiresAt" timestamptz, "scope" text, "password" text, "createdAt" timestamptz default CURRENT_TIMESTAMP not null, "updatedAt" timestamptz not null);

create table "verification" ("id" text not null primary key, "identifier" text not null, "value" text not null, "expiresAt" timestamptz not null, "createdAt" timestamptz default CURRENT_TIMESTAMP not null, "updatedAt" timestamptz default CURRENT_TIMESTAMP not null);

create table "rateLimit" ("id" text not null primary key, "key" text not null unique, "count" integer not null, "lastRequest" bigint not null);

create index "session_userId_idx" on "session" ("userId");

create index "account_userId_idx" on "account" ("userId");

create index "verification_identifier_idx" on "verification" ("identifier");

-- Collectors push telemetry with a token. Only its SHA-256 hash is stored.
create table collectors (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  token_hash text not null unique,
  created_by text references "user"(id) on delete set null,
  created_at timestamptz not null default now(),
  revoked_at timestamptz,
  last_seen_at timestamptz,
  interval_seconds int not null default 60,
  wazuh_version text,
  version text,
  last_error text,
  last_error_at timestamptz,
  events_received bigint not null default 0
);

create table agents (
  id text primary key,
  name text not null,
  ip text,
  os_platform text,
  os_name text,
  os_version text,
  version text,
  status text not null check (status in ('active','disconnected','pending','never_connected')),
  groups text[] not null default '{}',
  enrolled_at timestamptz,
  last_keepalive timestamptz,
  synced_at timestamptz not null default now(),
  removed_at timestamptz
);

create table events (
  id bigint generated always as identity primary key,
  -- The document id Wazuh gave it, or a hash of the line for imports. This is what stops duplicates.
  source_id text not null unique,
  origin text not null check (origin in ('wazuh','import')),
  ts timestamptz not null,
  received_at timestamptz not null default now(),
  source text not null,
  action text not null,
  severity text not null check (severity in ('critical','high','medium','low','informational')),
  rule_id text,
  rule_title text,
  mitre text[] not null default '{}',
  agent_id text,
  host text not null,
  user_name text,
  src_ip text,
  country text,
  dest_ip text,
  dest_port int,
  domain text,
  process_name text,
  file_path text,
  file_hash text,
  message text not null,
  raw jsonb not null
);
create index events_ts on events (ts desc);
create index events_received on events (received_at);
create index events_src_ip on events (src_ip, ts desc) where src_ip is not null;
create index events_user on events (user_name, ts desc) where user_name is not null;
create index events_agent on events (agent_id, ts desc);
create index events_domain on events (domain) where domain is not null;

create table incidents (
  id int generated always as identity (start with 1001) primary key,
  title text not null,
  summary text not null default '',
  severity text not null check (severity in ('critical','high','medium','low')),
  priority text not null check (priority in ('P1','P2','P3','P4')),
  status text not null default 'open' check (status in ('open','investigating','contained','resolved')),
  assignee_id text references "user"(id) on delete set null,
  created_by text references "user"(id) on delete set null,
  created_at timestamptz not null default now(),
  resolved_at timestamptz,
  resolution text
);

create table alerts (
  id uuid primary key default gen_random_uuid(),
  detector text not null check (detector in ('wazuh','nigran')),
  rule_id text not null,
  title text not null,
  entity text not null,
  severity text not null check (severity in ('critical','high','medium','low')),
  original_severity text not null,
  status text not null default 'new' check (status in ('new','investigating','resolved','false_positive')),
  origin text not null,
  agent_id text,
  host text,
  user_name text,
  src_ip text,
  mitre text[] not null default '{}',
  event_count int not null default 0,
  first_seen timestamptz not null,
  last_seen timestamptz not null,
  created_at timestamptz not null default now(),
  assignee_id text references "user"(id) on delete set null,
  incident_id int references incidents(id) on delete set null,
  acknowledged_at timestamptz,
  resolved_at timestamptz
);
create index alerts_seen on alerts (last_seen desc);
create index alerts_open on alerts (severity) where status in ('new','investigating');
create index alerts_key on alerts (detector, rule_id, entity, last_seen desc);
create index alerts_incident on alerts (incident_id) where incident_id is not null;

create table alert_events (
  alert_id uuid not null references alerts(id) on delete cascade,
  event_id bigint not null references events(id) on delete cascade,
  primary key (alert_id, event_id)
);
create index alert_events_event on alert_events (event_id);

create table incident_entries (
  id bigint generated always as identity primary key,
  incident_id int not null references incidents(id) on delete cascade,
  actor_id text references "user"(id) on delete set null,
  actor_name text not null,
  kind text not null,
  body text not null,
  ts timestamptz not null default now()
);
create index incident_entries_incident on incident_entries (incident_id, ts);

create table audit_log (
  id bigint generated always as identity primary key,
  ts timestamptz not null default now(),
  actor_id text,
  actor_name text not null,
  action text not null,
  target text not null,
  detail text not null default ''
);
create index audit_target on audit_log (target, ts);

-- History can be added to, never rewritten.
create function refuse_change() returns trigger language plpgsql as $$
begin raise exception 'This history is append-only'; end $$;
create trigger audit_append_only before update or delete on audit_log for each row execute function refuse_change();
create trigger entries_append_only before update of actor_name, kind, body, ts, incident_id or delete on incident_entries
  for each row execute function refuse_change();

create table vulnerabilities (
  id bigint generated always as identity primary key,
  agent_id text not null,
  agent_name text not null,
  cve text not null,
  severity text not null check (severity in ('critical','high','medium','low','unrated')),
  score real,
  package text not null,
  package_version text not null default '',
  description text not null default '',
  reference text,
  detected_at timestamptz,
  first_seen timestamptz not null default now(),
  sync_id text not null,
  fixed_at timestamptz,
  unique (agent_id, cve, package, package_version)
);
create index vulnerabilities_open on vulnerabilities (severity) where fixed_at is null;

create table indicators (
  id uuid primary key default gen_random_uuid(),
  type text not null check (type in ('ip','domain','hash')),
  value text not null unique,
  score int not null check (score between 0 and 100),
  classification text not null,
  note text not null default '',
  active boolean not null default true,
  created_by text references "user"(id) on delete set null,
  created_at timestamptz not null default now()
);

-- Outside reputation answers are kept for a day, so the same question isn't spent twice.
create table intel_cache (
  provider text not null,
  value text not null,
  result jsonb not null,
  fetched_at timestamptz not null default now(),
  primary key (provider, value)
);
create table intel_calls (provider text not null, called_at timestamptz not null default now());
create index intel_calls_recent on intel_calls (provider, called_at);
