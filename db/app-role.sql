-- Run once as the database owner, after npm run db:migrate. Put the password you choose in DATABASE_URL.
-- The site uses this role, which can add to the audit history but can't change it or alter any table.
create role nigran_app login password 'CHOOSE-A-LONG-RANDOM-PASSWORD';
grant usage on schema public to nigran_app;
grant select, insert, update, delete on "user", "session", "account", "verification", "rateLimit", collectors, agents, events,
  incidents, alerts, alert_events, vulnerabilities, indicators, intel_cache, intel_calls to nigran_app;
grant select, insert on audit_log, incident_entries to nigran_app;
grant select on schema_migrations to nigran_app;
grant usage, select on all sequences in schema public to nigran_app;
