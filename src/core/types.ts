export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof SEVERITIES)[number];

/** Where a record came from. Simulated and collected data are never mixed in one detection. */
export const ORIGINS = ["simulated", "collected"] as const;
export type Origin = (typeof ORIGINS)[number];

/** New accounts start as "pending" and see nothing until an admin gives them a role. */
export const ROLES = ["pending", "viewer", "analyst", "admin"] as const;
export type Role = (typeof ROLES)[number];

export const LOG_SOURCES = ["auth", "firewall", "web", "endpoint", "dns"] as const;
export type LogSource = (typeof LOG_SOURCES)[number];

export const ACTIONS = [
  "login_success", "login_failure", "access_denied", "conn_allowed", "conn_blocked",
  "http_request", "dns_query", "process_start", "privilege_change", "other",
] as const;
export type Action = (typeof ACTIONS)[number];

export const ALERT_STATUSES = ["new", "investigating", "resolved", "false_positive"] as const;
export type AlertStatus = (typeof ALERT_STATUSES)[number];

export const INCIDENT_STATUSES = ["open", "investigating", "contained", "resolved"] as const;
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];

export const PRIORITIES = ["P1", "P2", "P3", "P4"] as const;
export type Priority = (typeof PRIORITIES)[number];

export const INDICATOR_TYPES = ["ip", "domain", "hash"] as const;
export type IndicatorType = (typeof INDICATOR_TYPES)[number];

export const CLASSIFICATIONS = [
  "command_and_control", "brute_force_source", "phishing", "malware", "scanner", "anonymizer", "other",
] as const;
export type Classification = (typeof CLASSIFICATIONS)[number];

export type LogEvent = {
  id: string;
  ts: string;
  origin: Origin;
  source: LogSource;
  host: string;
  action: Action;
  user_name: string | null;
  src_ip: string | null;
  country: string | null;
  dest_port: number | null;
  domain: string | null;
  message: string;
  raw: string;
};

export type Alert = {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  status: AlertStatus;
  origin: Origin;
  entity: string;
  src_ip: string | null;
  user_name: string | null;
  host: string | null;
  evidence_ids: string[];
  event_count: number;
  first_seen: string;
  last_seen: string;
  assignee_id: string | null;
  incident_id: string | null;
  acknowledged_at: string | null;
  resolved_at: string | null;
};

export type Incident = {
  id: string;
  number: number;
  title: string;
  summary: string;
  priority: Priority;
  status: IncidentStatus;
  origin: Origin;
  assignee_id: string | null;
  created_by: string | null;
  created_at: string;
  resolved_at: string | null;
  resolution: string | null;
};

export type IncidentEntry = {
  id: string;
  incident_id: string;
  actor_id: string | null;
  actor_name: string;
  kind: "created" | "note" | "status" | "assignment" | "priority" | "alert";
  body: string;
  ts: string;
};

export type Indicator = {
  id: string;
  type: IndicatorType;
  value: string;
  score: number;
  classification: Classification;
  note: string;
  origin: Origin;
  active: boolean;
  created_at: string;
};

export type Profile = { id: string; email: string; name: string; role: Role; created_at: string };

export type Tables = {
  events: LogEvent;
  alerts: Alert;
  incidents: Incident;
  incident_entries: IncidentEntry;
  indicators: Indicator;
  profiles: Profile;
};
