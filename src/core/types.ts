export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof SEVERITIES)[number];
export const EVENT_SEVERITIES = [...SEVERITIES, "informational"] as const;
export type EventSeverity = (typeof EVENT_SEVERITIES)[number];

/** Where an event came from: pushed by a Wazuh collector, or uploaded by a person as a log file. */
export const ORIGINS = ["wazuh", "import"] as const;
export type Origin = (typeof ORIGINS)[number];

/** New accounts start as "pending" and see nothing until an admin gives them a role. */
export const ROLES = ["pending", "viewer", "analyst", "admin"] as const;
export type Role = (typeof ROLES)[number];

export const LOG_SOURCES = ["auth", "endpoint", "file", "malware", "firewall", "web", "dns", "cloud", "other"] as const;
export type LogSource = (typeof LOG_SOURCES)[number];

export const ACTIONS = [
  "login_success", "login_failure", "access_denied", "privilege_change", "process_start", "file_change", "malware",
  "vulnerability", "conn_allowed", "conn_blocked", "http_request", "dns_query", "other",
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
export const AGENT_STATUSES = ["active", "disconnected", "pending", "never_connected"] as const;
export type AgentStatus = (typeof AGENT_STATUSES)[number];

/** One normalized security event, whatever produced it. */
export type NewEvent = {
  source_id: string;
  origin: Origin;
  ts: string;
  source: LogSource;
  action: Action;
  severity: EventSeverity;
  rule_id: string | null;
  rule_title: string | null;
  mitre: string[];
  agent_id: string | null;
  host: string;
  user_name: string | null;
  src_ip: string | null;
  country: string | null;
  dest_ip: string | null;
  dest_port: number | null;
  domain: string | null;
  process_name: string | null;
  file_path: string | null;
  file_hash: string | null;
  message: string;
  raw: unknown;
};
export type LogEvent = NewEvent & { id: number; received_at: string };

export type Alert = {
  id: string; detector: "wazuh" | "nigran"; rule_id: string; title: string; entity: string;
  severity: Severity; original_severity: Severity; status: AlertStatus; origin: Origin;
  agent_id: string | null; host: string | null; user_name: string | null; src_ip: string | null; mitre: string[];
  event_count: number; first_seen: string; last_seen: string; created_at: string;
  assignee_id: string | null; incident_id: number | null; acknowledged_at: string | null; resolved_at: string | null;
};

export type Incident = {
  id: number; title: string; summary: string; severity: Severity; priority: Priority; status: IncidentStatus;
  assignee_id: string | null; created_by: string | null; created_at: string; resolved_at: string | null; resolution: string | null;
};
export type IncidentEntry = { id: number; incident_id: number; actor_id: string | null; actor_name: string; kind: string; body: string; ts: string };
export type AuditEntry = { id: number; ts: string; actor_name: string; action: string; target: string; detail: string };

export type Agent = {
  id: string; name: string; ip: string | null; os_platform: string | null; os_name: string | null; os_version: string | null;
  version: string | null; status: AgentStatus; groups: string[]; enrolled_at: string | null; last_keepalive: string | null; synced_at: string;
};
export type Vulnerability = {
  id: number; agent_id: string; agent_name: string; cve: string; severity: Severity | "unrated"; score: number | null;
  package: string; package_version: string; description: string; reference: string | null; detected_at: string | null;
};
export type Indicator = {
  id: string; type: IndicatorType; value: string; score: number; classification: Classification; note: string; active: boolean; created_at: string;
};
export type Collector = {
  id: string; name: string; created_at: string; revoked_at: string | null; last_seen_at: string | null; interval_seconds: number;
  wazuh_version: string | null; version: string | null; last_error: string | null; last_error_at: string | null; events_received: number;
};
export type Profile = { id: string; email: string; name: string; role: Role; created_at: string };
export type Actor = { id: string; name: string; email: string; role: Role };

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}
