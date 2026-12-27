import { z } from "zod";
import { SCENARIOS, type Scenario } from "./simulator";
import { ApiError, type SocService } from "./service";
import {
  ACTIONS, ALERT_STATUSES, CLASSIFICATIONS, INCIDENT_STATUSES, INDICATOR_TYPES, LOG_SOURCES, PRIORITIES, ROLES, SEVERITIES,
} from "./types";

const origin = z.enum(["all", "simulated", "collected"]).default("all");
const page = z.coerce.number().int().min(1).max(1000).default(1);
const hours = z.coerce.number().int().min(1).max(8760).default(24);
const q = z.string().trim().max(200).optional();
const id = z.string().min(1).max(128);

const IP = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]*:[0-9a-f:]+)$/i;
const DOMAIN = /^([a-z0-9_-]+\.)+[a-z][a-z0-9-]+$/i;
const indicator = z.object({
  type: z.enum(INDICATOR_TYPES), value: z.string().trim().min(3).max(253), score: z.coerce.number().int().min(0).max(100),
  classification: z.enum(CLASSIFICATIONS), note: z.string().trim().max(500).default(""),
}).refine((v) => (v.type === "ip" ? IP.test(v.value) : v.type === "domain" ? DOMAIN.test(v.value) : /^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(v.value)), {
  message: "The value doesn't look like the type you chose.", path: ["value"],
});

function parse<T extends z.ZodType>(schema: T, input: unknown): z.infer<T> {
  const r = schema.safeParse(input);
  if (r.success) return r.data;
  const issue = r.error.issues[0];
  throw new ApiError(400, `${issue.path.join(".") || "Request"}: ${issue.message}`);
}

/** The whole data API. The server route and the in-browser demo both call this, so they can't drift apart. */
export async function dispatch(s: SocService, method: string, url: URL, body: unknown): Promise<unknown> {
  const parts = url.pathname.replace(/^\/api\//, "").split("/").filter(Boolean).map(decodeURIComponent);
  const query = Object.fromEntries([...url.searchParams].filter(([, v]) => v !== ""));
  const [root, key, sub] = parts;
  const route = `${method} ${root}${key ? "/:id" : ""}${sub ? `/${sub}` : ""}`;
  if (key) parse(id, key);

  switch (route) {
    case "GET overview": { const f = parse(z.object({ hours, origin }), query); return s.overview(f.hours, f.origin); }
    case "GET report": { const f = parse(z.object({ days: z.coerce.number().int().min(1).max(90).default(7), origin }), query); return s.report(f.days, f.origin); }
    case "GET events": return s.events(parse(z.object({ q, source: z.enum(LOG_SOURCES).optional(), action: z.enum(ACTIONS).optional(), origin, hours, page }), query));
    case "POST events": return s.importLogs(parse(z.object({ content: z.string().min(1).max(3_000_000) }), body).content);
    case "GET alerts": return s.alerts(parse(z.object({
      q, origin, page, severity: z.enum(SEVERITIES).optional(), rule: z.string().max(60).optional(), status: z.enum(["open", ...ALERT_STATUSES]).optional(),
    }), query));
    case "GET alerts/:id": return s.alert(key);
    case "PATCH alerts/:id": return s.updateAlert(key, parse(z.object({ status: z.enum(ALERT_STATUSES).optional(), assignee_id: id.nullable().optional() }).strict(), body));
    case "GET incidents": return s.incidents(parse(z.object({ origin, status: z.enum(INCIDENT_STATUSES).optional() }), query));
    case "POST incidents": return s.createIncident(parse(z.object({
      title: z.string().trim().min(3).max(160), summary: z.string().trim().max(4000).default(""), priority: z.enum(PRIORITIES), alert_id: id.optional(),
    }), body));
    case "GET incidents/:id": return s.incident(key);
    case "PATCH incidents/:id": return s.updateIncident(key, parse(z.object({
      status: z.enum(INCIDENT_STATUSES).optional(), priority: z.enum(PRIORITIES).optional(), assignee_id: id.nullable().optional(), resolution: z.string().max(2000).optional(),
    }).strict(), body));
    case "POST incidents/:id/notes": return s.addNote(key, parse(z.object({ body: z.string().trim().min(1).max(4000) }), body).body);
    case "GET indicators": return s.indicators(parse(z.object({ q, type: z.enum(INDICATOR_TYPES).optional() }), query));
    case "POST indicators": return s.addIndicator(parse(indicator, body));
    case "PATCH indicators/:id": return s.setIndicator(key, parse(z.object({ active: z.boolean() }).strict(), body).active);
    case "GET lookup": return s.lookup(parse(z.object({ value: z.string().trim().min(3).max(253) }), query).value);
    case "GET people": return s.people();
    case "PATCH people/:id": return s.setRole(key, parse(z.object({ role: z.enum(ROLES) }).strict(), body).role);
    case "POST simulate": return s.simulate(parse(z.object({ scenario: z.enum(Object.keys(SCENARIOS) as [Scenario, ...Scenario[]]) }), body).scenario);
    case "POST sample": return s.loadSample();
    case "DELETE sample": return s.clearSample();
    default: throw new ApiError(404, "No such endpoint.");
  }
}
