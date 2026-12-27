import "server-only";
import { z } from "zod";
import {
  ACTIONS, ALERT_STATUSES, ApiError, CLASSIFICATIONS, EVENT_SEVERITIES, INCIDENT_STATUSES, INDICATOR_TYPES, LOG_SOURCES, ORIGINS, PRIORITIES, ROLES, SEVERITIES,
} from "@/core/types";
import { isIP } from "node:net";
import { kindOf } from "./intel";
import type { SocService } from "./service";

const origin = z.enum(["all", ...ORIGINS]).default("all");
const page = z.coerce.number().int().min(1).max(2000).default(1);
const hours = z.coerce.number().int().min(1).max(8760).default(24);
const q = z.string().trim().max(200).optional();
const uuid = z.uuid();
const person = z.string().min(1).max(128);
const agent = z.string().max(50).optional();
const severity = z.enum(SEVERITIES);

const indicator = z.object({
  type: z.enum(INDICATOR_TYPES), value: z.string().trim().toLowerCase().min(3).max(253), score: z.coerce.number().int().min(0).max(100),
  classification: z.enum(CLASSIFICATIONS), note: z.string().trim().max(500).default(""),
}).refine((v) => (v.type === "ip" ? !!isIP(v.value) : kindOf(v.value) === v.type), { message: "The value doesn't look like the type you chose.", path: ["value"] });

export function parse<T extends z.ZodType>(schema: T, input: unknown): z.infer<T> {
  const r = schema.safeParse(input);
  if (r.success) return r.data;
  const issue = r.error.issues[0];
  throw new ApiError(400, `${issue.path.join(".") || "Request"}: ${issue.message}`);
}

/** Checks every input, then hands it to the service, which checks the caller's role. */
export async function dispatch(s: SocService, method: string, url: URL, body: unknown): Promise<unknown> {
  const parts = url.pathname.replace(/^\/api\//, "").split("/").filter(Boolean);
  const query = Object.fromEntries([...url.searchParams].filter(([, v]) => v !== ""));
  const [root, key, sub] = parts;
  const id = () => parse(uuid, key), number = () => parse(z.coerce.number().int().positive().max(2_000_000_000), key);

  switch (`${method} ${root}${key ? "/:id" : ""}${sub ? `/${sub}` : ""}`) {
    case "GET overview": { const f = parse(z.object({ hours, origin }), query); return s.overview(f.hours, f.origin); }
    case "GET connection": return s.connection();
    case "GET report": { const f = parse(z.object({ days: z.coerce.number().int().min(1).max(90).default(7), origin }), query); return s.report(f.days, f.origin); }
    case "GET events": return s.events(parse(z.object({ q, source: z.enum(LOG_SOURCES).optional(), action: z.enum(ACTIONS).optional(), severity: z.enum(EVENT_SEVERITIES).optional(), agent, origin, hours, page }), query));
    case "POST events": return s.importLogs(parse(z.object({ content: z.string().min(1).max(3_000_000) }), body).content);
    case "GET alerts": return s.alerts(parse(z.object({ q, origin, page, agent, severity: severity.optional(), rule: z.string().max(100).optional(), status: z.enum(["open", ...ALERT_STATUSES]).optional() }), query));
    case "GET alerts/:id": return s.alert(id());
    case "PATCH alerts/:id": return s.updateAlert(id(), parse(z.object({ status: z.enum(ALERT_STATUSES).optional(), severity: severity.optional(), assignee_id: person.nullable().optional() }).strict(), body));
    case "GET incidents": return s.incidents(parse(z.object({ status: z.enum(INCIDENT_STATUSES).optional() }), query));
    case "POST incidents": return s.createIncident(parse(z.object({
      title: z.string().trim().min(3).max(160), summary: z.string().trim().max(4000).default(""), priority: z.enum(PRIORITIES), severity, alert_id: uuid.optional(),
    }), body));
    case "GET incidents/:id": return s.incident(number());
    case "PATCH incidents/:id": return s.updateIncident(number(), parse(z.object({
      status: z.enum(INCIDENT_STATUSES).optional(), priority: z.enum(PRIORITIES).optional(), severity: severity.optional(), assignee_id: person.nullable().optional(), resolution: z.string().max(2000).optional(),
    }).strict(), body));
    case "POST incidents/:id/notes": return s.addNote(number(), parse(z.object({ body: z.string().trim().min(1).max(4000) }), body).body);
    case "POST incidents/:id/alerts": return s.addAlert(number(), parse(z.object({ alert_id: uuid }), body).alert_id);
    case "GET agents": return s.agents();
    case "GET vulnerabilities": return s.vulnerabilities(parse(z.object({ q, agent, page, severity: z.enum([...SEVERITIES, "unrated"]).optional() }), query));
    case "GET indicators": return s.indicators(parse(z.object({ q, type: z.enum(INDICATOR_TYPES).optional() }), query));
    case "POST indicators": return s.addIndicator(parse(indicator, body));
    case "PATCH indicators/:id": return s.setIndicator(id(), parse(z.object({ active: z.boolean() }).strict(), body).active);
    case "GET lookup": return s.lookup(parse(z.object({ value: z.string().trim().min(3).max(253) }), query).value, false);
    case "POST lookup": return s.lookup(parse(z.object({ value: z.string().trim().min(3).max(253) }), body).value, true);
    case "GET people": return s.people();
    case "PATCH people/:id": return s.setRole(parse(person, decodeURIComponent(key)), parse(z.object({ role: z.enum(ROLES) }).strict(), body).role);
    case "GET collectors": return s.collectors();
    case "POST collectors": return s.createCollector(parse(z.object({ name: z.string().trim().min(2).max(60) }), body).name);
    case "DELETE collectors/:id": return s.revokeCollector(id());
    case "GET history": return s.history();
    default: throw new ApiError(404, "No such endpoint.");
  }
}
