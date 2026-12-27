import { z } from "zod";
import { getPool } from "@/server/db";
import { readJson, respond } from "@/server/http";
import { authenticateCollector, receivePush } from "@/server/ingest";
import { parse } from "@/server/router";

export const maxDuration = 60;

const schema = z.object({
  kind: z.enum(["events", "agents", "vulnerabilities", "heartbeat"]), items: z.array(z.unknown()).max(2000).default([]),
  interval_seconds: z.number().int().min(5).max(86_400).optional(), wazuh_version: z.string().max(40).optional(), version: z.string().max(20).optional(),
  sync_id: z.string().min(8).max(64).optional(), complete: z.boolean().optional(), error: z.string().max(500).nullable().optional(),
});

/** Where the Wazuh connector sends telemetry. It accepts a collector token only, never a browser session. */
export const POST = (req: Request) => respond(async () => {
  const pool = getPool();
  const collector = await authenticateCollector(pool, req.headers.get("authorization"));
  return receivePush(pool, collector, parse(schema, await readJson(req)));
});
