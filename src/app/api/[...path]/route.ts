import { getPool } from "@/server/db";
import { assertSameOrigin, readJson, respond } from "@/server/http";
import { dispatch } from "@/server/router";
import { SocService } from "@/server/service";
import { requireActor } from "@/server/session";

const handle = (req: Request) => respond(async () => {
  assertSameOrigin(req);
  const actor = await requireActor();
  const body = req.method === "GET" ? undefined : await readJson(req);
  return dispatch(new SocService(getPool(), actor), req.method, new URL(req.url), body);
});

export { handle as GET, handle as POST, handle as PATCH, handle as DELETE };
