import { dispatch } from "@/core/router";
import { SocService } from "@/core/service";
import { assertSameOrigin, readJson, respond } from "@/server/http";
import { requireSession } from "@/server/session";

const handle = (req: Request) => respond(async () => {
  assertSameOrigin(req);
  const { actor, store } = await requireSession();
  const body = req.method === "GET" ? undefined : await readJson(req);
  return dispatch(new SocService(store, actor), req.method, new URL(req.url), body);
});

export { handle as GET, handle as POST, handle as PATCH, handle as DELETE };
