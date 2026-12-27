import { assertSameOrigin, respond } from "@/server/http";
import { clearSession } from "@/server/session";

export const POST = (req: Request) => respond(async () => {
  assertSameOrigin(req);
  await clearSession();
  return { ok: true };
});
