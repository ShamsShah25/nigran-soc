import { z } from "zod";
import { ApiError } from "@/core/service";
import { passwordAuth } from "@/server/firebase";
import { assertSameOrigin, readJson, respond } from "@/server/http";
import { setSession } from "@/server/session";

const schema = z.object({ email: z.email().max(254), password: z.string().min(1).max(200) });

export const POST = (req: Request) => respond(async () => {
  assertSameOrigin(req);
  const input = schema.safeParse(await readJson(req));
  if (!input.success) throw new ApiError(400, "Enter a valid email and password.");
  await setSession(await passwordAuth("signInWithPassword", input.data.email, input.data.password));
  return { ok: true };
});
