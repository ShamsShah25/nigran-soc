import { z } from "zod";
import { ApiError } from "@/core/service";
import { FirestoreStore, passwordAuth } from "@/server/firebase";
import { assertSameOrigin, readJson, respond } from "@/server/http";
import { ensureProfile, setSession } from "@/server/session";

const schema = z.object({ name: z.string().trim().min(2).max(80), email: z.email().max(254), password: z.string().min(10).max(200) });

export const POST = (req: Request) => respond(async () => {
  assertSameOrigin(req);
  const input = schema.safeParse(await readJson(req));
  if (!input.success) throw new ApiError(400, "Enter your name, a valid email and a password of at least 10 characters.");
  const { name, email, password } = input.data;
  const tokens = await passwordAuth("signUp", email, password);
  await ensureProfile(new FirestoreStore(tokens.idToken), tokens.localId, email, name);
  await setSession(tokens);
  return { ok: true };
});
