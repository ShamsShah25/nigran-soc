import "server-only";
import { headers } from "next/headers";
import { ApiError, type Actor, type Role } from "@/core/types";
import { getAuth } from "./auth";

/** Reads the session from the database every time, so a removed role or a sign-out takes effect at once. */
export async function requireActor(): Promise<Actor> {
  const session = await getAuth().api.getSession({ headers: await headers() });
  if (!session) throw new ApiError(401, "Sign in to continue.");
  const { id, name, email, role } = session.user;
  return { id, name, email, role: role as Role };
}
