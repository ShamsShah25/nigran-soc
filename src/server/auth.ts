import "server-only";
import { betterAuth } from "better-auth";
import { nextCookies } from "better-auth/next-js";
import { ApiError } from "@/core/types";
import { getPool } from "./db";

const create = () => {
  const secret = process.env.BETTER_AUTH_SECRET;
  if (!secret || secret.length < 32) throw new ApiError(503, "Sign-in isn't configured on this deployment.");
  const host = process.env.VERCEL_ENV === "production" ? process.env.VERCEL_PROJECT_PRODUCTION_URL : process.env.VERCEL_URL;
  return betterAuth({
    secret,
    baseURL: process.env.BETTER_AUTH_URL ?? (host ? `https://${host}` : "http://localhost:3000"),
    database: getPool(),
    emailAndPassword: { enabled: true, minPasswordLength: 10, maxPasswordLength: 200 },
    // input: false means nobody can choose their own role when signing up or editing their profile.
    user: { additionalFields: { role: { type: "string", required: true, defaultValue: "pending", input: false } } },
    session: { expiresIn: 7 * 86_400, updateAge: 86_400 },
    rateLimit: { enabled: true, storage: "database", window: 60, max: 60, customRules: { "/sign-in/email": { window: 60, max: 5 }, "/sign-up/email": { window: 3600, max: 5 } } },
    telemetry: { enabled: false },
    plugins: [nextCookies()],
  });
};

let auth: ReturnType<typeof create> | null = null;
/** Created on first use, so the site can build without any secrets present. */
export const getAuth = () => (auth ??= create());
