import { firebaseConfig } from "@/server/firebase";

export const dynamic = "force-dynamic";

/** Public, so it says only whether accounts are available. */
export const GET = () => Response.json({ status: "ok", accounts: firebaseConfig() ? "configured" : "not_configured" });
