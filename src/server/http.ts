import "server-only";
import { ApiError } from "@/core/service";

/** Cookies are sent automatically, so a write must also come from this site. Bearer callers aren't affected. */
export function assertSameOrigin(req: Request) {
  if (req.method === "GET" || req.headers.get("authorization")) return;
  const origin = req.headers.get("origin");
  if (!origin || new URL(origin).host !== req.headers.get("host")) throw new ApiError(403, "This request came from another site.");
}

export async function respond(work: () => Promise<unknown>) {
  try {
    return Response.json(await work(), { headers: { "cache-control": "no-store" } });
  } catch (e) {
    if (e instanceof ApiError) return Response.json({ error: e.message }, { status: e.status, headers: { "cache-control": "no-store" } });
    console.error(e);
    return Response.json({ error: "Something went wrong on the server." }, { status: 500 });
  }
}

export async function readJson(req: Request): Promise<unknown> {
  const text = await req.text();
  if (!text) return {};
  try { return JSON.parse(text); } catch { throw new ApiError(400, "The request body isn't valid JSON."); }
}
