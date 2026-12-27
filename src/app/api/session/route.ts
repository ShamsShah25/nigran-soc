import { respond } from "@/server/http";
import { requireSession } from "@/server/session";

export const GET = () => respond(async () => (await requireSession()).actor);
