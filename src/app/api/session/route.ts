import { respond } from "@/server/http";
import { requireActor } from "@/server/session";

export const GET = () => respond(requireActor);
