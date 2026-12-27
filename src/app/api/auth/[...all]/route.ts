import { getAuth } from "@/server/auth";
import { respond } from "@/server/http";
import { ApiError } from "@/core/types";

const handle = async (req: Request) => {
  try { return await getAuth().handler(req); }
  catch (e) { return respond(async () => { throw e instanceof ApiError ? e : new Error("Sign-in failed", { cause: e }); }); }
};
export { handle as GET, handle as POST };
