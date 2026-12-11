import { listSummaries, startTicker } from "@/lib/mock/store";
import { backendConfigured, proxyBackend } from "@/lib/serverApi";
export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function GET(req: Request) {
  if (backendConfigured()) {
    const url = new URL(req.url);
    return proxyBackend(`/incidents${url.search}`);
  }
  startTicker();
  return Response.json(listSummaries());
}
