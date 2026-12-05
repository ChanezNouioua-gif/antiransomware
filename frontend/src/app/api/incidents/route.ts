import { listSummaries, startTicker } from "@/lib/mock/store";
export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export function GET() {
  startTicker();
  return Response.json(listSummaries());
}
