import { health } from "@/lib/mock/store";
import { backendConfigured, proxyBackend } from "@/lib/serverApi";
export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function GET() {
  if (backendConfigured()) return proxyBackend("/health");
  return Response.json(health());
}
