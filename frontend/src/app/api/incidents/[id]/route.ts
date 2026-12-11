import { getDetail } from "@/lib/mock/store";
import { backendConfigured, proxyBackend } from "@/lib/serverApi";
export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (backendConfigured()) return proxyBackend(`/incidents/${encodeURIComponent(id)}`);
  const d = getDetail(id);
  if (!d) return Response.json({ detail: "Incident introuvable." }, { status: 404 });
  return Response.json(d);
}
