import { approve } from "@/lib/mock/store";
import type { ApprovalRequest } from "@/lib/types";
export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  let body: ApprovalRequest;
  try {
    body = (await req.json()) as ApprovalRequest;
  } catch {
    return Response.json({ detail: "Corps de requête invalide." }, { status: 422 });
  }
  if (typeof body?.approved !== "boolean" || typeof body?.reviewer !== "string")
    return Response.json({ detail: "Champs attendus : approved (booléen) et reviewer (texte)." }, { status: 422 });
  const r = approve(id, body);
  if (!r.ok) return Response.json({ detail: r.detail }, { status: r.status });
  return Response.json(r.detail);
}
