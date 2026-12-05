import { health } from "@/lib/mock/store";
export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export function GET() {
  return Response.json(health());
}
