import { subscribe, startTicker } from "@/lib/mock/store";
import { backendConfigured, proxyBackend } from "@/lib/serverApi";
export const dynamic = "force-dynamic";
export const runtime = "nodejs";

/** Flux SSE : un événement "incident" (IncidentSummary) à chaque changement. */
export async function GET(req: Request) {
  if (backendConfigured()) {
    const upstream = await proxyBackend("/stream");
    if (!upstream.ok || !upstream.body) return upstream;
    return new Response(upstream.body, {
      headers: {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache, no-transform",
        "X-Accel-Buffering": "no",
      },
    });
  }
  startTicker();
  const enc = new TextEncoder();
  let unsub = () => {};
  let beat: ReturnType<typeof setInterval>;
  const stream = new ReadableStream({
    start(ctrl) {
      const send = (s: string) => {
        try {
          ctrl.enqueue(enc.encode(s));
        } catch {
          /* flux fermé */
        }
      };
      send("retry: 3000\n\n");
      unsub = subscribe((s) => send(`event: incident\ndata: ${JSON.stringify(s)}\n\n`));
      beat = setInterval(() => send(": ping\n\n"), 15000);
      req.signal.addEventListener("abort", () => {
        clearInterval(beat);
        unsub();
        try {
          ctrl.close();
        } catch {}
      });
    },
    cancel() {
      clearInterval(beat);
      unsub();
    },
  });
  return new Response(stream, {
    headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-cache, no-transform", Connection: "keep-alive", "X-Accel-Buffering": "no" },
  });
}
