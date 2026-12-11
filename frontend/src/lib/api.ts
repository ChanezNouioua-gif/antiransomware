import type { ApprovalRequest, Health, IncidentDetail, IncidentSummary } from "./types";

const BASE = "/api";
const REQUEST_TIMEOUT_MS = 15_000;

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetch(BASE + path, {
      cache: "no-store",
      ...init,
      signal: controller.signal,
      headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    });
    const body = await res.json().catch(() => null) as
      | { status: "ok" | "error"; data: T | null; error: string | null }
      | T
      | null;
    if (!res.ok) {
      let detail = res.statusText;
      if (body && typeof body === "object" && "error" in body && typeof body.error === "string") {
        detail = body.error;
      } else if (body && typeof body === "object" && "detail" in body && typeof body.detail === "string") {
        detail = body.detail;
      }
      throw new ApiError(res.status, detail);
    }
    if (body && typeof body === "object" && "status" in body && "data" in body) {
      const envelope = body as { status: "ok" | "error"; data: T | null; error: string | null };
      if (envelope.status === "error") throw new ApiError(res.status, envelope.error || "Request failed.");
      return envelope.data as T;
    }
    return body as T;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (controller.signal.aborted) {
      throw new ApiError(0, "La requête a expiré. Vérifiez la disponibilité du service.");
    }
    if (error instanceof TypeError) {
      throw new ApiError(0, "Impossible de joindre le service anti-ransomware.");
    }
    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

export const api = {
  incidents: () => call<IncidentSummary[]>("/incidents"),
  incident: (id: string) => call<IncidentDetail>(`/incidents/${encodeURIComponent(id)}`),
  approve: (id: string, body: ApprovalRequest) =>
    call<IncidentDetail>(`/incidents/${encodeURIComponent(id)}/approve`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  health: () => call<Health>("/health"),
};
