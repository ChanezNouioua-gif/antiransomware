import type { ApprovalRequest, Health, IncidentDetail, IncidentSummary } from "./types";

const BASE = "/api";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(BASE + path, {
    cache: "no-store",
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      if (typeof body?.detail === "string") detail = body.detail; // format d'erreur FastAPI
    } catch {
      /* corps vide ou non JSON */
    }
    throw new ApiError(res.status, detail);
  }
  return res.json() as Promise<T>;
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
