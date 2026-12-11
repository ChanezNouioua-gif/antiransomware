const apiBase = process.env.API_BASE_URL?.replace(/\/$/, "");

export function backendConfigured(): boolean {
  return Boolean(apiBase);
}

export async function proxyBackend(path: string, init: RequestInit = {}): Promise<Response> {
  if (!apiBase) {
    throw new Error("API_BASE_URL is not configured.");
  }
  const tenantId = process.env.DASHBOARD_TENANT_ID;
  const apiKey = process.env.DASHBOARD_API_KEY;
  if (!tenantId || !apiKey) {
    return new Response(
      JSON.stringify({
        status: "error",
        data: null,
        error: "Dashboard tenant credentials are not configured.",
      }),
      { status: 503, headers: { "Content-Type": "application/json" } },
    );
  }
  const headers = new Headers(init.headers);
  headers.set("X-Tenant-Id", tenantId);
  headers.set("Authorization", `Bearer ${apiKey}`);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  return fetch(`${apiBase}${path}`, { ...init, headers, cache: "no-store" });
}
