// Mode démonstration (défaut) : les routes /api/* sont servies par les routes Next de src/app/api (fausse API).
// Mode réel : définir API_BASE_URL (ex. http://127.0.0.1:8000) et /api/* est redirigé vers FastAPI,
// sans changer une ligne du front. Le préfixe /api est retiré : /api/incidents -> {API_BASE_URL}/incidents.
const apiBase = process.env.API_BASE_URL?.replace(/\/$/, "");

/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  async rewrites() {
    if (!apiBase) return [];
    return {
      beforeFiles: [{ source: "/api/:path*", destination: `${apiBase}/:path*` }],
      afterFiles: [],
      fallback: [],
    };
  },
};

export default nextConfig;
