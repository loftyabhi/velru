// Private same-origin router for Velru Control Center (behind Cloudflare Access).
// Serves only allowlisted static admin assets and forwards only allowlisted admin API
// routes to velru-telemetry via Service Binding so public routes stay separated.

const STATIC_CONTENT_TYPES = {
  "/": "text/html; charset=utf-8",
  "/index.html": "text/html; charset=utf-8",
  "/admin.css": "text/css; charset=utf-8",
  "/admin.js": "application/javascript; charset=utf-8",
};

const ADMIN_GET_PATHS = new Set([
  "/v2/admin/telemetry",
  "/v1/admin/catalogue",
]);

const ADMIN_POST_PATHS = new Set([
  "/v1/admin/catalogue/draft",
  "/v1/admin/catalogue/publish",
  "/v1/admin/catalogue/rollback",
]);

const SECURITY_HEADERS = {
  "Content-Security-Policy":
    "default-src 'none'; img-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self' https://api.github.com; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Robots-Tag": "noindex, nofollow",
  "Cache-Control": "no-store",
};

function withSecurityHeaders(response, contentType) {
  const headers = new Headers(response.headers);
  if (contentType) {
    headers.set("Content-Type", contentType);
  }
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function empty(status) {
  return withSecurityHeaders(new Response(null, { status }));
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      if (url.protocol !== "https:" || url.search) {
        return empty(400);
      }

      const isAdminRoute =
        (request.method === "GET" && ADMIN_GET_PATHS.has(url.pathname)) ||
        (request.method === "POST" && ADMIN_POST_PATHS.has(url.pathname));

      if (isAdminRoute) {
        if (!env.TELEMETRY) return empty(503);
        const upstream = await env.TELEMETRY.fetch(request);
        return withSecurityHeaders(upstream);
      }

      const staticType = STATIC_CONTENT_TYPES[url.pathname];
      if (staticType) {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return empty(405);
        }
        if (!env.ASSETS) return empty(503);
        const asset = await env.ASSETS.fetch(request);
        return withSecurityHeaders(asset, staticType);
      }

      return empty(404);
    } catch {
      return empty(503);
    }
  },
};
