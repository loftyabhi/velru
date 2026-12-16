# Velru Control Center (`admin/`)

Private maintainer dashboard and dynamic ISO catalogue manager (#35, #40).

## Security model
- Independent from the launcher, flasher, and public GitHub Pages site (`site/`).
- Enforces strict Content Security Policy (`default-src 'none'`), zero cookies, and keeps `ADMIN_TOKEN` in memory only (never `localStorage`).
- Server-side authentication in `telemetry/worker.mjs` validates `Authorization: Bearer $ADMIN_TOKEN` and optional Cloudflare Access `Cf-Access-Authenticated-User-Email` (`ADMIN_EMAILS`).

## Local preview
Serve `admin/` with any static HTTP server (or Cloudflare Pages behind Cloudflare Access) and click **Load Demo** for offline preview, or connect to your deployed `telemetry/worker.mjs` instance.
