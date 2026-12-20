# `velru-admin` Worker Deployment (`https://velru-admin.loftyabhi.site`)

Private Cloudflare Worker that serves `../admin` static assets and forwards only allowlisted admin API routes to the existing `velru-telemetry` Worker over a Service Binding (preserving `url.origin`, `Origin`, `Content-Type`, and `Cf-Access-Jwt-Assertion`).

## Security defaults
- `workers_dev: false` and `preview_urls: false` (no unprotected `*.workers.dev` or preview URLs).
- `observability.enabled: false` (Workers Logs disabled).
- Allowlists only `/`, `/index.html`, `/admin.css`, `/admin.js` (never serves `README.md` or `_headers`).
- Allowlists only `GET /v2/admin/telemetry`, `GET /v1/admin/catalogue`, and `POST /v1/admin/catalogue/{draft,publish,rollback}` (never exposes public `/v*/stats`, `/v1/catalogue`, or `/v*/events` on the admin origin).
- Enforces `Content-Security-Policy` (including `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow`, and `Cache-Control: no-store` on every response.

## Deployment checklist
1. **Apply D1 schema** (including v3 tables and the catalogue publication trigger):
   ```sh
   npx wrangler d1 execute velru-telemetry --remote --file=telemetry/schema.sql
   ```
2. **Generate an offline Ed25519 catalogue signing keypair** (keep the private PEM offline, never commit it):
   ```sh
   umask 077
   openssl genpkey -algorithm ED25519 -out /secure/approver.pem
   # Export raw 32-byte public key as standard base64 for CATALOGUE_PUBLIC_KEY_B64
   node -e 'const c=require("crypto"),fs=require("fs");const pub=c.createPublicKey(fs.readFileSync("/secure/approver.pem"));console.log(pub.export({type:"spki",format:"der"}).subarray(12).toString("base64"));'
   ```
3. **Create a Cloudflare Access self-hosted application** in **Zero Trust → Access → Applications**:
   - Domain: `velru-admin.loftyabhi.site`
   - Policy: **Allow** → Email = `maintainer@example.org` (One-time PIN or Google IdP)
   - Copy the **Application Audience (AUD) Tag** (`ACCESS_AUD`), your team issuer URL (`https://<team>.cloudflareaccess.com`, `ACCESS_ISSUER`), and pin the active RSA JWK from `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs` (`ACCESS_PUBLIC_JWK`).
4. **Configure `velru-telemetry` Worker bindings/secrets** (keep Workers Logs disabled):
   - `ADMIN_ORIGIN` = `https://velru-admin.loftyabhi.site`
   - `ACCESS_ISSUER` = `https://<team>.cloudflareaccess.com`
   - `ACCESS_AUD` = `<AUD tag>`
   - `ADMIN_EMAILS` = `maintainer@example.org`
   - `ACCESS_PUBLIC_JWK` = `<pinned RSA JWK JSON with kid>`
   - `CATALOGUE_PUBLIC_KEY_B64` = `<base64 raw 32-byte Ed25519 public key>`
5. **Deploy `velru-admin`** (after `loftyabhi.site` is Active in Cloudflare):
   ```sh
   npx wrangler deploy --config admin-worker/wrangler.jsonc
   ```
   Cloudflare automatically creates the proxied DNS record and TLS certificate for `velru-admin.loftyabhi.site`.
6. **Verify:**
   - Unauthenticated `https://velru-admin.loftyabhi.site/` redirects to Cloudflare Access login.
   - After signing in, click **Connect** to load `/v2/admin/telemetry` and `/v1/admin/catalogue`.
   - Public `https://velru-telemetry.loftyabhi.site/v2/admin/telemetry` remains `401 Access denied`.
   - Keep `https://velru-telemetry.pdfworker.workers.dev` enabled temporarily for backward compatibility with released `v0.2.x` builds; future releases use `https://velru-telemetry.loftyabhi.site`. Once old builds are retired, disable `workers.dev` on `velru-telemetry` so no old URL remains.
