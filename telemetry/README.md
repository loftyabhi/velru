# Velru Telemetry & Public Statistics

Velru collects **optional, privacy-preserving** diagnostics using a zero-dependency Cloudflare Worker (`worker.mjs`) and D1 database (`schema.sql`). The same Worker also serves the Ed25519-signed live OS catalogue.

## Consent & controls

Telemetry starts **off** by default. The USB creator checkbox is unchecked initially and saved to `state/telemetry.json` on the verified USB drive. A missing preference defaults to Off.

- **Off:** Saves the choice on the USB and clears pending automatic reports. An in-flight request may finish.
- **Preview full report → Send once:** Works regardless of the automatic setting. Shows the exact `v2` JSON events sent over HTTPS (hardware classes, boot mode, available timings, latest verified catalogue download, and latest structured error). Discarding or leaving Settings clears the preview.
- **Automatic:** Flushes deduplicated events in batches of up to 4 every 30 seconds while online (up to 24 queued events, max 5 transient retries).
- **Health supervisor reports (`v3`):** Separate session opt-in. Up to 16 incidents are held in RAM and sent to `/v3/events` only after user review.

Manual and automatic sends share opaque per-boot identifiers so the collector deduplicates them atomically (HTTP `409` on duplicate, `429` on rate limit: 60/min or 8,000/day). Raw boot UUIDs never leave the device.

## Privacy & endpoints

Client and Worker both reject PII tokens (IP addresses, MAC addresses, serials, Wi-Fi SSIDs, local paths, usernames, custom URLs, and authorization queries). Only aggregate counters are stored—never raw event payloads.

| Endpoint | Access | Purpose |
| --- | --- | --- |
| `POST /v1/events`, `GET /v1/stats` | Public | Legacy `v1` ingestion and previous-month stats (`count >= 20`). |
| `POST /v2/events`, `GET /v2/stats` | Public (CORS `*` on `GET`) | `v2` event ingestion, rolling 30-day activity aggregates (`count >= 20`), and permanent `boot_compatibility` counts (`verified_count >= 1`, matching the Control Center). |
| `POST /v3/events` | Public | Health supervisor incident rollups (private only, never exposed on `/v2/stats`). |
| `GET /v1/catalogue`, `GET /v2/catalogue` | Public | Ed25519-signed live OS catalogue manifests (`v1` legacy pinned publishers, `v2` full catalogue). |
| `GET /v2/admin/telemetry` | Cloudflare Access | Maintainer-only rollups (`error_aggregates`, `incidents_v3`, `flash_hist`, `totals_v2`, `private_monthly`, `boot_compatibility`). |
| `GET /v1/admin/catalogue`, `POST /v1/admin/catalogue/{draft,publish,rollback}` | Cloudflare Access | Maintainer-only catalogue revision workflow with mandatory offline Ed25519 signatures. |

## Retention & deployment

- Scheduled cron (`17 0 * * *` UTC) deletes `seen` digests at 29 days, daily/error/health-incident tables at 3 months, and monthly hardware/histogram rollups at 4 months.
- `boot_compatibility` counts are retained permanently so the website and Control Center always reflect verified boot results.
- Keep Workers Logs disabled in production.
- Apply schema changes with `wrangler d1 execute velru-telemetry --file=telemetry/schema.sql`, then deploy `telemetry/worker.mjs` with the Access and Ed25519 public key bindings documented in [admin/README.md](../admin/README.md).
