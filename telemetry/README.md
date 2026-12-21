# Velru telemetry (`v1` + P17 `v2`)

## Launcher Settings → Diagnostics

The creator checkbox starts unchecked. The launcher reads the preference from `state/telemetry.json` on the verified boot USB. A missing preference defaults to Off.

- **Off** saves the choice on the USB and removes the pending automatic queue. An HTTP request already in progress can finish. If saving fails, automatic reporting pauses locally and the user can retry.
- **Preview full report → Send once** works in either mode. The preview lists the exact v2 events sent individually over HTTPS. It includes the current launcher hardware, OS, boot mode and available boot timing, plus the latest verified catalogue download and latest structured failure in this session when available. Discarding or leaving Settings removes the preview. A manual send never enables reporting or writes to the automatic queue. It cannot reconstruct earlier flasher measurements.
- **Automatic** saves consent for future boots. Pending reports are kept on the USB in `state/telemetry-queue.json` and sent in batches of up to four every 30 seconds when online. The client keeps up to 24 queued events and retries transient failures up to five times.

Manual and automatic sends use the same opaque per-boot milestone identifiers. The raw boot UUID stays local. The collector returns HTTP 409 for a duplicate and 429 when the v2 limit of 60 per minute or 8,000 per day is reached.

## Privacy and endpoints

Error summaries are derived from typed error codes. The launcher excludes raw logs, network names, credentials, local filenames and custom download URLs. For verified downloads, only catalogue mirror hostnames are eligible. Cloudflare processes connection metadata in transit. The Worker stores separate aggregate counters, never a complete event payload.

- `POST /v1/events` & `GET /v1/stats`: legacy `v1` schema preserved for backward compatibility.
- `POST /v2/events` & `GET /v2/stats`: ingests PII-free hardware/benchmark/error/boot-compatibility events, exposes rolling 30-day aggregates (`count >= 20`), and exposes permanent `boot_compatibility` (`verified_count >= 1`, matching the maintainer Control Center) with public read-only CORS headers.
- `GET /v2/admin/telemetry`: maintainer-only rollup endpoint (`error_aggregates`, `flash_hist`, `totals_v2`, `private_monthly`, `boot_compatibility`) gated on [verified Access identity](../admin/README.md). Never queried by clients or GitHub Pages.

## Production deployment
- Apply updated [schema.sql](schema.sql) in D1 (`wrangler d1 execute velru-telemetry --file=telemetry/schema.sql`), deploy [worker.mjs](worker.mjs), and configure [Access and signing pins](../admin/README.md). Keep Workers Logs disabled.
- Scheduled cron (`17 0 * * *` UTC) expires `seen` at 29 days, daily/error tables at 3 months, and monthly hardware/histogram rollups at 4 months. `boot_compatibility` is retained permanently.

Health reports use a separate session opt-in. The monitor holds at most 16
incidents in RAM. The launcher only POSTs a reviewed event to `/v3/events`
after a user requests it while online. Withdrawal clears pending incidents.
The Worker stores deduplication digests and private aggregates, including
incident category, phase and bounded metric buckets. No raw kernel lines,
device paths or job IDs enter these events. Only the Access-protected admin
telemetry endpoint exposes incident counts. Missing reports cannot establish health.
