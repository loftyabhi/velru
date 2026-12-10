# Optional privacy-preserving telemetry — proposal

Status: Cloudflare Workers Free + D1 selected by maintainer. [ADR-017](../adr/ADR-017-telemetry-and-public-statistics.md) is authoritative for public statistics, metric definitions and publication; production collection still pending consent/privacy/security review and tests. No service deployed. Does not change P1–P6 gates. Velru must remain fully functional offline and with telemetry disabled. Review before P7 or defer until after MVP.

## Purpose and observability boundary

Measure actual launcher boot time, download and verification performance, compatibility and failure rates; improve support for old hardware. The independent official installer runs outside Velru: record hand-off requested/prepared and user-reported outcome only. Do not infer completed installation from reboot or USB removal. Do not install an agent in the target OS. Any future installer integration needs a separate opt-in design and per-distribution review.

## Data minimization

Collect only after informed, explicit opt-in (default off). Show exact sample payload, purpose, retention, recipient and disable control during setup/settings; no nagging or degraded functionality. Turning off clears unsent events. No persistent device/session tracking; random per-event ID if needed for bounded deduplication. Prefer operation summaries over progress streams; quantize timings and hardware attributes.

Allowlisted fields: schema version, Velru release, curated OS/release ID (custom image = custom, no URL), event kind (boot, download outcome, verification outcome, hand-off preparation, voluntary installer outcome), coarse CPU architecture/core count/family bucket, RAM capacity bucket, GPU vendor/class, firmware and Secure Boot status, USB transport/speed class and capacity bucket, renderer/backend, image size bucket, elapsed time and throughput buckets, ETA error bucket when observable, controlled error code, coarse date bucket. Each field may be unknown. Avoid combinations that create rare fingerprints; review before adding more.

Never send raw logs, terminal text or history, serial/WWN, MAC, hostname, machine ID, partition UUID, SSID, credentials, filenames/paths, custom URLs, IP address fields or exact timestamps. No persistent hardware hash. HTTPS server/provider necessarily sees connection IP; do not promise absolute anonymity. Disable request/invocation/body logging and audit provider security/operational log retention; do not persist IP in D1. Treat minimized records as potentially identifiable until aggregated. Publish privacy notice and review applicable privacy obligations.

## Selected deployment architecture

Rust client -> optional HTTPS Worker ingestion -> private D1 database -> scheduled privacy-reviewed aggregates -> sanitized JSON export -> GitHub Actions daily snapshot -> static GitHub Pages site. No GitHub or database write token in the ISO. No user login. Server credentials remain server-side. Fixed schema and bounds, reject unknown fields and oversize requests, prepared SQL, rate limits and anti-abuse controls, quotas and fail-closed telemetry ingestion. Public endpoint cannot prove clients are genuine; treat reports as untrusted, detect poisoning and exclude suspicious data from decisions. No telemetry response is authoritative for installs.

Client sends best-effort small bounded batches asynchronously; capped RAM queue, finite retry/backoff, discard on reboot or opt-out; no download delay, no forced shutdown wait, no persistent queue by default. Separate networking from disk/boot operations. No send during design demo or P1. Never send data to a fallback collector without consent.

D1 proposed raw event retention 30 days, delete via scheduled cleanup, aggregate by week/release/coarse hardware bins; suppress small cells (initial threshold 20). Assess backups/provider retention separately. Private DB access only. No raw event exports to public repository. Publish only aggregate counts/ranges after disclosure review. Record retention tests, failure handling, abuse tests, consent and privacy tests.

## Alternatives and costs (2026-12-11)

GitHub Contents/Issues APIs require authenticated writes and have rate limits; unsuitable for public clients or per-event ingestion. GitHub is useful for static catalogue and aggregate reports. Cloudflare Workers Free: 100,000 requests/day. D1 Free: 100,000 row writes/day, 5 million row reads/day, 5 GB total storage; index writes and retention deletes count, quotas shared with other account workloads. No self-hosted database server needed, but Worker/D1 resource creation is required. Cloudflare Workers Analytics Engine is a managed event analytics alternative (published free allowance 100,000 data points/day, 10,000 queries/day; billing status subject to change), useful if sampled aggregates suffice. D1 preferred for controlled schema, queries and deletion. Recheck current terms before deployment.

Official references:
- https://developers.cloudflare.com/workers/platform/limits/
- https://developers.cloudflare.com/d1/platform/pricing/
- https://developers.cloudflare.com/analytics/analytics-engine/pricing/
- https://developers.cloudflare.com/workers/observability/logs/workers-logs/
- https://docs.github.com/en/rest/authentication/authenticating-to-the-rest-api
- https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api

No telemetry implementation, deployment, real collection, or legal review performed. Website refresh and metrics are specified in ADR-017. Free-tier exhaustion must drop or delay optional telemetry, not interrupt Velru or trigger paid upgrades.
