# ADR-017 — Optional telemetry and public project statistics

Date: 2026-12-11. Status: accepted architecture and provider choice; deployment and collection pending privacy/security review and tests. Native Bash/TTY terminal remains an accepted P7 requirement (UI-13). No change to P1–P6 gates.

## Decision

- Use Cloudflare Workers Free with a private D1 database for optional, explicitly opt-in telemetry. No self-hosted server, paid service, database credentials in the launcher, mandatory accounts, or telemetry dependency for boot/download/install.
- Use Rust for the client (bounded asynchronous summaries, existing HTTP/TLS stack); use a small TypeScript Worker and prepared D1 SQL for ingestion and scheduled aggregation. No web framework needed.
- Publish the open-source project website on GitHub Pages using plain static HTML/CSS and a small vanilla JavaScript module. Keep website source under `site/` (planned); no React, SPA framework, CDN script or backend dependency for initial rendering. This is separate from the Rust + Slint live GUI.
- Publish a privacy-reviewed aggregate JSON snapshot to the static site through a scheduled GitHub Actions build/deploy workflow (initially daily, with manual refresh). The workflow fetches only a sanitized, bounded Worker statistics response, combines it with public release/catalogue information, validates it and deploys static files using the documented Pages deployment workflow. No raw D1 rows enter GitHub, no Cloudflare API key or GitHub credential is shipped in browser code or the ISO. Use least privilege workflow credentials; any protected export token remains an Actions secret. Keep last known good snapshot on refresh failure; show as-of time and stale/unavailable status; never invent numbers or replace unknown with zero.
- Initial implementation is after core functionality is proven (P7/P8 or deferred); website and telemetry failure never block launcher release or use. Remain on free plans; if quotas are exhausted, reduce/drop telemetry and skip refresh, not auto-upgrade. Account-wide quotas and limits may change; recheck before launch.

## Metric contracts

| Public metric | Source and definition |
|---|---|
| Velru release downloads | GitHub release asset download_count for allowlisted actual Velru installer artifacts (exclude source archives, checksums, signatures, debug/build duplicates); snapshot time; not unique people or completed installations. Label as downloads of currently listed assets unless archived historical totals are reconciled. |
| OS images downloaded | Accepted completed download summaries from consenting clients only; not global downloads; retries/failures excluded and duplicate event IDs deduplicated within retention. |
| Monthly active sessions | Number of opted-in launcher boots reported during a UTC calendar month (or explicitly named rolling 30-day window). One boot summary per live session, best effort; same person may boot repeatedly. Not monthly unique users. No persistent identifier, fingerprint, or IP-based deduplication. If unique-user estimation is desired later, require separate approval for a privacy-reviewed, short-lived counting design; never label session totals as users. |
| Supported OSes | Distinct OS families with at least one exact release/edition/architecture/boot-policy combination officially validated and enabled in the maintained support matrix. Display exact supported releases separately; catalogue entries and untested candidates are not supported. |
| Installer launches/outcomes | Prepared/requested hand-offs and voluntary user-reported outcomes, separately labelled. Velru cannot observe success of an independent installer. Do not report an install-success rate without an appropriate observable denominator. |
| Performance/compatibility | Thresholded, coarse distributions of reported timings, throughput, failure categories and hardware classes; disclose sample sizes and opt-in bias; do not imply all hardware is supported or publish rare device combinations. |
| Other public project data | Latest public release, GitHub stars, roadmap stage, licence status, supported languages and documented features; sourced from actual repository/release/support data. Mark planned capabilities as planned. |

## Data flow and publication

```mermaid
flowchart LR
    V[Velru Rust client] -->|Explicit opt-in; bounded HTTPS summaries| W[Cloudflare Worker Free]
    W --> D[(Private D1)]
    D --> A[Scheduled privacy-reviewed aggregates]
    A --> J[Sanitized JSON export]
    J --> G[GitHub Actions daily snapshot]
    R[GitHub releases + validated support matrix] --> G
    G --> P[GitHub Pages static site]
    P --> B[Browser: HTML CSS vanilla JS]
```

Prefer daily bounded incremental aggregation and retention cleanup; never scan the entire growing event history on each page visit. Store only reviewed aggregates for historical totals beyond raw retention; avoid double counting via transactional/idempotent aggregation and explicit processing checkpoints. Small telemetry-derived cells are suppressed (initial threshold 20); public release metadata/counts are already public and not subject to the private-data threshold. Use fixed, predeclared groupings to limit differencing attacks across snapshots; do not expose arbitrary drilldowns or filters. The public JSON is an allowlist, versioned, with explicit coverage, source dates, window, null for unavailable/suppressed values, and no user records. Schema changes reviewed before deployment.

Proposed snapshot fields (not an implemented API): schema_version, generated_at_utc, release_downloads, observed_os_downloads, monthly_opt_in_sessions, monthly_window_start/end, supported_os_count, supported_release_count, latest_release, coverage_note, data_status. Each sourced metric has its own timestamp/status where needed. Validate nonnegative finite counts, schema version, payload size, timestamps and permitted release URLs; render using textContent or equivalent safe escaping. Failed fetch preserves last good published data, never publishes arbitrary HTML from upstream; stale after 48h initially. A manual rebuild must be supported. Scheduled workflows may run late or be disabled after inactivity, so no real-time guarantee. No visitor tracking scripts or analytics required.

## Acceptance gates

- Consent defaults off, exact payload preview, withdrawal clears pending events; no traffic before opt-in.
- Reject malformed/oversize events, enforce rate/CPU/storage budgets and test quotas; public clients cannot be strongly authenticated, so analytics are approximate and poisoning is a known risk.
- Raw retention 30 days as planned, verified deletion and backup retention disclosure; no raw logs, terminal commands/output, hardware serials, IP fields, persistent user IDs, or private rows published.
- Test deduplication, aggregation idempotence, suppression, stale/failed export, empty dataset and static site offline/degraded rendering; document actual costs and free-tier limits.
- No false marketing claims. Native terminal remains genuine GNU Bash on Debian under unprivileged controlled VT/getty (native fallback if necessary), no sudo or unrestricted raw disk access; test return to GUI, ongoing transfers, ACLs and safety. Never collect terminal input/output.
- No release/site publishing until release claims, branding/trademark, licence obligations and privacy notice are reviewed. Architecture decision does not itself deploy resources or authorize collecting real user data.

## Upstream references

- [Workers pricing and limits](https://developers.cloudflare.com/workers/platform/pricing/) / [limits](https://developers.cloudflare.com/workers/platform/limits/)
- [D1 pricing](https://developers.cloudflare.com/d1/platform/pricing/) / [free-tier limit enforcement](https://developers.cloudflare.com/changelog/post/2026-09-01-d1-free-tier-limit-enforcement/)
- [Cron Triggers](https://developers.cloudflare.com/workers/configuration/cron-triggers/)
- [GitHub release assets](https://docs.github.com/en/rest/releases/assets)
- [GitHub Pages deployment workflows](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages)
- [GitHub scheduled workflow limitations](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)

No Worker/D1/Pages deployment, implementation, collection or experiment is claimed by this ADR.
