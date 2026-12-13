# Optional Velru reports

The launcher never sends automatically. In Settings on a verified live USB,
preview one report and choose **Discard** or **Send once**. Leaving Settings
also discards the preview. A send cannot be recalled. The sender has a five
second request timeout, no redirects, one in-flight request, no retry queue
and a ceiling of eight submissions per process. It runs outside the UI thread.
An empty marker in the live system's temporary directory limits session
attempts across launcher restarts. It contains no identifier. A new download
is eligible only on refresh when a helper job and matching verified receipt
are available. Rapid completions may coalesce. Simulated transfers are excluded.

## Production

- Private D1 database and Worker named `velru-telemetry`, production binding
  `DB`. No account token in the repository, launcher, website or Pages workflow.
- Deploy the standalone [ES module](worker.mjs) through Workers after testing.
  Apply [schema.sql](schema.sql) in the D1 console on first setup. Keep Workers
  Logs and Traces disabled, and keep preview environments off production data.
  Configure daily cleanup at `17 0 * * *` UTC. Monitor scheduled invocations
  for failures and check the oldest day via `SELECT min(day) FROM seen`.
  If cleanup fails, suspend intake and run the two cleanup statements with
  the current UTC day. Rolling back code does not roll back database data.
- `POST /v1/events` accepts exactly the compact JSON produced by the UI, at
  most 128 bytes. The shared cap is 30 accepted events per minute and 4,000
  per UTC day. A deduplicated event or an exhausted budget returns 429.
  Reports are unauthenticated, so totals are approximate and can be biased,
  fabricated or crowded out by other clients. Never make decisions about
  individuals on this basis.
- D1 stores only a SHA-256 event ID digest with the day, plus separate daily
  counters and the current rate bucket for that day. Cleanup starts at day
  29. Daily counters expire after approximately three months. Cloudflare
  processes network metadata. [D1 Time Travel](https://developers.cloudflare.com/d1/reference/time-travel/)
  on Free can retain recoverable data for seven additional days.
- [GET /v1/stats](https://velru-telemetry.pdfworker.workers.dev/v1/stats)
  returns the previous complete UTC calendar month, start inclusive and end
  exclusive. Suppress counts below 20, including empty data. The static
  [website](https://loftyabhi.github.io/velru/) does not call the Worker.
  Daily and manual Pages builds check the public response and GitHub releases.
  Failed refreshes leave the last deployment in place. The page flags snapshots
  over 48 hours old. Already published totals can remain public indefinitely.

## Verification and limits

Run `node telemetry/worker.test.mjs` with Node 24 or later, then
`python3 -m unittest discover -s tools/p12`. Live smoke checks use
`python3 tools/p12/smoke.py` and `python3 tools/p12/check_site.py`.
The only live POST in these checks is invalid JSON data (`{}`), which must
return HTTP 400 without writing. Local SQLite tests exercise positive
ingestion, duplicate submissions, caps and cleanup. They do not prove
scheduled execution in production.

The [Workers Free](https://developers.cloudflare.com/workers/platform/limits/)
budget is 100,000 requests/day and 10 ms CPU per HTTP request.
[D1 Free](https://developers.cloudflare.com/d1/platform/pricing/) includes
5 million rows read/day, 100,000 written/day and 5 GB across databases.
At the intake cap, 29 days represents about 116,000 deduplication rows.
Indexes and expiry also count toward writes. These account budgets are shared.
The intake cap cannot prevent rejected requests from consuming requests or
reads. Monitor actual usage. Drop reports on quota failures and leave the
launcher usable offline. Do not auto-upgrade.
