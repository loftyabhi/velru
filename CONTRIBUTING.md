# Contributing to Velru

Review the [Architecture](docs/TECHNICAL_ARCHITECTURE.md) and [Security Policy](SECURITY.md) before modifying code, packaging, or workflows.

## Local verification

Run all applicable checks before opening a pull request or preparing a release:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --no-fail-fast
node --test telemetry/worker.test.mjs
node --test admin-worker/worker.test.mjs
node --check site/status.js
node --check site/gallery.js
python3 -m unittest discover -s tools/p12
python3 -m unittest discover -s tools/p14
```

## Engineering guidelines

- **Safety first:** Test disk-formatting and provisioning flows only against disposable virtual disks or spare USB media—never raw host internal drives.
- **Secrets & keys:** Never commit private OpenPGP or Ed25519 keys, API tokens, hardware serials, Wi-Fi credentials, or raw user identifiers. CI release signing uses the delegated key stored strictly in GitHub Actions secret `VELRU_SIGNING_KEY_ARMOR`; public trust metadata lives in [`catalogue/`](catalogue/).
- **Unsafe isolation:** Maintain `#![forbid(unsafe_code)]` across `velru-core`, `velru-cli`, `velru-flasher`, and UI controller/backend modules; restrict audited FFI strictly to `velru-linux`.
- **Documentation & tests:** Keep READMEs, user-facing guides, and automated tests in sync with user-visible behavior. Avoid leaving stale thresholds, URLs, or unreleased feature claims in docs.
- **Website changes:** All static site updates live under `site/` and are built by `tools/p12/build.py`. Verify `robots.txt`, `sitemap.xml`, `llms.txt`, and `stats.json` expose no private data.
