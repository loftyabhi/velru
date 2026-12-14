# Contributing to Velru

Read [the architecture](docs/TECHNICAL_ARCHITECTURE.md) and [the project specification](docs/PROJECT_SPECIFICATION.md) before modifying code or workflows.

## Local verification checks

Run all applicable checks before opening a PR or releasing:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --no-fail-fast
node --test telemetry/worker.test.mjs
node --check site/status.js
python3 -m unittest discover -s tools/p12
python3 -m unittest discover -s tools/p14
```

## Engineering & security rules (`S-01`–`S-12`)

- **Safety boundaries:** Test disk-formatting flows against disposable virtual disks or test USB media only — never raw host internal drives.
- **Secrets & keys:** Never commit private OpenPGP keys, `ADMIN_TOKEN` values, API tokens, hardware serials, Wi-Fi credentials, or raw user identifiers. CI release signing uses the delegated signing key stored strictly in GitHub Actions secret `VELRU_SIGNING_KEY_ARMOR`; public trust metadata lives in [`catalogue/`](catalogue/).
- **Unsafe isolation:** Keep `#![forbid(unsafe_code)]` across `velru-core`, `velru-cli`, `velru-flasher`, and UI controller/backend modules; keep any audited FFI strictly isolated in `velru-linux`.
- **Evidence discipline:** Record reproducible steps, versions, digests, and failures under `docs/experiments/` and update phase trackers in `docs/testing/`.
