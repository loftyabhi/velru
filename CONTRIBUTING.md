# Contributing to Velru

Read [the architecture](docs/TECHNICAL_ARCHITECTURE.md) and [project specification](docs/PROJECT_SPECIFICATION.md) before modifying code or workflows.

- **Workspace checks:** Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --locked` cleanly.
- **Safety rules (`S-01`–`S-12`):** Use disposable virtual disks only — never host raw drives or unbacked internal storage during testing. Never commit private signing keys, raw hardware serials, credentials, or untested claims.
- **Evidence discipline:** Record reproducible steps, exact versions/digests, outcomes, and failures in dated reports under `docs/experiments/` and update phase trackers under `docs/testing/`. Update ADRs when evidence changes decisions.
- **UI boundary:** No GUI crates or UI code in `velru-core`/`velru-linux` (`velru-gui` begins in P7 per [ADR-016](docs/adr/ADR-016-gui-stack.md)). Licensing audit and notices remain ongoing until P8 release.
