# velru

**One USB. Every supported OS.**

Velru is an open-source multi-OS live installer built on upstream Ventoy, a minimal Debian Live runtime, and a Rust core, CLI, native Slint desktop interface, and cross-platform USB creator. Prepare one reusable USB once, boot into Velru, verify and download official OS installers onto the USB data partition, and hand off cleanly to each official installer without modifying internal drives.

## Workspace architecture

- [`crates/velru-core`](crates/velru-core): `#![forbid(unsafe_code)]`; domain models, internal disk safety preflight (`S-01`), sealed USB boot-source provenance (`S-02`), managed path guard, URL/SSRF policy, signed catalogue/trust verification, RFC 9110 range/resume download engine, detached & clearsigned `gpgv` verification parsers, crash-recoverable publish transactions, Ventoy config / guided boot plan hand-off, PII-scrubbed telemetry schema (`v2`), and helper IPC protocol.
- [`crates/velru-linux`](crates/velru-linux): `#![deny(unsafe_code)]` (FFI restricted strictly to `fs_stat.rs` and `peer_cred.rs`); `/proc` / sysfs / udev hardware & USB probes, single-mount `/dev/mapper/VentoyPart` control, streaming HTTPS/TLS client (`ureq` + `rustls`), isolated `gpgv` verifier, `fsync`-backed durable USB store, OS reboot/poweroff adapter, `SO_PEERCRED` Unix-socket helper daemon client/server, and read-only recovery scanner.
- [`crates/velru-cli`](crates/velru-cli): `#![forbid(unsafe_code)]`; unprivileged/helper-aware `velru` CLI (`status`, `doctor`, `recovery`, `catalogue`, `stage-launcher`, `download`, `jobs`, `library`, `import-url`, `ventoy`, `prepare`, `reboot`) and privileged `velrud` helper daemon.
- [`crates/velru-ui`](crates/velru-ui): Native Rust + Slint `1.8.0` desktop/live-session GUI (`renderer-winit-software`), WCAG AA Light/Dark themes, Ethernet downloads, offline USB operations, local health alerts and separately reviewed incident reports, background 30s automatic telemetry flush when opted in, and manual report preview/send-once controls.
- [`crates/velru-flasher`](crates/velru-flasher): Cross-platform one-click USB creator (`velru-flasher` for Linux `.deb` / AppDir / AppImage and Windows `.exe`) with strict removable-USB safety filters, Ventoy `1.1.19` provisioning, post-write ISO SHA-256 readback, one-click signed Flasher & Launcher ISO updater, and opt-out telemetry preference persistence (`state/telemetry.json`).
- [`live/`](live/README.md): Debian 13 (`trixie`) `live-build` recipes (`build-p1.sh` console baseline + `build-launcher.sh` desktop session bundling `velru`, `velrud.service`, `velru-healthd.service` and `velru-ui`).
- [`catalogue/`](catalogue/): Pinned OpenPGP trust root (`trust-root.json`, `trust-root.json.sig`, `keys/velru-trust-root.gpg`), signed distro metadata (`catalogue.json`, `catalogue.json.sig`), and distro signing keyrings.
- [`telemetry/`](telemetry/README.md) & [`site/`](site/index.html): Privacy-preserving Cloudflare Workers + D1 collector (`/v1/*`, `/v2/*`, Access-protected `/v2/admin/telemetry`) and static GitHub Pages publisher ([`tools/p12/build.py`](tools/p12/build.py)).

## Release & distribution model

Build with Rust 1.83 or newer. CI uses 1.85.0. The graphical launcher currently supports Ethernet and offline operation. Wireless testing is suspended during [freeze containment](docs/experiments/2026-12-16-freeze-38.md).

[CI, Build, Test & Release](.github/workflows/release.yml) reads the reviewed workspace version and checks the Linux and Windows packages and launcher ISO. Only an explicitly approved manual run on main may sign and publish. Configure required reviewers on the release environment and store the signing key there. The final step compares the uploaded draft assets with the verified local files.

[Pages](.github/workflows/pages.yml) refreshes after publication, on schedule or by manual request. It requires a complete published release. The flasher verifies signatures against its OpenPGP trust root. The [private admin panel](admin/README.md) has a separate signing policy.

- **One-click in-app updates:** Running `velru-flasher` checks GitHub Releases for newer signed Flasher packages and newer Launcher ISOs and applies verified updates cleanly.

## Documentation

- [User Provisioning & Live Session Guide](docs/USER_GUIDE.md)
- [Technical Architecture](docs/TECHNICAL_ARCHITECTURE.md)
- [Project Specification](docs/PROJECT_SPECIFICATION.md)
- [Key Ceremony & Trust Root Guide](docs/KEY_CEREMONY.md)
- [Security Architecture](SECURITY.md)
- [Telemetry Collector & Privacy Spec](telemetry/README.md)
- [ADR-017: Telemetry & Public Statistics](docs/adr/ADR-017-telemetry-and-public-statistics.md)
- [Development Roadmap & Audit Tracker](docs/REMAINING_WORK_ROADMAP.md)
- [UI Design System](design/README.md)

## Milestone status

- **P1–P8 (Core, Linux, CLI, Handoff, Fault Benchmarks, IPC, Signed Catalogue, Slint UI & Packaging):** Implemented and verified across workspace suites, QEMU/OVMF/SeaBIOS boot tests, SBOM/licence audits (`THIRD_PARTY_NOTICES.md`), and container package tests.
- **P9–P14 (GUI Hardening, Flasher Safety, Trust Bundle, Signed Release Automation & Site):** Trust root & delegated CI OpenPGP signing provisioned; unified signed Release CI + signed-only GitHub Pages + one-click Flasher/ISO updater wired cleanly.
- **P17 (Expanded Telemetry & Dynamic Boot Compatibility):** Privacy-safe hardware/timing/error telemetry (`flasher` + `launcher`), initially unchecked Flasher consent toggle persisted on USB, 30s background flush with client/server deduplication, permanent `boot_compatibility` (`>= 5` reports), rolling 30-day public stats (`k >= 20` threshold), and an Access-protected maintainer endpoint for Cloudflare Workers + D1.
- **Still pending full end-to-end validation:** Physical multi-machine hardware tests, live Windows USB provisioning VM test, and full multi-GB Mint/Ubuntu/Fedora installer VM completion runs.

## Local verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --no-fail-fast
node --test telemetry/worker.test.mjs
node --check site/status.js
python3 -m unittest discover -s tools/p12
python3 -m unittest discover -s tools/p14
```

Project source code is licensed under `GPL-3.0-only` ([`LICENSE`](LICENSE)). Third-party notices are documented in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
