# Velru

**One USB. Every supported OS.**

Velru is an open-source multi-OS live USB installer built on upstream Ventoy, Debian Live, Rust, and Slint. Prepare one reusable USB drive once, boot into Velru to download and cryptographically verify official OS installers, and hand off directly to each installer without reformatting the drive or modifying internal disks.

- **Website:** [loftyabhi.site/velru](https://loftyabhi.site/velru/)
- **Releases:** [GitHub Releases](https://github.com/loftyabhi/velru/releases) (latest: `v0.2.4`)
- **User Guide:** [docs/USER_GUIDE.md](docs/USER_GUIDE.md)
- **License:** `GPL-3.0-only` ([LICENSE](LICENSE))

## Key features

- **Reusable multi-OS USB:** Keep multiple Linux installers (and optional user-supplied Windows ISOs) on a single Ventoy-backed USB drive without reformatting for every OS.
- **Cryptographic verification:** Signed GitHub Releases (`SHA256SUMS`, `SHA256SUMS.sig`, `velru-release-manifest.json.sig`), an Ed25519-signed live OS catalogue, SHA-256 verification, and OpenPGP publisher signature checks where pinned.
- **Internal disk safety:** Refuses USB mutations when internal storage safety checks fail, binds all writes to the verified boot USB data partition, and protects the launcher ISO from routine modification.
- **One-time installer handoff:** Choose a verified image in the Library and restart into it once; subsequent USB boots return to Velru.
- **Windows ISO workflow:** Open official Microsoft download pages inside Velru (`Catalogue → Windows ISO`) or import your own licensed media with a trusted SHA-256 checksum. Velru never hosts or distributes Windows images.
- **Privacy by default:** No account required, no tracking cookies or website analytics, and optional telemetry is **off by default** in the USB creator. Public activity metrics below 20 remain private, while permanent boot compatibility updates dynamically as verified boot reports are recorded.

## Architecture

| Component | Description |
| --- | --- |
| [`crates/velru-core`](crates/velru-core) | `#![forbid(unsafe_code)]` domain logic, disk safety policies, URL/SSRF guard, signed catalogue verification, RFC 9110 resume/range engine, receipt transactions, boot handoff plans, and telemetry schema. |
| [`crates/velru-linux`](crates/velru-linux) | Linux adapters (`#![deny(unsafe_code)]`, audited FFI isolated to `fs_stat.rs` and `peer_cred.rs`) for sysfs/udev probes, single-mount control, streaming HTTPS (`ureq` + `rustls`), `gpgv` verification, durable USB storage, and `SO_PEERCRED` helper IPC. |
| [`crates/velru-cli`](crates/velru-cli) | `velru` CLI (`status`, `doctor`, `recovery`, `catalogue`, `stage-launcher`, `download`, `jobs`, `library`, `import-url`, `ventoy`, `prepare`, `reboot`) and the narrow-privilege `velrud` daemon. |
| [`crates/velru-ui`](crates/velru-ui) | Native Rust + Slint desktop/live-session GUI (`renderer-winit-software`), WCAG AA light/dark themes, Ethernet and offline operation, health monitoring alerts, and Diagnostics controls. |
| [`crates/velru-flasher`](crates/velru-flasher) | Cross-platform USB creator for Linux (`.deb`, portable AppDir) and Windows (`.zip` with static MSVC runtime and bundled verifier), Ventoy `1.1.19` provisioning, post-write SHA-256 readback, and signed in-app updater. |
| [`crates/velru-healthd`](crates/velru-healthd) | Lightweight local health supervisor daemon bundled inside the live launcher ISO. |
| [`live/`](live/README.md) | Debian 13 (`trixie`) `live-build` configuration for building `velru-launcher.iso` (`< 1 GiB`). |
| [`catalogue/`](catalogue/) | Embedded OpenPGP trust root, signed baseline catalogue metadata, and distribution keyrings. |
| [`telemetry/`](telemetry/README.md) | Cloudflare Workers + D1 collector (`/v1/*`, `/v2/*`, `/v3/*`), public stats API, and signed live catalogue API. |
| [`admin/`](admin/README.md) & [`admin-worker/`](admin-worker/README.md) | Private maintainer Control Center behind Cloudflare Access for catalogue revision signing and private operational rollups. |
| [`site/`](site/index.html) | Static public website, brand assets, SEO metadata, `sitemap.xml`, `robots.txt`, and `llms.txt` built via [`tools/p12/build.py`](tools/p12/build.py). |

## Getting started

1. Download the signed package for your OS from [loftyabhi.site/velru](https://loftyabhi.site/velru/#download) or [GitHub Releases](https://github.com/loftyabhi/velru/releases).
2. Verify the downloaded files against `SHA256SUMS` (and detached OpenPGP signatures if desired).
3. Run `velru-flasher` with a spare USB drive (**4 GiB minimum, 8 GiB+ recommended** — creating the drive erases it).
4. Boot from the USB drive on a 64-bit x86 PC, connect Ethernet (or work offline with cached metadata), and download or import OS images.

Full instructions are in the [User Guide](docs/USER_GUIDE.md).

## Releases & deployment

- **Build requirements:** Rust `1.83+` (CI builds with `1.85.0`), Node.js `24+`, Python `3.12+`.
- **Current launcher networking:** Ethernet and offline operation are supported; Wi-Fi support is paused pending stability validation.
- **Release workflow:** [`.github/workflows/release.yml`](.github/workflows/release.yml) builds and tests Linux packages, the Windows portable ZIP, and the Debian Live launcher ISO (`< 1 GiB`). Only a manually dispatched `publish=true` run on `main` signs, tags, and publishes a release.
- **Website deployment:** [`.github/workflows/pages.yml`](.github/workflows/pages.yml) publishes signed release metadata, live catalogue data, dynamic boot compatibility, and `llms.txt` to [loftyabhi.site/velru](https://loftyabhi.site/velru/) after publication, hourly on schedule, or on manual dispatch.

## Local verification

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

## Documentation

- [User Guide](docs/USER_GUIDE.md) — USB creation, live session usage, offline mode, and Windows ISO import
- [Security Policy](SECURITY.md) — trust boundaries, privacy guarantees, and vulnerability reporting
- [Technical Architecture](docs/TECHNICAL_ARCHITECTURE.md) — system boundaries, safety invariants, and boot handoff design
- [Key Ceremony](docs/KEY_CEREMONY.md) — OpenPGP trust root and signing key management
- [Telemetry & Privacy](telemetry/README.md) — collector API, retention, and opt-in diagnostics
- [Control Center](admin/README.md) — maintainer catalogue manager and private dashboard
- [Contributing](CONTRIBUTING.md) — engineering rules and test checklist
- [Roadmap](docs/REMAINING_WORK_ROADMAP.md) — current status and remaining physical-hardware checks
- [Third-Party Notices](THIRD_PARTY_NOTICES.md) — dependency and component licenses

## License

Velru source code is licensed under [`GPL-3.0-only`](LICENSE). See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for third-party licenses and notices.
