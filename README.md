# velru

**One USB. Every supported OS.**

Velru is an open-source universal OS installer built on upstream Ventoy, a minimal Debian Live runtime, and a Rust core, CLI and native Slint desktop interface. Prepare one reusable USB, boot its live environment, connect to the internet, choose a verified OS, download and verify its image on the USB data partition, then hand off cleanly to the official installer without touching internal disks.

## Architecture & workspace

- [`crates/velru-core`](crates/velru-core): `#![forbid(unsafe_code)]`; domain models, internal disk safety preflight (`S-01`), sealed USB boot-source provenance (`S-02`), ASCII managed path guard, URL/SSRF policy, catalogue schema/compatibility checks, RFC 9110 range/resume state machine, `sha256sum.txt` / Fedora `CHECKSUM` + `gpgv` verification parsers, crash-recoverable publish transactions, Ventoy config / guided boot plan hand-off (`handoff`), and strict helper IPC (`ipc`).
- [`crates/velru-linux`](crates/velru-linux): `#![deny(unsafe_code)]` (FFI restricted strictly to `fs_stat.rs` + `peer_cred.rs`); `/proc` + sysfs + udev block/mount probes, single-mount `/dev/mapper/VentoyPart` controller, streaming HTTPS/TLS adapter (`ureq` + `rustls`), isolated `gpgv` verification adapter (detached & clearsigned), `fsync`-backed durable USB store, OS reboot adapter, `SO_PEERCRED` Unix-socket helper server/client, and read-only recovery scanner.
- [`crates/velru-cli`](crates/velru-cli): `#![forbid(unsafe_code)]`; `velru` unprivileged/helper-aware CLI (`status`, `doctor`, `recovery status|reconcile`, `catalogue list|status|validate|sync|refresh`, `stage-launcher`, `download`, `jobs list|resume|cancel`, `library list|verify`, `import-url`, `ventoy status|sync|restore`, `prepare`, `reboot`) and `velrud` privileged helper daemon.
- [`crates/velru-ui`](crates/velru-ui): Native Rust + Slint `1.8.0` GUI (`renderer-winit-software`) matching `design/demo/index.html` with WCAG AA/1.4.11 contrast fixes, Light/Dark palettes, unprivileged `velru-core` + `LinuxHelperClient` wiring, and `#[forbid(unsafe_code)]` controller/backend modules.
- [`crates/velru-flasher`](crates/velru-flasher): Cross-platform one-click USB creator (`velru-flasher` for Linux `.deb`/AppDir and Windows `.exe`) reusing `velru-core` URL/SHA-256 verification, strict removable-USB safety filters, Ventoy `1.1.19` provisioning, and post-write ISO readback verification.
- [`live/`](live/README.md): Debian 13 (`trixie`) `live-build` launcher ISO recipes (`build-p1.sh` console baseline + `build-p8.sh` desktop session bundling `velru`, `velrud.service`, and `velru-ui`).
- [`catalogue/`](catalogue/keys/): Pinned public verification keys (Linux Mint, Ubuntu CD Image, and Fedora 44 signing keyrings).

## Documentation

- [Project specification v0.2.1](docs/PROJECT_SPECIFICATION.md)
- [Technical architecture](docs/TECHNICAL_ARCHITECTURE.md)
- [Research archive](docs/research/REVIEW_ARCHIVE.md)
- [ADR-015: Brand identity](docs/adr/ADR-015-brand-identity.md)
- [ADR-016: Native GUI technology](docs/adr/ADR-016-gui-stack.md)
- [ADR-017: Optional telemetry and public statistics](docs/adr/ADR-017-telemetry-and-public-statistics.md) — free-tier Cloudflare, static GitHub Pages, opt-in reporting.
- [Remaining work and roadmap P9–P14](docs/REMAINING_WORK_ROADMAP.md) — production GUI integration, flasher hardening, trust/release infrastructure, optional telemetry and final regression.
- [UI design system and interactive demo](design/README.md) — clone and open `design/demo/index.html` locally.

## Development status

- **P1 (`P1-01`–`P1-11`):** **Passed** in disposable QEMU/OVMF/SeaBIOS VMs (strict Secure Boot positive/negative, legacy BIOS, normal/`toram` at 2–8 GiB RAM, internal SATA/NVMe zero-write safety, `/dev/mapper/VentoyPart` remount, NetworkManager HTTPS, fault recovery, Debian 13 installed-OS non-leakage). See [P1 tracker](docs/testing/P1.md) and [P1 runbook](docs/testing/P1_BOOT_RUNBOOK.md).
- **P2 (`P2-01`–`P2-05`):** **Passed** and merged — Rust workspace locked (`1.85.0` / MSRV `1.75`), live `velru` CLI verified inside `velru-launcher.iso` Ventoy normal + `toram` QEMU VMs with byte-identical internal trap disks. See [P2 tracker](docs/testing/P2.md) and [`EXP-20261212-12`](docs/experiments/2026-12-12-p2-rust-usb-identity-safety.md).
- **P3 (`P3-01`–`P3-06`):** **Passed** and merged — validated catalogue fixtures (Debian 13.6 + Mint 22.3 GPG-verified metadata), bounded streaming HTTPS/Range resume (`ureq` + `rustls`), pinned `gpgv` verification, crash-injected durable commit/reconciliation, and custom HTTPS import tests. See [P3 tracker](docs/testing/P3.md) and [`EXP-20261212-13`](docs/experiments/2026-12-12-p3-download-verify-commit.md).
- **P4 (`P4-01`–`P4-05`):** **Passed** and merged — Ventoy config adapter (`/state/recovery/ventoy.last-good.json` backup, pinned `VTOY_DEFAULT_IMAGE`, strict security policy enforcement), guided boot plans & fail-closed reboot hand-off (`prepare` / `reboot --confirm`), verified Ubuntu 24.04.4 & Fedora 44 clearsigned metadata/keyrings (`Untested` runtime install verdicts preserved per `S-12`), and live QEMU VM checks. See [P4 tracker](docs/testing/P4.md) and [`EXP-20261212-14`](docs/experiments/2026-12-12-p4-boot-handoff.md).
- **P5 (`P5-01`–`P5-03`):** **Passed** and merged — HTTP/TCP fault-injection (`206` mismatch/EOF/oversize), active LVM/`dm-crypt` device-mapper internal safety guard, `velru ventoy restore` live VM recovery, and 3-run `P5-03` release benchmarks (`195.5 MiB/s` median stream+`sync_data`, `191.3 MiB/s` median SHA-256 readback, `3744 KiB` peak RSS). See [P5 tracker](docs/testing/P5.md) and [`EXP-20261212-15`](docs/experiments/2026-12-12-p5-fault-injection-benchmarks.md).
- **P6 (`P6-01`–`P6-02`):** **Passed** and merged — `velrud` Unix-socket helper with kernel `SO_PEERCRED` verification, strict JSON key allowlisting (`reject_unknown_ipc_keys`), live unprivileged `nobody` VM smoke checks, `68`-package licence/lockfile audit, `unsafe` boundary audit, and updated [SECURITY.md](SECURITY.md) & [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). See [P6 tracker](docs/testing/P6.md) and [`EXP-20261212-16`](docs/experiments/2026-12-12-p6-privilege-separation-audit.md).
- **P7 (`P7-01`–`P7-02`):** **Passed** and merged — signed static catalogue client (`velru catalogue refresh|status|validate`), static manifest [`catalogue/catalogue.json`](catalogue/catalogue.json), native Rust + Slint GUI ([`crates/velru-ui`](crates/velru-ui)) with contrast-remediated Light/Dark themes and software-renderer checks, and `37/37` workspace tests. See [P7 tracker](docs/testing/P7.md), [`EXP-20261212-17`](docs/experiments/2026-12-12-p7-01-signed-catalogue.md), and [`EXP-20261212-18`](docs/experiments/2026-12-12-p7-02-slint-ui.md).
- **P8 (`P8-01`–`P8-03`):** **Passed (software, packaging, SBOM & CI)** — cross-platform one-click USB creator ([`crates/velru-flasher`](crates/velru-flasher)), Debian `.deb` / AppDir / Windows `.exe` / graphical P8 ISO (`live/build-p8.sh`) workflows ([`p8-release.yml`](.github/workflows/p8-release.yml)), CycloneDX 1.5 SBOM + `243`-package licence audit (`THIRD_PARTY_NOTICES.md`), user provisioning guide ([`USER_GUIDE.md`](docs/USER_GUIDE.md)), and `40/40` workspace tests. Physical hardware tests remain operator-verified on disposable PCs before `v1.0` tagging; see [P8 tracker](docs/testing/P8.md) and [`EXP-20261212-19`](docs/experiments/2026-12-12-p8-release-packaging.md).

### Release readiness

The [user guide](docs/USER_GUIDE.md) covers Linux and Windows provisioning, signed catalogue refresh and manual launcher rollback. Builds without the public signing bundle support a locally verified ISO and the built-in catalogue. Automatic release downloads require signed assets and a provisioned build.

The [roadmap](docs/REMAINING_WORK_ROADMAP.md) separates earlier CI evidence from [current release checks](docs/testing/P14.md). Windows USB provisioning, full Mint/Ubuntu/Fedora VM installs, production signing and physical hardware verification remain open.

To run Rust workspace checks locally:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Project code is licensed under GPL-3.0-only. Third-party components retain applicable licences. Trademark and external namespace availability remain pending.
