# velru

**One USB. Every supported OS.**

Velru is an open-source universal OS installer built on upstream Ventoy, a minimal Debian Live runtime, and a Rust core/CLI (with a native Rust + Slint GUI planned for P7). Prepare one reusable USB, boot its live environment, connect to the internet, choose a verified OS, download and verify its image on the USB data partition, then hand off cleanly to the official installer without touching internal disks.

## Architecture & workspace

- [`crates/velru-core`](crates/velru-core): `#![forbid(unsafe_code)]`; domain models, internal disk safety preflight (`S-01`), sealed USB boot-source provenance (`S-02`), ASCII managed path guard, URL/SSRF policy, catalogue schema/compatibility checks, RFC 9110 range/resume state machine, `sha256sum.txt` + `gpgv` verification parsers, and crash-recoverable publish transactions.
- [`crates/velru-linux`](crates/velru-linux): `/proc` + sysfs + udev block/mount probes, single-mount `/dev/mapper/VentoyPart` controller, streaming HTTPS/TLS adapter (`ureq` + `rustls`), isolated `gpgv` verification adapter, `fsync`-backed durable USB store, and read-only recovery scanner.
- [`crates/velru-cli`](crates/velru-cli): `#![forbid(unsafe_code)]`; `velru` binary (`status`, `doctor`, `recovery status|reconcile`, `catalogue list`, `download`, `jobs list|resume|cancel`, `library list|verify`, `import-url`).
- [`live/`](live/README.md): Debian 13 (`trixie`) `live-build` launcher ISO recipe (`velru-launcher.iso`) with normal and `toram` boot support.
- [`catalogue/`](catalogue/keys/): Pinned public verification keys (e.g. Linux Mint signing keyring).

## Documentation

- [Project specification v0.2.1](docs/PROJECT_SPECIFICATION.md)
- [Technical architecture](docs/TECHNICAL_ARCHITECTURE.md)
- [Research archive](docs/research/REVIEW_ARCHIVE.md)
- [ADR-015: Brand identity](docs/adr/ADR-015-brand-identity.md)
- [ADR-016: Native GUI technology](docs/adr/ADR-016-gui-stack.md)
- [ADR-017: Optional telemetry and public statistics](docs/adr/ADR-017-telemetry-and-public-statistics.md) — free-tier Cloudflare, static GitHub Pages, privacy-first; deployment pending.
- [UI design system and interactive demo](design/README.md) — clone and open `design/demo/index.html` locally.

## Development status

- **P1 (`P1-01`–`P1-11`):** **Passed** in disposable QEMU/OVMF/SeaBIOS VMs (strict Secure Boot positive/negative, legacy BIOS, normal/`toram` at 2–8 GiB RAM, internal SATA/NVMe zero-write safety, `/dev/mapper/VentoyPart` remount, NetworkManager HTTPS, fault recovery, Debian 13 installed-OS non-leakage). See [P1 tracker](docs/testing/P1.md) and [P1 runbook](docs/testing/P1_BOOT_RUNBOOK.md).
- **P2 (`P2-01`–`P2-05`):** **Passed** and merged — Rust workspace locked (`1.85.0` / MSRV `1.75`), live `velru` CLI verified inside `velru-launcher.iso` Ventoy normal + `toram` QEMU VMs with byte-identical internal trap disks. See [P2 tracker](docs/testing/P2.md) and [`EXP-20261212-12`](docs/experiments/2026-12-12-p2-rust-usb-identity-safety.md).
- **P3 (`P3-01`–`P3-06`):** **Passed** and merged — validated catalogue fixtures (Debian 13.6 + Mint 22.3 GPG-verified metadata), bounded streaming HTTPS/Range resume (`ureq` + `rustls`), pinned `gpgv` verification, crash-injected durable commit/reconciliation, and custom HTTPS import tests. See [P3 tracker](docs/testing/P3.md) and [`EXP-20261212-13`](docs/experiments/2026-12-12-p3-download-verify-commit.md).
- **Next:** P4 installer hand-off & distro install matrix (`linuxmint`, `ubuntu`, `fedora`), P5 fault injection & physical hardware smoke, P6 privileged helper hardening, P7 Rust + Slint UI.

To run Rust workspace checks locally:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Licence plan: GPL-3.0-only for project code, pending component audit. Third-party components retain applicable licences. Trademark and external namespace availability remain pending.
