# velru

**One USB. Every supported OS.**

Velru is an open-source universal OS installer project in the pre-implementation phase. Prepare one reusable USB, boot its live environment, connect to the internet, choose a supported OS, download and verify its image, then launch the official installer.

The initial MVP targets Linux on x86-64. It uses upstream Ventoy and Debian Live; product code is planned in Rust, with a CLI first and a native Rust + Slint GUI in P7 (renderer validation pending). The launcher and live OS must not write to internal disks. Installation itself is delegated to the official OS installer.

## Documentation

- [Project specification v0.2.1](docs/PROJECT_SPECIFICATION.md)
- [Technical architecture](docs/TECHNICAL_ARCHITECTURE.md)
- [Research archive](docs/research/REVIEW_ARCHIVE.md)
- [ADR-015: Brand identity](docs/adr/ADR-015-brand-identity.md)
- [ADR-016: Native GUI technology](docs/adr/ADR-016-gui-stack.md)
- [ADR-017: Optional telemetry and public project statistics](docs/adr/ADR-017-telemetry-and-public-statistics.md) — free-tier Cloudflare, static GitHub Pages, privacy-first; deployment pending.
- [UI design system and interactive demo](design/README.md) — clone and open `design/demo/index.html` locally.

## Development status

P1 boot validation is underway. QEMU/OVMF booted a locally built EFI fixture from a virtual USB. To reproduce it, run `bash tools/p1/uefi-smoke.sh`. The [boot runbook](docs/testing/P1_BOOT_RUNBOOK.md) covers the pending Ventoy and Debian Live tests. The proposed CLI is `velru`; it is not yet available.

Licence plan: GPL-3.0-only for project code, pending component audit. Third-party components retain applicable licences. Trademark and external namespace availability remain pending.
