# velru

**One USB. Every supported OS.**

Velru is an open-source universal OS installer project in the pre-implementation phase. Prepare one reusable USB, boot its live environment, connect to the internet, choose a supported OS, download and verify its image, then launch the official installer.

The initial MVP targets Linux on x86-64. It uses upstream Ventoy and Debian Live; product code is planned in Rust, with a CLI first and a Slint GUI candidate later. The launcher and live OS must not write to internal disks. Installation itself is delegated to the official OS installer.

## Documentation

- [Project specification v0.2.1](docs/PROJECT_SPECIFICATION.md)
- [Technical architecture](docs/TECHNICAL_ARCHITECTURE.md)
- [Research archive](docs/research/REVIEW_ARCHIVE.md)
- [ADR-015: Brand identity](docs/adr/ADR-015-brand-identity.md)

## Development status

P1 is next: configuration and testing with QEMU/OVMF, Ventoy and Debian Live. No product code, supported-release list or successful tests are claimed. The proposed CLI is `velru`; it is not yet available.

Licence plan: GPL-3.0-only for project code, pending component audit. Third-party components retain applicable licences. Trademark and external namespace availability remain pending.