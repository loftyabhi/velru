# Velru Roadmap & Remaining Verification

Latest published release: **`v0.2.4`** ([GitHub Releases](https://github.com/loftyabhi/velru/releases)) · Live site: [loftyabhi.site/velru](https://loftyabhi.site/velru/)

## Completed

- **Core, Linux adapter & CLI:** Disk safety preflight, verified boot-USB provenance, managed path guard, SSRF/URL policy, RFC 9110 streaming range/resume engine, `gpgv` verification, crash-recoverable publish transactions, one-time Ventoy boot handoff, and narrow-privilege `velrud` IPC (`SO_PEERCRED`, bounded framing, independent reply deadlines, queue recovery).
- **Native desktop launcher (`velru-ui` + `velru-healthd`):** Rust + Slint software-rendered UI with WCAG AA light/dark themes, Ethernet & offline operation, guided Windows ISO workflow (Microsoft pages via Firefox ESR, temporary link validation, expired-link handling, local import), session-only clock/timezone settings with explicit NTS sync, health supervisor monitoring, and opt-in Diagnostics controls.
- **Cross-platform USB creator (`velru-flasher`):** Linux `.deb` and portable AppDir packages, Windows portable ZIP with static MSVC runtime and bundled verifier (`check-trust`), removable-drive identity revalidation, Ventoy `1.1.19` provisioning, post-write SHA-256 readback, and signed in-app updates.
- **Signed release & catalogue infrastructure:** Embedded OpenPGP trust root, delegated CI release signing (`release.yml`), Ed25519-signed live catalogue (`r2`, 53 images across 4 distributions), and private Cloudflare Access Control Center (`velru-admin`) with paginated GitHub issue loading.
- **Public website, SEO & AI visibility:** [loftyabhi.site/velru](https://loftyabhi.site/velru/) with faceted brand logo, favicons, Open Graph card, JSON-LD structured data, `robots.txt`, `sitemap.xml`, dynamic `llms.txt`, collapsible/searchable OS catalogue, and live boot compatibility synced with the Control Center (`verified_count >= 1`, activity metrics kept private below `20`).
- **Automated test coverage:** Full Rust workspace suite, Clippy/rustfmt, `cargo-audit`, SBOM/license audit, QEMU/OVMF/SeaBIOS VM boot & storage-safety suites, Cloudflare Worker tests (`telemetry` & `admin-worker`), Pages build/verification tests, and Windows packaging smoke checks.

## Remaining verification before `v1.0.0`

- **Physical USB Windows CDN transfer:** Complete a fresh end-to-end Microsoft CDN download directly onto physical USB media (virtual loopback verification of Windows 10 22H2, Windows 11 24H2, and Windows 11 Client matched Microsoft's published SHA-256 digests).
- **Real-hardware boot & stress matrix:** Test normal and `toram` boots, splash/menus, USB 2/3 transfers, disconnect/reconnect recovery, pause/resume, and UEFI/Legacy BIOS/Strict Secure Boot handoffs across physical laptops and desktops.
- **Clean Windows VM execution:** Run `velru-flasher.exe` on a fresh Windows system without developer tools, GPG, or VC++ redistributables installed, and verify disposable USB creation.
- **Authenticode code signing:** Configure a production signing certificate and timestamping provider for Windows releases.
- **Full multi-distro VM/hardware installs:** Expand verified boot evidence beyond the current baseline for Linux Mint, Ubuntu, Fedora, and newly added catalogue distributions.
- **Wi-Fi re-enablement:** Re-enable wireless support once stability validation completes.
- **Localization expansion:** Translate remaining diagnostics and secondary screens beyond English, German, French, and Hindi.

Detailed local test notes are in [docs/local-validation.md](local-validation.md).
