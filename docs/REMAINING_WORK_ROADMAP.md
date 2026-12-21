# Velru — development roadmap & audit tracker (P9–P17)

P9–P17 record implementation milestones and verification boundaries. See [P14 verification and release procedure](testing/P14.md) for current release checks.

## P9 — Complete real GUI functionality

- [x] **P9-01 — Critical:** Connected Slint download, progress, pause, resume, retry, cancellation, and recovery to persisted Rust jobs via narrow authenticated `velrud` IPC; kept UI responsive during I/O.
- [x] **P9-02 — Critical:** Replaced simulated verification/receipts with managed operations, isolated host preview scenarios from release runtime, and enforced verified receipts before handoff.
- [x] **P9-03 — High:** Implemented real NetworkManager discovery/connect/disconnect, offline state, and secret wiping on modal cancel/switch.
- [~] **P9-04 — High:** Language/keyboard application and unprivileged terminal launch wired; Setup, navigation, and common actions localized (`English`, `Deutsch`, `Français`, `हिन्दी`), while secondary/diagnostics screens remain English.
- [x] **Exit:** End-to-end GUI tests against mock/IPC helper backends (`ui_flows`, `p6_ipc_policy`, `p5_fault_injection`).

## P10 — USB creator hardening and virtual integration

- [x] **P10-01 — Critical:** Re-discovers target and revalidates disk hardware identity immediately inside privileged Linux (`pkexec` + `lsblk` mounted-child detection) and Windows (`Ventoy2Disk.exe VTOYCLI` + `cli_done.txt`) provisioning paths; verifies Ventoy & ISO readback SHA-256 and resets erase confirmation on drive change.
- [x] **P10-02 — Critical:** Replaced fixed digests with versioned, detached-OpenPGP-signed `ReleaseManifest` (`velru-flasher verify-manifest`) and latest-release update resolution.
- [x] **P10-03 — Critical:** Graphical P8 QEMU/OVMF/SeaBIOS CI harness ([`p10-graphical-vm.yml`](../.github/workflows/p10-graphical-vm.yml), `tools/p10/`) verified on UEFI + SeaBIOS VMs alongside `p2-vm-smoke.yml`.
- [ ] **P10-04 — High:** `.deb` install test in Debian `trixie` runs in release CI; Windows USB VM provisioning still needs live VM/hardware verification.
- [ ] **P10-05 — High:** Full multi-GB Mint/Ubuntu/Fedora download-to-install VM checks remain open until executed & verified (`Untested` runtime verdicts preserved until proven).

## P11 — Production trust and release infrastructure

- [x] **P11-01 — Critical:** Provisioned OpenPGP root + delegated release signing keys ([`KEY_CEREMONY.md`](KEY_CEREMONY.md), public bundle committed in [`catalogue/`](../catalogue/), delegated signing secret stored in GitHub Actions `VELRU_SIGNING_KEY_ARMOR`).
- [x] **P11-02 — High:** Finalized `GPL-3.0-only` [`LICENSE`](../LICENSE), [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md), and Linux/Windows CycloneDX 1.5 SBOMs (`tools/p8/audit-and-sbom.py`).
- [x] **P11-03 — High:** Unified [`release.yml`](../.github/workflows/release.yml) builds Linux packages, graphical Debian Live ISO, Windows ZIP, SBOMs, auto-bumps version on new main changes, signs `SHA256SUMS` + `velru-release-manifest.json`, and publishes GitHub Releases.

## P12 — Optional telemetry and public project website

- [x] **P12-01:** Rust PII-scrubbed telemetry pipeline with preview, withdrawal, and one-shot send (`crates/velru-ui/src/reports.rs`).
- [x] **P12-02:** Cloudflare Workers + D1 ingestion (`telemetry/worker.mjs`, `telemetry/schema.sql`) with bounded validation, atomic deduplication, rate limits, and scheduled cleanup.
- [x] **P12-03:** Static GitHub Pages site (`site/`, `tools/p12/`, `.github/workflows/pages.yml`) consuming **signed GitHub Releases only** (no unsigned CI previews).

## P13 — Software regression and security review

- [x] **P13-01 / P13-02 / P13-03:** Workspace Rust/UI/IPC/ceremony/SBOM/worker/site regression checks, security/privacy review ([`P13.md`](testing/P13.md)), and light/dark software render smoke checks (`1024×768` & `1366×768`).

## P14 & P17 — Signed release updates, expanded diagnostics & dynamic compatibility

- [x] Signed catalogue lookup/refresh/expiry checks, mirror retries, receipt-bound deletion, and strict Secure Boot handoff gating.
- [x] **P14 One-click Flasher & ISO updates:** [`velru-flasher`](../crates/velru-flasher/src/engine.rs) checks GitHub Releases against the embedded OpenPGP trust root, downloads newer verified Launcher ISOs instead of reusing stale cached versions, and applies Flasher + ISO updates in one click.
- [x] **P17 Expanded telemetry & dynamic boot compatibility:** PII-free hardware/benchmark/error rollups (`flasher` + `launcher`), initially unchecked Flasher opt-out checkbox persisted in `state/telemetry.json`, 30s launcher background flush, client/server deduplication, permanent `boot_compatibility` (`>= 5` reports), rolling 30-day `/v2/stats` (`k >= 20` suppression with `Private (<20)` site placeholders), and `ADMIN_TOKEN`-protected `/v2/admin/telemetry` deployed on Cloudflare Workers + D1.
- [ ] **Open final validation:** Re-run graphical P10/CI checks on release commit, verify live Windows USB provisioning, complete multi-distribution VM installs, and run physical multi-hardware tests before `v1.0.0`.
