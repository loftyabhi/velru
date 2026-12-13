# Velru — remaining work and development roadmap (P9–P14)

P9–P13 record previous milestones. The latest changes still require fresh CI and VM results. See [P14 verification and release procedure](testing/P14.md) for the current build.

## P9 — Complete real GUI functionality (highest priority)

- [x] **P9-01 — Critical:** Connect Slint download, progress, pause, resume, retry, cancellation and recovery to real persisted Rust jobs via a narrow authenticated helper API; keep UI responsive during I/O.
- [x] **P9-02 — Critical:** Replace simulated verification, library mutation, URL/local ISO imports and demo receipts with actual managed operations. Isolate all demo/fault scenarios from release runtime. Never display success without a real verified receipt.
- [x] **P9-03 — High:** Implement actual NetworkManager discovery/connect/disconnect, offline state and error handling; never log or retain Wi-Fi secrets unnecessarily.
- [ ] **P9-04 — High:** Apply supported language/keyboard settings, test input and real system terminal launch/return; keep terminal unprivileged without unrestricted disk/sudo access. Setup, navigation and common actions are localized. Some diagnostics and secondary screens remain English.
- [x] **Exit:** End-to-end GUI tests against mock/IPC helper backends, including failure, pause/resume, local USB ISO import, Wi-Fi modal secret wipe, and cancellation (`ui_flows`, `p6_ipc_policy`, `p5_fault_injection`).

## P10 — USB creator hardening and full virtual integration

- [x] **P10-01 — Critical:** Re-discover target and verify stable identity immediately before and inside privileged formatting; reject disconnect/replacement, ambiguity, system disks and unexpected mounts. Reverify trusted Ventoy archive at privilege boundary; validate resulting partition identity, payload readback, flush and unmount outcomes.
- [x] **P10-02 — Critical:** Replace the old console ISO digest in [flasher engine](../crates/velru-flasher/src/engine.rs) with versioned, authenticated `ReleaseManifest` metadata bound to the exact graphical artifact version (`velru-flasher verify-manifest`).
- [x] **P10-03 — Critical:** Graphical P8 QEMU/OVMF/SeaBIOS harness ([`p10-graphical-vm.yml`](../.github/workflows/p10-graphical-vm.yml), `tools/p10/`) verified on GitHub Actions run `49093119012` (`7bc47be`: UEFI + SeaBIOS VMs + `< 1 GiB` ISO build + manifest and VM checks passed on that revision) alongside retained `p2-vm-smoke.yml`.
- [ ] **P10-04 — High:** `.deb` install check in Debian `trixie` and manifest/ISO CLI dry-run checks wired in CI; run Windows VM USB provisioning test when Windows VM runner/hardware test is executed.
- [ ] **P10-05 — High:** Full multi-GB Mint/Ubuntu/Fedora download-to-install VM workflows remain open (Debian P1-11 leakage passed; Mint/Ubuntu/Fedora retain `Untested` Secure Boot verdicts until installed & verified).

## P11 — Production trust and release infrastructure

- [ ] **P11-01 — Critical:** Signing key ceremony runbook ([`KEY_CEREMONY.md`](KEY_CEREMONY.md)) and offline GPGv2 self-test (`tools/p11/ceremony-selftest.sh`) completed; awaiting operator-controlled offline production root key generation. Never commit private keys.
- [x] **P11-02 — High:** Finalize `GPL-3.0-only` [`LICENSE`](../LICENSE), [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) (Debian `trixie`/`non-free-firmware`/Ventoy/Windows redistribution + corresponding-source notices), and Linux/Windows CycloneDX 1.5 SBOMs (`tools/p8/audit-and-sbom.py`).
- [x] **P11-03 — High:** Reproducible release workflow (`p8-release.yml`) emitting versioned `velru-launcher-<ver>-amd64.iso`, `velru-release-manifest.json`, `.deb` (with clean container install verification), AppDir archive, Windows ZIP, SBOMs, and SHA256SUMS (CI-only; no public v1.0 tag).

## P12 — Optional telemetry and public project website

- [x] **P12-01:** Implement consent-off-by-default Rust telemetry, bounded/redacted payloads, preview and withdrawal (`crates/velru-ui/src/reports.rs`).
- [x] **P12-02:** Implement Cloudflare Workers Free + private D1 ingestion, validation, rate limits, deduplication, retention and cleanup (`telemetry/worker.mjs`, `telemetry/worker.test.mjs`).
- [x] **P12-03:** Build static GitHub Pages site (`site/`, `tools/p12/`, `.github/workflows/pages.yml`) verified live and via automated unit/static checks.

## P13 — Final software regression and release-candidate review

- [x] **P13-01:** Local workspace, flasher, UI, IPC, ceremony, SBOM, and P12 worker/site suites executed cleanly; CI workflows wired for candidate verification.
- [x] **P13-02:** Security/privacy review recorded in [`docs/testing/P13.md`](testing/P13.md).
- [x] **P13-03:** Small-screen light/dark render smoke (`1024×768` & `1366×768`), `< 1 GiB` ISO size gate, [`USER_GUIDE.md`](USER_GUIDE.md), [`P9.md`](testing/P9.md)–[`P13.md`](testing/P13.md) updated with honest physical hardware / production key limitations.

## P14 — Audit follow-up

- [x] Integrate signed catalogue lookup and refresh, reject invalid checkpoints, retry reviewed mirrors, and recheck strict Secure Boot eligibility at handoff.
- [x] Recheck disk identity inside the Linux and Windows elevated processes. Run provisioning off the UI thread and implement confirmed removal of managed images.
- [x] Stage signed launcher upgrades alongside the default ISO and add candidate assembly, verification and explicit publishing commands.
- [ ] Re-run Rust, P8 and graphical P10 workflows on this revision. The Linux loop setup uses the provisioning script. It does not exercise the flasher's full privileged formatting path.
- [ ] Finish localization, Windows provisioning and multi-distribution VM checks. Complete offline signing, verify the exact candidate and publish only after release approval.

## Execution order

P9 → P10 → P11 → P13 for the core release candidate. P12 can run independently after core functionality is proven, subject to privacy/deployment approval; it is not a release blocker. Each phase must be implemented, tested and committed with evidence before marking it passed. No work in this roadmap is claimed complete merely by documenting it.

Windows **USB creation** is in scope; installing Windows as a target OS, ARM support, unattended installation and recovery extensions remain deferred future features, not P9–P13 requirements.
