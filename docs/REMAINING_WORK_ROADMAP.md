# Velru — remaining work and development roadmap (P9–P13)

**Status:** Planned / not yet validated. Audit baseline: `06b493931762465564ee3f14104d0a5cc24b394c` (2026-12-13).
P1–P8 software milestones have recorded passes, including 40 workspace tests and a 482 MiB graphical ISO build. Those passes are scoped to the tested code and artifacts, not proof that the complete end-user workflow works. See [P8 evidence](testing/P8.md) and [original specification](PROJECT_SPECIFICATION.md).

This roadmap excludes physical hardware testing from its implementation scope, but does not waive the physical release gates. Preserve existing phase evidence, strict Secure Boot, internal-disk protection, verified-source USB-only writes, manual guided installer hand-off and fail-closed policies.

## P9 — Complete real GUI functionality (highest priority)

- [ ] **P9-01 — Critical:** Connect Slint download, progress, pause, resume, retry, cancellation and recovery to real persisted Rust jobs via a narrow authenticated helper API; keep UI responsive during I/O.
- [ ] **P9-02 — Critical:** Replace simulated verification, library mutation, URL/local ISO imports and demo receipts with actual managed operations. Isolate all demo/fault scenarios from release runtime. Never display success without a real verified receipt.
- [ ] **P9-03 — High:** Implement actual NetworkManager discovery/connect/disconnect, offline state and error handling; never log or retain Wi-Fi secrets unnecessarily.
- [ ] **P9-04 — High:** Apply supported language/keyboard settings, test input and real system terminal launch/return; keep terminal unprivileged without unrestricted disk/sudo access.
- [ ] **Exit:** End-to-end GUI tests against real backend, including failure, restart and cancellation; no simulated success in production. Review [controller](../crates/velru-ui/src/controller.rs), [backend](../crates/velru-ui/src/backend.rs) and [IPC](../crates/velru-core/src/ipc/mod.rs).

## P10 — USB creator hardening and full virtual integration

- [ ] **P10-01 — Critical:** Re-discover target and verify stable identity immediately before and inside privileged formatting; reject disconnect/replacement, ambiguity, system disks and unexpected mounts. Reverify trusted Ventoy archive at privilege boundary; validate resulting partition identity, payload readback, flush and unmount outcomes. Use disposable virtual drives only for tests.
- [ ] **P10-02 — Critical:** Replace the old console ISO digest in [flasher engine](../crates/velru-flasher/src/engine.rs) with versioned, authenticated release metadata bound to the exact graphical artifact; avoid mixing mutable latest URL with a stale hard-coded hash.
- [ ] **P10-03 — Critical:** Run full graphical P8-derived ISO in QEMU/OVMF/SeaBIOS, including GUI autostart, helper permissions, real download/verification, recovery, terminal, strict Secure Boot controls and internal sentinel disk hashes. Existing VM smoke workflow uses the older P1 ISO and a synthetic hand-off fixture; retain it as a separate test.
- [ ] **P10-04 — High:** Test Linux and Windows USB creator provisioning in disposable VMs, including cancellation, target replacement and failure recovery; verify installable package dependencies.
- [ ] **P10-05 — High:** Perform full Mint, Ubuntu and Fedora download-to-install VM workflows, USB-free first boot and P1-11-equivalent leakage checks; record actual compatibility per exact release and boot path. Keep untested verdicts until evidence supports promotion.
- [ ] **Exit:** Full virtual end-to-end evidence, no unintended disk writes, verified graphical launcher, repeatable Linux/Windows provisioning; preserve hardware-specific validation as a separate release gate.

## P11 — Production trust and release infrastructure

- [ ] **P11-01 — Critical:** Operator-controlled root/catalogue signing-key ceremony, secure offline root custody and rotation/revocation procedure; ship pinned public trust root and signed manifests, test default refresh, expiry/rollback and offline recovery. Never commit private keys.
- [ ] **P11-02 — High:** Finalize GPL-3.0-only licence text, notices, Debian/firmware/Ventoy blob and Windows dependency redistribution review, corresponding-source obligations and complete artifact SBOMs. Complete trademark/package/domain clearance before public distribution as applicable.
- [ ] **P11-03 — High:** Reproducible release workflow with versioned ISO, Linux packages/portable archive, Windows ZIP, checksums and signatures; verify installed packages and download URLs. Keep candidate artifacts private/local or CI-only until applicable release gates are approved; no public stable tag yet.
- [ ] **Exit:** Authentic release candidate and catalogue, documented signing and redistribution compliance. Human approval required for keys and public release.

## P12 — Optional telemetry and public project website

- [ ] **P12-01:** Implement consent-off-by-default Rust telemetry, bounded/redacted payloads, preview and withdrawal; no terminal contents, persistent identifiers or private hardware data.
- [ ] **P12-02:** Implement Cloudflare Workers Free + private D1 ingestion, validation, rate limits, deduplication, retention and privacy-reviewed aggregates; validate free-tier budgets before deployment.
- [ ] **P12-03:** Build lightweight static GitHub Pages site and scheduled aggregate snapshot workflow; accurate release downloads, opt-in sessions and supported OS counts, with source dates, suppression and stale/unavailable handling.
- [ ] **Exit:** Privacy/security review, quota/failure/offline tests; no collection/deployment until authorized. Optional telemetry and website must never block installer operation or core release. Follow [ADR-017](adr/ADR-017-telemetry-and-public-statistics.md).

## P13 — Final software regression and release-candidate review

- [ ] **P13-01:** Run all unit, integration, full graphical VM, flasher, security and fault-injection suites against the same candidate commit; refresh stale CI artifact dependencies, retain evidence and reproduce build outputs.
- [ ] **P13-02:** Review privileged operations, IPC authorization, path/USB identity, download/redirect/signature verification, unprivileged terminal, recovery and installed-OS leakage. Run dependency vulnerability checks and fix release-blocking findings.
- [ ] **P13-03:** Confirm accessibility, small-screen/low-RAM behavior, ISO size below 1 GiB, performance, accurate support matrix, updated user guide, recovery instructions and release notes. Remove demo-only claims and document unresolved limitations.
- [ ] **Exit:** Software release-candidate gate approved with linked commits, tests and experiment reports; physical hardware matrix and operator approval still required before public v1.0.

## Execution order

P9 → P10 → P11 → P13 for the core release candidate. P12 can run independently after core functionality is proven, subject to privacy/deployment approval; it is not a release blocker. Each phase must be implemented, tested and committed with evidence before marking it passed. No work in this roadmap is claimed complete merely by documenting it.

Windows **USB creation** is in scope; installing Windows as a target OS, ARM support, unattended installation and recovery extensions remain deferred future features, not P9–P13 requirements.
