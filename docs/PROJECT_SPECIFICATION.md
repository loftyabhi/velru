# Velru — Project Specification v0.2.1

**Author:** Abhi  
**Revision:** 0.2.1 · 2026-12-10  
**Status:** approved direction / pre-implementation; no product code or experimental results yet  
**Companion:** [Technical architecture and implementation blueprint](TECHNICAL_ARCHITECTURE.md)  
**Research history:** [Technical research review (archived)](research/REVIEW_ARCHIVE.md)

> This revision supersedes the v0.1 project draft and conflicting recommendations in the research review. Accepted product decisions are distinguished from proposed technical details and untested hypotheses. The blueprint defines how to begin building; it is not a claim of completed work.

## 0. Brand and naming conventions

| Item | Decision |
|---|---|
| Product name | Velru |
| Wordmark / brand styling | `velru` |
| Official slogan | One USB. Every supported OS. |
| Product descriptor | Open-source universal OS installer |
| Repository name | `velru` (selected convention; repository not yet created) |
| CLI executable | `velru` (planned, not implemented) |
| Rust workspace | `velru`; project crates use the `velru-` prefix |
| Runtime data mount | `/run/velru/data` (proposed) |
| Launcher image | `velru-launcher.iso` (proposed artifact name) |
| Licence | GPL-3.0-only working plan, pending component audit |

Use **Velru** in prose and `velru` in machine-facing identifiers. The slogan applies only to supported operating systems; it is not a compatibility guarantee for every OS or device. Trademark clearance, domain and package-name availability remain unconfirmed; the name choice does not reserve any external identifier.

Revision 0.2.1 originally rebranded v0.2. Subsequent pre-P1 corrections and the GUI selection in [ADR-016](adr/ADR-016-gui-stack.md) are recorded in Git history. P0–P8 sequence remains unchanged. See [ADR-015](adr/ADR-015-brand-identity.md). The [v2 design system](../design/README.md) is a P7 reference, not a launcher runtime dependency.

## 1. Problem and vision

Installing an operating system on a blank PC generally requires preparing installation media on another working device. Every new image can require another download and manual flash. Velru provides one reusable USB containing a small live environment that can connect to the internet, discover operating systems, download and verify their images, and launch their official installers.

**One USB. Every supported OS.**

Initial provisioning still requires a USB and a working device (PC, compatible Android phone with OTG and a suitable raw disk image, or a preconfigured USB). The product does not claim to bootstrap a completely unprovisioned PC without any boot medium. There is no mandatory account, subscription, proprietary cloud service or second computer after provisioning.

### 1.1 Target audience

- Beginners installing their first OS on a new or repaired PC.
- Linux users trying different distributions without reflashing media.
- Technicians and enthusiasts who want a reusable installation library.

### 1.2 Success criteria

A user can boot the provisioned USB, connect via supported networking, select a supported Linux release, obtain a verified image and enter the official installer without manual ISO hunting or USB reformatting. The launcher preserves internal disk contents and can recover or report failures without silently reducing security.

## 2. Scope

### 2.1 MVP

| ID | Requirement | Acceptance summary |
|---|---|---|
| F-01 | Boot a minimal Linux launcher | Supported x86-64 UEFI and legacy BIOS configurations tested; secure boot is a release gate. |
| F-02 | Ethernet and Wi-Fi | Guided connection using available supported adapters; offline access to cached catalogue/images. |
| F-03 | Curated catalogue | Search/filter signed exact-release Linux images; show requirements and tested compatibility separately. |
| F-04 | Download manager | Streaming, progress, cancellation, resume, explicit storage errors, no complete-ISO buffering in RAM. |
| F-05 | Image verification | Trusted publisher signature/checksum chain; mismatch rejected. |
| F-06 | Persistent USB library | Only complete accepted images exposed in managed boot list; preserve valid partial files. |
| F-07 | Guided hand-off | Reboot into Ventoy and select official installer; optional default selection only after validation. |
| F-08 | Custom URL/local import | Advanced mode, clear provenance, explicit trust acknowledgement; never auto-boot untrusted image. |
| F-09 | Recovery of launcher state | Inspect incomplete work, repair app-owned configuration from known-good state when safe, return to launcher. |
| F-10 | Hardware and storage inspection | Read-only inventory, fail closed on ambiguous source USB identity. |
| F-11 | Normal and RAM boot modes | Normal mode reliable; optional `toram` entry tested; automatic selection conditional on evidence. |

Linux Mint, Ubuntu and Fedora are the initial catalogue candidates. Start with one exact Mint Cinnamon x86-64 release and expand only after the complete flow works. No exact release is marked supported until its verification and boot tests pass.

### 2.2 Smart and Advanced modes

| Smart | Advanced |
|---|---|
| Curated publisher-verified catalogue | Catalogue plus direct HTTPS URL and existing USB image import |
| Recommended compatible releases | Explicit display of unsupported/untested releases |
| Automatic mirror choice and guided download | Mirror selection, verification evidence and manual options |
| Guided installer launch | Manual boot selection and additional diagnostics |

Neither mode partitions, formats, installs onto, repairs or modifies internal disks. The official OS installer owns installation, target selection, partitioning and its reboot behavior. Smart means safe guidance, not unattended installation.

### 2.3 Deferred vision

Windows and other OS adapters; unattended install; destructive/non-destructive guided profiles; dual boot; bootloader repair; partition management; backup and recovery; diagnostics beyond inventory; Android companion; USB-free network boot; web browsing/search across arbitrary OS sites; automatic USB provisioning and Ventoy bootloader updates; advanced Windows customization or setup bypasses.

Offline boot of cached images is a basic consequence of the USB library, not a full offline installation guarantee: an official installer may require additional downloads. Any future target-selection feature will say “we target only the drive you pick,” not guarantee other drives are untouched by an independent installer. Future unattended adapters must separately validate target identity, bootloader placement, multi-disk behavior, destructive confirmation and distribution-specific semantics.

### 2.4 Offline networking and launcher updates

The first boot must carry Debian kernel drivers and selected redistributable firmware for common wired Ethernet, Wi-Fi, USB Ethernet and phone tethering. Record the adapters and modes tested with each image. A first connection depends on a supported device and any firmware it needs being present locally.

Once Velru has booted and has internet access, it may check for a signed launcher release. Stage the new image on the positively identified USB data partition, verify its signed metadata and digest, then offer it for the next boot. Keep the previous bootable launcher available through download interruption, verification failure and first boot of the replacement. Never overwrite the image currently backing a live session. The updater runs inside Velru. Insertion into another running OS triggers no action.

This design is accepted. Implementation depends on boot-source identification, safe same-USB writes and signed release metadata. Validate interrupted updates, insufficient space, offline boot and selection of the previous release before shipping it.

## 3. Non-negotiable safety and quality requirements

| ID | Requirement |
|---|---|
| S-01 | No internal disk writes by the launcher **or its live OS**. No internal automount, swap activation, automatic RAID/LVM activation, persistence discovery, filesystem repair or hibernation resume. Test from first boot through reboot. |
| S-02 | Only the positively identified boot USB data partition may receive product writes. Never infer identity from `/dev/sdb`, removable flag, label or marker alone. |
| S-03 | Never write the Ventoy EFI partition, partition table or raw sectors during ordinary launcher use. Provisioning is separate and destructive only after explicit confirmation. |
| S-04 | Fail closed on ambiguity, changed media, mount mismatch, unexpected internal mounts or safety-policy failures. |
| S-05 | No incomplete, mismatched or rejected image exposed by the managed boot workflow. Explicit warning for Advanced-mode unverified images; no automatic boot. |
| S-06 | Strict Secure Boot policy; never silently disable firmware enforcement or change trust enrollment. Distinguish disabled, enabled and unknown enforcement. |
| S-07 | Persist files with validated same-filesystem replacement and durability barriers; recover best effort without claiming immunity to physical failure. |
| S-08 | Maintain source USB availability while installer needs it. Warn users before removing it, and explain when to remove USB or select internal boot. |
| S-09 | No arbitrary commands from catalogue, URLs or GUI. Use structured typed requests and narrow privileges in release builds. |
| S-10 | No automatic execution of downloaded images, code or untrusted catalogue entries while launcher runs. |
| S-11 | No sensitive telemetry by default. Redact credentials and identifiers from shared logs. Optional, opt-in telemetry on Cloudflare Workers Free + private D1 is accepted in [ADR-017](adr/ADR-017-telemetry-and-public-statistics.md); deployment and privacy/security acceptance pending. No mandatory service or telemetry traffic without consent. |
| S-12 | Document evidence for each accepted experiment, version, dependency and decision. No invented test results. |

The guarantee ends when the official installer takes control. Firmware and installers may change boot variables and disks. The launcher cannot enforce policy on independently booted software. Read-only live media does not make its backing USB immutable.

## 4. System architecture

```mermaid
flowchart TD
  F[PC firmware] --> V[Upstream Ventoy]
  V --> L[Minimal Debian Live]
  L --> R[Rust core library]
  R --> C[Signed catalogue and compatibility]
  R --> D[Streaming download and verification]
  R --> U[USB storage and safety policy]
  R --> H[Boot hand-off coordinator]
  CLI[Rust CLI - first frontend] --> R
  GUI[Slint GUI - later frontend] --> R
  H --> V
  V --> I[Official distro installer]
  I --> SSD[User-selected target inside installer]
```

### 4.1 USB layout

32 GB recommended, not a guaranteed capacity requirement; actual minimum depends on launcher and chosen image. Ventoy standard partition layout, exFAT data partition by default, ext4 experimental Linux-only variant. Partition-table type (MBR or GPT) remains a test decision; target disk partitioning is outside this project.

```text
Data partition (exFAT)
  /bootable/velru-launcher.iso
  /bootable/images/<managed-release-id>.iso
  /downloads/<job-id>.part
  /catalogue/<signed metadata and cache>
  /state/<jobs, receipts, recovery journal>
  /logs/<redacted diagnostics>
  /ventoy/ventoy.json
EFI partition (VTOYEFI, approximately 32 MB)
  upstream Ventoy files; no launcher writes
```

Use a restricted search root and evaluate an explicit Ventoy image allowlist. Temporary and quarantined files remain outside the root. A user who edits the USB outside our application can circumvent this managed workflow; Ventoy is not a sandbox.

### 4.2 Boot flow

1. Firmware boots Ventoy; launcher is the normal default.
2. Launcher boots in normal or optional RAM mode, establishes live-system disk protections and identifies the boot source.
3. Network connects; catalogue metadata is verified before display/use.
4. User selects release or imports custom image in Advanced mode.
5. Stream to USB staging; resume when representation identity is valid; verify, flush and publish.
6. Show provenance, compatibility and reboot instructions. Preserve the launcher as default for the baseline flow; use manual selection after reboot.
7. Optional automatic hand-off can set persistent Ventoy default only after testing. Keep visible escape path and explain restoration/removal.
8. Official installer takes control. User chooses target in its interface. When done, follow installer instruction to remove USB/boot the internal disk. No claimed automatic success detection.

### 4.3 RAM mode

Debian `toram` is an early-boot parameter, not a runtime toggle. P1 tests explicit normal and RAM boot choices. Initial test targets: 2 GiB normal CLI, 4 GiB RAM mode, 8 GiB comfortable candidate. These are not measured system requirements. Automatic fallback requires tested early-boot policy and remains optional. USB stays connected for downloads and installer images. RAM mode may trade longer startup for fewer reads; download throughput remains limited by network and storage.

### 4.4 Secure Boot

Core requirement. Pin Ventoy 1.1.19 as initial experimental baseline (official release dated 2026-12-04). Upstream default bypasses EFI signature checks, so set `VTOY_SECURE_BOOT_POLICY` to `1`. Also explicitly disable Windows bypass options even though Windows is deferred. Do not assume configuration alone establishes enforcement; test enabled firmware, key enrollment, expected signed boot and rejection of an unsigned EFI test artifact. Firmware-specific limitations must be documented. No claim of full ISO authentication from Secure Boot alone.

**Custom-image policy (F-08 / S-06 clarification):** Import and verification do not imply boot eligibility. With firmware Secure Boot enabled, reject a known incompatible or unsigned EFI boot path and treat unknown compatibility as not eligible for Velru-managed hand-off. Explain the reason and recommend a compatible image. Advanced users may independently choose to change their own firmware settings, after a warning about reduced protection and possible recovery-key prompts; Velru never changes firmware settings, enrollment, or Ventoy's strict policy for them. Re-detect enforcement on the next boot. Unknown enforcement is not a permission to bypass. An unsigned ISO as a whole is not necessarily an unsigned EFI chain; evaluate the actual boot path. Trust acknowledgement does not override checksum mismatch.

## 5. Download, verification and durability

Download into `.part` outside boot discovery. Keep metadata, expected digest, representation validators and size. Resume only when the saved representation can be established; otherwise restart. Check actual `206` range and length, handle `200` by truncating/restarting and treat `416` as a state requiring validation. Bounded buffers, disk capacity checks, TLS validation, redirect restrictions, cancellation, finite retries and explicit errors are required.

Verification uses SHA-256 and publisher-signed checksum files or an independently trusted signed catalogue digest. Pin trusted publisher fingerprints and verification keys; never trust a key merely because the mirror serves it. Reverify cached images before hand-off. Mismatch cannot be overridden. Custom images have these trust levels:

| Level | Meaning | Mode |
|---|---|---|
| Publisher verified | Trusted release metadata and/or publisher signature chain, matching digest; show evidence | Smart, Advanced |
| Integrity checked | Matches user-supplied checksum, provenance not independently established | Advanced |
| Unverified | No trusted digest or signature; explicit confirmation and manual boot only | Advanced |

ISO structure checks can reject malformed files, not prove safety or actual boot compatibility. Unknown bootability is labeled. An arbitrary ISO can contain harmful code.

Write replacement files, validate, flush file, rename within same filesystem, flush parent directory and check errors. Keep backup/state and reconcile after interruption. exFAT has no journal; file flush/rename and backup cannot guarantee power-loss safety or hardware integrity. Repair filesystems only when safely unmounted, with consent and positive identity. Never auto-repair internal disks. If data cannot be trusted, stop and provide recovery guidance.

## 6. Catalogue and distribution

Signed, static JSON catalogue in a public repository, no runtime service required. The public project website is planned for GitHub Pages using static HTML/CSS/vanilla JavaScript and daily sanitized statistics snapshots from optional Cloudflare telemetry, release asset counts and validated OS support data. No mandatory runtime service or unique-user tracking; see ADR-017. Each immutable release entry records OS, exact version/edition/arch, URLs, size, SHA-256, publisher verification metadata, stated requirements, independently tested compatibility, provenance and install notes. Separate metadata for schema version, catalogue revision, expiry and signing key identity. Investigate TUF or a vetted equivalent; do not invent a cryptographic update protocol. Protect signing keys from untrusted pull requests; require maintainer approval. Old cached metadata may remain browsable offline but expired or untrusted metadata must not silently authorize new Smart downloads.

Community contributions: schema checks, official source validation, signature verification, reviewed changes, signed publication and static searchable website. Download OS images directly from publisher/mirrors; no need to redistribute their ISOs. Local cache remains on USB. Catalogue cannot contain executable hooks.

## 7. Technology decisions

| Layer | Direction | Status |
|---|---|---|
| Boot | Upstream Ventoy, initial pinned 1.1.19 | Accepted; audit/test required |
| Live base | Debian 13 (trixie), live-build | Candidate version; pin exact package snapshot |
| Product code | Rust from P2 onward | Accepted; supersedes shell prototype |
| P1 | Configuration/build/VM tests only, no product code | Accepted |
| CLI | Rust binary sharing core library | Accepted |
| GUI | Rust + Slint (`.slint` declarative UI), after CLI proves flow | Selected for P7; native renderer, accessibility and resource validation pending; [ADR-016](adr/ADR-016-gui-stack.md) |
| Storage | exFAT default, ext4 experimental | Accepted |
| Network | NetworkManager + firmware | Proposed component |
| Catalogue | Signed static JSON + schema | Accepted; signature implementation pending |
| Tests | QEMU/KVM, OVMF, a few real machines first | Accepted |
| Privilege | Root CLI allowed in disposable development VMs; narrow privileged service for release | Accepted direction |
| Licensing | GPL-3.0-only working plan; component-specific audit | Provisional |

Rust build scripts or shell developer tooling may build ISOs and launch VMs; they are not product logic. No planned throwaway shell implementation. Rust does not eliminate all leaks, unsafe dependencies or resource exhaustion; measure them.
## 8. Roadmap and gates

| Phase | Deliverable | Exit condition |
|---|---|---|
| P0 | Specification, architecture, ADRs, source inventory, threat model | Critical assumptions listed; P1 environment reproducible on paper; no release promises. |
| P1 | Ventoy + Debian Live configuration, normal/RAM boot, virtual Secure Boot, live OS disk safety | Boot succeeds on baseline VM; no internal disk writes or activation; strict-policy positive/negative tests; record RAM and versions. No product code; include installed-system leakage smoke test P1-11 (repeat across supported distros in P4). |
| P2 | Rust workspace, core/CLI, source USB identity, safe mount and storage | Proven same-USB read/write using supported remount path; reject ambiguous/changed devices; internal disk guard passes. |
| P3 | Rust downloader, verification and state recovery | Valid ISO obtained; interruption/resume and bad hash/signature tests pass; no partial exposed. |
| P4 | Rust boot coordinator and installer flow | Manual hand-off and completed install for one exact release; expand to Mint/Ubuntu/Fedora after evidence; visible recovery path. |
| P5 | Fault injection, benchmarks and release-blocker validation | Rust test harness plus QEMU and physical smoke tests; risks closed or compatibility scoped honestly. |
| P6 | Production hardening of same Rust core | Narrow privileged boundary, hardened paths, errors, logs, dependency audit; CLI stable. No rewrite. |
| P7 | Rust + Slint GUI (including native terminal), signed catalogue and accessibility | GUI consumes same core; satisfy [UI-01–13](../design/UI_REQUIREMENTS.md), renderer/fallback and benchmark gate in ADR-016; signed updates tested, usable offline/low RAM behavior. |
| P8 | Packaging, licensing, provisioning, documentation and release | Audit/SBOM/source compliance, physical tests, verified artifacts and user instructions. |

Release blockers: (1) reliable same-USB read/write; (2) strict Secure Boot compatibility; (3) safe hand-off and no uncontrolled boot loop (manual guided selection acceptable); (4) interrupted writes and USB state recovery; (5) trusted catalogue and boot-component supply chain. Internal disk protection is independently mandatory in every phase.

## 9. Evidence and documentation discipline

Repository must contain dated ADRs (context, alternatives, decision, consequences, evidence, status), experiment reports (hypothesis, environment, steps, expected/actual results, logs and outcome), benchmark logs (method, units, repeats and versions), test matrix, compatibility records, threat model and research notes. A decision or experiment is not complete until its evidence is written. Record failures as well as successes. Keep current specifications separate from archived proposals; do not allow historical shell-first guidance to override this revision.

## 10. Open-source and initial creation

Publish source, build recipes, contribution guidance, issue templates, security reporting policy, notices and an SBOM. Audit Ventoy binary inventory, exact upstream source/build provenance, Slint licensing and Debian package obligations before public bundle release. GPLv3 working plan is not legal advice. Respect each independent component's license and corresponding-source requirements.

Initial provisioning can use upstream Ventoy setup plus launcher/config copy on Windows or Linux. Android via EtchDroid requires a compatible full raw disk image of the complete USB layout; actual compatibility remains to be tested. A compact image with safe data partition expansion is a future packaging experiment, never a normal launcher operation; only positively identified media may be resized, with explicit consent and backup guidance. For initial P1 use virtual devices only.

## 11. Decision and open-question register

| ID | Decision | State |
|---|---|---|
| ADR-001 | Reusable USB, not USB-free bootstrap | Accepted |
| ADR-002 | Upstream Ventoy, no custom bootloader | Accepted |
| ADR-003 | Linux-only x86-64 MVP, OS-agnostic design | Accepted |
| ADR-004 | USB-resident ISO and no internal writes | Accepted |
| ADR-005 | Smart/Advanced guided hand-off only | Accepted |
| ADR-006 | Strict Secure Boot | Accepted |
| ADR-007 | exFAT default, ext4 experiment | Accepted |
| ADR-008 | Rust product prototype, CLI first, GUI later | Accepted |
| ADR-009 | Signed static catalogue, no required backend | Accepted |
| ADR-010 | Debian live, RAM mode choice | Proposed/test |
| ADR-011 | Manual baseline; optional automatic selection | Proposed safe implementation |
| ADR-012 | GPL-3.0-only and component audit | Provisional |
| ADR-013 | Privileged helper for release, root CLI VM only | Accepted direction |
| ADR-014 | Small initial matrix, expand evidence-led | Accepted |
| ADR-015 | Velru identity and naming conventions | Accepted name and slogan; external clearance pending |
| ADR-016 | Rust + Slint native GUI; design-only HTML demo | Selected for P7; validation pending |
| ADR-017 | Optional free-tier telemetry and GitHub Pages public statistics | Accepted architecture; implementation and privacy/security validation pending |

Open: exact Debian package/firmware settings and early-boot protection; boot-medium identification even after `toram`; MBR/GPT layout; strict boot enrollment and revocation behavior; exact supported ISO list; exFAT directory flush support and recovery; one-shot hand-off/reset mechanism; TUF client/library and signing operations; GUI renderer; complete licensing/blob review; Android provisioning.

## 12. Primary upstream references

Checked 2026-12-10 for the Ventoy baseline and key Debian/verification behavior. See companion blueprint for detailed references and validation procedures.

- [Ventoy releases](https://www.ventoy.net/en/download.html), [Linux Remount](https://www.ventoy.net/en/doc_linux_remount.html), [disk layout](https://www.ventoy.net/en/doc_disk_layout.html), [global control](https://www.ventoy.net/en/plugin_control.html), [Secure Boot](https://www.ventoy.net/en/doc_secure.html), [image list plugin](https://www.ventoy.net/en/plugin_imagelist.html).
- [Ventoy source](https://github.com/ventoy/Ventoy), [binary inventory](https://github.com/ventoy/Ventoy/blob/master/BLOB_List.md), [build notes](https://github.com/ventoy/Ventoy/blob/master/DOC/BuildVentoyFromSource.txt), [licence](https://github.com/ventoy/Ventoy/blob/master/License/license-ventoy.txt).
- [Debian Live manual](https://live-team.pages.debian.net/live-manual/html/live-manual.en.html), [live-boot](https://manpages.debian.org/trixie/live-boot-doc/live-boot.7.en.html), [live-build configuration](https://manpages.debian.org/trixie/live-build/lb_config.1.en.html).
- [HTTP RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html), [Linux fsync](https://man7.org/linux/man-pages/man2/fsync.2.html), [TUF](https://theupdateframework.io/), [EtchDroid](https://etchdroid.app/).

**Next action:** begin P1 with a disposable QEMU/OVMF environment and documented boot/disk-safety experiments. Do not write production product logic before P1 has evidence, and do not treat any hypothesis in this specification as a tested result.