# Velru — Technical Architecture & Implementation Blueprint

**Revision:** 0.1.1 · 2026-12-10  
**Status:** Original engineering blueprint. For current implementation status (`v0.2.4`), see [README.md](../README.md) and [Roadmap](REMAINING_WORK_ROADMAP.md).  
**Authority:** [Project specification v0.2.1](PROJECT_SPECIFICATION.md)  
**Slogan:** One USB. Every supported OS.  
**Naming decision:** [ADR-015](adr/ADR-015-brand-identity.md)
**GUI decision:** [ADR-016](adr/ADR-016-gui-stack.md) · [Design system](../design/README.md)  
**Historical context:** [Research review archive](research/REVIEW_ARCHIVE.md)

This document specifies boundaries, components, flows, state, safety invariants, technology candidates and delivery gates. All project-internal type names, CLI commands, schemas and paths below are proposed contracts, not existing APIs. Exact dependency versions, distribution builds and operational settings must be pinned after inspection. If an experiment disproves a design, update an ADR before proceeding.

## 1. Architecture and constraints

### 1.1 Architecture style

A local modular application running within a minimal live Linux distribution. One Rust core shared by a CLI and, later, a Slint GUI; platform-specific effects behind explicit interfaces. No HTTP application server, remote database, user accounts, mandatory analytics or container runtime on the live USB. Network use is confined to public metadata/images, ordinary connectivity and separately consented optional telemetry. The optional external Cloudflare Worker/D1 collector and GitHub Pages site are not launcher runtime requirements. Ventoy owns firmware-to-image boot; distribution installers own installation.

```mermaid
flowchart TB
  subgraph External
    FW[UEFI / legacy firmware]
    REPO[Static signed catalogue]
    MIRROR[Official OS mirrors]
    INST[Official installer]
  end
  subgraph USB[Provisioned USB]
    V[Ventoy bootloader / EFI partition]
    ISO[Read-only launcher ISO]
    DATA[exFAT data partition]
  end
  subgraph LIVE[Debian Live runtime]
    CLI[Rust CLI]
    GUI[Slint GUI - later]
    APP[Application orchestration]
    DOMAIN[Pure domain models and policies]
    IO[Linux platform adapters]
    PRIV[Narrow privileged helper - release]
    CLI --> APP
    GUI --> APP
    APP --> DOMAIN
    APP --> IO
    IO --> PRIV
  end
  FW --> V
  V --> ISO
  ISO --> LIVE
  IO --> REPO
  IO --> MIRROR
  IO --> DATA
  PRIV --> DATA
  V --> INST
  INST --> TARGET[Target disk - outside launcher authority]
```

### 1.2 Trust and responsibility boundaries

| Boundary | Trusted responsibility | Explicitly not guaranteed |
|---|---|---|
| Firmware/shim/Ventoy | Boot selection and configured signature policy | Integrity of every file in an ISO; all firmware compatibility |
| Live OS | Safe boot environment, network, source USB identification | Safety of arbitrary code once user boots another image |
| Rust core | Validation, managed downloads, state and policy | Physical reliability of flash media |
| Privileged helper | Restricted mount/reboot/storage maintenance requests | Generic root commands or writes to internal disks |
| Catalogue publisher | Signed release metadata and tested compatibility evidence | Absence of all vulnerabilities in publisher images |
| Official installer | User-directed partitioning, installation and reboot | Preservation of every non-target drive |

Treat network responses, mirrors, local USB content, manifests, filenames and user import paths as untrusted inputs. No executable scripts or shell command strings from manifests. A signature authenticates metadata, not benign software behavior. Secure Boot protects parts of the boot chain, not arbitrary runtime data. Device identity and current mount state must be revalidated before writes.

### 1.3 System assumptions and exclusions

- First target: x86-64 PC; UEFI is priority, legacy BIOS tested separately. ARM and 32-bit UEFI deferred.
- USB data partition exFAT; ext4 experimental. Standard Ventoy layout, MBR/GPT selection subject to P1.
- The launcher never modifies internal disk data or partition tables; independent installer may do so.
- No generic OS installation engine in MVP. No kexec/ISO extraction/repacking/unattended adapters unless separately approved.
- Physical flash failure, stolen media, firmware compromise and attacker with root access are outside full protection claims.
- No product code during P1. Developer build and VM orchestration scripts are allowed.

## 2. Technology baseline and verification

| Layer | Proposed implementation | Notes / gate |
|---|---|---|
| Boot | Ventoy 1.1.19, verified release artifact | Official release 2026-12-04; exact artifact digest recorded; strict policy |
| Live base | Debian 13 trixie amd64, live-build | Pin package snapshot, kernel, initramfs, signed boot components |
| Runtime | Linux + systemd + read-only SquashFS live media, RAM overlay | Audit all automatic storage activation; no persistence on internal disks |
| Networking | NetworkManager, CA certificates, selected firmware | Ethernet first; nmcli for CLI prototype, consider D-Bus integration later |
| Core | Rust stable, Cargo workspace | Pin toolchain in rust-toolchain.toml when P2 begins, commit Cargo.lock |
| CLI | clap candidate | CLI is first frontend, not disposable product prototype |
| GUI | Rust + Slint (.slint); LinuxKMS/software preferred, Winit/software fallback candidate | Selected for P7; benchmark and validate native rendering, input, localization, accessibility and licensing per ADR-016 |
| HTTP | reqwest + rustls candidate, tokio | Streaming, timeouts, TLS, bounded concurrency; features explicitly selected |
| Data | serde/serde_json, JSON Schema validation candidate | Versioned models, strict bounded parsing |
| Integrity | sha2 candidate | SHA-256 streaming; reread before hand-off |
| Publisher signatures | gpgv with dedicated trusted keyrings | Pass fixed arguments, not shell strings; evaluate Rust OpenPGP library later |
| Signed updates | TUF implementation candidate | Audit mature Rust library or equivalent vetted solution; no self-designed crypto protocol |
| Device inspection | sysfs, udev and util-linux tools | Resolve parent graph and mount state; stable IDs are signals, not proof alone |
| Filesystem | Linux exFAT, ext4 drivers; exfatprogs/e2fsprogs for offline repair | No online repair, no automatic repair on internal drives |
| Logs/errors | tracing, typed error enum (thiserror candidate) | No credentials, no raw sensitive serials in exported logs |
| Test | cargo test, Rust HTTP fixtures, QEMU/KVM, OVMF | Disposable virtual disks only for destructive testing |
| Release | Reproducible build goals, signed artifacts, SBOM | Audit Ventoy blobs, GPL and package sources before shipping |

Candidate crate names are not pinned dependencies; no exact crate APIs are promised. Keep the smallest usable feature sets, avoid unnecessary GUI/audio/browser packages, and review dependencies and licenses with locked versions. Record compiler target and dynamic library requirements: a Rust binary is not necessarily fully static. Build against compatible live-image userspace. Prefer Debian-provided kernel/firmware packages unless justified.

### 2.1 Verified upstream facts (2026-12-10)

- Ventoy's [official downloads](https://www.ventoy.net/en/download.html) list 1.1.19 on December 4, 2026. Linux archive SHA-256 listed as `7eaa775fc5ecaef75ee81b5f0e98c976560db8e1d4032190ea8d70144da1e4a9`. Digest cross-checked on the [upstream v1.1.19 release](https://github.com/ventoy/Ventoy/releases/tag/v1.1.19). Recompute against the acquired artifact; no download/hash run is claimed. The same release notes confirm a VentoyPart udev-rule cleanup service, a Ventoy2Disk.sh data-sync fix and GRUB2 regression fix. Exact rule paths and cleanup timing must be inspected in the pinned artifact, not assumed.
- [Linux Remount](https://www.ventoy.net/en/doc_linux_remount.html) documents support since 1.1.18 and `/dev/mapper/VentoyPart` fallback. Tested upstream distributions include Debian Live 13.5/13.6; custom minimal live-image compatibility and safe concurrent writes remain unproven.
- [Global Control](https://www.ventoy.net/en/plugin_control.html) documents default selection, search root, timeouts, strict Secure Boot policy, Windows bypass defaults. No documented one-shot default restoration verified here.
- [Ventoy Secure Boot](https://www.ventoy.net/en/doc_secure.html) describes enrollment and default EFI bypass behavior. Strict policy is required, but must be tested; no automatic disabling or enrolling trust.
- [Disk layout](https://www.ventoy.net/en/doc_disk_layout.html) documents exFAT/ext4 support and ext4 limitation for Windows installation.
- [Binary inventory](https://github.com/ventoy/Ventoy/blob/master/BLOB_List.md), [build instructions](https://github.com/ventoy/Ventoy/blob/master/DOC/BuildVentoyFromSource.txt), and [licence statement](https://github.com/ventoy/Ventoy/blob/master/License/license-ventoy.txt) exist. Their existence does not establish audit completion or reproducibility.
- Debian [live-boot](https://manpages.debian.org/trixie/live-boot-doc/live-boot.7.en.html) documents `toram`, `nopersistence` and opt-in `swap=true`. [lb_config](https://manpages.debian.org/trixie/live-build/lb_config.1.en.html) documents `--uefi-secure-boot auto|enable|disable`. These do not replace full live-system auditing.

## 3. Repository layout

The selected product and repository name is Velru (`velru`). Proposed Rust package names follow `velru-*`; the `velru-cli` package exposes a binary named `velru`. These names are local design conventions, not assertions of crates.io availability. The proposed launcher artifact is `velru-launcher.iso`; boot configuration and provisioning must agree on its exact path. Revision 0.1.1 updates naming only, without changing the phase gates or claiming implemented code.

```text
velru/
├── Cargo.toml                    # workspace, shared dependency policy (P2)
├── Cargo.lock                    # committed after P2
├── rust-toolchain.toml            # exact tested stable release (P2)
├── crates/
│   ├── velru-core/           # domain, orchestration, policies; no GUI
│   │   └── src/
│   │       ├── model/            # IDs, release, job, trust, compatibility
│   │       ├── policy/           # safety, verification, mode, path constraints
│   │       ├── catalogue/        # loading, validation, selection
│   │       ├── download/         # state machine and orchestration
│   │       ├── verification/     # digest/signature policy
│   │       ├── library/         # managed images and receipts
│   │       ├── handoff/         # boot plans and reconciliation
│   │       └── ports/           # interfaces to OS effects
│   ├── velru-linux/          # Linux-specific adapters: device, HTTP, fs, gpgv, Ventoy
│   ├── velru-cli/                # CLI frontend, binary velru, P2 onward
│   ├── velru-privileged/     # narrow release helper, P6
│   ├── velru-gui/            # Slint frontend, P7
│   └── velru-testkit/        # fixtures, fault injection, VM harness, P5
├── live/
│   ├── config/                   # Debian live-build config, packages, boot entries
│   ├── hooks/                    # developer image-building hooks only
│   └── README.md
├── catalogue/
│   ├── schema/                   # versioned JSON Schema
│   ├── releases/                 # one immutable record per release/edition/arch
│   ├── keys/                     # public keys/fingerprints only
│   └── fixtures/                 # synthetic test data
├── packaging/
│   ├── ventoy/                   # pinned acquisition instructions/config template
│   └── provisioning/             # P8, separate from launcher runtime
├── tools/                        # developer tooling, no product runtime logic
├── tests/                        # integration scenarios, VM definitions, disk fixtures
├── docs/
│   ├── PROJECT_SPECIFICATION.md
│   ├── TECHNICAL_ARCHITECTURE.md
│   ├── adr/                      # one dated ADR per decision
│   ├── research/                 # source links, pinned versions, investigation notes
│   ├── experiments/             # dated reports, failures included
│   ├── benchmarks/              # data and method
│   ├── testing/                 # matrix and hardware compatibility
│   └── security/                # threat model, release and incident process
├── .github/workflows/            # CI, never exposes signing secrets to PRs
├── LICENSE
├── THIRD_PARTY_NOTICES.md
├── SECURITY.md
├── CONTRIBUTING.md
└── README.md
```

Initially create only P1 directories and documentation. Add the minimal core, Linux adapter and CLI in P2. Do not prebuild empty service hierarchies or GUI crates. Logical modules may remain in one crate until separation has a practical benefit.

### 3.1 Dependency direction

```mermaid
flowchart LR
  CLI --> CORE[velru-core]
  GUI --> CORE
  CLI --> LINUX[velru-linux]
  GUI --> LINUX
  LINUX --> CORE
  TEST[velru-testkit] --> CORE
  TEST --> LINUX
  LINUX --> HELPER[velru-privileged / later IPC]
```

`velru-core` contains no Slint, terminal rendering, Linux commands or privileged IPC implementation. Adapters implement core ports. Frontends convert user input into typed commands and consume progress/events. In P6 avoid a helper-to-adapter circular Cargo dependency: share a small typed protocol crate only if needed. Keep policy checks in core and revalidate critical identity/path rules independently in helper.

## 4. Live image and first boot

### 4.1 P1 build profile (configuration only)

Use disposable Debian build VM and record `live-build`, distribution snapshot, package list, boot artifacts, kernel, initramfs and hash of generated ISO. Start console-only, no display manager or desktop. Include necessary device/network diagnostic tooling and selected free/non-free firmware with licence review. Build a normal and `toram` boot entry inside the launcher boot menu; verify how Ventoy passes control. Do not add persistence. Investigate `--uefi-secure-boot enable` with signed shim/GRUB and distribution kernel; confirm actual artifacts rather than assuming the option makes a custom image fully trusted. Keep build secrets outside image.

Document package/service inventory. Proposed package classes: NetworkManager and firmware, ca-certificates, iproute2, util-linux, udev, device-mapper tooling, gpgv, mokutil, optional exfatprogs/e2fsprogs, system diagnostics. Exclude unnecessary desktop automount, storage discovery/activation packages, install tools and remote services from baseline. If a required package pulls in activation rules, inspect and disable them at build time. No live root login or unsecured remote access in public release.

### 4.2 Internal disk safety (mandatory before product startup)

| Mechanism | Configuration approach | Verification evidence |
|---|---|---|
| Persistence | `nopersistence`; omit persistence configuration | Boot with internal filesystem labeled persistence; no mount/overlay from it |
| Swap | Omit `swap=true`; inspect fstab, generators and units | `swapon --show` reports no internal device; check during boot and reboot |
| Automount | No desktop automount service; no internal fstab entries; disable relevant automount rules if present | `findmnt` and `/proc/self/mountinfo`; internal partitions absent |
| RAID | Exclude mdadm/activation hooks where feasible; review initramfs and udev | Internal fixture array not auto-assembled; no unexpected md devices |
| LVM | Exclude LVM autoactivation hooks where feasible; review rules | Fixture VG/LV not activated; no unintended device mappings |
| Hibernation | No configured internal resume device or resume hooks | No attempted resume, no internal writes |
| Repair | Never invoke fsck on internal filesystems; inspect boot-time fsck configuration | Monitor boot and shutdown; internal fixture unchanged |
| User actions | Only read-only hardware inventory in launcher; no general file browser | UI and CLI do not offer internal writes |

Exact service names, package hooks and kernel options beyond documented Debian live-boot flags are P1 findings, not assumed settings. Capture initramfs contents, kernel command line, boot journal, device-mapper state and storage traces. Simply applying `blockdev --setro` after boot is not sufficient because early boot may already have written. Read-only flags can provide defense in depth only after correct device identification; they must not be the sole guarantee. Observe guest writes using host-side instrumentation and compare full disk bytes before/after. Also test with writable fixture disks; host read-only disks alone would hide attempted writes. Raw access to host disks is forbidden in normal P1 tests.

### 4.3 RAM mode flow

```mermaid
flowchart TD
  V[Ventoy launcher selection] --> M{Launcher boot entry}
  M -->|Normal| N[Live media remains source]
  M -->|RAM| R[Debian early boot toram]
  R --> OK{Boot succeeds?}
  OK -->|Yes| A[Runtime in RAM]
  OK -->|No| B[Reboot and choose normal mode]
  N --> D[Disk safety checks]
  A --> D
  D --> U[Identify source USB]
  U --> C[CLI / GUI]
```

Automatic RAM detection before `toram` requires an early-boot design and measurable thresholds. Do not assume it can fall back gracefully in all OOM cases. Test normal boot and selected RAM entry at 2/4/8 GiB initially, expand to 1/16 GiB if useful. Measure copied media size, available memory after boot, peak RSS, overlay growth, initial boot time and ongoing responsiveness. Even in RAM mode, the original USB stays connected.

## 5. USB storage and device identity (P2)

### 5.1 Filesystem and layout

Use the standard Ventoy partition scheme rather than inventing a new boot layout. Data partition path (runtime proposal): `/run/velru/data`. The directory itself is in volatile runtime state and must be verified as a mountpoint, not used accidentally as RAM storage when the USB is absent.

```text
/bootable/velru-launcher.iso              # never modified by routine app
/bootable/images/<release-id>-<digest-prefix>.iso
/downloads/<job-id>.part
/state/jobs/<job-id>.json
/state/receipts/<release-id>-<digest-prefix>.json
/state/transactions/<transaction-id>.json
/state/usb-identity.json            # provisioned marker, not sole identity proof
/state/recovery/ventoy.last-good.json
/catalogue/<verified metadata>
/logs/<session-id>.log              # opt-in or bounded logs
/quarantine/<job-id>.bad             # outside boot root; capped or deleted on consent
/ventoy/ventoy.json
```

Never allow arbitrary relative/absolute filesystem paths in catalogue entries. Generate ASCII managed names from bounded internal identifiers and digest; reject path separators, traversal, reserved names and collision after case folding. exFAT is case-insensitive in common configurations and lacks POSIX ownership semantics; mount access policy must account for this. Do not mount the same filesystem independently through both physical partition and device-mapper alias. Reject unsupported aliases, device graph cycles, stale paths and unexpected files/symlinks on alternate filesystems.

### 5.2 Boot-source discovery algorithm (proposed)

1. Read boot and live media mount information plus available Ventoy-passed metadata; inspect actual live loop/DM backing relationships. In `toram`, preserve or recover boot-source provenance from early boot. Never assume provenance survives RAM mode without testing.
2. Enumerate block device major/minor, parent/child and device-mapper backing relationships from sysfs/udev; collect partition UUID, filesystem UUID, disk serial/WWN where available, topology and transport.
3. Identify expected Ventoy layout and provisioned marker; match all evidence to the boot source. IDs can be absent, cloned or spoofed. A label or USB transport alone is insufficient.
4. Select the verified data partition (or documented `VentoyPart` mapping with backing relationship verified). Require exactly one unambiguous source; otherwise fail closed/read-only and show diagnostics.
5. Check current mounts. Reuse one verified safe mount or establish a single controlled mount; verify major/minor and filesystem identity again. If read/write mount is unsafe or unavailable, do not force or manually reconstruct mappings in release code.
6. Issue an in-memory `VerifiedUsbSession` scoped to that device/mount. Revalidate before every write transaction and reboot; on unplug or identity change invalidate it and stop all writers.
7. Never permit writes outside this data mount. Do not write VTOYEFI, raw devices, partition table or internal disk paths. Distinguish data-space exhaustion from device loss.

Test USB naming changes, cloned UUIDs, duplicate markers, a second Ventoy USB, unplug/replug, internal disk with USB bridge, malformed markers and missing mapper. No “pick first match” fallback. Initial P2 may require a provisioned marker and exact VM topology until robust detection is proven. Manual selection cannot override a failed identity check.

### 5.3 Proposed core ports (illustrative Rust signatures)

```rust
// Internal design sketch only; exact traits/types evolve after P2.
pub trait DeviceProbe {
    fn inventory(&self) -> Result<Inventory, DeviceError>;
    fn identify_boot_usb(&self) -> Result<VerifiedUsbSession, DeviceError>;
    fn revalidate(&self, session: &VerifiedUsbSession) -> Result<(), DeviceError>;
}

pub trait ManagedStore {
    fn free_bytes(&self, usb: &VerifiedUsbSession) -> Result<u64, StoreError>;
    fn recover(&self, usb: &VerifiedUsbSession) -> Result<RecoveryReport, StoreError>;
    fn commit_image(&self, usb: &VerifiedUsbSession, staged: VerifiedImage)
        -> Result<ImageReceipt, StoreError>;
}
```

`VerifiedUsbSession` must have non-public constructors in production, cannot be deserialized from UI/CLI input, and binds identity to verified mount/device generation. `VerifiedImage` expresses trusted verification result and staging location; revalidate actual bytes where necessary to avoid time-of-check/time-of-use assumptions. Interfaces support in-memory fake ports for unit tests and constrained filesystem fixtures for integration tests.

## 6. Network, catalogue and compatibility

### 6.1 Network flow

Use NetworkManager as the networking authority. Start with Ethernet/DHCP; expose Wi-Fi scan/connect through CLI via documented NetworkManager interface, with GUI integration later. No Wi-Fi passwords written to USB by default, no plaintext credentials in logs, no command-line argument injection. Prefer volatile connection profiles when supported and tested. Show offline, connecting, online, limited connectivity/captive portal and error states. HTTPS failure, untrusted certificate and invalid system clock are explicit failures, never bypass TLS validation. No forced external telemetry or captive-portal auto-login. Provide local cached image/library access when offline.

### 6.2 Catalogue metadata model (proposed)

Separate signed metadata envelope (via selected TUF implementation/equivalent) from release payload. Sign exact bytes or use a standardized canonicalization mechanism supplied by the selected library. Do not serialize JSON again and assume a signature over equivalent values will verify.

```json
{
  "schema_version": 1,
  "release_id": "linuxmint-cinnamon-EXACT-VERSION-x86_64",
  "distribution": "linuxmint",
  "display_name": "Linux Mint Cinnamon",
  "version": "EXACT-VERSION",
  "architecture": "x86_64",
  "image": {
    "format": "iso",
    "size_bytes": null,
    "sha256": null,
    "mirrors": []
  },
  "publisher_verification": {
    "method": "openpgp-checksum-file",
    "checksum_url": null,
    "signature_url": null,
    "key_fingerprint": null
  },
  "publisher_requirements": {
    "minimum_ram_mib": null,
    "minimum_disk_bytes": null,
    "firmware": ["uefi", "legacy-bios"]
  },
  "tested_compatibility": {
    "ventoy_version": null,
    "uefi": "untested",
    "legacy_bios": "untested",
    "secure_boot_strict": "untested",
    "evidence_ids": []
  },
  "installation": { "strategy": "ventoy-iso", "mode": "guided" },
  "release_notes_url": null
}
```

Illustrative incomplete fixture, intentionally invalid for publication. Production schema requires exact release IDs, positive sizes where known, 64 lowercase hex digest, bounded field lengths, allowed enums and valid source URLs; allow explicit unknowns only for non-security-critical compatibility fields. Require independent publisher evidence and maintainer review. A release version is immutable; a different image/digest is a new artifact revision. Do not use `latest` mutable URLs as immutable image IDs. Metadata update version, expiry, keys and rollback/freeze protection are managed by the selected update framework; track trusted root and key rotation. Without reliable clock, report uncertainty and disallow new Smart downloads from expired/unknown metadata rather than silently accepting it.

### 6.3 Publication and client update flow

```mermaid
flowchart TD
  PR[Community release PR] --> CI[Schema and URL checks / publisher verification]
  CI --> REVIEW[Maintainer reviews evidence]
  REVIEW --> SIGN[Trusted release signing pipeline]
  SIGN --> HOST[Static HTTPS publication]
  HOST --> FETCH[Client fetches metadata]
  FETCH --> VERIFY{Signature, version and expiry valid?}
  VERIFY -->|Yes| CACHE[Durably replace trusted cache]
  VERIFY -->|No| OLD[Keep prior cache; warn / restrict]
  CACHE --> LIST[Catalogue filter and search]
  OLD --> LIST
```

Untrusted PRs never receive signing secrets. CI validates official checksum/signature provenance, not merely HTTP success. Avoid downloading all multi-GB ISOs on every PR; use publisher verification metadata in routine checks and full image verification for release testing. Cache updates must be bounded in size, parsed strictly and atomically replaced only after successful verification. A cached image may be manually launched with previously recorded trust evidence if metadata expires; show age/status and rehash, never silently refresh its trust. A new Smart download requires valid trusted metadata. Rollback-resistant local state itself can be reset by a hostile USB owner; document that boundary.

### 6.4 Hardware compatibility rules

Read-only inventory: CPU architecture, boot firmware mode, Secure Boot status (enabled/disabled/unknown), total and available RAM, storage devices and free USB space, network adapters. No target selection for MVP. Separate publisher minimum requirements from tested compatibility. Display `Supported`, `Not recommended`, `Untested` or `Incompatible`, with reasons and evidence. Unknown is never equivalent to compatible. Smart defaults to supported curated entries; Advanced can show untested entries with warning. Do not infer disk install suitability from USB capacity or total internal disk capacity alone. No hardware serials sent to remote services.

## 7. Download engine and image verification (P3)

### 7.1 State machine

```mermaid
stateDiagram-v2
  [*] --> Queued
  Queued --> Preflight
  Preflight --> Downloading
  Preflight --> Failed
  Downloading --> Paused: cancellation or network interruption
  Paused --> Preflight: resume
  Downloading --> Verifying: complete response
  Downloading --> Failed: storage or protocol error
  Verifying --> Rejected: digest/signature mismatch
  Verifying --> Publishing: accepted evidence
  Verifying --> AwaitingAcknowledgement: custom unverified image
  AwaitingAcknowledgement --> Publishing: explicit acknowledgement
  AwaitingAcknowledgement --> Paused: user declines
  Publishing --> Ready
  Publishing --> Recovering: interrupted commit
  Recovering --> Ready: validated transaction
  Recovering --> Failed: invalid/incomplete state
  Ready --> Rejected: later revalidation fails
```

State persisted as structured records, not inferred from filename. Distinguish transient retries, user pause, hard validation failure, USB loss and unknown outcome. A user cancelling during commit cannot interrupt the durability-critical section without reporting recovery-needed. Single active download initially (reduce contention and memory complexity). Do not auto-launch when a download finishes.

### 7.2 Download preflight

- Verify USB identity, writable mount and available capacity (expected image bytes + reserve + state overhead; reserve is configurable after measurements). Treat insufficient/unknown size appropriately and enforce hard maximum for custom image downloads.
- Validate manifest and exact release/digest, HTTPS URL and allowed redirect policy. For curated downloads use explicitly approved hosts/mirrors and reject unexpected host changes. For custom URL enforce HTTPS, bounded redirect chain, no embedded credentials, safe scheme and filename; do not fetch loopback/link-local/private targets by default, check redirects and DNS resolution, and document DNS-rebinding/proxy limitations. No arbitrary local file URLs.
- Request identity encoding for image bytes, validate lengths/offsets against the representation, and avoid transparent decompression corrupting range semantics. TLS verifies certificates and hostname. Timeouts, rate of progress, finite retry budget and exponential backoff with jitter; no infinite retry loops.
- Create job metadata and staging path outside Ventoy's boot search root. For unknown size, stop before reserve would be exhausted. Avoid loading complete ISO into memory.

### 7.3 Resume protocol

| Server response / condition | Action |
|---|---|
| Existing partial and matching strong ETag | Request bytes from durable offset with `Range` and `If-Range`; validate status/range |
| Correct `206` | Append only if start/end/total/length and validator match expected state |
| `200` after resume attempt | Server returned full representation; truncate/restart, never append |
| `416` | Check actual length, expected total and final digest; otherwise restart |
| Changed validator, unsupported ranges or different mirror | Restart unless byte identity is established by a specifically tested strategy; always verify final digest |
| Network interrupted | Flush checkpoint where possible, preserve validated state and retry/pause |
| Out of space / unplug / I/O failure | Stop; no publishing or reboot; recover when media is verified again |

Use RFC 9110 semantics; no requirement that every mirror supports resumption. Durable checkpoint records an offset no greater than flushed bytes. After crash compare actual staging length with recorded checkpoint, truncate to safe offset or restart when uncertain. Hash the complete final file from disk, not just newly downloaded chunks. A valid expected digest catches a corrupted partial or changed content but does not alone establish publisher identity.
### 7.4 Verification contract

```text
trusted publisher key/fingerprint or trusted signed catalogue digest
  -> verify publisher checksum metadata where applicable
  -> identify exact expected image filename/release and digest
  -> stream SHA-256 of complete staged bytes from USB
  -> compare size and digest
  -> issue typed trust decision and receipt
```

For Mint, Ubuntu and Fedora implement verification adapters driven by their actual checksum formats and pinned publisher keyrings. Start with Mint. `gpgv` invocation uses a dedicated keyring, validated file paths and structured result/status parsing; verify actual approved signing identity, not only process exit code. No network key auto-import. Establish key fingerprints from independently reviewed official sources and document key rotation.

| Decision | Managed boot behavior |
|---|---|
| Publisher verified | Publish after valid integrity and authenticity evidence; Smart or Advanced |
| Integrity checked | Advanced only; show lack of publisher verification; explicit acknowledgement |
| Unverified | Advanced only; explicit acknowledgement; no automatic/default boot |
| Failed expected hash/signature or revoked key | Reject; no override as merely unverified |
| Unsupported structure or boot compatibility | Reject malformed input or label untested; do not claim it is bootable merely from headers |

ISO structure parsing, if added, runs unprivileged, with size/resource limits and no mounting/executing untrusted code. Custom import copies into managed staging rather than trusting mutable external file references. Do not trust ISO contents to supply their own verification metadata. Publisher signature, Secure Boot and malware safety are distinct claims.

### 7.5 Suggested job and receipt records

```text
Job: schema_version, job_id, release_id/custom_id, approved source URL,
     expected_size, expected_sha256, strong_etag, durable_offset,
     state, attempts, timestamps, error_code, staging_name.
Receipt: schema_version, image_id, release_id, generated_name, size,
         actual_sha256, trust_tier, verification_method, signer_fingerprint,
         trusted_catalogue_version, verified_at, explicit_acknowledgement,
         compatibility_evidence_ids.
```

These are local records and not authority by themselves. Revalidate manifest signatures and actual file bytes before hand-off; USB metadata may be edited outside the application. Do not store full URLs with sensitive tokens in exported logs. For custom image receipts, acknowledgment never substitutes for cryptographic proof.

## 8. Durable storage and recovery

### 8.1 Commit transaction

Atomic rename provides namespace replacement under normal operating conditions, not guaranteed power-loss atomicity across filesystems or devices. All involved paths remain on the same verified data filesystem. For each durable write: create unique temp file, write and validate, `fsync`/equivalent file sync, rename, sync parent directory, check every result. If source/destination directories differ, sync both where supported. Test exFAT behavior; if directory sync fails, report degraded durability/failure instead of ignoring it. Storage devices may fail or misreport flush completion.

Publishing touches image, receipt and boot configuration; these are not one atomic operation. Use an intent record and reconciliation protocol:

1. Persist `PublishIntent` referencing expected digest, safe paths and trust decision.
2. Revalidate USB, staged file size/hash, current trust and conflict policy. Flush staged image.
3. Move into managed image library; sync both relevant directories. Never overwrite an existing different verified artifact in place.
4. Persist verification receipt and transaction progress. For explicitly acknowledged custom images record nonverified tier.
5. Update managed Ventoy allowlist/config only if needed, preserving launcher entry; validate and flush. Evaluate whitelist support in P4. If no allowlist is used, treat final filename visibility as the publication boundary and ensure all verification/acknowledgement occurred before rename.
6. Mark transaction complete; clean temporary records safely. A crash between steps must be recoverable. Do not report Ready until required commits have succeeded.

Keep a known-good configuration backup in state, plus a durable baseline generated at provisioning. A backup on the same stick is not protection against total device failure. Separate application-owned configuration from user-modified settings; refuse overwrite or require explicit review of incompatible edits. When using allowlist, the launcher must always be present. The allowlist/search root is a managed policy, not a security boundary against local editing or Ventoy alternate browsing modes.

### 8.2 Startup reconciliation

| Detected state | Action |
|---|---|
| Valid resumable partial | Retain, show Resume |
| Invalid partial metadata | Mark invalid; require restart or consent to delete |
| Published image missing receipt | Rehash and reconstruct evidence only from trusted release metadata or require explicit custom review |
| Receipt exists but image missing | Mark unavailable; remove invalid managed boot references safely |
| Known digest mismatch | Quarantine/remove from managed boot list; no launch |
| Interrupted config replacement | Parse and validate config/backup/intent; restore known-good baseline only if USB verified and writes safe |
| Dirty/unmountable filesystem | Stop writes; show repair/recreate guidance; no repair while mounted or backing live image is in use |
| Ambiguous boot USB | No state mutation, no automated repair |

If reconciliation cannot safely repair an already exposed boot entry, do not reboot automatically; warn user that direct Ventoy boot is outside managed control. Recovery UI must explain whether user can resume, needs re-download or needs offline media repair. Never automatically delete every `.part` or mount and repair other drives.

## 9. Boot hand-off (P4)

### 9.1 Baseline configuration

Documented Ventoy control options, proposed configuration to validate in actual pinned version:

```json
{
  "control": [
    { "VTOY_DEFAULT_SEARCH_ROOT": "/bootable" },
    { "VTOY_DEFAULT_IMAGE": "/bootable/velru-launcher.iso" },
    { "VTOY_MENU_TIMEOUT": "10" },
    { "VTOY_SECONDARY_BOOT_MENU": "1" },
    { "VTOY_SECURE_BOOT_POLICY": "1" },
    { "VTOY_WIN11_BYPASS_CHECK": "0" },
    { "VTOY_WIN11_BYPASS_NRO": "0" }
  ]
}
```

Timeouts are proposed UX values, not final. A primary default/timeout may still lead to secondary menu. Test launcher startup from both menus and whether a secondary timeout is appropriate. If needed set documented `VTOY_SECONDARY_TIMEOUT` to a tested value for normal-mode selection. Evaluate image list plugin to expose only launcher + managed images, while keeping manual recovery entry accessible. Do not disable security-related controls for convenience. Validate plugin JSON with upstream diagnostics and exact release behavior. Preserve unknown unrelated user config fields where feasible; reject conflicting mode-specific overrides until supported.

### 9.2 Baseline user journey (no persistent installer default)

```mermaid
sequenceDiagram
  actor User
  participant CLI as Launcher CLI/GUI
  participant Core as Rust core
  participant USB as Verified USB
  participant Ventoy
  participant OS as Official installer
  User->>CLI: Choose verified downloaded release
  CLI->>Core: Request hand-off plan
  Core->>USB: Revalidate identity, image hash and safe config
  USB-->>Core: Evidence and readiness
  Core-->>CLI: Manual boot plan and warnings
  User->>CLI: Confirm reboot
  CLI->>Core: Flush, close writers, request reboot
  Core->>Ventoy: Reboot via OS/firmware
  Note over User,Ventoy: Select USB boot if firmware chooses another disk
  User->>Ventoy: Select named ISO before launcher timeout
  Ventoy->>OS: Boot official installer
  User->>OS: Choose target, install and follow reboot guidance
  Note over User,OS: Launcher is not running and cannot observe success
```

Baseline `Prepare to install` shows image title, version, provenance, Secure Boot state, source USB to keep connected, and explicit target selection caution. Rehash managed image just before reboot; if storage changes or validation fails stop. Require confirmation before reboot. Close file descriptors, flush app state and use normal OS shutdown/reboot pathway; do not force-unmount a partition in use by the live environment. Firmware may boot another disk: show boot menu instructions rather than changing permanent boot order. No EFI variable writes by launcher unless a future explicit ADR authorizes narrowly scoped behavior.

### 9.3 Optional automatic selection experiment

`VTOY_DEFAULT_IMAGE` and timeouts are persistent. A new `BootPlan` can select a verified catalogue image as default after user explicitly requests it. This is a candidate, not baseline requirement, because no one-shot reset mechanism has been verified. Never auto-select unverified/custom image. Maintain visible menu and launcher entry; create known-good backup and pending hand-off state; restore launcher on next launcher entry after user acknowledgment, not by assuming installer completed. User may choose internal drive or remove USB when installer says safe. Do not modify third-party installers to reset our state in MVP. A persistent default could boot the same installer repeatedly; if it cannot be made acceptably safe, ship manual guided mode only. No boot-success claim unless verified by an independent external observation in tests.

### 9.4 Secure Boot gate

Check UEFI vs legacy, actual Secure Boot enforcement and Ventoy policy, not just existence of EFI directory. P1 use OVMF with secure-boot-capable firmware and enrolled keys, isolated variable store per VM. Record exact initial and final key state, documented user enrollment flow, signed launcher boot, and a negative test with an intentionally unsigned harmless EFI fixture. A successful signed boot alone is not evidence enforcement works. Repeat for each supported distro/boot path in P4 and on a few physical machines P5/P8. Strict mode may block some legitimate boot methods; expose compatibility limits and do not silently weaken policy. Disabled firmware Secure Boot is reported as disabled, not automatically enabled or described as secure. Custom import is independent of launch eligibility: block known incompatible/unsigned EFI paths and unknown compatibility when enforcement is enabled; unknown enforcement blocks managed hand-off until resolved. Recommend a compatible image. An Advanced user can independently decide to change firmware settings, with a warning about lost protection and recovery-key prompts; Velru never alters firmware, enrollment or strict policy. Reassess on next boot. Never override integrity mismatch.

## 10. Application-facing contracts

### 10.1 Proposed CLI (not implemented)

```text
velru status                     # runtime safety/firmware/source status
velru doctor                     # read-only diagnostics, redacted output
velru network status             # current connectivity
velru catalogue list             # local verified metadata, compatibility
velru catalogue refresh          # fetch/verify metadata (P7 signed update work)
velru download <release-id>      # curated download
velru jobs list
velru jobs resume <job-id>
velru jobs cancel <job-id>
velru library list
velru library verify <image-id>
velru import-url <https-url>     # advanced, explicit trust choices
velru prepare <image-id>         # create/preview boot plan
velru reboot <plan-id>           # revalidate and confirm
velru recovery status            # no implicit filesystem repair
```

P2 implement only status/doctor and safe USB inspection initially. P3 adds download/jobs/library; P4 adds prepare/reboot. CLI passwords and other secrets should be interactive or secure transport, not shell history. No generic `--device /dev/sdX --force` escape hatch. Machine-readable output versioned, human output clear; nonzero exit statuses for errors. P6 narrow privileged boundary before public release.

### 10.2 Core command/event model

```rust
// Project-owned conceptual types; not an upstream library API.
pub enum Command {
    Inspect,
    Download { release_id: ReleaseId },
    Resume { job_id: JobId },
    Cancel { job_id: JobId },
    Verify { image_id: ImageId },
    PrepareBoot { image_id: ImageId },
    ConfirmReboot { plan_id: PlanId },
}

pub enum Event {
    JobStateChanged { job_id: JobId, state: JobState },
    Progress { job_id: JobId, written: u64, total: Option<u64> },
    SafetyBlocked { code: SafetyCode },
    BootPlanReady { plan_id: PlanId },
}
```

Frontend sends typed commands and consumes snapshots/events. GUI never directly writes Ventoy config or invokes shell. Coalesce progress events, bound channel capacity and allow cancellation; UI responsiveness must not depend on hashing/IO completing. Event delivery is not durable authority; persisted state and verification are. Reject stale boot-plan IDs and changed media. Operation transitions and errors must be explicit and testable.

### 10.3 Error categories and UI responses

| Error | UI/CLI response |
|---|---|
| USB_IDENTITY_AMBIGUOUS / USB_REMOVED | Stop writes; reconnect original USB / restart diagnostics |
| INTERNAL_STORAGE_POLICY_FAILED | Block launcher operations, report evidence, never ignore |
| USB_READ_ONLY / STORAGE_FULL | Show usable capacity, clean only user-approved library items, no reboot |
| NETWORK_OFFLINE / TLS_INVALID / CLOCK_UNTRUSTED | Offline library or retry; no insecure TLS bypass |
| CATALOGUE_SIGNATURE_INVALID / EXPIRED | Keep last-known metadata with warning; restrict new Smart downloads |
| HTTP_RANGE_INVALID | Restart safely or fail; no corrupted append |
| IMAGE_HASH_MISMATCH / SIGNATURE_INVALID | Reject, advise official re-download; cannot override |
| BOOT_CONFIG_INVALID / COMMIT_INTERRUPTED | Recovery mode, preserve launcher, no auto reboot |
| SECURE_BOOT_UNTESTED / INCOMPATIBLE | State limitation and alternatives within supported policy |
| INSTALLER_OUTSIDE_CONTROL | Explain target selection and install/reboot responsibility |

Codes are proposed domain errors; exact enum and machine-readable schema are P2/P3 implementation decisions. Errors contain actionable messages and safe context without passwords, tokens or unnecessary device identifiers.

## 11. GUI and UX (P7, not first task)

Rust + Slint native graphical interface, independent core. [ADR-016](adr/ADR-016-gui-stack.md) selects the framework and defines the renderer and resource gates. Prefer LinuxKMS/software with libseat/libinput; test Winit/software fallback, CPU Skia for script coverage if needed, and CLI recovery. Direct KMS is experimental; software rendering still needs display support. No browser runtime, GUI-as-root or web frontend in production.

[Design v2](../design/README.md) and [UI-01–13](../design/UI_REQUIREMENTS.md) are the visual and interaction baseline. First-run language/keyboard/network/mode; Catalogue, unified Library, Network, Diagnostics, Terminal, Settings; distinct Smart/Advanced behavior; explicit trust evidence, capacity, download/verification stages, hand-off and recovery. Persistent status, contrast, keyboard-only flow and low-resolution tests mandatory. Demo HTML/CSS/JS is excluded from live runtime. The older conceptual flow and screen inventory below are superseded where inconsistent with UI-01–13. No native GUI code before P7.

```mermaid
flowchart LR
  A[Startup / safety check] --> B[Network]
  B --> C[Catalogue / local library]
  C --> D[Release details and compatibility]
  D --> E[Download progress]
  E --> F[Verification result]
  F --> G[Prepare installer]
  G --> H[Confirm reboot and instructions]
  C --> I[Advanced custom URL]
  I --> E
  A --> J[Diagnostics / recovery]
  E --> J
  F --> J
```

| Screen | Key information/actions |
|---|---|
| Startup | Mode, USB health/readiness, Secure Boot status, blocking issues |
| Network | Ethernet/Wi-Fi status, connection controls, offline continue |
| Catalogue | Search, release editions/versions, tested compatibility, image size |
| Details | Publisher source, requirements, trust and compatibility evidence |
| Download | Progress, bytes, speed, estimated time if known, pause/retry |
| Library | Cached images, reverify, delete with confirmation, source provenance |
| Advanced | Paste HTTPS URL/import local USB file; distinguish integrity from authenticity |
| Hand-off | Exact ISO menu name, keep USB attached, official installer target selection, confirm reboot |
| Recovery | Job state, config restore when safe, redacted diagnostics |

Design the interface after core operations are measured. Smart mode hides risky or untested options rather than hiding warnings. Neither mode can partition internal disks. No promise of one-click unattended installation.

### 11.1 Native system terminal (P7)

Expose a Terminal entry in both modes, opening a real Debian GNU Bash session under an unprivileged live user. Prefer a separate Linux VT/getty with a controlled local session and tested keyboard/return shortcut; Winit fallback may use a lightweight native terminal emulator. Do not implement a shell or browser terminal. No passwordless sudo, privileged group membership (including raw disk access), arbitrary helper commands or unrestricted root login. Validate device ACLs, mounts, polkit and helper authentication; use distinct principal/permissions so terminal access cannot invoke sensitive operations without policy checks. The user can run ordinary Linux commands and read-only Velru diagnostics; official installer remains independent. Never capture or transmit terminal commands, history or output. Test VT handover, display/input restoration, return path, concurrent downloads, GUI crash fallback, keyboard layout and disk protection with disposable fixtures. Any future privileged recovery shell requires separate ADR, warning and explicit safety boundary. Terminal preview is design-only.

Optional telemetry and public statistics architecture are selected in [ADR-017](adr/ADR-017-telemetry-and-public-statistics.md), with privacy/data handling in [research/TELEMETRY_PROPOSAL.md](research/TELEMETRY_PROPOSAL.md). Rust client, minimal TypeScript Worker on Free, private D1, scheduled aggregate export and GitHub Actions daily static Pages snapshot; no browser or launcher credentials, no unique-user tracking, no deployment or collection yet. Defer to P7/P8 or later; no change to P1–P6 gates.

## 12. Privilege separation and security hardening (P6)

P2–P4 root CLI may run only in explicitly disposable development VMs or controlled test hardware with backups and no valuable disks. Use ordinary non-root process for network/parsing whenever practical even during prototypes. Before public release GUI and network/manifest/image parsing run as dedicated unprivileged user. The helper validates narrow typed actions such as identify/mount verified USB, flush/commit bounded managed state and reboot after confirmation. Prefer local Unix socket with restrictive permissions and peer credential checks or a reviewed system service mechanism. No generic execute command, raw block-write or arbitrary path API. Confirm policy again on privileged side; do not trust frontend-supplied `verified=true` booleans. Bound requests, timeouts, logging and concurrent sessions; fail closed on service errors. Consider syscall/filesystem sandboxing after functional behavior is known.

### 12.1 Threat model checklist

| Threat | Mitigation / limitation |
|---|---|
| Compromised mirror | Trusted signed metadata, pinned keys, digest verification |
| Compromised catalogue host | Signed updates, expiry/rollback checks, root key rotation; local state reset limitations |
| Malicious custom URL or malformed ISO | HTTPS restrictions, bounded parser/download, unprivileged handling, explicit trust warning |
| Path traversal / symlink / mount replacement | Generated names, directory-relative safe operations, device revalidation, no arbitrary paths |
| USB media removal/corruption | Staging, sync, recovery intent, rehash, fail closed; no absolute guarantees |
| Accidental internal writes | Live OS boot hardening, positive boot source identity, restricted helper, fixture evidence |
| Secure Boot bypass | Explicit strict policy, positive/negative verification and no automatic trust changes |
| Boot-component compromise | Pinned artifacts, provenance audit, build verification, SBOM and signed releases |
| Credential/log exposure | No persistence by default; redact URLs/passwords/serials, bounded opt-in export |
| Malicious local/root user | Not a security boundary; direct Ventoy boot and local USB editing can bypass launcher |

## 13. P1 experiment plan — start here

P1 contains no product code. All commands/tools below are diagnostic examples within the guest or developer VM, not a copy-paste provisioning script. Do not attach `/dev/sdX`, a real system drive, or host raw disks to the test VM. Exact QEMU flags and firmware paths depend on the installed QEMU/OVMF packaging; record and verify them locally before publishing runnable tooling.

### 13.1 Environment preparation

- Create disposable build environment for Debian live-build; record OS/package/tool versions and image build inputs.
- Obtain pinned Ventoy archive, independently compare its hash to the upstream download page, archive source URL, digest and licence files.
- Create a disposable 32 GB virtual USB backing image, separate internal virtual disks with known byte patterns and representative filesystems/swap/persistence labels. Provision Ventoy onto only the virtual USB inside an isolated environment; use upstream instructions and confirm virtual-device identity before any destructive operation.
- Build/copy baseline Debian launcher ISO and strict `ventoy.json`. Preserve clean snapshots. Attach USB through QEMU USB storage emulation rather than an ordinary SATA disk when testing USB topology; test SATA/NVMe-like target disks separately.
- Prepare separate OVMF code and writable variable storage per VM, including enabled/enrolled Secure Boot profile, plus disabled profile and legacy BIOS baseline. Avoid modifying host firmware or shared OVMF variables. Record actual firmware enforcement, not just firmware filename.
- Instrument guest boot logs, mount state and block writes; hash complete disposable internal images at clean baseline and after a properly shut down experiment. Snapshot and clone before each destructive/fault test. Measure actual guest disk changes separately from container image metadata changes (e.g., qcow2 metadata is not guest disk content).

### 13.2 Initial small test matrix

| ID | Experiment | Setup and expected evidence |
|---|---|---|
| P1-01 | UEFI baseline | 4 GiB, Secure Boot off; launcher boots; record timestamps and mount state |
| P1-02 | Strict Secure Boot signed path | Secure Boot on with enrolled keys; Ventoy/launcher signed path boots and status recorded |
| P1-03 | Strict negative control | Same firmware policy, harmless unsigned EFI fixture rejected; ensure rejection not caused by unrelated malformed fixture |
| P1-04 | Legacy BIOS | Baseline launcher boot; record compatibility; no claim of Secure Boot on legacy |
| P1-05 | Normal/RAM boot | 2/4/8 GiB, explicit entries; record boot outcome, RSS/memory and available RAM; safe normal fallback |
| P1-06 | Internal disk policy | Writable fixture disks with FS/swap/persistence, later RAID/LVM; no mounts/activation or observed guest writes from boot through shutdown |
| P1-07 | Source USB provenance | Inspect live mount/loop/DM/parent relationship before and after toram; record whether unique identification is possible |
| P1-08 | Remount observation | On disposable USB only, inspect supported Ventoy remount path and manually test safe single mount/read-write marker; preserve backing ISO; verify reboot. Rust implementation deferred P2. |
| P1-09 | Network smoke | Ethernet/DHCP and HTTPS access in minimal live image; Wi-Fi physical smoke deferred |
| P1-10 | Baseline fault/recovery | In disposable VM interrupt a nonessential USB data write; record fs state and safe offline recovery; do not claim durability yet |
| P1-11 | Installed OS leakage smoke test | Use verified upstream Debian Live on Ventoy and install on a disposable target only (separate from disk-safety fixtures). Inventory VentoyPart rules/services and launcher artifacts in the live system and target before reboot and after first boot without USB. Compare against a direct-media install of the same ISO; investigate any unexpected persistent rules, services, credentials, mounts, startup entries or configuration. Repeat for each supported distro in P4. |

Useful read-only guest diagnostics (verify available tooling):

```bash
cat /proc/cmdline
cat /proc/meminfo
lsblk -o NAME,TYPE,SIZE,FSTYPE,UUID,PARTUUID,TRAN,MOUNTPOINTS
findmnt
swapon --show
cat /proc/mdstat
cat /proc/self/mountinfo
mokutil --sb-state
journalctl -b --no-pager
```

Some commands may not exist in the minimal image, and `mokutil` applies to UEFI environments; record absence or unsupported states explicitly. Do not run filesystem repair or raw write commands as diagnostics.

### 13.3 P1 exit gate

- Exact reproducible VM and image build configuration recorded.
- Normal boot works; RAM mode results documented including failures.
- Strict Secure Boot positive and negative evidence recorded or explicit blocker raised; never bypass silently.
- Internal disk policy tested from early boot to shutdown with writable fixtures and no observed internal writes/activation.
- Boot-source provenance and remount feasibility documented; if ambiguous, P2 starts by resolving it rather than adding download code.
- P1-11 installed-OS leakage smoke test has documented evidence or explicit blocker; repeat per supported distro in P4. No claim of universal non-leakage.
- Every experiment has a dated report. No product Rust code is needed to pass P1; P2 may begin only after recording blockers and gate disposition.

## 14. P2–P8 implementation tickets

| Ticket | Work | Acceptance / dependencies |
|---|---|---|
| P2-01 | Initialize Rust workspace/toolchain/core + CLI | `cargo test` works; no GUI; toolchain and lockfile recorded |
| P2-02 | Read-only inventory and status | Fixture/live data returns architecture, RAM, firmware and mounts; safe errors |
| P2-03 | Boot-source identification | Unique verified session; clone/duplicate/missing provenance rejected |
| P2-04 | Safe USB mount/remount and path guard | Same verified partition read/write; no dual mount; reject external/internal paths |
| P2-05 | Safety preflight + recovery inventory | Block on internal swap/mount/activation; tests include unplug and stale identity |
| P3-01 | Typed release models and embedded trusted fixture catalogue | Exact artifact ID and metadata validation; no fake release marked trusted |
| P3-02 | Streaming HTTPS download | Bounded memory and disk reserve, progress/cancel, no entire ISO in RAM |
| P3-03 | Range/resume and job state | HTTP fixtures cover valid 206, ignored range 200, 416, changed validator and interrupted IO |
| P3-04 | SHA-256 + Mint publisher verification | Positive and negative signature/hash fixtures; pin key provenance; no mismatch override |
| P3-05 | Durable publication and recovery | Crash injection between each commit step; incomplete never published; verified image rehashed |
| P3-06 | Advanced custom import | Trust tiers, malformed input limits, explicit acknowledgement; no automatic launch |
| P4-01 | Ventoy config adapter | Parse, preserve baseline launcher, strict options, reject unsafe overrides |
| P4-02 | Boot plan and reboot | Manual selection verified in VM; revalidate, flush and normal reboot |
| P4-03 | Full Mint install | Official installer runs on disposable target, boot installed OS after USB removal; record actual result |
| P4-04 | Ubuntu and Fedora adapters/tests | Official verification, exact release-specific boot/install evidence |
| P4-05 | Automatic default selection experiment | No unsafe boot loop; otherwise keep manual baseline |
| P5-01 | Rust fault-injection harness | HTTP failures, device loss, config writes, verification and state recovery |
| P5-02 | Expanded safety & physical smoke | A few real UEFI/legacy PCs, USB2/3, Wi-Fi; no valuable disks; record limitations |
| P5-03 | Benchmarks and compatibility table | Repeated measurements, tested releases and precise firmware/USB versions |
| P6-01 | Privileged helper and hardening | Non-root frontend, narrow typed requests, path and identity checks on both sides |
| P6-02 | Dependency and security review | Audit lockfile, licences, resource limits, failure handling, logs |
| P7-01 | Signed static catalogue client/pipeline | Reviewed signing, expiry/rollback/key rotation, offline cache, negative tests |
| P7-02 | Rust + Slint UI integration | Same core commands/events, no direct disk access; UI-01–13 and ADR-016 renderer/resource/accessibility gates, including fallback |
| P8-01 | Packaging and licence audit | Pinned source/artifacts, notices, SBOM, bundle source obligations and signed releases |
| P8-02 | USB creation and user docs | Safe PC provisioning path; Android raw image/expansion experiment optional until verified |
| Optional P7/P8 | Telemetry and public statistics | Explicit opt-in; free-tier quotas; sanitized aggregate JSON; static Pages; acceptance per ADR-017; may defer without blocking core release |
| P8-03 | Release gate | Release-blocking risks and scope checked, explicit limitations published |

P3 catalogue fixture is not a bypass for signature policy: use manually reviewed embedded trusted release metadata for experiments, then implement remote signed updates in P7. Do not make network catalogue publication a dependency for P2–P4 local prototype. Keep exact dependencies and acceptance conditions in issues/ADRs rather than promising unmeasured schedules.

## 15. Testing strategy and benchmarks

### 15.1 Layers

- Unit tests: pure state machines, URL/path validation, trust and compatibility rules, config generation, error mapping.
- Adapter integration: temporary filesystems, synthetic HTTP responses, GPG verification fixtures (test keys only), disk identification fixtures, failure injection. No host disk mutation.
- VM integration: real Ventoy/live boot, verified USB remount, install on disposable virtual targets, reboot and recovery, strict policy, disk-byte comparison and write monitoring.
- Physical smoke: small set of representative boards/firmware/GPU/network/USB models, expand based on failures and release requirements; no need to execute full Cartesian matrix initially.
- Security regression: tampered manifest/signature, expired/replayed metadata, unsigned boot fixture, malicious path/URL, cloned USB, untrusted local edit, out-of-space, USB unplug and power loss.

### 15.2 Release-blocker evidence

| Risk | Pass criterion |
|---|---|
| Same-USB writes | Verified mapping, no competing mounts, successful write/read/rehash and reboot in both supported launcher modes |
| Strict Secure Boot | Actual enabled enforcement, positive signed and negative unsigned tests; supported distro routes documented |
| Boot hand-off | Manual flow reliable, visible launcher escape path, no uncontrolled installer loop; automatic only if separately proven |
| Power loss / corruption | Interrupted operation never reported Ready without revalidation; valid partial recoverable; invalid states detected; safe repair boundary |
| Supply chain | Trusted catalogue and key lifecycle, pinned boot artifacts, licence and blob provenance reviewed, signed release artifacts |
| Internal disk safety (mandatory) | No observed writes or automatic activation on writable internal fixtures across startup/shutdown; scope and limitations documented |

Power-loss simulation in QEMU is not equivalent to real USB controller failure. Use virtual hard termination and storage fault injection, then controlled physical tests on disposable media only. Never claim zero risk. Hash and compare guest-visible disk data, not QCOW container bytes alone. A test report records actual failures and exact evidence, not just a green check.

### 15.3 Metrics and method

| Metric | Measurement plan |
|---|---|
| Boot time | From VM/firmware start to CLI ready; separately launcher menu time; cold/warm labeled |
| RAM | Total/available, peak RSS of app, overlay use, full system memory; normal vs toram |
| USB writes | Sequential sustained throughput with a disposable test file; not raw destructive benchmark; include flush time |
| Download | Bytes/time, retries and verification time; local controlled HTTP fixture then real mirror |
| Verification | Full disk read/hash time, memory and CPU; record image size |
| Hand-off | Confirmation to installer ready; record menu and firmware delays |
| Failure recovery | Recovery duration, preserved bytes, final verification outcome |

Initial repeat count: at least three comparable runs as a proposed baseline; report individual values, median and range, hardware/software and cache conditions. Do not invent measurements. Throughput approximate ceiling = min(network bytes/s, sustained USB write bytes/s); download and verification add overhead. Performance targets (2 GiB normal CLI, 4 GiB RAM candidate, launcher ISO ~1 GiB or less) are hypotheses, not requirements until measured. Cap buffers, concurrent tasks, state/log size and overlay use; avoid unbounded memory. Rust reduces memory safety hazards but not every leak or logic failure.

## 16. Documentation and decision workflow

### 16.1 ADR template

```markdown
# ADR-XXX: Decision title
Date: YYYY-MM-DD
Status: Proposed | Accepted | Rejected | Superseded
Context and requirement IDs:
Alternatives considered:
Decision and rationale:
Tradeoffs and consequences:
Evidence / exact upstream version and links:
Tests needed / rollback plan:
Supersedes / related ADRs:
```

### 16.2 Experiment report template

```markdown
# EXP-YYYYMMDD-XX: Experiment title
Phase / related ADR / requirement:
Hypothesis:
Environment: CPU, RAM, motherboard/VM, firmware, Secure Boot state,
  USB model/capacity/filesystem, Ventoy version/hash, Debian build hash,
  kernel, Rust/toolchain if applicable, network conditions.
Setup and exact reproducible steps:
Expected result / pass criteria:
Actual result and measurements:
Logs / screenshots / trace / artifact hashes:
Safety observations:
Outcome: Pass | Fail | Blocked | Inconclusive
Limitations / follow-up / decision changes:
```

### 16.3 Compatibility record template

| Release exact version | Image digest | Ventoy | Firmware / SB | USB FS | Hardware | Boot | Install | Evidence ID |
|---|---|---|---|---|---|---|---|---|
| Not tested | — | — | — | — | — | Untested | Untested | — |

Benchmark CSV proposed columns: experiment_id, timestamp, hardware_id, tool_versions, mode, ram_mib, image_bytes, boot_ms, peak_rss_bytes, usb_write_bytes_per_sec, download_bytes_per_sec, verify_ms, outcome, notes. Store raw measurement data and method. Do not count a decision or experiment as done without a dated record. Repo issues link requirement IDs, ADR and evidence.

## 17. CI, release and licensing

CI after P2: `cargo fmt --check`, `cargo clippy`, `cargo test` on locked workspace and explicit features, schema fixtures, unit/integration tests, dependency/license checks, reproducible build metadata. VM tests in isolated jobs with no host disks; KVM availability varies by runner, software emulation allowed for smoke where feasible. Signed catalogue build separate from untrusted PR validation. Use trusted release workflow with restricted permissions, maintainer approval, pinned actions and protected keys. Never place production private keys in repository or USB.

Release artifacts: launcher ISO, pinned Ventoy acquisition/provisioning instructions, signed catalogue root/metadata, hashes and release signature, source and build recipes, SBOM and third-party notices. A bundled raw USB disk image is later P8 work; audit all upstream binary blobs and component source obligations before redistribution. GPL-3.0-only working choice for our code, upstream Ventoy GPLv3+ modules, Slint GPLv3 option selected, subject to audit and independent Debian packages under individual licences. Not a completed legal audit. Record exact source revision and artifact hash, build or explain each opaque component, report any gaps. If an upstream component cannot be responsibly shipped, defer bundled release rather than conceal it.

Android initial creation: EtchDroid writes disk images, but a launcher ISO alone does not contain the Ventoy layout. Need compatible full raw disk image and safe optional expansion strategy. First test in disposable VM with different virtual capacities and partition-table behavior. Require positive source identity and explicit consent, never automatically resize other devices. Initial PC provisioning is sufficient for MVP development. No mandatory backend server.

## 18. Primary source register

Sources below are human-readable upstream links, not chat-specific citations. Some are future research references, not proof of test outcomes. Recheck exact versions when implementation begins.

| Topic | Source |
|---|---|
| Ventoy release | [Downloads](https://www.ventoy.net/en/download.html), [release history](https://www.ventoy.net/en/doc_news.html) |
| Same-USB remount | [Linux Remount](https://www.ventoy.net/en/doc_linux_remount.html) |
| Boot settings | [Global Control](https://www.ventoy.net/en/plugin_control.html), [secondary menu](https://www.ventoy.net/en/doc_secondary_boot_menu.html), [image list](https://www.ventoy.net/en/plugin_imagelist.html) |
| Secure Boot | [Ventoy Secure Boot](https://www.ventoy.net/en/doc_secure.html) |
| USB filesystem/layout | [MBR layout](https://www.ventoy.net/en/doc_disk_layout.html), [GPT layout](https://www.ventoy.net/en/doc_disk_layout_gpt.html) |
| Ventoy source/licence | [Repository](https://github.com/ventoy/Ventoy), [licence](https://github.com/ventoy/Ventoy/blob/master/License/license-ventoy.txt), [blob inventory](https://github.com/ventoy/Ventoy/blob/master/BLOB_List.md), [build instructions](https://github.com/ventoy/Ventoy/blob/master/DOC/BuildVentoyFromSource.txt) |
| Debian Live | [Live manual](https://live-team.pages.debian.net/live-manual/html/live-manual.en.html), [live-boot](https://manpages.debian.org/trixie/live-boot-doc/live-boot.7.en.html), [lb_config](https://manpages.debian.org/trixie/live-build/lb_config.1.en.html) |
| Firmware VM | [TianoCore OVMF README](https://github.com/tianocore/edk2/blob/master/OvmfPkg/README), [QEMU docs](https://www.qemu.org/docs/master/) |
| Durability | [fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html), [e2fsck(8)](https://man7.org/linux/man-pages/man8/e2fsck.8.html) |
| HTTP resume | [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html), [reqwest Response docs](https://docs.rs/reqwest/latest/reqwest/struct.Response.html) |
| Publisher verification | [Mint](https://linuxmint-installation-guide.readthedocs.io/en/latest/verify.html), [Ubuntu](https://ubuntu.com/tutorials/how-to-verify-ubuntu), [Fedora security](https://fedoraproject.org/security/) |
| Metadata signing | [TUF](https://theupdateframework.io/), [TUF specification](https://theupdateframework.github.io/specification/latest/) |
| GUI | [Slint LinuxKMS](https://docs.slint.dev/latest/docs/slint/guide/backends-and-renderers/backend_linuxkms/), [backends/renderers](https://docs.slint.dev/latest/docs/slint/guide/backends-and-renderers/backends_and_renderers/) |
| Android provisioning | [EtchDroid](https://etchdroid.app/) |

## 19. Immediate build order and current blockers

1. Create repository with the two current documents and archived research. Add ADR-001 through ADR-015 records as decisions are elaborated. P1 files only, no product crates yet.
2. Set up disposable Debian build VM and QEMU/OVMF USB/target fixtures; record exact versions and upstream artifact hashes.
3. Run P1-01 through P1-11 progressively, prioritizing strict Secure Boot, no internal writes, boot provenance and safe remount. Record results and decide whether Ventoy/Debian assumptions hold.
4. Once P1 gate is satisfied, initialize Rust workspace and implement P2 status/identity/safety first. Only after P2 passes, add download/verification and hand-off in P3/P4.

**Not established yet:** actual boot success of custom live image, live OS activation settings for exact package snapshot, normal/RAM requirements, verified boot-medium discovery across RAM mode, safe remount and flush semantics, strict Secure Boot on all target paths, one-shot default restoration, distro install results, licensing/blob audit, exact Rust dependencies, signing implementation and Android raw image compatibility. No QEMU, physical hardware, code implementation, repository changes or benchmark runs were performed while drafting this blueprint.

**Decision gate:** the project is ready to begin configuration and validation (P1), not to assume release readiness or jump straight to GUI/installation engine implementation.