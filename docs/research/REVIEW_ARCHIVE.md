# Velru — Technical Research Review (Historical Archive)

I've reviewed your complete v0.1 draft against upstream documentation from Ventoy, Debian, the Linux kernel, distribution publishers and relevant technical standards.

**The architecture is technically feasible, but several assumptions in the draft need correcting before implementation.** In particular, Ventoy's newer capabilities make the project more practical, while its default Secure Boot policy introduces an important security concern.

> **Archive note (2026-12-10):** This is the historical research review, not the current build specification. Its shell-first prototype, roadmap, suggested scope and other provisional choices are superseded where they conflict with [Project v0.2.1](../PROJECT_SPECIFICATION.md) and the [technical blueprint](../TECHNICAL_ARCHITECTURE.md). Chat-only reference IDs have been replaced by human-readable upstream links where applicable. No experiment or implementation has been performed. Some historical references are retained as research leads, not freshly audited claims.

> **Branding note:** The project was originally called “Universal OS Installer” in this review and is now named **Velru**. Official slogan: **One USB. Every supported OS.** The title and links have been updated; historical paths, decisions and findings are retained as historical evidence, not current implementation instructions. Consult the current specification and blueprint for the `velru` identifiers.

## 1. Research findings at a glance

| Finding | Status |
|---|---|
| Ventoy as the boot engine | Confirmed |
| Writing to the USB from the live environment | Supported; prototype required |
| Copy-to-RAM using Debian Live | Confirmed |
| Automatic RAM-based fallback | Requires early boot logic |
| Automatic installer hand-off | Partially supported |
| Automatic restoration of default launcher | Unresolved |
| Power-loss recovery | Achievable with limitations |
| Ventoy default Secure Boot policy | Must be changed |
| Signed OS catalogue | Feasible |
| Rust + Slint + Debian | Viable candidate |

## 2. Ventoy — can we use it as the foundation?

**Yes. There is no compelling reason to develop our own bootloader for the MVP.**

### Important discovery: Ventoy Linux Remount

Starting with Ventoy 1.1.18, upstream documentation explicitly supports accessing the ISO-containing partition from a running Linux live environment.

Ventoy reports testing this with:

- Debian Live 13.5/13.6
- Linux Mint 22.3
- Ubuntu 22.04/24.04/26.04/26.10
- Fedora 44/45

For distributions where direct mounting fails, Ventoy documents an alternative device-mapper interface:

```bash
/dev/mapper/VentoyPart
```

This is particularly relevant because our launcher needs to write newly downloaded ISOs to the same USB from which it booted. (Upstream references: [Ventoy Linux Remount](https://www.ventoy.net/en/doc_linux_remount.html)).

We still need to verify reliable read/write access with our custom Debian Live image, including when RAM mode is disabled.

### Proposed USB structure

**Velru — 32 GB recommended**

| Partition | Contents |
|---|---|
| Data partition | Launcher, ISOs, catalogue, state |
| EFI partition | Ventoy bootloader |

```text
/
├── bootable/
│   ├── launcher.iso
│   └── images/
├── downloads/
│   └── .ventoyignore
├── catalogue/
├── state/
├── logs/
└── ventoy/
    └── ventoy.json
```

The second partition remains managed exclusively by Ventoy.

Ventoy officially supports both exFAT and ext4 for its data partition. It also supports restricting ISO discovery to specified directories. (Upstream references: [Ventoy disk layout](https://www.ventoy.net/en/doc_disk_layout.html); [Ventoy Global Control](https://www.ventoy.net/en/plugin_control.html)).

## 3. Copy-to-RAM mode

**Technically supported, but the implementation described in §4.3 needs adjustment.**

Debian Live's `toram` boot parameter copies the read-only live media into RAM before mounting the root filesystem. It is handled during the early boot process, not after the application launches. (Upstream references: [Debian live-boot](https://manpages.debian.org/trixie/live-boot-doc/live-boot.7.en.html); [Debian Live manual](https://live-team.pages.debian.net/live-manual/html/live-manual.en.html)).

This means our application cannot simply start, check RAM and enable `toram` dynamically.

### Correct implementation

```mermaid
flowchart TD
    A[Bootloader / initramfs] --> B{Check available memory}
    B -->|Sufficient RAM| C[Copy live media to RAM]
    B -->|Insufficient RAM| D[Continue booting from USB]
    C --> E[Launch application]
    D --> E
```

For the first prototype, I recommend two boot entries: normal mode and RAM mode. Automatic selection can be added later through early boot logic.

### RAM requirements

| Total system RAM | Proposed behaviour |
|---|---|
| 1 GB | Experimental CLI support |
| 2 GB | Normal USB mode |
| 4 GB | RAM mode candidate |
| 8 GB | RAM mode preferred |
| 16 GB+ | RAM mode preferred |

These are **proposed testing targets, not measured requirements**.

Memory consumption includes the copied image, kernel, decompressed application pages, graphics buffers, networking, temporary files and the writable overlay.

### Does RAM mode improve performance?

Yes, primarily launcher responsiveness. However, it increases initial boot time because the system must copy the media first. It also frees the USB from much of the launcher's ongoing read workload, potentially improving simultaneous download writes.

### Download bottleneck simulator (static equivalent)

The original interactive calculator uses the following inputs:

| Input | Available values |
|---|---|
| ISO size | 1–10 GB, in 0.5 GB increments |
| Internet connection | 30, 100, 300, 1,000 Mbps |
| Actual USB write speed | 5, 20, 80, 300 MB/s |

```text
Internet throughput (MB/s) = internet speed (Mbps) / 8
Effective throughput (MB/s) = min(internet throughput, USB write speed)
Ideal download time (seconds) = ISO size (GB) × 1000 / effective throughput
```

| Example: 5 GB ISO | Result |
|---|---|
| Internet speed | 30 Mbps |
| USB write speed | 20 MB/s |
| Internet throughput | 3.75 MB/s |
| Effective throughput | 3.75 MB/s |
| Ideal download time | 22 min 13 sec |
| Bottleneck | Internet connection |

Illustrative theoretical estimate; excludes verification, protocol overhead and fluctuating write speeds.

## 4. Filesystem — exFAT or ext4?

This decision affects reliability, Windows compatibility and future expansion.

| Feature | exFAT | ext4 |
|---|---|---|
| Ventoy supported | Yes | Yes |
| Files larger than 4 GB | Yes | Yes |
| Windows native support | Yes | No |
| Linux native support | Yes | Yes |
| Journaling | No | Yes |
| Unix file permissions | No | Yes |
| Crash recovery | Weaker | Stronger |
| Future Windows installation through Ventoy | Supported | Not supported |
| Recommended for | General-purpose release | Linux-only testing |

Ventoy explicitly documents that an ext4 data partition cannot be used for its Windows installation workflow. (Upstream references: [Ventoy disk layout](https://www.ventoy.net/en/doc_disk_layout.html); [Ventoy GPT layout](https://www.ventoy.net/en/doc_disk_layout_gpt.html); [Linux ext4 documentation](https://docs.kernel.org/filesystems/ext4/)).

**My recommendation: exFAT for the default public release, with ext4 as an experimental Linux-only option.**

Although ext4 provides stronger filesystem resilience, exFAT maintains interoperability and allows users to manage cached ISOs from Windows. Since we intend to support Windows eventually, this matters.

Neither filesystem guarantees protection from defective USB hardware, interrupted writes or flash-controller failures.

## 5. Power loss, accidental unplugging and corruption

The draft's safety design is heading in the right direction, but §5 contains three significant issues.

| Draft assumption | Corrected understanding |
|---|---|
| Read-only launcher cannot corrupt | The running filesystem is read-only, but its ISO resides on writable storage and can still become corrupted |
| Startup deletes leftover partial files | Valid partial downloads must be preserved for resuming |
| Startup automatically runs fsck | Filesystem repair must occur while the filesystem is safely unmounted |

Linux's `e2fsck` documentation explicitly warns against checking or repairing a mounted filesystem. (Upstream references: [e2fsck(8)](https://man7.org/linux/man-pages/man8/e2fsck.8.html)).

### Safe download lifecycle

```mermaid
flowchart TD
    A[Check disk space and download metadata] --> B[Stream data into .part file]
    B --> C[Verify size, checksum and publisher authenticity]
    C --> D{Verification passed?}
    D -->|Yes| E[Flush and publish ISO]
    D -->|No| F[Quarantine or retry]
```

### Atomic configuration updates

The correct durable-write pattern is:

```text
1. Write replacement file in the same filesystem
2. Validate its contents
3. fsync the replacement file
4. Rename it over the destination
5. fsync the containing directory
6. Check all operation results
```

Calling `fsync()` on the file alone does not guarantee that its directory entry has been persisted. (Upstream references: [fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html)).

Maintain a known-good configuration backup, and ensure partial downloads cannot enter Ventoy's normal image search path.

### Resuming interrupted downloads

HTTP supports byte-range requests, but simply appending new bytes to an incomplete file is insufficient.

Our downloader must handle:

- Strong ETag and `If-Range` validation where available.
- `206 Partial Content` with the correct byte offset.
- `200 OK` when the server ignores the requested range — restart instead of appending.
- `416 Range Not Satisfiable` — inspect the saved state and restart or verify.
- Mirror changes, insufficient space, cancellation and network timeouts.
- Full checksum verification before publishing.

These behaviours are defined in the HTTP standard, [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html). (Upstream references: [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html)).

A partial download should only be deleted automatically if it is confirmed invalid or abandoned under an explicit cleanup policy.

## 6. Secure Boot — the most important security discovery

Ventoy supports two Secure Boot policies, and **its default policy bypasses EFI file signature checks**, even when Secure Boot is enabled in the firmware.

This is explicitly documented by Ventoy's developer. (Upstream references: [Ventoy Secure Boot](https://www.ventoy.net/en/doc_secure.html); [Ventoy Global Control](https://www.ventoy.net/en/plugin_control.html)).

| Policy | Behaviour |
|---|---|
| `0` — Default | Bypasses Secure Boot checks |
| `1` — Strict | Follows UEFI Secure Boot policy |

Our project should explicitly configure:

```json
{
  "control": [
    { "VTOY_SECURE_BOOT_POLICY": "1" },
    { "VTOY_WIN11_BYPASS_CHECK": "0" },
    { "VTOY_WIN11_BYPASS_NRO": "0" }
  ]
}
```

The latter two options disable Ventoy's default Windows installation bypasses. Although Windows is outside our MVP, defining these explicitly establishes safer defaults. (Upstream references: [Ventoy Global Control](https://www.ventoy.net/en/plugin_control.html)).

### First-time Secure Boot experience

```mermaid
flowchart TD
    A[UEFI firmware] --> B[Signed shim]
    B --> C[Ventoy key enrolment — may require user interaction on first boot]
    C --> D[Ventoy GRUB]
    D --> E[Signed distribution bootloader]
    E --> F[Distribution kernel]
```

Important limitations:

- Some firmware requires enabling trust for Microsoft's third-party UEFI CA.
- Ventoy key enrolment is machine-specific.
- Strict mode disables some Ventoy functionality.
- A signed bootloader does not automatically establish the integrity of every file in an ISO.
- Secure Boot may fail on particular firmware configurations.

Debian's `live-build` also supports including signed shim and GRUB packages through its `--uefi-secure-boot` option. (Upstream references: [Debian lb_config(1)](https://manpages.debian.org/trixie/live-build/lb_config.1.en.html)).

Secure Boot testing should therefore move from P5 to **P1**. We shouldn't build the entire architecture before discovering that our preferred boot policy fails.

## 7. Automatic hand-off and boot-loop prevention

Ventoy provides the necessary configuration options for selecting a default image and setting boot timeouts.

```json
{
  "control": [
    { "VTOY_DEFAULT_SEARCH_ROOT": "/bootable" },
    { "VTOY_DEFAULT_IMAGE": "/bootable/images/mint.iso" },
    { "VTOY_MENU_TIMEOUT": "10" },
    { "VTOY_SECONDARY_TIMEOUT": "5" },
    { "VTOY_SECURE_BOOT_POLICY": "1" }
  ]
}
```

Both the primary and secondary menus need consideration to achieve automatic launching. (Upstream references: [Ventoy Global Control](https://www.ventoy.net/en/plugin_control.html)).

### The unresolved problem

`VTOY_DEFAULT_IMAGE` is a persistent configuration setting. It does not automatically reset after one boot.

I could not verify an officially documented one-shot ISO selection mechanism that satisfies all our requirements without modifying Ventoy or the installer.

There are four possible approaches:

| Approach | Complexity | Recommendation |
|---|---|---|
| User selects downloaded ISO after reboot | Low | First prototype |
| Auto-select ISO, then ask user to remove USB after installation | Low | MVP candidate |
| Distro-specific boot-time hook resets configuration | High | Research later |
| Custom one-shot bootloader functionality | High | Avoid initially |

The safest initial workflow is to preserve a visible boot menu, keep the launcher accessible and explicitly instruct users when to remove the USB.

**We should not claim a fully automatic, one-shot installation until this is solved and tested.**

---

## 8. ISO security, custom links and trust tiers

The three-tier model in §7 is useful, but I would change the labels and security criteria.

A checksum confirms integrity relative to an expected value. It does not establish authenticity unless that expected value comes from a trusted source.

For example, an attacker hosting a malicious ISO can also publish its matching SHA-256 checksum.

| Trust tier | Availability | Criteria |
|---|---|---|
| Publisher verified | Smart and Advanced modes | Official publisher signature or independently trusted catalogue digest validated. Image version and hash match. |
| Integrity checked | Advanced mode | File matches a supplied checksum, but publisher authenticity has not been independently established. |
| Unverified | Advanced mode, explicit confirmation | No trusted checksum or publisher signature is available. |

A known checksum mismatch must always be rejected rather than downgraded to the unverified category.

### Official verification mechanisms

| Distribution | Integrity | Authenticity |
|---|---|---|
| Linux Mint | SHA-256 | GPG-signed checksum file |
| Ubuntu | SHA-256 | GPG-signed SHA256SUMS |
| Fedora | SHA-256 | OpenPGP-signed CHECKSUM |

All three publishers document cryptographic image verification. (Upstream references: [Linux Mint ISO verification](https://linuxmint-installation-guide.readthedocs.io/en/latest/verify.html); [Ubuntu verification](https://ubuntu.com/tutorials/how-to-verify-ubuntu); [Fedora security](https://fedoraproject.org/security/)).

Our application should ship independently established publisher public keys or fingerprints rather than blindly accepting keys downloaded alongside ISOs.

### Custom URL functionality

I recommend supporting direct HTTPS image URLs in the MVP, with the following safeguards:

- Validate URLs and redirects.
- Reject unsupported protocols and HTTPS-to-HTTP downgrades.
- Generate safe local filenames instead of trusting server-provided filenames.
- Enforce file size and available storage limits.
- Inspect image structure without executing its contents.
- Distinguish structural bootability from actual Ventoy compatibility.
- Never automatically boot a custom image immediately after downloading it.

A full browser remains unnecessary. A searchable curated catalogue provides the intended experience with substantially less complexity.

One additional limitation: users can manually copy files onto a Ventoy USB and potentially boot them directly. Our launcher cannot enforce its trust tiers across every Ventoy feature. It can restrict its own managed boot entries, but it is not a complete security boundary.

## 9. Catalogue architecture — no backend required

A signed, statically hosted catalogue is completely feasible. GitHub can handle repository management, automated validation and distribution.

However, JSON Schema validation and HTTPS alone are not enough to secure catalogue updates.

### Recommended architecture

```mermaid
flowchart TD
    A[GitHub repository — community contributions and OS manifests] --> B[GitHub Actions — schema validation, link checks, publisher verification]
    B --> C[Maintainer approval and signing]
    C --> D[Static website]
    C --> E[Signed catalogue]
    E --> F[USB launcher — verify signature, update local cache, display catalogue]
```

### Catalogue security

We should study [The Update Framework (TUF)](https://theupdateframework.io/), specifically its protection against compromised signing keys, outdated metadata and rollback attacks. (Upstream references: [TUF](https://theupdateframework.io/); [TUF specification](https://theupdateframework.github.io/specification/latest/)).

The catalogue needs version numbers, expiry dates, trusted signing keys, key rotation and rollback protection. A valid signature on an outdated catalogue does not necessarily mean it is safe to use.

### Proposed manifest

This is a proposed internal schema, not an existing API.

```json
{
  "schema_version": 1,
  "id": "linuxmint-cinnamon",
  "name": "Linux Mint Cinnamon",
  "version": "EXACT_RELEASE",
  "architecture": "x86_64",
  "image": {
    "format": "iso",
    "size_bytes": null,
    "mirrors": [],
    "sha256": null
  },
  "verification": {
    "method": "openpgp-checksums",
    "checksum_url": null,
    "signature_url": null,
    "key_fingerprint": null
  },
  "requirements": {
    "minimum_ram_mb": null,
    "minimum_disk_gb": null
  },
  "compatibility": {
    "uefi": "untested",
    "legacy_bios": "untested",
    "secure_boot_strict": "untested"
  },
  "installation": {
    "strategy": "ventoy-iso",
    "mode": "guided"
  }
}
```

The placeholder fields must be populated and validated before publishing a real entry.

Separating the distribution's claimed requirements from our independently tested compatibility is essential. An OS supporting Secure Boot natively does not prove it works through Ventoy's strict policy.

## 10. Technology stack — detailed assessment

### Debian Live — recommended base

Stable package ecosystem, configurable live images, firmware support and RAM boot functionality. Debian's `live-build` provides the infrastructure to create custom images. (Upstream references: [Debian Live manual](https://live-team.pages.debian.net/live-manual/html/live-manual.en.html)).

### Rust — recommended core language

Suitable for memory-safe systems programming, concurrent downloads, bounded memory consumption, hashing and structured error handling. It does not guarantee zero memory leaks or eliminate logic errors.

### Slint — strong GUI candidate

Its LinuxKMS backend supports direct rendering without a full X11 or Wayland desktop. Software rendering is also available, reducing dependency on functioning GPU acceleration. (Upstream references: [Slint LinuxKMS](https://docs.slint.dev/latest/docs/slint/guide/backends-and-renderers/backend_linuxkms/)).

### Proposed Rust dependencies

| Dependency | Purpose |
|---|---|
| `reqwest` | HTTP downloads |
| `rustls` | TLS implementation |
| `tokio` | Asynchronous operations |
| `serde` | Manifest serialization |
| `serde_json` | JSON processing |
| `sha2` | SHA-256 verification |
| `clap` | CLI interface |
| `tracing` | Structured logging |
| `slint` | Graphical interface |

These are candidate dependencies, not locked versions. `reqwest` supports streaming response chunks, which allows downloading large ISOs without loading entire files into RAM. (Upstream references: [reqwest Response](https://docs.rs/reqwest/latest/reqwest/struct.Response.html)).

### Required Linux components

| Component | Purpose |
|---|---|
| NetworkManager | Network connectivity |
| Linux firmware packages | Wi-Fi, Ethernet and hardware support |
| `udev` | Device detection |
| `util-linux` | Disk inspection and mounting |
| `exfatprogs` | exFAT maintenance |
| `e2fsprogs` | ext4 maintenance |
| `gpgv` | Publisher signature verification |
| `ca-certificates` | HTTPS certificate validation |
| `mokutil` | Secure Boot status inspection |
| `systemd` | Service and boot lifecycle |

### Architecture at code level

```mermaid
graph TD
    A[Slint GUI] --> C[Core engine]
    B[CLI] --> C
    C --> D[Catalogue manager]
    C --> E[Download manager]
    C --> F[Verification engine]
    C --> G[Hardware inspector]
    C --> H[Storage manager]
    C --> I[Boot coordinator]
    H --> J[Privileged helper]
    I --> J
    J --> K[Linux system services]
    I --> L[Ventoy configuration]
```

The GUI should not run as root. Privileged operations should be performed through a restricted helper that validates every requested operation.

The core must remain independent of Slint so we can change the interface without rewriting the installation logic.

## 11. Smart mode and internal disk protection

This is where I disagree most strongly with §2.2 and §10 of the current draft.

The document includes destructive and non-destructive installation modes while also stating that actual installation is delegated to official installers.

These are different responsibilities.

For the MVP:

| Smart mode | Advanced mode |
|---|---|
| Curated OS catalogue | Catalogue and custom URLs |
| Verified images | Additional trust tiers |
| Compatibility recommendations | All available images |
| Automatic mirror selection | Manual mirror selection |
| Guided installer launch | Additional boot options |
| No internal disk writes | No internal disk writes |

Neither mode should partition, format or select an installation destination on behalf of the official installer.

### Preventing accidental internal disk writes

Not writing to disks in our Rust code is insufficient. The live operating system itself must also be configured appropriately.

We should disable internal disk automounting, internal swap activation, automatic RAID assembly where applicable, and persistence discovery on internal drives. Debian Live has configuration options concerning local swap and persistence that should be reviewed in our build. (Upstream references: [Debian live-boot](https://manpages.debian.org/trixie/live-boot-doc/live-boot.7.en.html)).

The launcher should identify its own boot medium using verified device relationships and stable identifiers, never assume that `/dev/sdb` is the USB.

### Future unattended installation

Ubuntu provides autoinstall storage configuration, while Fedora's installer ecosystem supports Kickstart. Ventoy also provides an auto-installation plugin. (Upstream references: [Ubuntu autoinstall reference](https://canonical-subiquity.readthedocs-hosted.com/en/latest/reference/autoinstall-reference.html); [Fedora documentation](https://docs.fedoraproject.org/); [Ventoy auto install plugin](https://www.ventoy.net/en/plugin_autoinstall.html)).

These are useful future capabilities, but require distribution-specific adapters and extensive multi-disk testing.

A launcher cannot guarantee that an independently running installer will leave every non-target disk untouched.

## 12. Open-source licensing

**GPLv3 is a sensible choice for our project, but the licensing analysis is more nuanced than the draft suggests.**

Ventoy's developer states that their own code is licensed under GPLv3 or later. Ventoy also incorporates multiple third-party projects under their respective licences. (Upstream references: [Ventoy licence](https://github.com/ventoy/Ventoy/blob/master/License/license-ventoy.txt); [Ventoy repository](https://github.com/ventoy/Ventoy)).

Slint officially offers GPLv3 as one of its licensing options. (Upstream references: [Slint licensing](https://slint.dev/pricing)).

| Component | Proposed licensing treatment |
|---|---|
| Our application | GPL-3.0-only, subject to audit |
| Ventoy | Preserve upstream licensing |
| Slint | Use GPLv3 option |
| Debian packages | Preserve individual licences |
| Documentation | CC BY 4.0 candidate |
| Catalogue data | CC0 candidate |

Bundling independent GPL software on the same storage medium does not automatically require every independent component to use GPL. However, redistribution requires compliance with the applicable source-code and licence obligations. (Upstream references: [GNU GPL FAQ](https://www.gnu.org/licenses/gpl-faq.html)).

### Additional concern: Ventoy binary blobs

Ventoy maintains a list of precompiled binary components and documentation explaining its build process.

- [Ventoy binary blob inventory](https://github.com/ventoy/Ventoy/blob/master/BLOB_List.md)
- [Build Ventoy from source](https://github.com/ventoy/Ventoy/blob/master/DOC/BuildVentoyFromSource.txt)
- [Upstream discussion about binary components](https://github.com/ventoy/Ventoy/issues/3224)

This deserves a supply-chain security audit because our application will depend on Ventoy at a highly privileged boot stage.

The existence of binary blobs is not evidence of malware. However, we should verify their provenance, licensing and reproducibility before distributing our own bundled release.

## 13. Initial USB creation using Android

EtchDroid officially supports writing Linux images through Android without requiring root. (Upstream references: [EtchDroid](https://etchdroid.app/)).

However, we would need to distribute a **complete bootable disk image containing our partition layout and Ventoy installation**, rather than merely distributing the launcher ISO.

The initial creation experience could eventually support:

| Platform | Creation mechanism |
|---|---|
| Windows | Dedicated USB creation utility |
| Linux | Creation script or utility |
| Android | Compatible raw disk image through EtchDroid |
| No working device | Preconfigured USB |

For Android compatibility, a compact disk image with first-boot partition expansion is worth investigating. This remains untested and must not automatically resize any device unless it is positively identified as our USB.

## 14. Revised testing strategy

The first prototype should test failure conditions as aggressively as successful installations.

| Test category | Required scenarios |
|---|---|
| RAM | 1, 2, 4, 8 and 16 GB |
| Firmware | Legacy BIOS, UEFI, Secure Boot |
| USB | USB 2.0, 3.x, slow flash, external SSD |
| Filesystem | exFAT, ext4 |
| Networking | Ethernet, Wi-Fi, interrupted connections |
| Downloads | Cancellation, resume, full storage, changed mirror |
| Verification | Correct hash, incorrect hash, invalid signature |
| Power failure | During download, verification and config replacement |
| Hand-off | Successful boot, failed boot, repeated restart |
| Disk safety | Single SSD, multiple SSDs, existing Windows/Linux |
| Graphics | Integrated GPU, AMD, NVIDIA, software rendering |
| OS compatibility | Mint, Ubuntu, Fedora |

QEMU with OVMF supports virtual Secure Boot testing, making it possible to investigate this before moving to physical computers. (Upstream references: [TianoCore OVMF README](https://github.com/tianocore/edk2/blob/master/OvmfPkg/README)).

For internal disk protection tests, use virtual disks containing known data and compare their contents before and after launcher operation.

## 15. Revised development roadmap

| Phase | Objective | Details |
|---|---|---|
| P0 | Research and architecture | Resolve security policy, licence obligations and boot design. |
| P1 | Boot feasibility | Ventoy, Debian Live, Secure Boot and RAM-mode testing. |
| P2 | USB storage | Reliable remounting, device identification and filesystem testing. |
| P3 | Download engine prototype | Shell, streaming downloads, resume and verification. |
| P4 | Installer hand-off | Complete Mint, Ubuntu and Fedora installations. |
| P5 | Failure and safety testing | Power-loss simulation, corrupt files and internal disk protection. |
| P6 | Rust core | Implement tested mechanisms as modular production code. |
| P7 | GUI and catalogue | Slint, Smart/Advanced modes and signed catalogue. |
| P8 | Packaging and release | Physical hardware validation, licensing and initial USB creation. |

## 16. Recommended architecture decisions

These are my recommendations for the next revision of the project document, not decisions already approved by you.

| Decision | Recommendation |
|---|---|
| Boot engine | Upstream Ventoy |
| Prototype Ventoy version | 1.1.19, pinned and verified |
| Live environment | Debian 13 Live candidate |
| Default filesystem | exFAT |
| Alternative filesystem | ext4, experimental |
| Initial CPU architecture | x86-64 |
| USB capacity | 32 GB recommended |
| RAM target | 2 GB normal / 4 GB RAM mode, pending testing |
| Secure Boot | Strict policy by default |
| Prototype language | Shell |
| Production language | Rust |
| GUI | Slint candidate |
| Catalogue | Signed static JSON |
| Backend server | None required |
| Initial distributions | Mint, Ubuntu, Fedora |
| Installation mechanism | Official distribution installers |
| Internal disk writes | Prohibited during launcher operation |
| Unattended installation | Post-MVP |
| Licence | GPLv3, pending component audit |

Ventoy's official download page lists version 1.1.19, released on December 4, 2026. (Upstream references: [Ventoy downloads](https://www.ventoy.net/en/download.html)).

## Final technical assessment

The project is feasible, and the recent Ventoy remount improvements remove a significant potential obstacle.

The remaining major engineering risks are:

1. Reliable same-USB read/write operations.
2. Secure Boot compatibility under strict enforcement.
3. Automatic hand-off without persistent boot loops.
4. USB corruption and interrupted-write recovery.
5. Secure catalogue and boot-component distribution.

I would keep all five as release-blocking requirements.

**Research limitations:** This review establishes documented upstream capabilities and proposed engineering solutions. I have not yet executed a QEMU prototype, benchmarked RAM usage, audited the complete Ventoy source tree or performed physical hardware testing. Your original Markdown file also remains unchanged.

The next deliverable should be the **P0 research documentation**, with individual architecture decision records and source-code investigations, before we commit to implementation.