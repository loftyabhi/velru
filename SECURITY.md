# Security

## Release & Trust Status
Velru publishes signed releases verified against its embedded OpenPGP trust bundle (`catalogue/trust-root.json`, `catalogue/trust-root.json.sig`, and public keyring `catalogue/keys/velru-trust-root.gpg`). Neither the project website nor release workflows publish unsigned CI preview builds. Initial physical-hardware validation should still start on disposable USB media and non-critical test machines until multi-platform hardware sign-off is complete.

## Security Architecture & Boundaries
- **Internal disk protection (`S-01`, `S-04`):** Refuses USB mutations if internal swaps, MD RAID arrays, non-Ventoy active `device-mapper` (`LVM` / `dm-crypt`) targets, or unexpected filesystem mounts are active. Revalidates target disk hardware identity immediately inside privileged Linux/Windows provisioning paths.
- **Boot USB provenance (`S-02`, `S-03`):** Positively binds `/run/velru/data` to the single verified Ventoy boot medium (`usb_identity.rs`), forbids writes outside managed directories, write-locks `/bootable/velru-launcher.iso` and `VTOYEFI`, rejects symlinks/path traversals, and avoids shell command strings.
- **Privilege separation (`P6-01`, §12):** `velrud` runs with narrow privileges on a restricted local Unix domain socket (`/run/velru/helper.sock`), verifies caller UIDs using kernel `SO_PEERCRED`, rejects unknown JSON keys (`reject_unknown_ipc_keys` + `deny_unknown_fields`), enforces bounded `128 KiB` framing and timeouts, and independently re-verifies all hardware, safety, path, digest, and `--confirm` gates before mutating USB state or rebooting.
- **Signed releases & updates (`P10-02`, `P11-01`):** `velru-flasher` and `velru stage-launcher` verify detached OpenPGP signatures on `velru-release-manifest.json.sig` and `SHA256SUMS.sig` against pinned key fingerprints before downloading or applying Flasher or Launcher ISO updates.
- **Privacy-safe telemetry (`P12`, `P17`):** Strictly strips hardware serials, MAC addresses, IP addresses, Wi-Fi SSIDs, local paths, and usernames on both client and Cloudflare Worker (`POST /v2/events`). Public stats (`GET /v2/stats`) suppress counts `< 20` (and require `>= 5` launcher reports for permanent compatibility badges). Maintainer rollups (`GET /v2/admin/telemetry`) require a verified Cloudflare Access application token and an allowlisted identity. Health reports use separate opt-in and per-incident review. See the [administration guide](admin/README.md) for the offline signature policy.
- **Unsafe isolation:** `velru-core`, `velru-cli`, `velru-flasher`, and UI controller/backend modules enforce `#![forbid(unsafe_code)]`; `velru-linux` enforces `#![deny(unsafe_code)]`, limiting FFI solely to audited wrappers in `fs_stat.rs` (`statvfs`) and `peer_cred.rs` (`SO_PEERCRED` / `geteuid`).
- **What is NOT a security boundary:** Physical access to the USB drive, UEFI firmware setup, or root privileges outside Velru's launcher can bypass launcher policies (`TECHNICAL_ARCHITECTURE.md §12.1`).

## Reporting Vulnerabilities
- Please report potential security issues privately to the repository maintainer before public disclosure.
- **Do not include raw hardware serials, Access tokens, authentication credentials, private IP logs, or sensitive host identifiers** in public issue threads (`velru doctor` redacts sensitive fields by default).
