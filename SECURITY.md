# Security

## Release & Scope Status
Velru is currently at **v0.2.0** (software, UI, privileged helper, cross-platform one-click USB creator, and live ISO packaging milestones **P1–P8** completed in CI). Initial real-hardware tests should run on disposable USB media and test hardware without irreplaceable internal data until physical hardware verification (`P8-03`) is signed off on target machines.

## Security Architecture & Boundaries
- **Internal disk protection (`S-01`, `S-04`):** Refuses USB mutations if internal swaps, MD RAID arrays, non-Ventoy active `device-mapper` (`LVM` / `dm-crypt`) targets, or unexpected filesystem mounts are active.
- **Boot USB provenance (`S-02`, `S-03`):** Positively binds `/run/velru/data` to the single verified Ventoy boot medium (`usb_identity.rs`), forbids writes outside managed directories, write-locks `/bootable/velru-launcher.iso` and `VTOYEFI`, rejects symlinks/path traversals, and avoids shell command strings.
- **Privilege separation (`P6-01`, §12):** `velrud` runs with narrow privileges on a restricted local Unix domain socket (`/run/velru/helper.sock`), verifies caller UIDs using kernel `SO_PEERCRED`, rejects unknown JSON keys (`reject_unknown_ipc_keys` + `deny_unknown_fields`), enforces bounded `128 KiB` framing and timeouts, and independently re-verifies all hardware, safety, path, digest, and `--confirm` gates before mutating USB state or rebooting.
- **Unsafe isolation:** `velru-core` and `velru-cli` (`velru` & `velrud`) enforce `#![forbid(unsafe_code)]`; `velru-linux` enforces `#![deny(unsafe_code)]`, limiting FFI solely to audited wrappers in `fs_stat.rs` (`statvfs`) and `peer_cred.rs` (`SO_PEERCRED` / `geteuid`).
- **What is NOT a security boundary:** Physical access to the USB drive, UEFI firmware setup, or root privileges outside Velru's launcher can bypass launcher policies (`TECHNICAL_ARCHITECTURE.md §12.1`).

## Reporting Vulnerabilities
- Please report potential security issues privately to the repository maintainer before public disclosure.
- **Do not include raw hardware serials, authentication tokens, private IP logs, or sensitive host identifiers** in public issue threads (`velru doctor` redacts raw serials and sensitive kernel command-line values by default).
