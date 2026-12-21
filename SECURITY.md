# Security

## Release & trust model

Velru distributes signed releases verified against its embedded OpenPGP trust bundle (`catalogue/trust-root.json`, `catalogue/trust-root.json.sig`, and `catalogue/keys/velru-trust-root.gpg`). Neither the website nor release automation publishes unsigned preview builds. Physical-hardware tests should begin on disposable USB media and non-critical systems.

## Security boundaries

- **Internal disk protection:** Provisioning paths refuse USB mutations when internal swaps, MD RAID arrays, non-Ventoy active `device-mapper` targets (`LVM` / `dm-crypt`), or unexpected mounts are active. Target disk identity is revalidated inside privileged Linux and Windows provisioning code immediately before formatting.
- **Boot USB provenance:** `/run/velru/data` is bound to the single verified Ventoy boot medium. Writes are restricted to managed directories, `/bootable/velru-launcher.iso` and `VTOYEFI` are protected, symlinks and path traversals are rejected, and shell command interpolation is avoided.
- **Privilege separation:** `velrud` listens on a restricted local Unix domain socket (`/run/velru/helper.sock`), verifies caller UID via `SO_PEERCRED`, rejects unknown IPC JSON fields, enforces bounded `128 KiB` framing and deadlines, and independently revalidates safety, path, digest, and confirmation gates before mutating USB state or rebooting.
- **Signed releases & catalogue updates:** `velru-flasher` and `velru stage-launcher` verify detached OpenPGP signatures (`velru-release-manifest.json.sig`, `SHA256SUMS.sig`) against pinned fingerprints before applying updates. The live catalogue (`https://velru-telemetry.loftyabhi.site/v2/catalogue`) uses an independent Ed25519 signature verified before caching on USB.
- **Windows verifier packaging:** Windows portable release ZIPs statically link the MSVC runtime and bundle the pinned verifier and its dependencies beside `velru-flasher.exe`. Missing or modified verifier files fail before any download proceeds.
- **Privacy-safe telemetry:** Hardware serials, MAC addresses, IP addresses, Wi-Fi SSIDs, local paths, usernames, and temporary download authorization queries are excluded on both client and Cloudflare Worker (`POST /v2/events`). Public activity statistics (`GET /v2/stats`) suppress counts below `20`, while permanent `boot_compatibility` exposes only `(release_id, mode, verified_count)` for counts `>= 1`. Maintainer endpoints (`/v2/admin/telemetry`, `/v1/admin/catalogue/*`) require verified Cloudflare Access identity and an allowlisted maintainer email. Health supervisor reports (`/v3/events`) require a separate opt-in and per-incident review.
- **Memory safety & `unsafe` isolation:** `velru-core`, `velru-cli`, `velru-flasher`, and UI controller/backend modules enforce `#![forbid(unsafe_code)]`. `velru-linux` enforces `#![deny(unsafe_code)]`, isolating audited FFI strictly to `fs_stat.rs` (`statvfs`) and `peer_cred.rs` (`SO_PEERCRED` / `geteuid`).
- **Out of scope:** Physical access to the USB drive, UEFI firmware setup, or root privileges outside Velru's launcher can bypass launcher policies.

## Reporting vulnerabilities

- Report potential security issues privately to the repository maintainer before public disclosure.
- Do not include raw hardware serials, Access tokens, authentication credentials, private IP logs, or host identifiers in public issue threads. `velru doctor` redacts sensitive fields by default.
