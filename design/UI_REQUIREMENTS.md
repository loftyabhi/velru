# Velru — UI requirements v2 (proposed)

**One USB. Every supported OS.**

Status: v2 design baseline for P7; native acceptance pending. This does not alter the P1–P6 gates, add product code, or claim compatibility. The HTML prototype is a disposable visual simulation, not the shipped frontend.

## Required for MVP GUI acceptance

| ID | Requirement | Acceptance criterion |
|---|---|---|
| UI-01 | First-run setup | Language and keyboard selection with typing test precede network credentials; then Ethernet/Wi-Fi/offline choice, then Smart/Advanced selection. Back and continue work by keyboard. |
| UI-02 | Persistent system status | Network, USB free space and Secure Boot state (enabled, disabled, unknown) remain visible on every screen. Do not fabricate values or imply disk safety without evidence. |
| UI-03 | Mode distinction | Smart recommends only verified, tested compatible entries based on actual hardware and policy; insufficient storage is clearly indicated. Advanced exposes all entries and evidence, including custom import. Unknown is never treated as supported. |
| UI-04 | Navigation | Catalogue, Library, Network, Diagnostics, Terminal, Settings. One combined Library for active, paused, failed and ready jobs; no duplicate Advanced sidebar label. |
| UI-05 | Catalogue | Exact release, edition, architecture, publisher verification status and USB-fit indicator. Distinguish verified metadata from verified downloaded bytes. Show blocking reasons and provide details. |
| UI-06 | Download and verification | Show bytes, percentage, speed and ETA only when measurable. Expose pause/resume, retry and cancel with explicit partial-file retention/discard. Separate transfer, integrity and authenticity states. Show evidence (digest, signer fingerprint and source); never override mismatch. |
| UI-07 | Secure Boot policy | Unknown enforcement blocks managed hand-off until resolved; enabled enforcement blocks incompatible or unknown boot paths. Custom trust acknowledgement does not override this or hash mismatch. Never alter firmware, enrollment or strict policy automatically. |
| UI-08 | Safe hand-off | Prominently state Velru does not partition or format internal disks. Show exact Ventoy entry, keep USB connected, target selection in official installer, remove USB only when installer says safe, return via launcher ISO. Primary action: Restart now, with confirmation. No automatic install-success claim. |
| UI-09 | Recovery | Storage full, interrupted transfer, invalid hash/signature, failed boot and safe return. Keep partial files outside boot discovery. Distinguish user-reported failure from detected evidence; provide meaningful next actions. |
| UI-10 | Custom import | Advanced only; explicit trust warning, direct HTTPS URL or local USB file, optional checksum, distinguish integrity/authenticity. No automatic boot of custom images. |
| UI-11 | Diagnostics and privacy | Show actual boot mode, Secure Boot, disk-protection checks and USB provenance including unknowns; copy redacted report omitting serials, SSIDs, credentials and sensitive paths. |
| UI-12 | Accessibility and display | All controls keyboard-operable; logical tab order, visible focus, clear labels, no color-only statuses. Validate light/dark at 1024×768 and 1366×768 with no horizontal scrolling or inaccessible actions. Scroll content when needed; status remains visible. |

| UI-13 | Native terminal | Launch a genuine Debian Bash session via a tested virtual console or native terminal fallback. Default unprivileged, no sudo/raw internal-disk access or arbitrary privileged helper requests; preserve disk safety, return to GUI, and verify transfer continuity. No terminal input/output telemetry. |

## Design refinements before GUI release

- Consistent native typography, restrained teal accent, minimal animation and shadows; software-rendered path must remain usable.
- Show only supported language options in production; test actual layout switching and localized strings.
- Provide accessible dialog focus handling and restore focus after actions. Test long strings and keyboard-only completion of every workflow.
- Test actual native renderer and physical low-resolution displays; browser mock measurements are not Slint measurements.

## Preview validation (HTML only)

Chromium/Playwright smoke-tested both themes and both requested viewport sizes, setup, Wi-Fi simulation, download pause/resume, verification, hand-off, blocked unknown/unsigned path, storage full, interrupted transfer, mismatch and failed-boot return. Initial tab order and visible focus checked. No horizontal overflow in sampled screens; blocked hand-off requires vertical scrolling. Full keyboard-only completion, native rendering, translations, actual networking, disk operations and compatibility are not validated. All displayed OS metadata, status and verification are examples. The original design review did not authorize GitHub changes; the subsequent maintainer request authorizes this repository publication.