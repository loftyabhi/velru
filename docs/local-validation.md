# Velru local validation and remaining release checks

Base commit `c844374`. These changes require a rebuilt launcher ISO and Windows ZIP. They do not retrofit previously downloaded media.

## Windows installation media inside Velru

1. Boot a verified Velru USB with enough free space and connect Ethernet. Select **Catalogue → Windows ISO** and choose Windows 11 or Windows 10.
2. Choose **Open Microsoft**. On the official [Windows 11](https://www.microsoft.com/en-us/software-download/windows11) or [Windows 10](https://www.microsoft.com/en-us/software-download/windows10ISO) page, select the edition and language. Right-click the 64-bit ISO download button and copy its link. Do not download it to the browser's temporary filesystem.
3. Use Alt+Tab to return to Velru. Paste the link. Return to Microsoft's verification section and copy the exact SHA-256 for that language and architecture. Paste the digest into Velru. Confirm you have permission to use the media and choose **Download ISO**. Close Firefox after copying both values.
4. Check Library after the transfer. The launcher checks the file against your supplied digest. This does not confer a license, establish publisher signature verification or change Secure Boot or Windows hardware requirements. No Windows image is hosted by Velru.
5. If the link expires, get a new one. The temporary URL's authorization query is intentionally omitted from USB checkpoints. Discard a stale partial download before starting again. If Microsoft does not provide a matching download and trusted digest, use your own media with a trusted digest instead. For Windows 7 only local import is available. Use a spare copy in the USB imports directory because import moves the file.

The browser is an independent application while open. Velru's offline control stops its own network work. Close the browser and disconnect Ethernet to take the entire live session offline.

## Issue coverage

| Issues | Local evidence and changes | Still to check |
| --- | --- | --- |
| #42, #30, #33, #34 | Independent IPC reply deadline. Lost replies trigger bounded readback of the exact queue item, USB identity, job, receipt and saved image. Full durable files can enter verification without a range request at EOF. Late cancellation preserves a completed image. Tests cover a truncated header, slow dispatch, a lost completion reply with two queued releases, mismatched receipts, changed USB identities, pauses and tampering. A different USB clears stale transfer controls. | Repeat Ubuntu Server then Debian netinst on physical USB. Disconnect during streaming and verification, restart the helper, pause and reboot. Verify no duplicate writes or skipped queue entries. |
| #38, #40 | Helper heartbeat ages from the last successful sample. No first sample means unknown. Existing timeout, memory pressure, IPC saturation and health tests run locally. Ethernet-only containment remains in place. | Compare startup, sustained load, shutdown and recovery in normal and toram boots. Capture bounded diagnostics and check freezes across hardware. |
| #41 | Windows build targets static MSVC runtime, checks imports, packages the pinned verifier and dependencies and verifies the trust root with an empty PATH. Candidate checks reject missing, modified or unexpected ZIP members. The Windows runner also tests the extracted ZIP, a local image digest, a modified image and a modified verifier DLL. Linux uses system gpgv. | Run on fresh Windows without development tools, GPG or VC++ redist. Verify valid and invalid release signatures, ISO hash and disposable USB creation. Authenticode remains pending signing approval. |
| #36, #37 | Session-only zone and format. A successful HTTPS catalogue refresh supplies a display estimate for up to seven hours while online. Explicit live sync uses a one-shot chrony service with authenticated NTS, without setting the hardware clock. No background time polling. | Check reconnect, both boots and NTS availability. An incorrect firmware clock can prevent TLS connections. |
| #26 | Guided manual boot adds friendly names with digest suffixes for up to 128 managed images. Existing aliases and one-time boot tickets are preserved. | Physical UEFI/BIOS, splash and menu checks. |
| #31, #32 | The transfer tests cover mirror selection, validator changes, bounded memory and range handling. A one-byte request for Debian 13.8 netinst returned 206 without a strong ETag. Safe resume still depends on the validator. | Repeat timed transfers on real USB 2 and 3 devices. |
| #28, #35 | Telemetry defaults off for the flasher. Admin issue loading follows pages, skips pull requests and deduplicates issues. Local tests cover authentication, workflows, pagination, signed catalogue and rejection. | Confirm opt-in behavior on packaged hardware and production behavior separately. |
| #29 | Removed residual phase labels in the launcher and workflow. Pages distinguishes downloadable images from tested boots and uses singular counts correctly. Existing refresh is hourly. | Check the next published site snapshot against GitHub's reported asset counts. |

## Reproduction

Run `cargo test --locked --workspace`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `node --test telemetry/worker.test.mjs`, and Python unittest discovery in tools/p12 and tools/p14. To include both network-dependent catalogue tests, supply a recent signed v2 response file in VELRU_WORKER_RESPONSE and append `-- --include-ignored` to the cargo test command. Use VELRU_UI_SCREENSHOT_DIR to capture the offscreen launcher views.

On Windows, extract the entire ZIP and run `velru-flasher.exe check-trust` from the extracted directory. A missing or corrupted verifier must fail before download. The packaging smoke check runs in a fresh directory on a build runner. A clean Windows VM remains a separate test.


## Windows ZIP checks

On a disposable Windows machine, run `tools/ci/test-windows-portable.ps1 -Archive <zip-path> -Sha256 <trusted-zip-hash>`. Use a digest checked against the signed release manifest. Add `-TestDownload` to exercise launcher download. With signed builds, add `-SignerCertificateSha256 <trusted-certificate-hash>` to require the expected Authenticode certificate and timestamp.

## Local Windows media checks

The local Linux transfer adapter streamed Windows 10 22H2, Windows 11 24H2 and a second Windows 11 client image through a loopback connection to a digest sink. Compare these hashes with the source files to detect transfer errors. They do not authenticate publisher origin. The smaller synthetic tests exercise USB storage, receipt creation, incorrect digests and temporary URL redaction. Full Microsoft CDN delivery and physical USB boot remain separate checks.
