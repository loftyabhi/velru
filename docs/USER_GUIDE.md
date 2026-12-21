# Velru User Guide

**One USB. Every supported OS.**

> [!WARNING]
> Creating a Velru USB drive erases all data on the selected drive. Back up anything important first, and test on a **disposable USB drive (`4 GiB` minimum, `8 GiB` or more recommended)**.

## 1. Create your Velru USB (`velru-flasher`)

Download the signed release package for your operating system from [loftyabhi.site/velru](https://loftyabhi.site/velru/#download) or [GitHub Releases](https://github.com/loftyabhi/velru/releases). Official releases include `SHA256SUMS` and detached OpenPGP signatures (`SHA256SUMS.sig`, `velru-release-manifest.json.sig`).

```bash
sha256sum --ignore-missing -c SHA256SUMS
```

### Linux (`.deb` or portable AppDir)

```bash
sudo apt install ./velru-flasher_<version>_amd64.deb
velru-flasher
```

For portable Linux packages, extract the AppDir archive and run `VelruUSBCreator.AppDir/AppRun`. Required runtime utilities: `gpgv`, `pkexec`, `udisksctl`, and `util-linux` (`zenity` or `kdialog` for graphical file picking).

### Windows (`velru-flasher.exe`)

1. Extract the **entire** release ZIP archive to a folder (keep the bundled verifier folder next to `velru-flasher.exe`).
2. Run `velru-flasher.exe`. The binary statically links the MSVC runtime and bundles the pinned verifier so no separate GPG or VC++ redistributable installation is needed.
3. Optional integrity check from the extracted folder: `velru-flasher.exe check-trust`.

### Provisioning steps

1. **Check for updates (optional):** `velru-flasher` checks GitHub Releases for newer signed Flasher packages and Launcher ISOs and verifies signatures against the embedded OpenPGP trust root.
2. **Select USB drive:** Insert your spare USB drive (`>= 4 GiB`) and click **Refresh drives**. Internal SATA/NVMe disks are filtered out automatically, and disk identity is revalidated immediately before formatting.
3. **Select Launcher ISO:** Click **Download Velru ISO** to download and verify the latest signed launcher ISO, or click **Browse** to select a locally verified ISO with its SHA-256 digest.
4. **Telemetry preference:** Anonymous hardware, timing, and scrubbed error reporting is **unchecked (off) by default**. Check it only if you want to opt in; the preference is saved to `state/telemetry.json` on the USB.
5. **Confirm & create:** Check the erase confirmation box, click **Create Velru USB**, approve the elevation prompt (`pkexec` / UAC), and wait for Ventoy provisioning, ISO SHA-256 readback, and clean unmount.

### Manual Ventoy setup (advanced)

1. Install upstream **Ventoy `1.1.19`** on a disposable USB drive with **GPT** and **Secure Boot support** enabled (`Ventoy2Disk.sh -I -g -s /dev/sdX`).
2. Copy the verified `velru-launcher.iso` to `/bootable/velru-launcher.iso`.
3. Copy [`live/ventoy/ventoy.json`](../live/ventoy/ventoy.json) to `/ventoy/ventoy.json`.
4. Boot the USB and connect Ethernet for live catalogue updates (the embedded catalogue works offline).

## 2. Boot and use Velru

1. **Boot from USB:** Open your PC's boot menu (`F12`, `F11`, `F8`, `Esc`, or `Del`) and choose the UEFI USB entry (or Legacy BIOS if needed).
2. **First-time Secure Boot (if enabled):** Ventoy's Shim/MokManager may prompt you once to **`Enroll key from disk`** → select `ENROLL_THIS_KEY_IN_MOKMANAGER.cer` on `VTOYEFI` and reboot.
3. **Startup menu:** Velru starts automatically after a short countdown. Press an arrow key to pick RAM mode (`toram`), verbose diagnostics, or recovery.
4. **First-boot setup:** Select language, keyboard layout (with live test field), Ethernet/offline mode, and **Smart** (tested matches) or **Advanced** (full catalogue) view.
5. **Download & verify:** Pick an OS release. Velru streams it onto the USB, verifies size, SHA-256 digest, and pinned OpenPGP publisher signatures where applicable, and records a receipt.
6. **One-time installer handoff:** In **Library**, pick a verified image, review the exact filename under **Prepare installer**, and click **Restart into installer**. The next USB boot opens that installer once; subsequent USB boots return to Velru. Always verify the target disk inside the official OS installer before confirming installation.
7. **Diagnostics & boot compatibility (`Settings → Diagnostics`):** Switch automatic reporting between **Off** and **Automatic**, or review/send a one-shot report with **Preview full report → Send once**. Confirming a successful boot on the handoff return screen updates permanent boot compatibility counts displayed in both the Control Center and on [loftyabhi.site/velru](https://loftyabhi.site/velru/#support).

## 3. Managing the USB in a live session

- **Remove image:** **Library → Remove image** asks for confirmation, then deletes the selected managed ISO and receipt while keeping the launcher ISO intact.
- **Signed live catalogue:** When online, Velru automatically checks [`/v2/catalogue`](https://velru-telemetry.loftyabhi.site/v2/catalogue) (retries after 5 minutes on failure, refreshes every 6 hours after success). Use **Refresh** or `velru catalogue sync` for an immediate check.
- **Offline mode:** Velru re-verifies the Ed25519 signature and expiry of `catalogue/velru-live.json` on the USB. Invalid or expired files fall back safely to built-in entries. Disabling telemetry does not disable catalogue updates; use offline mode to stop automatic network requests.
- **Clock sync:** Session-only timezone/format settings are supported. Explicit live clock sync uses a one-shot authenticated NTS (`chrony`) request without altering the hardware clock.
- **Launcher upgrades:** Run `velru stage-launcher VERSION` (for example `0.2.4`, without a `v` prefix) to stage a newer signed launcher ISO alongside the existing fallback.
- **Secure Boot gating:** Managed handoff under strict Secure Boot requires supported compatibility evidence; an unverified signature or untested Secure Boot state blocks automatic handoff.
- **Languages:** Setup, navigation, and primary actions support English, German, French, and Hindi. Some diagnostics and secondary screens remain in English.

## 4. Windows installation media

Velru does **not** host or distribute Windows images. Use only valid, licensed media you have permission to use.

1. Connect Ethernet and open **Catalogue → Windows ISO**. Choose **Windows 11** or **Windows 10**.
2. Click **Open Microsoft** to launch the official [Windows 11](https://www.microsoft.com/en-us/software-download/windows11) or [Windows 10](https://www.microsoft.com/en-us/software-download/windows10ISO) page inside the live session. Select your edition and language, right-click the **64-bit ISO** download button, and copy its link (do not download to the browser's temporary filesystem).
3. Switch back to Velru (`Alt+Tab`), paste the link, then copy the matching **SHA-256** checksum from Microsoft's verification table and paste it into Velru. Confirm media permission and click **Download ISO**. Close Firefox once both values are pasted.
4. Expired temporary links require copying a fresh link and discarding any stale partial download. Authorization query parameters are intentionally omitted from USB checkpoints.
5. **Windows 7 / local import:** Place a spare copy of your licensed ISO in the USB `imports/` directory (ASCII filename, no spaces), reopen **Catalogue → Windows ISO**, select the file, supply a trusted SHA-256 digest, and click **Accept and import**. Import verifies the full file before moving it into the managed library.

Note: Checking a user-supplied digest verifies local transfer integrity only; it does not confer a license, bypass TPM/Secure Boot/hardware checks, or establish publisher origin. See [Windows 11 specifications](https://www.microsoft.com/en-us/windows/windows-11-specifications) and [Windows end-of-support info](https://www.microsoft.com/en-us/windows/end-of-support).

## 5. Adding distributions (maintainers)

From `v0.2.4`, maintainers can add additional `x86_64` ISO distributions from the private **Control Center → Catalogue Manager → Add OS Entry**. Use a stable distribution ID across editions and a unique release ID per immutable image, supply the exact byte count, SHA-256, direct HTTPS download URL, official release page, and checksum URL, and sign the validated draft offline using [`tools/ci/catalogue-signing.md`](../tools/ci/catalogue-signing.md).

Newly added distributions appear in **Advanced** as catalogue-verified until boot evidence is recorded. The live catalogue is bounded to 100 images and 96 KiB of compact metadata.
