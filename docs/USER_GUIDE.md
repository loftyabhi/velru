# Velru User Provisioning & Live Session Guide

**One USB. Every supported OS.**

> [!WARNING]
> USB creation erases the selected drive. Back up its contents first. Run initial tests on a **disposable USB stick (`>= 8 GiB` recommended, `>= 4 GiB` minimum)** and on a **test computer without irreplaceable internal data**.

---

## Option A — One-Click USB Setup (`velru-flasher`)

Download the Linux package (`.deb` or portable AppDir/AppImage) or Windows ZIP from the [project download page](https://loftyabhi.site/velru/) or [GitHub Releases](https://github.com/loftyabhi/velru/releases). Every official package and launcher ISO is distributed via **signed GitHub Releases** with `SHA256SUMS` and detached OpenPGP signatures (`SHA256SUMS.sig`, `velru-release-manifest.json.sig`).

```bash
sha256sum --ignore-missing -c SHA256SUMS
```

### Linux (`.deb` on Ubuntu / Debian / Mint, or portable AppDir/AppImage)
```bash
sudo apt install ./velru-flasher_<version>_amd64.deb
velru-flasher
```
For portable Linux packages, extract the AppDir archive and run `VelruUSBCreator.AppDir/AppRun`, or run the executable `.AppImage`. Install `gpgv`, `pkexec`, `udisksctl`, and `util-linux` (`zenity` or `kdialog` for the graphical file picker).

### Windows (`velru-flasher.exe`)
Windows provisioning awaits final physical/VM sign-off; fixed USB drives and non-removable disks are filtered out automatically.
1. Extract the verified release ZIP and run `velru-flasher.exe`. (`gpgv.exe` on `PATH` is required for automatic signed release downloads; otherwise use **Browse** with a verified local ISO.)

### Using `velru-flasher`
1. **Check for updates (optional):** On launch or via **Check updates**, `velru-flasher` checks GitHub Releases for newer signed Flasher and Launcher ISO versions. Click **Update Flasher & ISO** to update both in one click.
2. **Select USB drive:** Plug in your empty/disposable USB drive (`>= 4 GiB`) and click **Refresh drives** — internal SATA/NVMe disks are hidden, and disk identity + Ventoy SHA-256 are re-verified right before formatting.
3. **Select Launcher ISO:** Click **Download Velru ISO** to verify the latest signed release manifest, download (or reuse only if the cached ISO matches the latest release SHA-256), and populate both fields. Or click **Browse** to pick a locally verified launcher ISO and enter its SHA-256.
4. **Telemetry preference:** The Step 3 checkbox (**Share anonymous hardware, benchmark & error diagnostics**) is initially unchecked and saved onto the USB (`state/telemetry.json`) during flashing; check it to enable automatic reporting.
5. **Confirm & Create:** Check the erase confirmation box (**only your selected USB drive will be formatted**), click **Create Velru USB**, approve the elevation prompt (`pkexec` on Linux / UAC on Windows), and wait for Ventoy provisioning, ISO SHA-256 readback verification, and clean unmount before unplugging.

---

## Option B — Manual Ventoy Setup (Advanced)

1. Install upstream **Ventoy `1.1.19`** onto a disposable USB with **GPT** and **Secure Boot support** enabled (`Ventoy2Disk.sh -I -g -s /dev/sdX` or Windows GUI).
2. Copy the verified `velru-launcher.iso` into `/bootable/velru-launcher.iso` on the Ventoy data partition.
3. Copy [`live/ventoy/ventoy.json`](../live/ventoy/ventoy.json) into `/ventoy/ventoy.json` on the Ventoy data partition.
4. Boot the launcher and connect to a network for automatic catalogue updates. The embedded catalogue works offline.

---

## Booting & Using Velru on Your Target PC

1. **Boot from USB:** Plug the USB into the target PC, open your motherboard boot menu (`F12`, `F11`, `F8`, `Esc`, or `Del`), and select the UEFI USB entry (or Legacy BIOS if needed).
2. **First-time Secure Boot (if enabled):** Ventoy's Shim/MokManager may prompt you once to **`Enroll key from disk`** → choose `ENROLL_THIS_KEY_IN_MOKMANAGER.cer` from `VTOYEFI` and reboot.
3. **Select Launcher Mode:** Allow the USB to start Velru automatically. Press an arrow key to interrupt the countdown for RAM mode or recovery.
4. **First-Boot Setup Wizard:** Pick your Language, Keyboard layout (with live input box test), connect to Ethernet/Wi-Fi (or offline cached mode), and choose **Smart** or **Advanced** mode.
5. **Download & Hand Off:** Pick a **Supported** release (`Debian Live`, or test `Linux Mint` / `Ubuntu` / `Fedora` in Advanced mode), let Velru stream & verify SHA-256 + publisher OpenPGP signatures onto your USB, review the exact filename under **Prepare installer**, then choose **Restart into installer** and confirm.
6. **Official OS Installer:** When firmware boots the USB, the selected image opens once without a Ventoy selection. The next USB boot returns to Velru. The installer may show its own menu. See [one-time startup and recovery](../tools/p16/README.md#one-time-installer-handoff). Choose your installation target carefully inside the official distro installer and unplug the USB only when the installer says it is safe.
7. **Telemetry & Boot Compatibility (`Settings → Diagnostics` & Handoff):**
   - If opted in during USB creation, the launcher flushes deduplicated, PII-free hardware/session/download/error events automatically every 30 seconds while online. You can switch between **Off** and **Automatic**, or review/send a one-shot report with **Preview full report → Send once**.
   - On the Handoff / Recovery return screen, clicking **Mark booted on this PC** / **Selected OS booted** submits an anonymous firmware-mode confirmation that updates permanent compatibility stats shown in both the maintainer Control Center and the public site (`>= 1` verified report).

## Managing the USB in the live session

- **Library → Remove image** asks for confirmation, then removes the selected managed ISO and its receipt. The launcher ISO stays in place.
- **Catalogue** — On a verified USB the launcher automatically checks [Velru’s signed catalogue](https://velru-telemetry.loftyabhi.site/v2/catalogue) when online. It retries after five minutes on failure and refreshes every six hours after success. Use **Refresh** or `velru catalogue sync` to request an update. Choose **Advanced** for all editions, including untested images. **Smart** filters by tested host compatibility.
- **Offline** — Velru rechecks the Ed25519 signature and expiry of `catalogue/velru-live.json` on the USB. A failed update leaves the previous file intact. An expired or malformed live file falls back to built-in entries. The separate legacy OpenPGP cache is still recognized when no live file exists. Set the clock correctly. Disabling telemetry does not disable catalogue updates. Choose offline mode to skip automatic requests.
- **Launcher upgrades** — Run `velru stage-launcher VERSION` with a newer signed release version (`major.minor.patch` without `v`) to stage a newer launcher alongside the original `/bootable/velru-launcher.iso` fallback.
- **Secure Boot** — An image with a valid publisher signature can still be untested for Secure Boot. Velru blocks managed handoff under strict Secure Boot unless the image is recognized as supported.
- **Language** — Setup, navigation, and common actions support English, German, French, and Hindi. Some diagnostics and secondary views remain in English.


## Windows installation media

Open **Catalogue → Windows ISO**. Windows media is supplied by you and stays off Velru's servers. Use a valid licence and only media you have permission to use.

1. For [Windows 11](https://www.microsoft.com/en-us/software-download/windows11) or [Windows 10](https://www.microsoft.com/en-us/software-download/windows10ISO) choose **Get from Microsoft**. On a launcher without a desktop browser use the displayed address on a separate computer. Windows 7 is local-only. Use licensed original or recovery media. [Windows 7 and standard Windows 10 support have ended](https://www.microsoft.com/en-us/windows/end-of-support). Check [Windows 11 requirements](https://www.microsoft.com/en-us/windows/windows-11-specifications) including CPU, TPM and firmware before installation.
2. Keep your original. Copy a spare ISO onto the Velru data partition in `imports/` before boot. Use an ASCII filename without spaces such as `Win11-English-x64.iso`. Reopen the dialog after adding files to rescan.
3. Select the file, confirm permission and enter a trusted SHA-256 for the exact release, architecture and language. Get it from Microsoft or a trusted original media record. A digest calculated from an unknown download cannot establish authenticity. If you lack a trusted digest, stop.
4. **Accept and import** checks the full file before moving the staged copy into the managed library. The receipt reports local integrity only. Velru cannot determine the edition, licence or hardware eligibility from a user-provided hash. Strict Secure Boot blocks unverified handoff. No activation, licensing or hardware checks are bypassed.

## Adding distributions from the admin panel

Starting with 0.2.4, use **Catalogue Manager → Add OS Entry** for additional x86-64 ISO distributions. Use one permanent distribution ID across editions and a unique release ID for each immutable image. Enter the exact byte count, SHA-256, direct HTTPS download, publisher page and checksum source. Use the complete manifest for built-in publishers with pinned verification policies. Review expiry and save a validated draft.

Use the [current offline signer](../tools/ci/catalogue-signing.md) with your existing encrypted key. Check the exact manifest and verify each new digest against the publisher before signing. Publish the signature in the panel. Pages verifies the signed revision on its scheduled hourly build. The launcher checks automatically and offers manual refresh. The v1 endpoint serves the most recent compatible signed revision until its expiry.

Additional publishers start in Advanced. “Catalogue verified” means the image matched the size and digest approved by the Velru signer. It does not establish a local publisher signature or grant strict Secure Boot handoff. Boot evidence is tracked separately. Only add firmware results after testing. The catalogue is limited to 100 images and 96 KiB of compact metadata.
