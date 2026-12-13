# Velru User Provisioning & Live Session Guide (`P8-02`)

**One USB. Every supported OS.**

> [!WARNING]
> USB creation erases the selected drive. Back up its contents first. Run initial tests on a **disposable USB stick (`>= 8 GiB` recommended, `>= 4 GiB` minimum)** and on a **test computer without irreplaceable internal data**.

---

## Option A — One-Click USB Setup (`velru-flasher`)

Choose the x86_64 Linux package or Windows ZIP on the project download page. The download button saves the selected package directly. Preview packages are unsigned. Each preview creator includes the expected SHA-256 of its matching launcher. For a signed release, verify the downloaded package against the signed `SHA256SUMS` before running it. Use a trusted public keyring and verify the signing fingerprint independently. The examples use version 0.2.0.

### Linux (`.deb` on Ubuntu / Debian / Mint, or portable AppDir)
```bash
sudo apt install ./velru-flasher_0.2.0_amd64.deb
velru-flasher
```
1. Plug in your empty/disposable USB flash drive (`>= 4 GiB`).
2. Click **Refresh drives** — internal SATA/NVMe system disks are automatically hidden, and hardware identity + Ventoy SHA-256 are re-verified right before any privileged format.
3. Click **Download Velru ISO**. The creator verifies the launcher and fills both fields. It rechecks cached copies before use. If you already have the launcher, click **Browse** or paste its path and enter the expected hash from the matching SHA256SUMS. Use the Velru launcher here, not the target distribution. Both modes may need internet access for Ventoy.
4. Check the erase confirmation box (**only your selected USB drive will be formatted**) and click **Create Velru USB**.
5. Wait for **Ventoy + SHA-256 readback verification + clean unmount** before unplugging.

For portable Linux packages, extract the AppDir archive and run `VelruUSBCreator.AppDir/AppRun`, or run the executable AppImage. For the file picker, install Zenity or KDialog. Install `gpgv`, `pkexec`, `udisksctl` and util-linux first.

### Windows (`velru-flasher.exe`)

Windows provisioning still needs VM verification. Automatic signed downloads require `gpgv.exe` on PATH. Fixed USB disks and devices whose removable status cannot be confirmed are excluded.

1. Run `velru-flasher.exe` from the verified Windows release zip.
2. Pick your removable USB flash drive (`>= 4 GiB`), verify the source checksum, confirm the target-only erase checkbox, and approve the UAC prompt for Ventoy `1.1.19`.
3. `velru-flasher` copies `velru-launcher.iso`, `ventoy/ventoy.json`, and `state/usb-identity.json`, then re-reads and checks SHA-256 before saying ready. Use Windows **Safely Remove Hardware** before unplugging.

---

## Option B — Manual Ventoy Setup (Advanced)

1. Install upstream **Ventoy `1.1.19`** onto a disposable USB with **GPT** and **Secure Boot support** enabled (`Ventoy2Disk.sh -I -g -s /dev/sdX` or Windows GUI).
2. Copy the verified `velru-launcher.iso` into `/bootable/velru-launcher.iso` on the Ventoy data partition.
3. Copy [`live/ventoy/ventoy.json`](../live/ventoy/ventoy.json) into `/ventoy/ventoy.json` on the Ventoy data partition.
4. Start with the built-in catalogue. To update it after booting, use the signed refresh command below.

---

## Booting & Using Velru on Your Target PC

1. **Boot from USB:** Plug the USB into the target PC, open your motherboard boot menu (`F12`, `F11`, `F8`, `Esc`, or `Del`), and select the UEFI USB entry.
2. **First-time Secure Boot (if enabled):** Ventoy's Shim/MokManager may prompt you once to **`Enroll key from disk`** -> choose `ENROLL_THIS_KEY_IN_MOKMANAGER.cer` from `VTOYEFI` and reboot.
3. **Select Launcher Mode:** In Ventoy's menu, pick **`velru-launcher.iso`**, then choose normal live boot (or **`RAM mode - toram`** on PCs with `>= 4 GiB` RAM).
4. **First-Boot Setup Wizard:** Pick your Language, Keyboard layout (with live input box test), Connect to Ethernet/Wi-Fi (or Offline cached mode), and choose **Smart** or **Advanced** mode.
5. **Download & Hand Off:** Pick a **Supported** release (`Debian Live`, or test `Linux Mint` / `Ubuntu` / `Fedora` in Advanced mode), let Velru stream & verify SHA-256 + publisher OpenPGP signatures onto your USB, inspect the Hand-off preview, and click **Restart now**.
6. **Official OS Installer:** After reboot, select the new OS entry in Ventoy's boot menu. Choose your installation target carefully inside the official distro installer and unplug the USB only when the installer says it is safe.
7. **Diagnostics & Recovery:** If a download is interrupted or an install fails, reboot from USB into `velru-launcher.iso` and open **Library** or **Diagnostics** -> **Copy redacted report** (excludes hardware serials, Wi-Fi passwords, and tokens).

## Managing the USB in the live session

- **Library → Remove image** asks for confirmation, then removes the selected managed ISO and its receipt. The original launcher stays in place.
- **Catalogue** — Run `velru catalogue sync` from the terminal to fetch and verify the official signed metadata. Check `velru catalogue status`, then reopen the UI to reload it. Expired cached entries remain browsable but cannot start new curated downloads. A damaged signature blocks refresh until the signed cache is recovered.
- **Launcher** — Run `velru stage-launcher VERSION` with a newer published version in numeric major.minor.patch form, without a leading v. Choose the new ISO under `/bootable/launchers/` in Ventoy. To roll back, select `/bootable/velru-launcher.iso`, which remains the default. Keep enough space for both copies.
- **Secure Boot** — An image with a valid publisher signature can still be untested for Secure Boot. Velru blocks managed handoff under strict Secure Boot unless the installed launcher recognizes the exact image as supported.
- **Language** — Setup, navigation and common actions support English, German, French and Hindi. Some diagnostics and secondary screens remain in English.

Catalogue sync and launcher upgrades require a build with production trust metadata. No update runs automatically.
