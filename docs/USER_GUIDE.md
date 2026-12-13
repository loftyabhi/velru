# Velru User Provisioning & Live Session Guide (`P8-02`)

**One USB. Every supported OS.**

> [!WARNING]
> While completing hardware verification after P8, run your initial tests on a **disposable USB stick (`>= 8 GiB` recommended, `>= 4 GiB` minimum)** and on a **test computer without irreplaceable internal data**.

---

## Option A — One-Click USB Setup (`velru-flasher`)

Download the `velru-flasher` installer matching your current computer (`Linux .deb` / portable archive, or `Windows .exe`), alongside or automatically fetching `velru-launcher.iso` + Ventoy `1.1.19`.

### Linux (`.deb` on Ubuntu / Debian / Mint, or portable AppDir)
```bash
sudo apt install ./velru-flasher_0.2.0_amd64.deb
velru-flasher
```
1. Plug in your empty/disposable USB flash drive (`>= 4 GiB`).
2. Click **Refresh drives** — internal SATA/NVMe system disks are automatically hidden, and hardware identity + Ventoy SHA-256 are re-verified right before any privileged format.
3. Choose **Local ISO** (`velru-launcher-0.2.0-amd64.iso` + its `SHA-256` checksum) or **Signed versioned release manifest** (`velru-release-manifest.json`, verified via `velru-flasher verify-manifest --version 0.2.0`).
4. Check the erase confirmation box (**only your selected USB drive will be formatted**) and click **Create Velru USB**.
5. Wait for **Ventoy + SHA-256 readback verification + clean unmount** before unplugging.

### Windows (`velru-flasher.exe`)
1. Run `velru-flasher.exe` from the verified Windows release zip.
2. Pick your removable USB flash drive (`>= 4 GiB`), verify the source checksum, confirm the target-only erase checkbox, and approve the UAC prompt for Ventoy `1.1.19`.
3. `velru-flasher` copies `velru-launcher.iso`, `ventoy/ventoy.json`, and `state/usb-identity.json`, then re-reads and checks SHA-256 before saying ready.

---

## Option B — Manual Ventoy Setup (Advanced)

1. Install upstream **Ventoy `1.1.19`** onto a disposable USB with **GPT** and **Secure Boot support** enabled (`Ventoy2Disk.sh -I -g -s /dev/sdX` or Windows GUI).
2. Copy the verified `velru-launcher.iso` into `/bootable/velru-launcher.iso` on the Ventoy data partition.
3. Copy [`live/ventoy/ventoy.json`](../live/ventoy/ventoy.json) into `/ventoy/ventoy.json` on the Ventoy data partition.
4. *(Optional offline catalogue)* Copy `catalogue/catalogue.json` into `/catalogue/catalogue.json`.

---

## Booting & Using Velru on Your Target PC

1. **Boot from USB:** Plug the USB into the target PC, open your motherboard boot menu (`F12`, `F11`, `F8`, `Esc`, or `Del`), and select the UEFI USB entry.
2. **First-time Secure Boot (if enabled):** Ventoy's Shim/MokManager may prompt you once to **`Enroll key from disk`** -> choose `ENROLL_THIS_KEY_IN_MOKMANAGER.cer` from `VTOYEFI` and reboot.
3. **Select Launcher Mode:** In Ventoy's menu, pick **`velru-launcher.iso`**, then choose normal live boot (or **`RAM mode - toram`** on PCs with `>= 4 GiB` RAM).
4. **First-Boot Setup Wizard:** Pick your Language, Keyboard layout (with live input box test), Connect to Ethernet/Wi-Fi (or Offline cached mode), and choose **Smart** or **Advanced** mode.
5. **Download & Hand Off:** Pick a **Supported** release (`Debian Live`, or test `Linux Mint` / `Ubuntu` / `Fedora` in Advanced mode), let Velru stream & verify SHA-256 + publisher OpenPGP signatures onto your USB, inspect the Hand-off preview, and click **Restart now**.
6. **Official OS Installer:** After reboot, select the new OS entry in Ventoy's boot menu. Choose your installation target carefully inside the official distro installer and unplug the USB only when the installer says it is safe.
7. **Diagnostics & Recovery:** If a download is interrupted or an install fails, reboot from USB into `velru-launcher.iso` and open **Library** or **Diagnostics** -> **Copy redacted report** (excludes hardware serials, Wi-Fi passwords, and tokens).
