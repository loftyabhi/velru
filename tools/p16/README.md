# P16 startup and installer review

## What ships in this change

A new flash includes a Velru theme and launcher alias for Ventoy. With the firmware pointed at the USB, the default path allows five seconds at the Ventoy menu, one second at the secondary menu and three seconds at the Debian menu. These are menu settings, not a startup time estimate. The default remains the launcher. See [Ventoy controls](https://www.ventoy.net/en/plugin_control.html), [themes](https://www.ventoy.net/en/plugin_theme.html) and [aliases](https://www.ventoy.net/en/plugin_menualias.html). Preserving third-party configuration takes priority on existing USB drives. Replacing the ISO alone does not install the outer menu assets.

Use the arrows to interrupt startup. GRUB offers RAM mode, verbose diagnostics and Debian recovery. The BIOS template retains fail-safe mode. In the graphical splash, Esc toggles the Plymouth detail view where keyboard support is available. The early media stage asks Plymouth to expose the console after 90 seconds. It does not interrupt a slow RAM copy. The dots show activity, never a percentage. A firmware or graphics failure can occur before Plymouth starts.

In Library, scan the verified USB for .iso files under /imports and /downloads, pick an image and acknowledge the trust boundary. Importing does not establish publisher identity. Review the receipt and eligibility before restart. The confirmation repeats the Ventoy filename.

## One-time installer handoff

On the verified USB, choose **Library → Prepare installer → Restart into installer**. Confirm the filename and leave the USB connected. Whenever firmware boots this USB next, Velru requests the selected image once. Later USB boots open the launcher. Installer prompts, including installation destination, remain under the operating system's control. To cancel at startup, press an arrow key during the countdown and choose **Start Velru**. Esc in the extension menu returns to Ventoy. No permanent firmware settings are changed.

### Implementation and limits

The live UI sends `prepare_boot_once` with a library ID. The helper derives the filename from its verified receipt and revalidates identity, trust, Secure Boot policy, size and SHA-256 before activation. Preparing a plan alone leaves the launcher selected. Only confirmation writes an owned F6 menu, checks the rendered files and commits a 1024-byte environment block last. Failed unmount or power submission attempts to invalidate the ticket after checking USB identity again. If rollback fails, recover manually before the next boot.

The pinned [Ventoy 1.1.19 startup script](https://github.com/ventoy/Ventoy/blob/v1.1.19/INSTALL/grub/grub.cfg#L2805-L2836) recognizes `F6>0`. The first entry selects the launcher unless a matching ticket can be consumed. [Ventoy's image selection implementation](https://github.com/ventoy/Ventoy/blob/v1.1.19/GRUB2/MOD_SRC/grub-2.04/grub-core/ventoy/ventoy_cmd.c) resolves the exact enumerated path through `vt_ext_select_img_path`. These are version-specific interfaces. Repeat the VM tests before changing Ventoy versions.

The [extension](../../crates/velru-core/src/handoff/once.cfg) saves `spent` and reloads it before selecting an installer. The ticket is bound to the volume ID, plan, path, digest and size. GRUB checks volume, path and size. The helper checks the digest before reboot. Treat the USB as trusted between those steps. The token is a consistency check and cannot authenticate malicious changes to writable GRUB files. The bootloader's readback is not a guarantee against a device that loses cached writes on power loss.

The menu stays installed after consumption. Normal USB boots use a short interruptible countdown and skip Ventoy's secondary menu. Use the manual handoff command for existing custom F6 menus or conflicting plugins. Existing USB media needs the updated Velru launcher and helper. There is no background deployment to an already flashed drive.

**Write failure during boot.** In a separate UEFI experiment, forcing write protection after arming caused the pinned Ventoy GRUB to abort at the sector write before opening the installer. This leaves an outstanding ticket. Do not rely on automatic fallback in that situation. On a trusted system, restore write access and remove only the Velru-owned `/ventoy/velru-once.env` on the correct USB before booting again. Keep the extension and JSON together. If the media is failing, recover the data before reprovisioning.

### Reproduce the two-boot check

Run `bash tools/p16/check-once.sh /path/to/ventoy-1.1.19-linux.tar.gz /path/to/mini.iso` on x86-64 Linux. The [Ventoy archive](https://github.com/ventoy/Ventoy/releases/tag/v1.1.19) and [Debian 13 netboot installer](https://deb.debian.org/debian/dists/trixie/main/installer-amd64/current/images/netboot/mini.iso) must match the hashes in the script. Debian rotates its current installer. Validate new downloads against the [Debian checksum list](https://deb.debian.org/debian/dists/trixie/main/installer-amd64/current/images/SHA256SUMS) before updating the fixture.

The script requires cached locked Rust dependencies, Python with FATtools 1.1.23, GRUB i386-pc and x86_64-efi, genisoimage, mtools, dosfstools, exfatprogs, util-linux, QEMU and OVMF. It runs without root, loop devices, networking or host disks. The helper test uses a mock receipt with explicit acknowledgement and real installer bytes. The guest sees a writable exFAT USB image with Ventoy's original boot code and EFI partition. Firmware enters the installer with no keystrokes. Inspect both PPM captures for Debian's own menu. The second boot is proven by an independent GRUB serial marker at the launcher ISO path. This verifies the selected boot target. A complete Velru desktop boot and physical installation still require separate validation.

## Reproduce the component checks

Run these commands from the checkout root in a disposable Linux environment. The previews use temporary regular files, QEMU without network connectivity and no host block devices. Their console output includes the directory of PPM captures. They are visual fixtures and do not build a release ISO.

- Run `bash tools/p16/check-boot.sh` with Debian 13 live-build templates installed or pass the path to the extracted bootloaders folder. This checks generated scripts, GRUB syntax and menu assumptions.
- Run `bash tools/p16/preview-grub.sh` with grub-mkstandalone, OVMF, dosfstools and mtools. The fixture extends the countdown for screenshots and sends Down to test interruption.
- Run `bash tools/p16/preview-bios.sh` with the templates and SYSLINUX installed. The fixture uses a FAT image and a longer timeout for inspection.
- Run `bash tools/p16/preview-splash.sh KERNEL_VERSION /usr/share/live/build/bootloaders` on a Debian-family x86-64 system with a readable /boot/vmlinuz-KERNEL_VERSION, matching bochs.ko.zst, static BusyBox, python3-pil, Plymouth script plugin, cpio, zstd and the UEFI dependencies. This boots GRUB without injected keys into a small test initramfs. The test signals RAM and desktop stages synthetically. The actual build sends these from initramfs hooks. The frame check expects the native-size logo, known label widths and changing dots. Recheck the pixel bounds if artwork changes.
- Run `VELRU_UI_SCREENSHOT_DIR=/tmp/velru-ui-frames cargo test --locked -p velru-ui --test render_smoke` for representative Slint frames. Run the full workspace suite as well. Regenerate artwork using `python3 tools/p16/art.py` with python3-cairo and DejaVu Sans. The two-color V uses the existing launcher mark geometry.
- In the graphical VM workflow, confirm both firmware jobs reach the guest marker with zero injected keystrokes and unchanged sentinel disk hashes. Check ISO size, initrd theme inclusion, fallback graphics, a missing or slow live medium, Esc, recovery, RAM boot and return from an installer on authorized disposable hardware. Keep physical, VM and isolated fixture results separate.
