# P1-01–P1-04 boot runbook

Status: P1-01 through P1-09 passed in disposable CI VMs (see [P1 tracker](P1.md)); P1-10 and P1-11 remain pending. The [host USB boot check](../experiments/2026-12-11-uefi-usb.md) passed. Developer tooling/configuration only; no product code.
Use Linux Mint or another Ubuntu/Debian-family host. All disks in this runbook are disposable files. Do not pass a physical disk, physical USB, host directory containing sensitive data, or host EFI variables to the guest. Do not run QEMU as root.

## 0. Host setup

```bash
sudo apt update
sudo apt install qemu-system-x86 qemu-utils ovmf git curl
qemu-system-x86_64 --version
qemu-img --version
dpkg-query -W qemu-system-x86 qemu-utils ovmf
ls -l /dev/kvm
find /usr/share/OVMF -maxdepth 1 -type f -o -type l
```

If KVM is unavailable or access is denied, inspect CPU virtualization support and host permissions. Use TCG for initial smoke testing if necessary; do not mix TCG and KVM benchmark results. Record host OS, CPU, RAM and tool versions. Create a fresh scratch directory outside the repository, with enough real free space for images and installation targets. Do not reuse existing disk image names.

### Test the host before downloading images

From the repository root, run the following on a host with the Ubuntu/Mint 4 MiB OVMF firmware pair. The check also uses the `grub-efi-amd64-bin`, `grub-common` and `mtools` packages.

```bash
bash tools/p1/uefi-smoke.sh
```

The script builds a small EFI program, boots it over virtual USB using TCG and checks for its serial marker after guest shutdown. The printed scratch directory contains the fixture, input hashes and serial log. Remove that directory when finished. Continue below to test Ventoy and Debian.

## 1. Acquire and verify inputs

From the checkout on a networked Mint host with Bash, curl and GnuPG:

```bash
bash tools/p1/fetch-media.sh
```

The helper uses Debian Live 13.6.0 amd64 standard as the pinned upstream control and Ventoy 1.1.19. It saves verified media, Debian’s signed SHA512 manifest, signature status and the scoped public keyring in `~/Downloads/velru-p1/`. An optional directory argument changes that location. It checks existing media again and exits on a mismatch. The expected Debian signing key fingerprints come from [Debian CD verification](https://www.debian.org/CD/verify). The Ventoy digest comes from its release below.

- [Ventoy 1.1.19 release](https://github.com/ventoy/Ventoy/releases/tag/v1.1.19). Download the Linux archive and verify its published digest before extraction:

```bash
printf '%s  %s\n' '7eaa775fc5ecaef75ee81b5f0e98c976560db8e1d4032190ea8d70144da1e4a9' 'ventoy-1.1.19-linux.tar.gz' | sha256sum -c -
```

- Acquire an official Debian amd64 live image and the corresponding signed checksums. Use [Debian's verification procedure](https://www.debian.org/CD/verify), pin the exact release, signature key fingerprint and digest. Use an upstream signed live image as a control before building a minimal custom launcher. A control pass is not a custom launcher pass.
- Record source URLs, release versions, hashes and verification output. Abort if any integrity/authenticity check fails.

## 2. Prepare the virtual USB

Create a new image file in the scratch directory:

```bash
qemu-img create -f raw velru-usb.raw 32G
```

Provision it **inside a disposable Linux VM** with the raw file attached as a USB storage device. A verified Linux live DVD/ISO can boot the provisioning VM. Transfer the verified Ventoy archive and ISO via network or a dedicated read-only staging medium; reverify in guest. No other writable devices should be present. Use read-only inventory (`lsblk -o NAME,TYPE,SIZE,MODEL,SERIAL,TRAN,MOUNTPOINTS`) to identify the guest's 32 GB virtual USB. Follow [Ventoy's official install procedure](https://www.ventoy.net/en/doc_start.html) against only that confirmed guest disk. Stop on any ambiguity; do not copy a guessed /dev/sdX command onto the host. Select Secure Boot support when provisioning and check the actual installed version. Copy the signed live ISO onto the data partition as /bootable/velru-launcher.iso for the control test (note it is the upstream control, not a Velru build). Copy the repository’s [Ventoy configuration](../../live/ventoy/ventoy.json) to `/ventoy/ventoy.json` on the virtual USB data partition.

Flush and cleanly shut down the provisioning VM; preserve a clean image snapshot. Do not simultaneously attach the same writable backing file to two VMs. Use separate working copies for each test.

## 3. P1-01 — UEFI baseline

Find the matching installed OVMF CODE/VARS files from step 0. Choose a non-enforcing profile for P1-01. Copy its VARS template to a fresh per-test file. Paths are package-dependent; set variables to actual absolute paths and verify file sizes/family match. Never write to the packaged template.

Example command template (review before execution):

```bash
qemu-system-x86_64 -machine q35 -accel kvm -m 4096 -smp 2 \
  -drive "if=pflash,unit=0,format=raw,readonly=on,file=$CODE" \
  -drive "if=pflash,unit=1,format=raw,file=$VARS" \
  -device qemu-xhci,id=xhci \
  -drive if=none,id=stick,format=raw,file=velru-usb.raw \
  -device usb-storage,bus=xhci.0,drive=stick,bootindex=1 \
  -nic user,model=virtio-net-pci -boot menu=on
```

Boot from the virtual USB, select the ISO manually, collect boot timestamps, `cat /proc/cmdline`, `lsblk`, `findmnt`, and Secure Boot state (e.g. `mokutil --sb-state` where installed). Verify UEFI via /sys/firmware/efi and actual disabled enforcement. Record the control result; repeat with the custom Debian live-build image before marking P1-01 complete.

## 4. P1-02 — strict Secure Boot positive control

Choose the matching Secure Boot capable OVMF CODE and a compatible VARS template with trusted keys enrolled, or use documented OVMF enrollment. Create fresh writable VARS for this run; do not use host keys or host firmware. Follow [Debian VM Secure Boot guidance](https://wiki.debian.org/SecureBoot/VirtualMachine) and [OVMF upstream guidance](https://github.com/tianocore/edk2/blob/master/OvmfPkg/README). For a compatible SMM-enabled OVMF build, replace the machine option with `-machine q35,smm=on` and add `-global driver=cfi.pflash01,property=secure,value=on` per upstream instructions. Inspect actual key enrollment and Secure Boot state. Follow the documented Ventoy key enrollment interactively if required; never disable enforcement to pass the test. Boot the signed control and custom launcher under strict Ventoy policy, record exact firmware and boot path.

## 5. P1-03 — negative control

Use an intentionally unsigned harmless EFI test application on disposable media. Establish that the exact fixture runs with Secure Boot disabled, then attempt its supported Ventoy boot path with the same enabled firmware trust profile and strict policy used in P1-02. Capture explicit signature/security rejection. Direct firmware rejection alone is insufficient evidence of Ventoy-path enforcement. If Ventoy cannot boot the fixture in the disabled control, the test is inconclusive; choose a valid alternative fixture. A crash or missing entry is not a pass. Do not enroll the unsigned fixture or change enforcement to force success.

## 6. P1-04 — legacy BIOS

Use a fresh USB working copy and run QEMU without OVMF pflash drives, with its default legacy BIOS. Keep USB storage emulation and boot menu enabled. Select the launcher and collect boot/mount evidence. Confirm /sys/firmware/efi is absent. This is not a Secure Boot test.

## 7. Evidence and next actions

- Record one dated [experiment report](../experiments/TEMPLATE.md) per case: exact commands, versions, hashes, VM profile, screenshots/logs, actual outcome, blockers.
- Separate the upstream Debian control from the custom launcher results. Do not mark a test passed based on configuration alone.
- P1-05–P1-11 are tracked in [P1.md](P1.md) with dated experiment reports (`EXP-20261211-02` through `EXP-20261212-11`), including disk-safety fixtures, same-USB remount, fault/recovery, and installed-OS leakage on a separate disposable target.
- P1 exit-gate disposition is recorded in [P1.md](P1.md); product Rust code begins in P2 (`P2-01` onward).

References: [QEMU USB emulation](https://www.qemu.org/docs/master/system/devices/usb.html), [QEMU boot index](https://www.qemu.org/docs/master/system/bootindex.html), [Ventoy control plugin](https://www.ventoy.net/en/plugin_control.html), [Ventoy Secure Boot](https://www.ventoy.net/en/doc_secure.html).
