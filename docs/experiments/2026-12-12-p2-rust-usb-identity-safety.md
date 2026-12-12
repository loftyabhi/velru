# EXP-20261212-12: P2 Rust core, USB provenance, path guard, and live VM safety validation

- **Phase / requirement / ADR:** P2 (`P2-01`–`P2-05`, F-06, S-01, S-02, S-03, S-04, S-07, S-11, ADR-004, ADR-007)
- **Hypothesis:** A pure Rust core (`velru-core`), Linux sysfs/udev/mount adapters (`velru-linux`), and CLI frontend (`velru-cli`) can enforce internal-disk preflight safety, unambiguously identify the single Ventoy boot USB across normal and `toram` modes, reject cloned/ambiguous/unexpected mounts and unsafe paths, and mount `/dev/mapper/VentoyPart` RW at `/run/velru/data` inside live `velru-launcher.iso` VMs without touching writable internal SATA/NVMe trap disks.
- **Environment:**
  - Toolchain: `rust-toolchain.toml` pinned `1.85.0` (MSRV `1.75` compatible, locked [`Cargo.lock`](../../Cargo.lock)); tested locally on `rustc 1.75.0` and CI `ubuntu-24.04` `1.85.0`.
  - Launcher ISO: `velru-launcher.iso` (`build_run: 48838998239`, SHA-256 `1e5426aca94e6d6c6d4f74149a98500ecbe4e3b2a13355d0f4b2c2cf8a670fec`)
  - Virtual USB & fixtures: 32 GiB Ventoy `1.1.19` exFAT USB (`stick.raw`) pre-seeded with `downloads/p2-partial.part` (`4096` bytes), plus writable SATA GPT (`persistence`, `SWAP_TRAP`, `DATA_TRAP`) and NVMe MBR (`INTERNAL_EXT4`, serial `VELRUNVME0`) trap disks in `normal-internal` mode.
- **Setup and reproducible steps:**
  - Static & unit verification ([`.github/workflows/rust-ci.yml`](../../.github/workflows/rust-ci.yml)): `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, and fail-closed host CLI check (`velru doctor --json` exits `0`, `velru status --json` exits non-zero `2`).
  - Live VM smoke ([`.github/workflows/p2-vm-smoke.yml`](../../.github/workflows/p2-vm-smoke.yml), [`tools/p2/guest-p2-smoke.sh`](../../tools/p2/guest-p2-smoke.sh)): build release `velru`, boot `velru-launcher.iso` via Ventoy in both `normal-internal` and `toram` modes, unmount `/mnt` (`proof-bootstrap.sh`) before running `velru`:
    1. `velru doctor --json`: verify redaction of `VELRUNVME0`.
    2. `velru status --json`: assert exit `0`, `safe_to_operate: true`, matching `boot_mode`, and identified USB (`sdb`/`sdb1` in `normal-internal`, `sda`/`sda1` in `toram`).
    3. `velru recovery status --mount --read-write --json`: mount `/dev/mapper/VentoyPart` RW at `/run/velru/data`, re-verify `status`, detect `downloads/p2-partial.part` as `orphaned_download`, and confirm `launcher_iso_present: true`.
    4. Negative mount test: unmount `/run/velru/data`, mount `/dev/mapper/VentoyPart` RO at `/tmp/badmnt`, assert `velru status --json` fails closed (`MountMismatch`), unmount `/tmp/badmnt`, re-verify exit `0`.
    5. Verify `sha256sum -c internal-before.sha256` after clean `poweroff`.
- **Expected result / pass criteria:** `Rust CI` (`fmt`, `clippy`, `12` workspace tests) and both live Ventoy QEMU VM smoke cases pass; internal trap disks remain byte-identical.
- **Actual result / measurements:**
  - **Runtime discovery during P2 VM testing:** In Ventoy `1.1.19` (`ventoy-hook-lib.sh`), `ventoy_copy_device_mapper` replaces `/dev/<usb>2` (`VTOYEFI`) at initramfs boot with a device node pointing to `dm-0` (`/dev/mapper/ventoy`, `254:0`, `iso9660 VELRU_P1`), causing naive `/dev/<kname>` `blkid` calls to inspect `dm-0` instead of partition 2. Fixed by checking `st_rdev` (`dev_node_rdev == devno`) before probing `/dev/<kname>` in `velru-linux` and verifying partition 2's `33,554,432`-byte size and `dev_node_rdev == dm_ventoy_iso_devno` in `velru-core` (`cbe9f6c`).
  - [`Rust CI` run `48952869107`](https://github.com/loftyabhi/velru/actions/runs/48952869107): passed (`fmt`, `clippy`, `cargo test --workspace --locked`, host fail-closed smoke).
  - [`P2 live VM smoke` run `48953486283`](https://github.com/loftyabhi/velru/actions/runs/48953486283):
    - `normal-internal` (`141.7 s`): `IDENTIFIED_USB_DISK=sdb USB_PART=sdb1 | REMOUNT_DEVICE=/dev/mapper/VentoyPart BOOT_MODE=normal | DISK_SAFETY_CLEAN=1`; internal trap disks (`sata.raw`, `nvme.raw`) verified byte-identical after clean `poweroff`.
    - `toram` (`110.0 s`): `IDENTIFIED_USB_DISK=sda USB_PART=sda1 | REMOUNT_DEVICE=/dev/mapper/VentoyPart BOOT_MODE=to_ram | DISK_SAFETY_CLEAN=1`.
  - Also observed: Linux device-mapper holds raw `/dev/sdb1` exclusively (`EBUSY`, `mount` exit `32`) while `VentoyPart` is active; Linux exFAT rejects POSIX `ln -s` (`EOPNOTSUPP`).
- **Evidence and artifact hashes:**
  - `Rust CI` run [`48952869107`](https://github.com/loftyabhi/velru/actions/runs/48952869107) (`cbe9f6c`)
  - `P2 live VM smoke` run [`48953486283`](https://github.com/loftyabhi/velru/actions/runs/48953486283) (`c4e4140`)
- **Safety observations:** No internal disk writes, swap activation, or MD activation observed; `velru status` failed closed when tested on a desktop host (internal mounts active) and when `VentoyPart` was mounted outside `/run/velru/data`.
- **Outcome:** Pass
- **Limitations and follow-up:**
  - P2 prototype `velru` CLI runs as root inside disposable VMs (`P2-04` mount calls `mount`/`umount` directly); narrow unprivileged-to-privileged boundary (`velru-privileged`) is scheduled for P6 (`P6-01`).
  - Cloned-USB and second-Ventoy-USB adversarial topologies are verified in `velru-core` unit tests (`12/12`); multi-USB VM fault injection is expanded in P5 (`P5-01`).
