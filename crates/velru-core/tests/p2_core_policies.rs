use std::cell::RefCell;
use std::path::{Path, PathBuf};

use velru_core::app::{inspect_doctor, inspect_recovery, inspect_status};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::model::system::ObservedUsbMarker;
use velru_core::model::VerifiedUsbSession;
use velru_core::model::{
    Architecture, BlockDeviceSnapshot, BootMode, DevNo, FirmwareMode, Inventory, LiveMediaBacking,
    MdArraySnapshot, MemoryInfo, MountEntry, RawMountObservation, RecoveryEntry,
    RecoveryStatusKind, SecureBootState, SwapEntry, TransportKind, UsbIdentityMarker,
};
use velru_core::policy::{
    check_case_collision, evaluate_internal_safety, identify_boot_usb, redact_cmdline,
    redact_serial, resolve_under_verified_root, revalidate_usb_session, validate_managed_rel_path,
    EXPECTED_DATA_MOUNTPOINT,
};
use velru_core::ports::{DeviceProbe, RecoveryScanSnapshot, RecoveryStore, UsbMountPort};

fn dev(major: u32, minor: u32) -> DevNo {
    DevNo { major, minor }
}

fn base_live_mounts(normal: bool) -> Vec<MountEntry> {
    vec![
        MountEntry {
            mount_id: 1,
            parent_id: 0,
            devno: dev(0, 25),
            root: "/".into(),
            mountpoint: PathBuf::from("/"),
            mount_options: vec!["rw".into()],
            fstype: "overlay".into(),
            source: "overlay".into(),
            super_options: vec![],
        },
        MountEntry {
            mount_id: 2,
            parent_id: 1,
            devno: if normal { dev(253, 0) } else { dev(0, 30) },
            root: "/".into(),
            mountpoint: PathBuf::from("/usr/lib/live/mount/medium"),
            mount_options: vec!["ro".into()],
            fstype: if normal { "iso9660" } else { "tmpfs" }.into(),
            source: if normal {
                "/dev/mapper/ventoy"
            } else {
                "tmpfs"
            }
            .into(),
            super_options: vec![],
        },
        MountEntry {
            mount_id: 3,
            parent_id: 1,
            devno: dev(7, 0),
            root: "/".into(),
            mountpoint: PathBuf::from("/usr/lib/live/mount/rootfs/filesystem.squashfs"),
            mount_options: vec!["ro".into()],
            fstype: "squashfs".into(),
            source: "/dev/loop0".into(),
            super_options: vec![],
        },
    ]
}

fn ventoy_blocks(disk_kname: &str, disk_minor: u32) -> Vec<BlockDeviceSnapshot> {
    let p1 = format!("{disk_kname}1");
    let p2 = format!("{disk_kname}2");
    vec![
        BlockDeviceSnapshot {
            kname: disk_kname.into(),
            devno: dev(8, disk_minor),
            dev_node_rdev: None,
            size_bytes: 32 * 1024 * 1024 * 1024,
            is_partition: false,
            partition_number: None,
            parent_kname: None,
            dm_name: None,
            dm_uuid: None,
            slaves: vec![],
            holders: vec![],
            removable: true,
            read_only: false,
            transport: TransportKind::Usb,
            fstype: None,
            label: None,
            fs_uuid: None,
            part_uuid: None,
            serial: Some("QEMU_USB_123456".into()),
            wwn: None,
        },
        BlockDeviceSnapshot {
            kname: p1.clone(),
            devno: dev(8, disk_minor + 1),
            dev_node_rdev: None,
            size_bytes: 31 * 1024 * 1024 * 1024,
            is_partition: true,
            partition_number: Some(1),
            parent_kname: Some(disk_kname.into()),
            dm_name: None,
            dm_uuid: None,
            slaves: vec![],
            holders: vec!["dm-0".into(), "dm-1".into()],
            removable: true,
            read_only: false,
            transport: TransportKind::Usb,
            fstype: Some("exfat".into()),
            label: Some("Ventoy".into()),
            fs_uuid: Some("ABCD-1234".into()),
            part_uuid: Some("11111111-01".into()),
            serial: None,
            wwn: None,
        },
        BlockDeviceSnapshot {
            kname: p2,
            devno: dev(8, disk_minor + 2),
            dev_node_rdev: None,
            size_bytes: 32 * 1024 * 1024,
            is_partition: true,
            partition_number: Some(2),
            parent_kname: Some(disk_kname.into()),
            dm_name: None,
            dm_uuid: None,
            slaves: vec![],
            holders: vec![],
            removable: true,
            read_only: false,
            transport: TransportKind::Usb,
            fstype: Some("vfat".into()),
            label: Some("VTOYEFI".into()),
            fs_uuid: Some("EFI0-0002".into()),
            part_uuid: Some("11111111-02".into()),
            serial: None,
            wwn: None,
        },
        BlockDeviceSnapshot {
            kname: "dm-0".into(),
            devno: dev(253, 0),
            dev_node_rdev: None,
            size_bytes: 400 * 1024 * 1024,
            is_partition: false,
            partition_number: None,
            parent_kname: None,
            dm_name: Some("ventoy".into()),
            dm_uuid: Some("DM-ventoy".into()),
            slaves: vec![p1.clone()],
            holders: vec![],
            removable: false,
            read_only: true,
            transport: TransportKind::DeviceMapper,
            fstype: Some("iso9660".into()),
            label: Some("Velru Live".into()),
            fs_uuid: None,
            part_uuid: None,
            serial: None,
            wwn: None,
        },
        BlockDeviceSnapshot {
            kname: "dm-1".into(),
            devno: dev(253, 1),
            dev_node_rdev: None,
            size_bytes: 31 * 1024 * 1024 * 1024,
            is_partition: false,
            partition_number: None,
            parent_kname: None,
            dm_name: Some("VentoyPart".into()),
            dm_uuid: Some("DM-VentoyPart".into()),
            slaves: vec![p1],
            holders: vec![],
            removable: false,
            read_only: false,
            transport: TransportKind::DeviceMapper,
            fstype: Some("exfat".into()),
            label: Some("Ventoy".into()),
            fs_uuid: Some("ABCD-1234".into()),
            part_uuid: Some("11111111-01".into()),
            serial: None,
            wwn: None,
        },
    ]
}

fn normal_inventory() -> Inventory {
    let mut blocks = ventoy_blocks("sda", 0);
    // Add idle internal NVMe drive with persistence trap label (must be untouched & safe).
    blocks.push(BlockDeviceSnapshot {
        kname: "nvme0n1".into(),
        devno: dev(259, 0),
        dev_node_rdev: None,
        size_bytes: 500 * 1024 * 1024 * 1024,
        is_partition: false,
        partition_number: None,
        parent_kname: None,
        dm_name: None,
        dm_uuid: None,
        slaves: vec![],
        holders: vec![],
        removable: false,
        read_only: false,
        transport: TransportKind::Nvme,
        fstype: None,
        label: None,
        fs_uuid: None,
        part_uuid: None,
        serial: Some("INTERNAL_NVME_SECRET_999".into()),
        wwn: None,
    });
    blocks.push(BlockDeviceSnapshot {
        kname: "nvme0n1p1".into(),
        devno: dev(259, 1),
        dev_node_rdev: None,
        size_bytes: 100 * 1024 * 1024 * 1024,
        is_partition: true,
        partition_number: Some(1),
        parent_kname: Some("nvme0n1".into()),
        dm_name: None,
        dm_uuid: None,
        slaves: vec![],
        holders: vec![],
        removable: false,
        read_only: false,
        transport: TransportKind::Nvme,
        fstype: Some("ext4".into()),
        label: Some("persistence".into()),
        fs_uuid: Some("99999999-aaaa-bbbb-cccc-111111111111".into()),
        part_uuid: Some("99999999-01".into()),
        serial: None,
        wwn: None,
    });

    Inventory {
        architecture: Architecture::X86_64,
        kernel_release: "6.12.117+deb13-amd64".into(),
        cmdline: "BOOT_IMAGE=/live/vmlinuz boot=live components nopersistence noresume systemd.gpt_auto=0".into(),
        firmware: FirmwareMode::Uefi,
        secure_boot: SecureBootState::Enabled,
        boot_mode: BootMode::Normal,
        memory: MemoryInfo {
            total_kib: 3_977_440,
            available_kib: 3_672_404,
        },
        mounts: base_live_mounts(true),
        swaps: vec![],
        mdstat_arrays: vec![],
        blocks,
        live_medium: Some(LiveMediaBacking {
            mountpoint: PathBuf::from("/usr/lib/live/mount/medium"),
            source: "/dev/mapper/ventoy".into(),
            fstype: "iso9660".into(),
            devno: dev(253, 0),
        }),
        observed_markers: vec![],
    }
}

#[test]
fn normal_and_toram_usb_shift_identify_cleanly() {
    let inv = normal_inventory();
    let session = identify_boot_usb(&inv).expect("normal boot USB should verify");
    assert_eq!(session.identity().disk_kname, "sda");
    assert_eq!(session.identity().data_part_kname, "sda1");
    assert!(evaluate_internal_safety(&inv, Some(session.identity())).safe_to_operate);

    // P1-06 / P2-03 scenario: internal SATA takes sda, USB shifts to sdb, and boot is toram (tmpfs live medium).
    let mut toram = normal_inventory();
    toram.boot_mode = BootMode::ToRam;
    toram.mounts = base_live_mounts(false);
    toram.live_medium = Some(LiveMediaBacking {
        mountpoint: PathBuf::from("/usr/lib/live/mount/medium"),
        source: "tmpfs".into(),
        fstype: "tmpfs".into(),
        devno: dev(0, 30),
    });
    toram.blocks = ventoy_blocks("sdb", 16);
    toram.blocks.push(BlockDeviceSnapshot {
        kname: "sda".into(),
        devno: dev(8, 0),
        dev_node_rdev: None,
        size_bytes: 200 * 1024 * 1024 * 1024,
        is_partition: false,
        partition_number: None,
        parent_kname: None,
        dm_name: None,
        dm_uuid: None,
        slaves: vec![],
        holders: vec![],
        removable: false,
        read_only: false,
        transport: TransportKind::SataOrAta,
        fstype: None,
        label: None,
        fs_uuid: None,
        part_uuid: None,
        serial: None,
        wwn: None,
    });
    let toram_session = identify_boot_usb(&toram).expect("toram shifted USB should verify");
    assert_eq!(toram_session.identity().disk_kname, "sdb");
    assert_eq!(toram_session.identity().data_part_kname, "sdb1");
}

#[test]
fn rejects_cloned_uuids_and_second_ventoy_usb() {
    let mut cloned = normal_inventory();
    cloned.blocks.push(BlockDeviceSnapshot {
        kname: "sdb1".into(),
        devno: dev(8, 17),
        dev_node_rdev: None,
        size_bytes: 31 * 1024 * 1024 * 1024,
        is_partition: true,
        partition_number: Some(1),
        parent_kname: Some("sdb".into()),
        dm_name: None,
        dm_uuid: None,
        slaves: vec![],
        holders: vec![],
        removable: true,
        read_only: false,
        transport: TransportKind::Usb,
        fstype: Some("exfat".into()),
        label: Some("Ventoy".into()),
        fs_uuid: Some("ABCD-1234".into()),
        part_uuid: Some("99999999-99".into()),
        serial: None,
        wwn: None,
    });
    assert_eq!(
        identify_boot_usb(&cloned).unwrap_err().code,
        ErrorCode::UsbIdentityAmbiguous
    );

    let mut second_ventoy = normal_inventory();
    second_ventoy.blocks.push(BlockDeviceSnapshot {
        kname: "sdb2".into(),
        devno: dev(8, 18),
        dev_node_rdev: None,
        size_bytes: 32 * 1024 * 1024,
        is_partition: true,
        partition_number: Some(2),
        parent_kname: Some("sdb".into()),
        dm_name: None,
        dm_uuid: None,
        slaves: vec![],
        holders: vec![],
        removable: true,
        read_only: false,
        transport: TransportKind::Usb,
        fstype: Some("vfat".into()),
        label: Some("VTOYEFI".into()),
        fs_uuid: Some("EFI2-0002".into()),
        part_uuid: Some("22222222-02".into()),
        serial: None,
        wwn: None,
    });
    assert_eq!(
        identify_boot_usb(&second_ventoy).unwrap_err().code,
        ErrorCode::UsbIdentityAmbiguous
    );
}

#[test]
fn rejects_missing_mapper_markers_mismatch_and_competing_mounts() {
    let mut no_mapper = normal_inventory();
    no_mapper
        .blocks
        .retain(|b| b.dm_name.as_deref() != Some("VentoyPart"));
    assert_eq!(
        identify_boot_usb(&no_mapper).unwrap_err().code,
        ErrorCode::UsbIdentityMissing
    );

    let mut bad_marker = normal_inventory();
    bad_marker.observed_markers.push(ObservedUsbMarker {
        source_devno: dev(253, 1),
        mountpoint: PathBuf::from(EXPECTED_DATA_MOUNTPOINT),
        marker: UsbIdentityMarker {
            schema_version: 1,
            marker_id: "m1".into(),
            expected_part_uuid: Some("WRONG-PART-UUID".into()),
        },
    });
    assert_eq!(
        identify_boot_usb(&bad_marker).unwrap_err().code,
        ErrorCode::UsbIdentityAmbiguous
    );

    let mut physical_mount = normal_inventory();
    physical_mount.mounts.push(MountEntry {
        mount_id: 99,
        parent_id: 1,
        devno: dev(8, 1),
        root: "/".into(),
        mountpoint: PathBuf::from("/mnt"),
        mount_options: vec!["rw".into()],
        fstype: "exfat".into(),
        source: "/dev/sda1".into(),
        super_options: vec![],
    });
    assert_eq!(
        identify_boot_usb(&physical_mount).unwrap_err().code,
        ErrorCode::MountMismatch
    );
}

#[test]
fn detects_usb_unplug_and_internal_storage_policy_blocks() {
    let inv = normal_inventory();
    let session = identify_boot_usb(&inv).unwrap();

    let mut unplugged = inv.clone();
    unplugged.blocks.retain(|b| !b.kname.starts_with("sda"));
    assert_eq!(
        revalidate_usb_session(&session, &unplugged)
            .unwrap_err()
            .code,
        ErrorCode::UsbRemoved
    );

    let mut with_swap = inv.clone();
    with_swap.swaps.push(SwapEntry {
        filename: "/dev/nvme0n1p2".into(),
        swap_type: "partition".into(),
        size_kib: 1024,
        used_kib: 0,
    });
    let rep = evaluate_internal_safety(&with_swap, Some(session.identity()));
    assert!(!rep.safe_to_operate);
    assert_eq!(rep.active_swaps, 1);

    let mut with_md = inv;
    with_md.mdstat_arrays.push(MdArraySnapshot {
        name: "md0".into(),
        raw_line: "md0 : active raid1 nvme0n1p3[0]".into(),
    });
    let md_rep = evaluate_internal_safety(&with_md, Some(session.identity()));
    assert!(!md_rep.safe_to_operate);
    assert_eq!(md_rep.active_md_arrays, 1);
}

#[test]
fn managed_path_guard_enforces_containment_and_reserved_names() {
    assert!(validate_managed_rel_path("downloads/mint-22.part").is_ok());
    assert!(validate_managed_rel_path("bootable/images/mint-22-abc123.iso").is_ok());
    assert!(validate_managed_rel_path("state/jobs/j1.json").is_ok());
    assert!(validate_managed_rel_path("bootable/launchers/velru-launcher-1.0.0-amd64.iso").is_ok());

    for bad in [
        "",
        "/downloads/a.part",
        "downloads/a.part/",
        "../etc/passwd",
        "downloads/../secret",
        "downloads/CON.part",
        "downloads/nul",
        "downloads/bad .part",
        "downloads/bad.",
        "downloads/non_ascii_é.part",
        "downloads/a:b.part",
        "bootable/velru-launcher.iso",
        "BOOTABLE/VELRU-LAUNCHER.ISO",
        "bootable/unmanaged.iso",
        "bootable/unmanaged/entry.iso",
        "bootable/launchers/other.iso",
        "bootable/launchers/velru-launcher-latest-amd64.iso",
        "vtoyefi/grub.cfg",
        "unknown_root/file.bin",
    ] {
        assert_eq!(
            validate_managed_rel_path(bad).unwrap_err().code,
            ErrorCode::InvalidManagedPath,
            "expected rejection for {bad:?}"
        );
    }

    assert!(check_case_collision(["downloads/Job1.part"], "downloads/job1.part").is_err());

    let inv = normal_inventory();
    let session = identify_boot_usb(&inv).unwrap();
    // Cannot resolve paths on an unmounted VerifiedUsbSession.
    assert_eq!(
        resolve_under_verified_root(&session, "downloads/job1.part")
            .unwrap_err()
            .code,
        ErrorCode::MountMismatch
    );
}

#[test]
fn doctor_redacts_serials_and_sensitive_cmdline_fields() {
    assert_eq!(
        redact_serial(Some("QEMU_USB_123456")),
        Some("QE***(15 chars)".into())
    );
    assert_eq!(redact_serial(Some("1234")), Some("<redacted>".into()));
    assert_eq!(
        redact_cmdline("quiet url=https://user:pass@host/secret token=abc boot=live"),
        "quiet url=<redacted> token=<redacted> boot=live"
    );

    struct StaticProbe(Inventory);
    impl DeviceProbe for StaticProbe {
        fn inventory(&self) -> Result<Inventory, VelruError> {
            Ok(self.0.clone())
        }
    }

    let doc = inspect_doctor(&StaticProbe(normal_inventory())).unwrap();
    let json = serde_json::to_string(&doc).unwrap();
    assert!(!json.contains("INTERNAL_NVME_SECRET_999"));
    assert!(!json.contains("QEMU_USB_123456"));
}

#[test]
fn inspect_recovery_mounts_after_safety_check_and_detects_part_files() {
    struct SequenceProbe {
        items: RefCell<Vec<Inventory>>,
    }
    impl DeviceProbe for SequenceProbe {
        fn inventory(&self) -> Result<Inventory, VelruError> {
            let mut v = self.items.borrow_mut();
            if v.len() > 1 {
                Ok(v.remove(0))
            } else {
                Ok(v[0].clone())
            }
        }
    }
    struct FakeMount;
    impl UsbMountPort for FakeMount {
        fn mount_data_partition(
            &self,
            _session: &VerifiedUsbSession,
            target_dir: &Path,
            read_write: bool,
        ) -> Result<RawMountObservation, VelruError> {
            Ok(RawMountObservation {
                mountpoint: target_dir.to_path_buf(),
                devno: dev(253, 1),
                fstype: "exfat".into(),
                writable: read_write,
            })
        }

        fn unmount_data_partition(&self, _target_dir: &Path) -> Result<(), VelruError> {
            Ok(())
        }

        fn free_bytes(&self, _mountpoint: &Path) -> Result<u64, VelruError> {
            Ok(20 * 1024 * 1024 * 1024)
        }
    }
    struct FakeRecovery;
    impl RecoveryStore for FakeRecovery {
        fn scan_recovery(
            &self,
            _session: &VerifiedUsbSession,
        ) -> Result<RecoveryScanSnapshot, VelruError> {
            Ok(RecoveryScanSnapshot {
                launcher_iso_present: true,
                launcher_iso_bytes: Some(393_216_000),
                baseline_backup_present: true,
                entries: vec![RecoveryEntry {
                    kind: RecoveryStatusKind::OrphanedDownload,
                    relative_path: "downloads/p1-10.part".into(),
                    size_bytes: 134_217_728,
                    note: "Partial file without state/jobs record".into(),
                }],
            })
        }
    }

    let pre = normal_inventory();
    let mut post = normal_inventory();
    post.mounts.push(MountEntry {
        mount_id: 50,
        parent_id: 1,
        devno: dev(253, 1),
        root: "/".into(),
        mountpoint: PathBuf::from(EXPECTED_DATA_MOUNTPOINT),
        mount_options: vec!["rw".into()],
        fstype: "exfat".into(),
        source: "/dev/mapper/VentoyPart".into(),
        super_options: vec![],
    });

    let probe = SequenceProbe {
        items: RefCell::new(vec![pre.clone(), pre, post]),
    };

    let (status, _) = inspect_status(&probe).unwrap();
    assert!(status.preflight.safe_to_operate);

    let (rec, session, verified_mount) =
        inspect_recovery(&probe, &FakeMount, &FakeRecovery, true, true).unwrap();
    assert!(rec.needs_attention);
    assert!(rec.launcher_iso_present);
    assert_eq!(rec.mountpoint, EXPECTED_DATA_MOUNTPOINT);
    assert_eq!(verified_mount.devno(), dev(253, 1));
    assert_eq!(
        session.mountpoint(),
        Some(Path::new(EXPECTED_DATA_MOUNTPOINT))
    );
}

#[test]
fn verifies_ventoy_runtime_dev_node_replaced_vtoyefi_partition() {
    let mut inv = normal_inventory();
    // Simulate real Ventoy udev_disk_hook behavior observed in P2 CI:
    // partition 2 loses its VTOYEFI label because `/dev/sda2` node is replaced with `dm-0` (253:0).
    let sda2 = inv.blocks.iter_mut().find(|b| b.kname == "sda2").unwrap();
    sda2.fstype = None;
    sda2.label = None;
    sda2.dev_node_rdev = Some(dev(253, 0));

    let session = identify_boot_usb(&inv).expect("Ventoy runtime-replaced sda2 should verify");
    assert_eq!(session.identity().efi_part_kname, "sda2");

    // Without either VTOYEFI label or dm-0 dev_node_rdev match, an unverified 32 MiB part2 must fail closed.
    let sda2_bad = inv.blocks.iter_mut().find(|b| b.kname == "sda2").unwrap();
    sda2_bad.dev_node_rdev = Some(dev(8, 2));
    assert_eq!(
        identify_boot_usb(&inv).unwrap_err().code,
        ErrorCode::UsbIdentityMissing
    );
}

#[test]
fn read_only_listing_unmounts_temporary_mount_and_still_rejects_external_ro_remount() {
    use velru_core::app::list_jobs;
    use velru_core::model::VerifiedMount;
    use velru_core::ports::{DownloadSink, DurableUsbStore};

    struct StateProbe {
        mounted_mode: RefCell<Option<bool>>,
    }
    impl DeviceProbe for StateProbe {
        fn inventory(&self) -> Result<Inventory, VelruError> {
            let mut inv = normal_inventory();
            if let Some(rw) = *self.mounted_mode.borrow() {
                inv.mounts.push(MountEntry {
                    mount_id: 50,
                    parent_id: 1,
                    devno: dev(253, 1),
                    root: "/".into(),
                    mountpoint: PathBuf::from(EXPECTED_DATA_MOUNTPOINT),
                    mount_options: vec![if rw { "rw" } else { "ro" }.into()],
                    fstype: "exfat".into(),
                    source: "/dev/mapper/VentoyPart".into(),
                    super_options: vec![],
                });
            }
            Ok(inv)
        }
    }
    struct StateMount<'a> {
        probe: &'a StateProbe,
        unmounts: RefCell<usize>,
        mounts_rw: RefCell<usize>,
    }
    impl UsbMountPort for StateMount<'_> {
        fn mount_data_partition(
            &self,
            _session: &VerifiedUsbSession,
            target_dir: &Path,
            read_write: bool,
        ) -> Result<RawMountObservation, VelruError> {
            *self.probe.mounted_mode.borrow_mut() = Some(read_write);
            if read_write {
                *self.mounts_rw.borrow_mut() += 1;
            }
            Ok(RawMountObservation {
                mountpoint: target_dir.to_path_buf(),
                devno: dev(253, 1),
                fstype: "exfat".into(),
                writable: read_write,
            })
        }

        fn unmount_data_partition(&self, _target_dir: &Path) -> Result<(), VelruError> {
            *self.probe.mounted_mode.borrow_mut() = None;
            *self.unmounts.borrow_mut() += 1;
            Ok(())
        }

        fn free_bytes(&self, _mountpoint: &Path) -> Result<u64, VelruError> {
            Ok(20 * 1024 * 1024 * 1024)
        }
    }
    struct NullStore;
    struct NullSink;
    impl DownloadSink for NullSink {
        fn prepare_fresh(&mut self) -> Result<(), VelruError> {
            Ok(())
        }
        fn prepare_append(&mut self, _offset: u64) -> Result<(), VelruError> {
            Ok(())
        }
        fn write_chunk(&mut self, _bytes: &[u8]) -> Result<(), VelruError> {
            Ok(())
        }
        fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
            Ok(0)
        }
        fn is_cancelled(&self) -> bool {
            false
        }
    }
    impl DurableUsbStore for NullStore {
        fn file_exists(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            _: &str,
        ) -> Result<bool, VelruError> {
            Ok(false)
        }
        fn file_len(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            _: &str,
        ) -> Result<u64, VelruError> {
            Ok(0)
        }
        fn read_bounded_file(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            _: &str,
            _: usize,
        ) -> Result<Vec<u8>, VelruError> {
            Ok(Vec::new())
        }
        fn write_atomic_fsync(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            _: &str,
            _: &[u8],
        ) -> Result<(), VelruError> {
            Ok(())
        }
        fn rename_and_sync(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            _: &str,
            _: &str,
        ) -> Result<(), VelruError> {
            Ok(())
        }
        fn delete_managed_file(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            _: &str,
        ) -> Result<(), VelruError> {
            Ok(())
        }
        fn list_managed_rel_paths(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            _: &str,
        ) -> Result<Vec<String>, VelruError> {
            Ok(Vec::new())
        }
        fn stream_sha256(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            _: &str,
        ) -> Result<(u64, String), VelruError> {
            unreachable!()
        }
        fn open_staging_sink(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            _: &str,
        ) -> Result<Box<dyn DownloadSink>, VelruError> {
            Ok(Box::new(NullSink))
        }
    }
    struct EmptyRecovery;
    impl RecoveryStore for EmptyRecovery {
        fn scan_recovery(
            &self,
            _session: &VerifiedUsbSession,
        ) -> Result<RecoveryScanSnapshot, VelruError> {
            Ok(RecoveryScanSnapshot {
                launcher_iso_present: true,
                launcher_iso_bytes: Some(393_216_000),
                baseline_backup_present: true,
                entries: vec![],
            })
        }
    }

    let probe = StateProbe {
        mounted_mode: RefCell::new(None),
    };
    let mounter = StateMount {
        probe: &probe,
        unmounts: RefCell::new(0),
        mounts_rw: RefCell::new(0),
    };

    // Read-only listing mounts `ro` temporarily and unmounts cleanly afterward.
    let jobs = list_jobs(&probe, &mounter, &NullStore).unwrap();
    assert!(jobs.is_empty());
    assert_eq!(*probe.mounted_mode.borrow(), None);
    assert_eq!(*mounter.unmounts.borrow(), 1);

    // Subsequent read-write recovery mount succeeds without hitting UsbReadOnly.
    let (_rec, _session, vm) =
        inspect_recovery(&probe, &mounter, &EmptyRecovery, true, true).unwrap();
    assert!(vm.is_writable());
    assert_eq!(*mounter.mounts_rw.borrow(), 1);

    // Externally forced/kernel ro mount still fails closed with UsbReadOnly (`P5` invariant).
    *probe.mounted_mode.borrow_mut() = Some(false);
    let err = inspect_recovery(&probe, &mounter, &EmptyRecovery, true, true).unwrap_err();
    assert_eq!(err.code, ErrorCode::UsbReadOnly);
}
