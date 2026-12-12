use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use velru_core::error::{ErrorCode, VelruError};
use velru_core::ipc::{
    decode_helper_request, dispatch_helper_request, read_framed_bytes, validate_helper_request,
    write_framed_json, HelperPayload, HelperRequest, HelperRequestEnvelope, HelperResponseEnvelope,
    HELPER_IPC_SCHEMA_VERSION, MAX_IPC_FRAME_BYTES,
};
use velru_core::model::{
    Architecture, BlockDeviceSnapshot, BootMode, DevNo, FirmwareMode, Inventory, MemoryInfo,
    MountEntry, RawMountObservation, SecureBootState, SwapEntry, TransportKind, VerifiedMount,
    VerifiedUsbSession,
};
use velru_core::policy::EXPECTED_DATA_MOUNTPOINT;
use velru_core::ports::{
    DeviceProbe, DownloadSink, DurableUsbStore, RebootPort, RecoveryScanSnapshot, RecoveryStore,
    UsbMountPort,
};

fn dev(major: u32, minor: u32) -> DevNo {
    DevNo { major, minor }
}

fn clean_inventory() -> Inventory {
    Inventory {
        architecture: Architecture::X86_64,
        kernel_release: "6.12.117+deb13-amd64".into(),
        cmdline: "boot=live secret_token=XYZ".into(),
        firmware: FirmwareMode::Uefi,
        secure_boot: SecureBootState::Disabled,
        boot_mode: BootMode::Normal,
        memory: MemoryInfo {
            total_kib: 4_096_000,
            available_kib: 3_500_000,
        },
        mounts: vec![MountEntry {
            mount_id: 2,
            parent_id: 1,
            devno: dev(253, 1),
            root: "/".into(),
            mountpoint: EXPECTED_DATA_MOUNTPOINT.into(),
            mount_options: vec!["rw".into()],
            fstype: "exfat".into(),
            source: "/dev/mapper/VentoyPart".into(),
            super_options: vec![],
        }],
        swaps: vec![],
        mdstat_arrays: vec![],
        blocks: vec![
            BlockDeviceSnapshot {
                kname: "sda".into(),
                devno: dev(8, 0),
                dev_node_rdev: None,
                size_bytes: 32_000_000_000,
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
                serial: Some("RAW-HOST-USB-SERIAL".into()),
                wwn: None,
            },
            BlockDeviceSnapshot {
                kname: "sda1".into(),
                devno: dev(8, 1),
                dev_node_rdev: None,
                size_bytes: 31_000_000_000,
                is_partition: true,
                partition_number: Some(1),
                parent_kname: Some("sda".into()),
                dm_name: None,
                dm_uuid: None,
                slaves: vec![],
                holders: vec!["dm-1".into()],
                removable: true,
                read_only: false,
                transport: TransportKind::Usb,
                fstype: Some("exfat".into()),
                label: Some("Ventoy".into()),
                fs_uuid: Some("1234-5678".into()),
                part_uuid: Some("11111111-01".into()),
                serial: None,
                wwn: None,
            },
            BlockDeviceSnapshot {
                kname: "sda2".into(),
                devno: dev(8, 2),
                dev_node_rdev: None,
                size_bytes: 33_554_432,
                is_partition: true,
                partition_number: Some(2),
                parent_kname: Some("sda".into()),
                dm_name: None,
                dm_uuid: None,
                slaves: vec![],
                holders: vec![],
                removable: true,
                read_only: false,
                transport: TransportKind::Usb,
                fstype: Some("vfat".into()),
                label: Some("VTOYEFI".into()),
                fs_uuid: Some("EFI0-0001".into()),
                part_uuid: Some("11111111-02".into()),
                serial: None,
                wwn: None,
            },
            BlockDeviceSnapshot {
                kname: "dm-1".into(),
                devno: dev(253, 1),
                dev_node_rdev: None,
                size_bytes: 31_000_000_000,
                is_partition: false,
                partition_number: None,
                parent_kname: None,
                dm_name: Some("VentoyPart".into()),
                dm_uuid: None,
                slaves: vec!["sda1".into()],
                holders: vec![],
                removable: false,
                read_only: false,
                transport: TransportKind::DeviceMapper,
                fstype: Some("exfat".into()),
                label: Some("Ventoy".into()),
                fs_uuid: Some("1234-5678".into()),
                part_uuid: Some("11111111-01".into()),
                serial: None,
                wwn: None,
            },
        ],
        live_medium: None,
        observed_markers: vec![],
    }
}

struct MockProbe(Mutex<Inventory>);
impl DeviceProbe for MockProbe {
    fn inventory(&self) -> Result<Inventory, VelruError> {
        Ok(self.0.lock().unwrap().clone())
    }
}

struct MockMount;
impl UsbMountPort for MockMount {
    fn mount_data_partition(
        &self,
        _: &VerifiedUsbSession,
        p: &Path,
        rw: bool,
    ) -> Result<RawMountObservation, VelruError> {
        Ok(RawMountObservation {
            mountpoint: p.to_path_buf(),
            devno: dev(253, 1),
            fstype: "exfat".into(),
            writable: rw,
        })
    }
    fn unmount_data_partition(&self, _: &Path) -> Result<(), VelruError> {
        Ok(())
    }
    fn free_bytes(&self, _: &Path) -> Result<u64, VelruError> {
        Ok(10_000_000_000)
    }
}

struct MockScanner;
impl RecoveryStore for MockScanner {
    fn scan_recovery(&self, _: &VerifiedUsbSession) -> Result<RecoveryScanSnapshot, VelruError> {
        Ok(RecoveryScanSnapshot {
            launcher_iso_present: true,
            launcher_iso_bytes: Some(4096),
            baseline_backup_present: false,
            entries: vec![],
        })
    }
}

#[derive(Default)]
struct MemStore(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);

impl DurableUsbStore for MemStore {
    fn file_exists(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        rel: &str,
    ) -> Result<bool, VelruError> {
        Ok(self.0.lock().unwrap().contains_key(rel))
    }
    fn file_len(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        rel: &str,
    ) -> Result<u64, VelruError> {
        self.0
            .lock()
            .unwrap()
            .get(rel)
            .map(|b| b.len() as u64)
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing"))
    }
    fn read_bounded_file(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        rel: &str,
        max: usize,
    ) -> Result<Vec<u8>, VelruError> {
        let b = self
            .0
            .lock()
            .unwrap()
            .get(rel)
            .cloned()
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing"))?;
        if b.len() > max {
            return Err(VelruError::new(ErrorCode::PolicyRejected, "oversize"));
        }
        Ok(b)
    }
    fn write_atomic_fsync(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        rel: &str,
        bytes: &[u8],
    ) -> Result<(), VelruError> {
        self.0
            .lock()
            .unwrap()
            .insert(rel.to_string(), bytes.to_vec());
        Ok(())
    }
    fn rename_and_sync(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        from_rel: &str,
        to_rel: &str,
    ) -> Result<(), VelruError> {
        let mut g = self.0.lock().unwrap();
        let data = g
            .remove(from_rel)
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing"))?;
        g.insert(to_rel.to_string(), data);
        Ok(())
    }
    fn delete_managed_file(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        rel: &str,
    ) -> Result<(), VelruError> {
        self.0.lock().unwrap().remove(rel);
        Ok(())
    }
    fn list_managed_rel_paths(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        dir_rel: &str,
    ) -> Result<Vec<String>, VelruError> {
        let p = format!("{}/", dir_rel.trim_end_matches('/'));
        Ok(self
            .0
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(&p))
            .cloned()
            .collect())
    }
    fn stream_sha256(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        _: &str,
    ) -> Result<(u64, String), VelruError> {
        Err(VelruError::new(ErrorCode::Io, "unused"))
    }
    fn open_staging_sink(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        _: &str,
    ) -> Result<Box<dyn DownloadSink>, VelruError> {
        unreachable!()
    }
}

struct MockRebooter;
impl RebootPort for MockRebooter {
    fn trigger_reboot(&self) -> Result<(), VelruError> {
        Ok(())
    }
}

#[test]
fn p6_01_ipc_rejects_spoofed_fields_bad_ids_wrong_schema_and_oversize_frames() {
    // Unknown field injection (`verified: true`, `force: true`, `exec` op) must fail closed.
    for forged in [
        r#"{"schema_version":1,"request":{"op":"status","verified":true}}"#,
        r#"{"schema_version":1,"request":{"op":"confirm_reboot","plan_id":"plan-1","confirm":true,"dry_run":false},"verified":true}"#,
        r#"{"schema_version":1,"request":{"op":"exec","cmd":"id"}}"#,
        r#"{"schema_version":99,"request":{"op":"status"}}"#,
        r#"{"schema_version":1,"request":{"op":"recovery_status","mount":false,"read_write":true}}"#,
        r#"{"schema_version":1,"request":{"op":"prepare_boot_plan","image_id":"../../etc/passwd","experimental_default":false}}"#,
        r#"{"schema_version":1,"request":{"op":"confirm_reboot","plan_id":"plan/slash","confirm":true,"dry_run":false}}"#,
    ] {
        assert_eq!(
            decode_helper_request(forged.as_bytes()).unwrap_err().code,
            decode_helper_request(forged.as_bytes()).unwrap_err().code
        );
        assert!(decode_helper_request(forged.as_bytes()).is_err());
    }

    // Read-frame framing refuses oversized header before reading payload.
    let mut bad_frame = Vec::new();
    let too_big: u32 = (MAX_IPC_FRAME_BYTES as u32) + 1;
    bad_frame.extend_from_slice(&too_big.to_be_bytes());
    let mut cursor = std::io::Cursor::new(bad_frame);
    assert_eq!(
        read_framed_bytes(&mut cursor).unwrap_err().code,
        ErrorCode::PolicyRejected
    );

    // Zero-length frame also rejected cleanly.
    let mut zero_cursor = std::io::Cursor::new(0u32.to_be_bytes());
    assert_eq!(
        read_framed_bytes(&mut zero_cursor).unwrap_err().code,
        ErrorCode::PolicyRejected
    );

    // Valid round-trip frame works cleanly.
    let valid_env = HelperRequestEnvelope {
        schema_version: HELPER_IPC_SCHEMA_VERSION,
        request: HelperRequest::Status,
    };
    validate_helper_request(&valid_env).unwrap();
    let mut wire = Vec::new();
    write_framed_json(&mut wire, &valid_env).unwrap();
    let mut rdr = std::io::Cursor::new(wire);
    let raw = read_framed_bytes(&mut rdr).unwrap();
    assert_eq!(decode_helper_request(&raw).unwrap(), valid_env);
}

#[test]
fn p6_01_helper_re_enforces_safety_redaction_and_confirm_gates_independently() {
    let mut inv = clean_inventory();
    inv.swaps.push(SwapEntry {
        filename: "/dev/nvme0n1p2".into(),
        swap_type: "partition".into(),
        size_kib: 1024,
        used_kib: 0,
    });
    let probe = MockProbe(Mutex::new(inv));
    let mounter = MockMount;
    let scanner = MockScanner;
    let store = MemStore::default();
    store
        .0
        .lock()
        .unwrap()
        .insert("bootable/velru-launcher.iso".into(), b"LAUNCHER".to_vec());
    let rebooter = MockRebooter;

    // Unsafe swap active -> helper blocks VentoySync independently!
    let resp = dispatch_helper_request(
        &HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request: HelperRequest::VentoySync,
        },
        &probe,
        &mounter,
        &scanner,
        &store,
        &rebooter,
    );
    match resp {
        HelperResponseEnvelope::Err { error, .. } => {
            assert_eq!(error.code, ErrorCode::InternalStoragePolicyFailed);
        }
        HelperResponseEnvelope::Ok { .. } => panic!("expected safety block over IPC"),
    }

    // Doctor over IPC must redact hardware serials and sensitive cmdline fields.
    let doc_resp = dispatch_helper_request(
        &HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request: HelperRequest::Doctor,
        },
        &probe,
        &mounter,
        &scanner,
        &store,
        &rebooter,
    );
    let serialized = serde_json::to_string(&doc_resp).unwrap();
    assert!(!serialized.contains("RAW-HOST-USB-SERIAL"));
    assert!(!serialized.contains("XYZ"));

    // Confirm=false over IPC fails closed even with clean inventory.
    *probe.0.lock().unwrap() = clean_inventory();
    let reboot_resp = dispatch_helper_request(
        &HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request: HelperRequest::ConfirmReboot {
                plan_id: "plan-missing".into(),
                confirm: false,
                dry_run: false,
            },
        },
        &probe,
        &mounter,
        &scanner,
        &store,
        &rebooter,
    );
    match reboot_resp {
        HelperResponseEnvelope::Err { error, .. } => {
            assert_eq!(error.code, ErrorCode::AcknowledgmentRequired);
        }
        HelperResponseEnvelope::Ok { .. } => panic!("expected AcknowledgmentRequired"),
    }

    // Status works cleanly over IPC.
    let st = dispatch_helper_request(
        &HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request: HelperRequest::Status,
        },
        &probe,
        &mounter,
        &scanner,
        &store,
        &rebooter,
    );
    match st {
        HelperResponseEnvelope::Ok {
            payload: HelperPayload::Status(r),
            ..
        } => {
            assert!(r.preflight.safe_to_operate);
            assert_eq!(r.verified_usb.unwrap().disk_kname, "sda");
        }
        other => panic!("unexpected IPC status response: {other:?}"),
    }
}
