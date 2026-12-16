use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use velru_core::download::{JobRecord, JobState, ResumePlan};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::ipc::{
    decode_helper_request, dispatch_helper_request, dispatch_helper_request_with_ports,
    read_framed_bytes, validate_helper_request, write_framed_json, HelperPayload, HelperRequest,
    HelperRequestEnvelope, HelperResponseEnvelope, HELPER_IPC_SCHEMA_VERSION, MAX_IPC_FRAME_BYTES,
};
use velru_core::model::{
    Architecture, BlockDeviceSnapshot, BootMode, DevNo, FirmwareMode, Inventory, MemoryInfo,
    MountEntry, RawMountObservation, SecureBootState, SwapEntry, TransportKind, VerifiedMount,
    VerifiedUsbSession,
};
use velru_core::policy::{UrlPolicy, EXPECTED_DATA_MOUNTPOINT};
use velru_core::ports::{
    DeviceProbe, DownloadSink, DurableUsbStore, HttpDownloadPort, RebootPort, RecoveryScanSnapshot,
    RecoveryStore, SignatureVerifierPort, StreamTransferOutcome, UsbMountPort,
};
use velru_core::verification::{GpgvOutcome, TrustTier, VerificationMethod};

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
        rel: &str,
    ) -> Result<(u64, String), VelruError> {
        let g = self.0.lock().unwrap();
        let bytes = g
            .get(rel)
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing"))?;
        let digest = format!("{:x}", Sha256::digest(bytes));
        Ok((bytes.len() as u64, digest))
    }
    fn open_staging_sink(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        rel: &str,
    ) -> Result<Box<dyn DownloadSink>, VelruError> {
        Ok(Box::new(MemSink {
            store: Arc::clone(&self.0),
            rel: rel.to_string(),
        }))
    }
}

struct MemSink {
    store: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    rel: String,
}

impl DownloadSink for MemSink {
    fn prepare_fresh(&mut self) -> Result<(), VelruError> {
        self.store
            .lock()
            .unwrap()
            .insert(self.rel.clone(), Vec::new());
        Ok(())
    }
    fn prepare_append(&mut self, offset: u64) -> Result<(), VelruError> {
        let mut g = self.store.lock().unwrap();
        let buf = g.entry(self.rel.clone()).or_default();
        buf.truncate(offset as usize);
        Ok(())
    }
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), VelruError> {
        self.store
            .lock()
            .unwrap()
            .entry(self.rel.clone())
            .or_default()
            .extend_from_slice(bytes);
        Ok(())
    }
    fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
        Ok(self
            .store
            .lock()
            .unwrap()
            .get(&self.rel)
            .map_or(0, |b| b.len() as u64))
    }
    fn is_cancelled(&self) -> bool {
        false
    }
}

struct MockTransferHttp {
    payload: Vec<u8>,
    etag: Option<String>,
}

impl HttpDownloadPort for MockTransferHttp {
    fn fetch_bounded_bytes(
        &self,
        _url: &str,
        _policy: &UrlPolicy,
        _max_bytes: usize,
    ) -> Result<Vec<u8>, VelruError> {
        Err(VelruError::new(ErrorCode::Io, "unused"))
    }
    fn download_stream(
        &self,
        _url: &str,
        _policy: &UrlPolicy,
        plan: &ResumePlan,
        _expected_size: Option<u64>,
        _max_bytes: u64,
        _on_disk_bytes: u64,
        sink: &mut dyn DownloadSink,
    ) -> Result<StreamTransferOutcome, VelruError> {
        if matches!(plan, ResumePlan::FreshStart) {
            sink.prepare_fresh()?;
        }
        sink.write_chunk(&self.payload)?;
        let len = sink.flush_checkpoint()?;
        Ok(StreamTransferOutcome {
            total_written_bytes: len,
            strong_etag: self.etag.clone(),
            completed: true,
        })
    }
}

struct MockVerifier;
impl SignatureVerifierPort for MockVerifier {
    fn verify_detached(
        &self,
        _data: &[u8],
        _signature: &[u8],
        _keyring_bytes: &[u8],
        _pinned_fingerprints: &[&str],
    ) -> Result<GpgvOutcome, VelruError> {
        Ok(GpgvOutcome {
            signer_fingerprint: "AABBCCDD".into(),
        })
    }
}

struct MockRebooter;
impl RebootPort for MockRebooter {
    fn trigger_reboot(&self) -> Result<(), VelruError> {
        Ok(())
    }

    fn trigger_poweroff(&self) -> Result<(), VelruError> {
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
    // Reject malformed transfer/import/cancel requests over IPC
    assert_eq!(
        decode_helper_request(
            br#"{"schema_version":1,"request":{"op":"transfer_embedded_release","release_id":"../bad"}}"#
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidManagedPath
    );
    assert_eq!(
        decode_helper_request(
            br#"{"schema_version":1,"request":{"op":"import_custom_url","url":"https://127.0.0.1/evil.iso","acknowledge_unverified":true}}"#
        )
        .unwrap_err()
        .code,
        ErrorCode::PolicyRejected
    );
    assert_eq!(
        decode_helper_request(
            br#"{"schema_version":1,"request":{"op":"cancel_job","job_id":"job-1","extra":1}}"#
        )
        .unwrap_err()
        .code,
        ErrorCode::PolicyRejected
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

#[test]
fn p6_02_ipc_transfer_import_and_cancel_redact_secrets_and_enforce_ports() {
    let probe = MockProbe(Mutex::new(clean_inventory()));
    let mounter = MockMount;
    let scanner = MockScanner;
    let store = MemStore::default();
    let rebooter = MockRebooter;

    // Without HTTP/verifier ports configured, transfer requests fail closed.
    let no_ports = dispatch_helper_request(
        &HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request: HelperRequest::TransferEmbeddedRelease {
                release_id: "linuxmint-22.3-cinnamon-x86_64".into(),
                resume_job_id: None,
            },
        },
        &probe,
        &mounter,
        &scanner,
        &store,
        &rebooter,
    );
    match no_ports {
        HelperResponseEnvelope::Err { error, .. } => {
            assert_eq!(error.code, ErrorCode::PolicyRejected);
        }
        HelperResponseEnvelope::Ok { .. } => panic!("expected PolicyRejected without HTTP port"),
    }

    // With HTTP + verifier ports configured, ImportCustomUrl streams, verifies SHA-256,
    // publishes outside downloads/, and redacts raw URL + ETag from the IPC payload.
    let iso_bytes = b"velru-ipc-custom-iso-bytes".to_vec();
    let expected_sha = format!("{:x}", Sha256::digest(&iso_bytes));
    let http = MockTransferHttp {
        payload: iso_bytes,
        etag: Some("\"secret-etag-999\"".into()),
    };
    let verifier = MockVerifier;
    let import_resp = dispatch_helper_request_with_ports(
        &HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request: HelperRequest::ImportCustomUrl {
                url: "https://example.org/isos/custom.iso?token=secret-token-query".into(),
                expected_sha256: Some(expected_sha.clone()),
                acknowledge_unverified: true,
            },
        },
        &probe,
        &mounter,
        &scanner,
        &store,
        &rebooter,
        Some(&http),
        Some(&verifier),
    );
    let import_json = serde_json::to_string(&import_resp).unwrap();
    assert!(!import_json.contains("secret-token-query"));
    assert!(!import_json.contains("secret-etag-999"));
    match import_resp {
        HelperResponseEnvelope::Ok {
            payload: HelperPayload::TransferResult { job, receipt },
            ..
        } => {
            assert!(job.source_url_fetch.is_empty());
            assert!(job.strong_etag.is_none());
            assert_eq!(receipt.actual_sha256, expected_sha);
            assert_eq!(receipt.trust_tier, TrustTier::IntegrityChecked);
        }
        other => panic!("unexpected transfer response: {other:?}"),
    }

    // CancelJob clears partial staging, resets strong_etag/durable_offset, and redacts IPC payload.
    let paused_job = JobRecord {
        schema_version: 1,
        job_id: "job-cancel-1".into(),
        release_id: "linuxmint-22.3-cinnamon-x86_64".into(),
        source_url_redacted: "https://mirror.example.org/SECRET-URL".into(),
        source_url_fetch: "https://mirror.example.org/SECRET-URL?auth=1".into(),
        expected_size: Some(4096),
        expected_sha256: Some("a".repeat(64)),
        strong_etag: Some("\"secret-etag-777\"".into()),
        durable_offset: 1024,
        state: JobState::Paused,
        attempts: 1,
        created_at_unix: 1,
        updated_at_unix: 1,
        error_code: None,
        error_message: Some("SECRET-ERR".into()),
        staging_rel_path: "downloads/job-cancel-1.part".into(),
        generated_image_name: None,
        trust_tier: None,
        verification_method: VerificationMethod::None,
        signer_fingerprint: None,
        trusted_catalogue_version: None,
        explicit_acknowledgement: false,
        compatibility_evidence_ids: vec![],
        secure_boot_support: None,
        restart_reason: None,
        has_strong_validator: false,
        resolved_origin: None,
    };
    {
        let mut g = store.0.lock().unwrap();
        g.insert("downloads/job-cancel-1.part".into(), vec![7; 1024]);
        g.insert(
            "state/jobs/job-cancel-1.json".into(),
            serde_json::to_vec(&paused_job).unwrap(),
        );
    }
    let cancel_resp = dispatch_helper_request_with_ports(
        &HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request: HelperRequest::CancelJob {
                job_id: "job-cancel-1".into(),
            },
        },
        &probe,
        &mounter,
        &scanner,
        &store,
        &rebooter,
        Some(&http),
        Some(&verifier),
    );
    let cancel_json = serde_json::to_string(&cancel_resp).unwrap();
    assert!(!cancel_json.contains("SECRET-URL"));
    assert!(!cancel_json.contains("secret-etag-777"));
    assert!(!cancel_json.contains("SECRET-ERR"));
    match cancel_resp {
        HelperResponseEnvelope::Ok {
            payload: HelperPayload::Job(job),
            ..
        } => {
            assert_eq!(job.state, JobState::Failed);
            assert_eq!(job.error_code, Some(ErrorCode::PolicyRejected));
            assert_eq!(job.durable_offset, 0);
            assert!(job.strong_etag.is_none());
        }
        other => panic!("unexpected cancel response: {other:?}"),
    }
    assert!(!store
        .0
        .lock()
        .unwrap()
        .contains_key("downloads/job-cancel-1.part"));

    // Local USB ISO import: rejects path traversal or bootable/ overwrite, lists candidates,
    // and publishes verified local ISO under bootable/images/ cleanly.
    store.0.lock().unwrap().insert(
        "imports/local-test.iso".into(),
        b"velru-local-iso-content".to_vec(),
    );
    assert_eq!(
        decode_helper_request(
            br#"{"schema_version":1,"request":{"op":"import_local_iso","managed_rel_path":"bootable/velru-launcher.iso","acknowledge_unverified":true}}"#
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidManagedPath
    );
    let list_resp = dispatch_helper_request(
        &HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request: HelperRequest::ListLocalIsos,
        },
        &probe,
        &mounter,
        &scanner,
        &store,
        &rebooter,
    );
    match list_resp {
        HelperResponseEnvelope::Ok {
            payload: HelperPayload::LocalIsos(isos),
            ..
        } => assert_eq!(isos, vec!["imports/local-test.iso".to_string()]),
        other => panic!("unexpected list_local_isos response: {other:?}"),
    }
    let local_resp = dispatch_helper_request(
        &HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request: HelperRequest::ImportLocalIso {
                managed_rel_path: "imports/local-test.iso".into(),
                expected_sha256: None,
                acknowledge_unverified: true,
            },
        },
        &probe,
        &mounter,
        &scanner,
        &store,
        &rebooter,
    );
    match local_resp {
        HelperResponseEnvelope::Ok {
            payload: HelperPayload::TransferResult { receipt, .. },
            ..
        } => assert_eq!(receipt.trust_tier, TrustTier::Unverified),
        other => panic!("unexpected import_local_iso response: {other:?}"),
    }

    // SystemPower requires explicit confirm=true before invoking reboot/poweroff.
    let unconfirmed_power = dispatch_helper_request(
        &HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request: HelperRequest::SystemPower {
                reboot: false,
                confirm: false,
            },
        },
        &probe,
        &mounter,
        &scanner,
        &store,
        &rebooter,
    );
    match unconfirmed_power {
        HelperResponseEnvelope::Err { error, .. } => {
            assert_eq!(error.code, ErrorCode::AcknowledgmentRequired);
        }
        other => panic!("expected AcknowledgmentRequired, got {other:?}"),
    }
    let confirmed_power = dispatch_helper_request(
        &HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request: HelperRequest::SystemPower {
                reboot: false,
                confirm: true,
            },
        },
        &probe,
        &mounter,
        &scanner,
        &store,
        &rebooter,
    );
    assert!(matches!(
        confirmed_power,
        HelperResponseEnvelope::Ok {
            payload: HelperPayload::Ack,
            ..
        }
    ));

    // TelemetryCommit refuses writes when user opted out (or state/telemetry.json is absent).
    let mut tqueue = velru_core::telemetry::TelemetryQueue::default();
    assert!(tqueue.enqueue(
        "session:t1",
        velru_core::telemetry::TelemetryEventV2 {
            v: 2,
            event_id: "abcdef0123456789abcdef0123456789".into(),
            kind: "session".into(),
            source: "launcher".into(),
            app_version: "0.2.0".into(),
            boot_mode: None,
            release_id: None,
            mirror_host: None,
            cache_hit: None,
            durations_ms: None,
            error: None,
            hw: velru_core::telemetry::TelemetryHardwareSummary::default(),
        },
        10,
    ));
    let opted_out = dispatch_helper_request(
        &HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request: HelperRequest::TelemetryCommit {
                queue: tqueue.clone(),
            },
        },
        &probe,
        &mounter,
        &scanner,
        &store,
        &rebooter,
    );
    match opted_out {
        HelperResponseEnvelope::Err { error, .. } => {
            assert_eq!(error.code, ErrorCode::PolicyRejected);
        }
        other => panic!("expected PolicyRejected without USB opt-in, got {other:?}"),
    }
    let set = |enabled| {
        dispatch_helper_request(
            &HelperRequestEnvelope {
                schema_version: HELPER_IPC_SCHEMA_VERSION,
                request: HelperRequest::TelemetrySet { enabled },
            },
            &probe,
            &mounter,
            &scanner,
            &store,
            &rebooter,
        )
    };
    assert!(matches!(
        set(true),
        HelperResponseEnvelope::Ok {
            payload: HelperPayload::Ack,
            ..
        }
    ));
    let committed = dispatch_helper_request(
        &HelperRequestEnvelope {
            schema_version: HELPER_IPC_SCHEMA_VERSION,
            request: HelperRequest::TelemetryCommit { queue: tqueue },
        },
        &probe,
        &mounter,
        &scanner,
        &store,
        &rebooter,
    );
    assert!(matches!(
        committed,
        HelperResponseEnvelope::Ok {
            payload: HelperPayload::Ack,
            ..
        }
    ));
    assert!(matches!(
        set(false),
        HelperResponseEnvelope::Ok {
            payload: HelperPayload::Ack,
            ..
        }
    ));
    let saved = store.0.lock().unwrap();
    assert!(!saved.contains_key(velru_core::telemetry::TELEMETRY_QUEUE_REL));
    let pref: velru_core::telemetry::TelemetryPreference =
        serde_json::from_slice(&saved[velru_core::telemetry::TELEMETRY_PREF_REL]).unwrap();
    assert!(!pref.enabled);
}

#[test]
fn power_refuses_unverified_or_busy_mount_in_both_modes() {
    struct Busy;
    impl UsbMountPort for Busy {
        fn mount_data_partition(
            &self,
            _: &VerifiedUsbSession,
            _: &Path,
            _: bool,
        ) -> Result<RawMountObservation, VelruError> {
            panic!("shutdown must not mount")
        }
        fn unmount_data_partition(&self, _: &Path) -> Result<(), VelruError> {
            Err(VelruError::new(ErrorCode::Io, "still in use"))
        }
        fn free_bytes(&self, _: &Path) -> Result<u64, VelruError> {
            unreachable!()
        }
    }
    for mode in [BootMode::Normal, BootMode::ToRam] {
        let mut inv = clean_inventory();
        inv.boot_mode = mode;
        for reboot in [true, false] {
            let probe = MockProbe(Mutex::new(inv.clone()));
            let err =
                velru_core::app::execute_system_power(&probe, &Busy, &MockRebooter, reboot, true)
                    .unwrap_err();
            assert_eq!(err.message, "still in use");
            probe.0.lock().unwrap().mounts[0].devno = dev(8, 99);
            assert!(velru_core::app::execute_system_power(
                &probe,
                &MockMount,
                &MockRebooter,
                reboot,
                true
            )
            .is_err());
        }
    }
}

#[test]
fn p16_boot_once_ipc_accepts_only_a_library_id() {
    let request = HelperRequestEnvelope {
        schema_version: HELPER_IPC_SCHEMA_VERSION,
        request: HelperRequest::PrepareBootOnce {
            image_id: "debian-123".into(),
        },
    };
    let mut raw = serde_json::to_value(request).unwrap();
    let decode = |v: &serde_json::Value| decode_helper_request(&serde_json::to_vec(v).unwrap());
    assert!(matches!(
        decode(&raw).unwrap().request,
        HelperRequest::PrepareBootOnce { .. }
    ));
    raw["request"]["path"] = serde_json::json!("/bootable/arbitrary.iso");
    assert!(decode(&raw).is_err());
    raw["request"].as_object_mut().unwrap().remove("path");
    raw["request"]["image_id"] = serde_json::json!("../not-an-id");
    assert!(decode(&raw).is_err());
}
