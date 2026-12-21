use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use velru_core::app::{
    cancel_job, download_curated_release, inspect_ventoy_status, reconcile_usb_state,
    restore_ventoy_backup_cmd, resume_job, sync_ventoy_config_cmd,
};
use velru_core::catalogue::embedded_fixture_catalogue;
use velru_core::download::{
    evaluate_http_response, HttpResponseAction, JobRecord, JobState, ResumePlan,
};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::handoff::{
    restore_ventoy_backup, sync_ventoy_config, BootPlanMode, VELRU_LAUNCHER_ISO_MENU_PATH,
    VENTOY_BACKUP_REL_PATH, VENTOY_CONFIG_REL_PATH,
};
use velru_core::library::{
    persist_job, publish_verified_image, verify_library_image, CrashInjectionPoint,
};
use velru_core::model::{
    Architecture, BlockDeviceSnapshot, BootMode, DevNo, FirmwareMode, Inventory, MdArraySnapshot,
    MemoryInfo, MountEntry, RawMountObservation, SecureBootState, SwapEntry, TransportKind,
    VerifiedMount, VerifiedUsbSession,
};
use velru_core::policy::{
    check_case_collision, evaluate_internal_safety, identify_boot_usb, UrlPolicy,
    EXPECTED_DATA_MOUNTPOINT,
};
use velru_core::ports::{
    DeviceProbe, DownloadSink, DurableUsbStore, HttpDownloadPort, SignatureVerifierPort,
    StreamTransferOutcome, UsbMountPort,
};
use velru_core::verification::{GpgvOutcome, TrustTier};

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn dev(major: u32, minor: u32) -> DevNo {
    DevNo { major, minor }
}

fn baseline_inventory(mount_rw: bool) -> Inventory {
    let opts = if mount_rw {
        vec!["rw".into()]
    } else {
        vec!["ro".into()]
    };
    Inventory {
        architecture: Architecture::X86_64,
        kernel_release: "6.12.117+deb13-amd64".into(),
        cmdline: "boot=live".into(),
        firmware: FirmwareMode::Uefi,
        secure_boot: SecureBootState::Enabled,
        boot_mode: BootMode::Normal,
        memory: MemoryInfo {
            total_kib: 8_192_000,
            available_kib: 6_500_000,
        },
        mounts: vec![MountEntry {
            mount_id: 2,
            parent_id: 1,
            devno: dev(253, 1),
            root: "/".into(),
            mountpoint: EXPECTED_DATA_MOUNTPOINT.into(),
            mount_options: opts,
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
                serial: None,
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
            BlockDeviceSnapshot {
                kname: "nvme0n1".into(),
                devno: dev(259, 0),
                dev_node_rdev: None,
                size_bytes: 512_000_000_000,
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
                serial: None,
                wwn: None,
            },
            BlockDeviceSnapshot {
                kname: "nvme0n1p1".into(),
                devno: dev(259, 1),
                dev_node_rdev: None,
                size_bytes: 500_000_000_000,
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
                label: Some("HOST_ROOT".into()),
                fs_uuid: Some("host-root".into()),
                part_uuid: Some("host-01".into()),
                serial: None,
                wwn: None,
            },
        ],
        live_medium: None,
        observed_markers: vec![],
    }
}

struct SequenceProbe {
    steps: Mutex<Vec<Inventory>>,
    idx: AtomicUsize,
}

impl SequenceProbe {
    fn single(inv: Inventory) -> Self {
        Self {
            steps: Mutex::new(vec![inv]),
            idx: AtomicUsize::new(0),
        }
    }
    fn sequence(list: Vec<Inventory>) -> Self {
        Self {
            steps: Mutex::new(list),
            idx: AtomicUsize::new(0),
        }
    }
}

impl DeviceProbe for SequenceProbe {
    fn inventory(&self) -> Result<Inventory, VelruError> {
        let g = self.steps.lock().unwrap();
        let i = self.idx.fetch_add(1, Ordering::SeqCst);
        Ok(g[i.min(g.len() - 1)].clone())
    }
}

struct FixedMount;
impl UsbMountPort for FixedMount {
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
        Ok(30_000_000_000)
    }
}

#[derive(Default)]
struct FaultyStore {
    files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    fail_on_write: AtomicBool,
}

impl FaultyStore {
    fn with_launcher() -> Self {
        let s = Self::default();
        s.put("bootable/velru-launcher.iso", b"LAUNCHER-BASELINE");
        s
    }
    fn put(&self, rel: &str, bytes: &[u8]) {
        self.files
            .lock()
            .unwrap()
            .insert(rel.to_string(), bytes.to_vec());
    }
    fn get(&self, rel: &str) -> Option<Vec<u8>> {
        self.files.lock().unwrap().get(rel).cloned()
    }
}

struct MemSink {
    files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    rel: String,
    buf: Vec<u8>,
}

impl DownloadSink for MemSink {
    fn prepare_fresh(&mut self) -> Result<(), VelruError> {
        self.buf.clear();
        self.files.lock().unwrap().insert(self.rel.clone(), vec![]);
        Ok(())
    }
    fn prepare_append(&mut self, offset: u64) -> Result<(), VelruError> {
        let cur = self
            .files
            .lock()
            .unwrap()
            .get(&self.rel)
            .cloned()
            .unwrap_or_default();
        self.buf = cur[..offset as usize].to_vec();
        Ok(())
    }
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), VelruError> {
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
    fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
        let n = self.buf.len() as u64;
        self.files
            .lock()
            .unwrap()
            .insert(self.rel.clone(), self.buf.clone());
        Ok(n)
    }
    fn is_cancelled(&self) -> bool {
        false
    }
}

impl DurableUsbStore for FaultyStore {
    fn file_exists(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        rel: &str,
    ) -> Result<bool, VelruError> {
        Ok(self.files.lock().unwrap().contains_key(rel))
    }
    fn file_len(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        rel: &str,
    ) -> Result<u64, VelruError> {
        self.files
            .lock()
            .unwrap()
            .get(rel)
            .map(|v| v.len() as u64)
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing"))
    }
    fn read_bounded_file(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        rel: &str,
        max: usize,
    ) -> Result<Vec<u8>, VelruError> {
        let v = self
            .files
            .lock()
            .unwrap()
            .get(rel)
            .cloned()
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing"))?;
        if v.len() > max {
            return Err(VelruError::new(ErrorCode::PolicyRejected, "too large"));
        }
        Ok(v)
    }
    fn write_atomic_fsync(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        rel: &str,
        bytes: &[u8],
    ) -> Result<(), VelruError> {
        if self.fail_on_write.load(Ordering::SeqCst) {
            return Err(VelruError::new(ErrorCode::Io, "injected write failure"));
        }
        self.files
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
        let mut g = self.files.lock().unwrap();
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
        self.files.lock().unwrap().remove(rel);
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
            .files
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
        let data = self
            .files
            .lock()
            .unwrap()
            .get(rel)
            .cloned()
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing"))?;
        Ok((data.len() as u64, sha256_hex(&data)))
    }
    fn open_staging_sink(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        staging_rel: &str,
    ) -> Result<Box<dyn DownloadSink>, VelruError> {
        Ok(Box::new(MemSink {
            files: Arc::clone(&self.files),
            rel: staging_rel.to_string(),
            buf: Vec::new(),
        }))
    }
}

#[test]
fn p5_01_ventoy_corruption_refuses_blind_sync_and_restores_validated_backup() {
    let probe = SequenceProbe::single(baseline_inventory(true));
    let mounter = FixedMount;
    let store = FaultyStore::with_launcher();
    let (session, mount) =
        velru_core::app::ensure_verified_usb_mount(&probe, &mounter, false, true).unwrap();

    // Restoring before any backup exists must fail with RecoveryRequired.
    assert_eq!(
        restore_ventoy_backup_cmd(&probe, &mounter, &store)
            .unwrap_err()
            .code,
        ErrorCode::RecoveryRequired
    );

    // Sync valid user theme config -> creates ventoy.last-good.json.
    store.put(
        VENTOY_CONFIG_REL_PATH,
        br#"{"theme":{"file":"/ventoy/theme.txt"},"control":[{"VTOY_DEFAULT_SEARCH_ROOT":"/bootable"}]}"#,
    );
    let rep =
        sync_ventoy_config_cmd(&probe, &mounter, &store, BootPlanMode::ManualGuided, None).unwrap();
    assert!(rep.backup_written);
    assert_eq!(rep.default_image, VELRU_LAUNCHER_ISO_MENU_PATH);

    // Inject corrupt/truncated ventoy.json on disk.
    store.put(VENTOY_CONFIG_REL_PATH, b"{corrupt json");
    assert_eq!(
        inspect_ventoy_status(&probe, &mounter, &store)
            .unwrap_err()
            .code,
        ErrorCode::BootConfigInvalid
    );
    // Normal `sync` must NOT blindly wipe unrecognized corrupt config!
    assert_eq!(
        sync_ventoy_config(&store, &session, &mount, BootPlanMode::ManualGuided, None)
            .unwrap_err()
            .code,
        ErrorCode::BootConfigInvalid
    );

    // Explicit backup restore recovers hardened config + preserved `theme` cleanly.
    let restored = restore_ventoy_backup(&store, &session, &mount).unwrap();
    assert!(restored.config_written);
    let cfg = inspect_ventoy_status(&probe, &mounter, &store).unwrap();
    assert!(cfg.contains_key("theme"));

    // Tampered backup with Win11 bypass=1 must be rejected cleanly on restore.
    store.put(
        VENTOY_BACKUP_REL_PATH,
        br#"{"control":[{"VTOY_WIN11_BYPASS_CHECK":"1"}]}"#,
    );
    assert_eq!(
        restore_ventoy_backup(&store, &session, &mount)
            .unwrap_err()
            .code,
        ErrorCode::BootConfigInvalid
    );
}

#[test]
fn p5_01_http_range_interrupt_and_resume_recovery_matrix() {
    // Verify pure Range response validator rejects poisoned offsets & mismatched Content-Range.
    let plan = ResumePlan::ResumeRange {
        offset: 50,
        if_range_etag: "\"e1\"".into(),
    };
    assert_eq!(
        evaluate_http_response(
            &plan,
            206,
            Some("\"e1\""),
            Some("bytes 10-99/100"),
            Some(90),
            Some(100),
            50,
        )
        .unwrap_err()
        .code,
        ErrorCode::HttpRangeInvalid
    );
    assert_eq!(
        evaluate_http_response(
            &ResumePlan::ResumeRange {
                offset: 50,
                if_range_etag: "\"e1\"".into(),
            },
            200,
            None,
            None,
            Some(100),
            Some(100),
            50,
        )
        .unwrap(),
        HttpResponseAction::TruncateAndWriteFromZero {
            expected_total: Some(100),
            strong_etag: None,
        }
    );

    // End-to-end download interrupted after half transfer -> paused with durable offset -> clean resume.
    let full_payload = b"VELRU-FAULT-RESUME-ISO-PAYLOAD-1234567890".to_vec();
    let probe = SequenceProbe::single(baseline_inventory(true));
    let mounter = FixedMount;
    let store = FaultyStore::with_launcher();

    struct FlakyHttp {
        payload: Vec<u8>,
        call_no: AtomicUsize,
    }
    impl HttpDownloadPort for FlakyHttp {
        fn fetch_bounded_bytes(
            &self,
            _: &str,
            _: &UrlPolicy,
            _: usize,
        ) -> Result<Vec<u8>, VelruError> {
            Ok(vec![])
        }
        fn download_stream(
            &self,
            _: &str,
            policy: &UrlPolicy,
            plan: &ResumePlan,
            _: Option<u64>,
            _: u64,
            _: u64,
            sink: &mut dyn DownloadSink,
        ) -> Result<StreamTransferOutcome, VelruError> {
            // Confirm CuratedMirrors policy is enforced on both initial download and resume.
            assert!(matches!(policy, UrlPolicy::CuratedMirrors { .. }));
            let n = self.call_no.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                return Err(VelruError::new(
                    ErrorCode::NetworkOffline,
                    "first mirror unavailable",
                ));
            }
            if n == 1 {
                sink.prepare_fresh()?;
                sink.write_chunk(&self.payload[..16])?;
                let _ = sink.flush_checkpoint()?;
                Err(VelruError::new(
                    ErrorCode::NetworkOffline,
                    "injected mid-stream connection reset",
                ))
            } else {
                match plan {
                    ResumePlan::ResumeRange { offset, .. } => {
                        assert_eq!(*offset, 16);
                        sink.prepare_append(*offset)?;
                        sink.write_chunk(&self.payload[16..])?;
                    }
                    ResumePlan::FreshStart => {
                        sink.prepare_fresh()?;
                        sink.write_chunk(&self.payload)?;
                    }
                }
                let written = sink.flush_checkpoint()?;
                Ok(StreamTransferOutcome {
                    total_written_bytes: written,
                    strong_etag: Some("\"etag-p5\"".into()),
                    completed: true,
                })
            }
        }
    }
    struct NoopVerifier;
    impl SignatureVerifierPort for NoopVerifier {
        fn verify_detached(
            &self,
            data: &[u8],
            _: &[u8],
            _: &[u8],
            pinned: &[&str],
        ) -> Result<GpgvOutcome, VelruError> {
            if std::str::from_utf8(data).is_ok_and(|t| t.contains("\"root_key_fingerprints\"")) {
                return Ok(GpgvOutcome {
                    signer_fingerprint: pinned[0].to_string(),
                });
            }
            unreachable!()
        }
    }

    // Seed a synthetic curated job by using debian catalogue entry or override:
    // Use `debian-live-13.6.0-amd64-standard` metadata check? Notice its size/sha won't match tiny payload,
    // so test both: (1) Debian job interrupts at 16 bytes -> Paused cleanly, (2) Resume writes rest -> fails SHA check cleanly without publishing corrupt artifact!
    let http = FlakyHttp {
        payload: full_payload,
        call_no: AtomicUsize::new(0),
    };
    let verifier = NoopVerifier;
    let first_err = download_curated_release(
        &probe,
        &mounter,
        &http,
        &verifier,
        &store,
        "debian-live-13.6.0-amd64-standard",
        None,
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(first_err.code, ErrorCode::NetworkOffline);

    let jobs = velru_core::app::list_jobs(&probe, &mounter, &store).unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].state, JobState::Paused);
    assert_eq!(jobs[0].durable_offset, 16);
    assert_eq!(jobs[0].attempts, 2);
    assert!(jobs[0]
        .source_url_fetch
        .contains("chuangtzu.ftp.acc.umu.se"));

    let id = &jobs[0].job_id;
    let record = format!("state/jobs/{id}.json");
    let saved = store.get(&record).unwrap();
    let mut forged = jobs[0].clone();
    forged.staging_rel_path = "bootable/velru-launcher.iso".into();
    store.put(&record, &serde_json::to_vec(&forged).unwrap());
    assert_eq!(
        cancel_job(&probe, &mounter, &store, id).unwrap_err().code,
        ErrorCode::InvalidManagedPath
    );
    let mut forged = jobs[0].clone();
    forged.expected_sha256 = Some("0".repeat(64));
    store.put(&record, &serde_json::to_vec(&forged).unwrap());
    assert_eq!(
        resume_job(&probe, &mounter, &http, &verifier, &store, id, None)
            .unwrap_err()
            .code,
        ErrorCode::PolicyRejected
    );
    assert_eq!(
        velru_core::app::transfer_embedded_release(
            &probe,
            &mounter,
            &http,
            &verifier,
            &store,
            &forged.release_id,
            Some(id)
        )
        .unwrap_err()
        .code,
        ErrorCode::PolicyRejected
    );

    // Remaining resume cases: forged cross-namespace trust tier, forged terminal state, CRLF ETag, and forged URL.
    let mut forged_tier = jobs[0].clone();
    forged_tier.trust_tier = Some(velru_core::verification::TrustTier::Unverified);
    store.put(&record, &serde_json::to_vec(&forged_tier).unwrap());
    assert_eq!(
        resume_job(&probe, &mounter, &http, &verifier, &store, id, None)
            .unwrap_err()
            .code,
        ErrorCode::PolicyRejected
    );

    let mut forged_ready = jobs[0].clone();
    forged_ready.state = JobState::Ready;
    store.put(&record, &serde_json::to_vec(&forged_ready).unwrap());
    assert_eq!(
        resume_job(&probe, &mounter, &http, &verifier, &store, id, None)
            .unwrap_err()
            .code,
        ErrorCode::PolicyRejected
    );

    // Control characters inside USB checkpoint ETag are stripped instead of crashing or injecting headers.
    let mut forged_etag = serde_json::from_slice::<JobRecord>(&saved).unwrap();
    forged_etag.strong_etag = Some("\"evil\"\r\nX-Injected: 1".to_string());
    store.put(&record, &serde_json::to_vec(&forged_etag).unwrap());
    let fresh_resume_err =
        resume_job(&probe, &mounter, &http, &verifier, &store, id, None).unwrap_err();
    assert_eq!(fresh_resume_err.code, ErrorCode::ImageHashMismatch);

    // Custom checkpoint validation rejects non-HTTPS URLs, unacknowledged checkpoints, and rejected tier.
    let custom_id = "custom-1700000100";
    let custom_record = format!("state/jobs/{custom_id}.json");
    let custom_job = JobRecord {
        schema_version: 1,
        job_id: custom_id.to_string(),
        release_id: "custom-url-1700000100".to_string(),
        source_url_redacted: "http://127.0.0.1/evil.iso".to_string(),
        source_url_fetch: "http://127.0.0.1/evil.iso".to_string(),
        expected_size: None,
        expected_sha256: None,
        strong_etag: None,
        durable_offset: 0,
        state: JobState::Paused,
        attempts: 1,
        created_at_unix: 1_700_000_100,
        updated_at_unix: 1_700_000_100,
        error_code: None,
        error_message: None,
        staging_rel_path: format!("downloads/{custom_id}.part"),
        generated_image_name: None,
        trust_tier: Some(velru_core::verification::TrustTier::Unverified),
        verification_method: velru_core::verification::VerificationMethod::None,
        signer_fingerprint: None,
        trusted_catalogue_version: None,
        explicit_acknowledgement: true,
        compatibility_evidence_ids: vec![],
        secure_boot_support: None,
        restart_reason: None,
        has_strong_validator: false,
        resolved_origin: None,
    };
    let (session, mount) =
        velru_core::app::ensure_verified_usb_mount(&probe, &mounter, false, true).unwrap();
    let mut temp = custom_job.clone();
    temp.source_url_fetch="https://software.download.prss.microsoft.com/dbazure/Win11_English_x64.iso?t=private-ticket".into();
    temp.source_url_redacted = temp.source_url_fetch.clone();
    temp.error_message = Some(temp.source_url_fetch.clone());
    velru_core::library::persist_job(&store, &session, &mount, &temp).unwrap();
    let checkpoint = String::from_utf8(store.get(&custom_record).unwrap()).unwrap();
    assert!(!checkpoint.contains("private-ticket"));
    assert!(serde_json::from_str::<JobRecord>(&checkpoint)
        .unwrap()
        .source_url_fetch
        .is_empty());

    store.put(&custom_record, &serde_json::to_vec(&custom_job).unwrap());
    assert_eq!(
        resume_job(&probe, &mounter, &http, &verifier, &store, custom_id, None)
            .unwrap_err()
            .code,
        ErrorCode::TlsInvalid
    );
    let mut forged_custom_ssrf = custom_job.clone();
    forged_custom_ssrf.source_url_fetch = "https://127.0.0.1/evil.iso".to_string();
    store.put(
        &custom_record,
        &serde_json::to_vec(&forged_custom_ssrf).unwrap(),
    );
    assert_eq!(
        resume_job(&probe, &mounter, &http, &verifier, &store, custom_id, None)
            .unwrap_err()
            .code,
        ErrorCode::PolicyRejected
    );
    let mut forged_custom_rej = custom_job.clone();
    forged_custom_rej.source_url_fetch = "https://example.org/evil.iso".to_string();
    forged_custom_rej.trust_tier = Some(velru_core::verification::TrustTier::Rejected);
    store.put(
        &custom_record,
        &serde_json::to_vec(&forged_custom_rej).unwrap(),
    );
    assert_eq!(
        resume_job(&probe, &mounter, &http, &verifier, &store, custom_id, None)
            .unwrap_err()
            .code,
        ErrorCode::PolicyRejected
    );

    store.put(&record, &saved);
    // Resuming reaches full bytes, checks official Debian SHA-256 -> rejects mismatch without publishing!
    let resume_err = resume_job(
        &probe,
        &mounter,
        &http,
        &verifier,
        &store,
        &jobs[0].job_id,
        None,
    )
    .unwrap_err();
    assert_eq!(resume_err.code, ErrorCode::ImageHashMismatch);
    assert!(velru_core::app::list_library(&probe, &mounter, &store)
        .unwrap()
        .is_empty());

    // Canceling deletes `.part` staging and clears ETag/offset cleanly.
    let cancelled = cancel_job(&probe, &mounter, &store, &jobs[0].job_id).unwrap();
    assert_eq!(cancelled.state, JobState::Failed);
    assert!(cancelled.strong_etag.is_none());
    assert_eq!(cancelled.durable_offset, 0);
    assert!(store.get(&jobs[0].staging_rel_path).is_none());
}

#[test]
fn p5_01_and_p5_02_expanded_device_loss_storage_traps_and_ro_failures() {
    let clean = baseline_inventory(true);
    let usb = identify_boot_usb(&clean).unwrap();
    assert!(evaluate_internal_safety(&clean, Some(usb.identity())).safe_to_operate);

    // 1. Mid-operation USB unplug blocks reconciliation cleanly.
    let mut unplugged = clean.clone();
    unplugged
        .blocks
        .retain(|b| !b.kname.starts_with("sda") && b.kname != "dm-1");
    unplugged.mounts.clear();
    let probe = SequenceProbe::sequence(vec![unplugged]);
    assert_eq!(
        reconcile_usb_state(&probe, &FixedMount, &FaultyStore::default(), false)
            .unwrap_err()
            .code,
        ErrorCode::UsbIdentityMissing
    );

    // 2. Read-only USB remount rejects writable operations cleanly.
    let ro_inv = baseline_inventory(false);
    let ro_probe = SequenceProbe::single(ro_inv);
    assert_eq!(
        sync_ventoy_config_cmd(
            &ro_probe,
            &FixedMount,
            &FaultyStore::with_launcher(),
            BootPlanMode::ManualGuided,
            None
        )
        .unwrap_err()
        .code,
        ErrorCode::UsbReadOnly
    );

    // 3. Expanded P5-02 storage traps: LVM/dm-crypt on internal NVMe, zram swap, active mdraid array.
    let mut lvm_trap = clean.clone();
    lvm_trap
        .blocks
        .iter_mut()
        .find(|b| b.kname == "nvme0n1p1")
        .unwrap()
        .holders
        .push("dm-2".into());
    lvm_trap.blocks.push(BlockDeviceSnapshot {
        kname: "dm-2".into(),
        devno: dev(253, 2),
        dev_node_rdev: None,
        size_bytes: 500_000_000_000,
        is_partition: false,
        partition_number: None,
        parent_kname: None,
        dm_name: Some("nvme-crypt".into()),
        dm_uuid: Some("CRYPT-LUKS2-123".into()),
        slaves: vec!["nvme0n1p1".into()],
        holders: vec![],
        removable: false,
        read_only: false,
        transport: TransportKind::DeviceMapper,
        fstype: Some("ext4".into()),
        label: None,
        fs_uuid: None,
        part_uuid: None,
        serial: None,
        wwn: None,
    });
    assert!(!evaluate_internal_safety(&lvm_trap, Some(usb.identity())).safe_to_operate);

    let mut swap_trap = clean.clone();
    swap_trap.swaps.push(SwapEntry {
        filename: "/dev/nvme0n1p2".into(),
        swap_type: "partition".into(),
        size_kib: 8_000_000,
        used_kib: 0,
    });
    assert!(!evaluate_internal_safety(&swap_trap, Some(usb.identity())).safe_to_operate);

    let mut raid_trap = clean.clone();
    raid_trap.mdstat_arrays.push(MdArraySnapshot {
        name: "md0".into(),
        raw_line: "md0 : active raid1 nvme0n1p1[0]".into(),
    });
    assert!(!evaluate_internal_safety(&raid_trap, Some(usb.identity())).safe_to_operate);

    // 4. Competing second Ventoy USB rejects identification as ambiguous.
    let mut dual_usb = clean.clone();
    dual_usb.blocks.push(BlockDeviceSnapshot {
        kname: "sdb1".into(),
        devno: dev(8, 17),
        dev_node_rdev: None,
        size_bytes: 31_000_000_000,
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
        fs_uuid: Some("1234-5678".into()),
        part_uuid: Some("22222222-01".into()),
        serial: None,
        wwn: None,
    });
    assert_eq!(
        identify_boot_usb(&dual_usb).unwrap_err().code,
        ErrorCode::UsbIdentityAmbiguous
    );

    // 5. Case-folding exFAT collision rejected even across uppercase variant.
    assert_eq!(
        check_case_collision(
            ["bootable/images/ubuntu-24.04.4-desktop-amd64.iso"],
            "bootable/images/UBUNTU-24.04.4-DESKTOP-AMD64.iso"
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidManagedPath
    );

    // 6. Verify library image corruption moves corrupt image cleanly to quarantine.
    let store = FaultyStore::with_launcher();
    let probe_clean = SequenceProbe::single(clean);
    let (session, mount) =
        velru_core::app::ensure_verified_usb_mount(&probe_clean, &FixedMount, false, true).unwrap();
    let good = b"VALID-IMAGE-CONTENT";
    store.put("downloads/test-job.part", good);
    let mut job = velru_core::download::JobRecord {
        schema_version: 1,
        job_id: "test-job".into(),
        release_id: "ubuntu-24".into(),
        source_url_redacted: "https://releases.ubuntu.com/test.iso".into(),
        source_url_fetch: "https://releases.ubuntu.com/test.iso".into(),
        expected_size: Some(good.len() as u64),
        expected_sha256: Some(sha256_hex(good)),
        strong_etag: None,
        durable_offset: good.len() as u64,
        state: JobState::Publishing,
        attempts: 1,
        created_at_unix: 1000,
        updated_at_unix: 1000,
        error_code: None,
        error_message: None,
        staging_rel_path: "downloads/test-job.part".into(),
        generated_image_name: None,
        trust_tier: Some(TrustTier::PublisherVerified),
        verification_method: velru_core::verification::VerificationMethod::OpenPgpChecksumFile,
        signer_fingerprint: None,
        trusted_catalogue_version: Some(1),
        explicit_acknowledgement: false,
        compatibility_evidence_ids: vec![],
        secure_boot_support: None,
        restart_reason: None,
        has_strong_validator: false,
        resolved_origin: None,
    };
    persist_job(&store, &session, &mount, &job).unwrap();
    let rec = publish_verified_image(
        &store,
        &session,
        &mount,
        &mut job,
        1000,
        CrashInjectionPoint::None,
    )
    .unwrap();
    store.put(
        &format!("bootable/images/{}", rec.generated_name),
        b"CORRUPTED",
    );
    assert_eq!(
        verify_library_image(&store, &session, &mount, &rec.image_id)
            .unwrap_err()
            .code,
        ErrorCode::ImageHashMismatch
    );
    assert!(!store
        .file_exists(
            &session,
            &mount,
            &format!("bootable/images/{}", rec.generated_name)
        )
        .unwrap());
    assert!(!embedded_fixture_catalogue().is_empty());
}

#[test]
fn launcher_update_preserves_default_and_only_publishes_verified_bytes() {
    use velru_core::catalogue::{CatalogueTrustContext, CatalogueTrustRoot};
    use velru_core::release::*;
    const VERSION: &str = "999.0.0";
    const KEY: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    const URL:&str="https://github.com/loftyabhi/velru/releases/download/v999.0.0/velru-launcher-999.0.0-amd64.iso";
    struct Update(&'static [u8], bool);
    impl HttpDownloadPort for Update {
        fn fetch_bounded_bytes(
            &self,
            url: &str,
            _: &UrlPolicy,
            _: usize,
        ) -> Result<Vec<u8>, VelruError> {
            if url == versioned_manifest_sig_url(VERSION) {
                return Ok(b"signature".to_vec());
            }
            assert_eq!(url, versioned_manifest_url(VERSION));
            Ok(serde_json::to_vec(&ReleaseManifest {
                schema_version: 1,
                version: VERSION.into(),
                artifact_name: "velru-launcher-999.0.0-amd64.iso".into(),
                iso_url: URL.into(),
                iso_sha256: sha256_hex(b"updated"),
                ventoy_version: VENTOY_VERSION.into(),
                ventoy_linux_url: VENTOY_LINUX_URL.into(),
                ventoy_linux_sha256: VENTOY_LINUX_SHA256.into(),
                ventoy_windows_url: VENTOY_WINDOWS_URL.into(),
                ventoy_windows_sha256: VENTOY_WINDOWS_SHA256.into(),
            })
            .unwrap())
        }
        fn download_stream(
            &self,
            url: &str,
            _: &UrlPolicy,
            _: &ResumePlan,
            _: Option<u64>,
            _: u64,
            _: u64,
            sink: &mut dyn DownloadSink,
        ) -> Result<StreamTransferOutcome, VelruError> {
            assert_eq!(url, URL);
            sink.prepare_fresh()?;
            sink.write_chunk(self.0)?;
            Ok(StreamTransferOutcome {
                total_written_bytes: sink.flush_checkpoint()?,
                strong_etag: None,
                completed: self.1,
            })
        }
    }
    impl SignatureVerifierPort for Update {
        fn verify_detached(
            &self,
            _: &[u8],
            sig: &[u8],
            _: &[u8],
            pins: &[&str],
        ) -> Result<GpgvOutcome, VelruError> {
            assert_eq!(sig, b"signature");
            assert_eq!(pins, &[KEY]);
            Ok(GpgvOutcome {
                signer_fingerprint: KEY.into(),
            })
        }
    }
    let root = CatalogueTrustRoot {
        schema_version: 1,
        root_version: 1,
        published_at_unix: 1_700_000_000,
        expires_at_unix: u64::MAX,
        root_key_fingerprints: vec!["A".repeat(40)],
        catalogue_key_fingerprints: vec![KEY.into()],
        retired_key_fingerprints: vec![],
    };
    let trust = CatalogueTrustContext {
        bootstrap_root: &root,
        root_keyring: b"root",
        catalogue_keyring: b"ring",
    };
    let probe = SequenceProbe::single(baseline_inventory(true));
    let store = FaultyStore::with_launcher();
    let stage = |update: &Update| {
        stage_signed_launcher(&probe, &FixedMount, &store, update, update, VERSION, &trust)
    };
    let dest = "bootable/launchers/velru-launcher-999.0.0-amd64.iso";
    assert_eq!(
        stage(&Update(b"up", false)).unwrap_err().code,
        ErrorCode::CommitInterrupted
    );
    assert_eq!(
        stage(&Update(b"tampered", true)).unwrap_err().code,
        ErrorCode::ImageHashMismatch
    );
    assert!(store.get(dest).is_none());
    assert_eq!(stage(&Update(b"updated", true)).unwrap(), dest);
    assert!(stage(&Update(b"updated", true)).is_err());
    assert_eq!(store.get(dest).unwrap(), b"updated");
    assert_eq!(
        store.get("bootable/velru-launcher.iso").unwrap(),
        b"LAUNCHER-BASELINE"
    );
}

#[test]
fn issue_34_exact_job_identity_bounded_retry_and_flush_failure_safety() {
    use velru_core::catalogue::embedded_fixture_catalogue;
    use velru_core::download::TransferProgressSnapshot;

    struct CustomStore {
        inner: FaultyStore,
        fail_flush: AtomicBool,
        cancel_after_write: AtomicBool,
    }
    impl CustomStore {
        fn new() -> Self {
            Self {
                inner: FaultyStore::with_launcher(),
                fail_flush: AtomicBool::new(false),
                cancel_after_write: AtomicBool::new(false),
            }
        }
    }
    struct CustomSink {
        files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        rel: String,
        buf: Vec<u8>,
        fail_flush: bool,
        cancelled: bool,
    }
    impl DownloadSink for CustomSink {
        fn prepare_fresh(&mut self) -> Result<(), VelruError> {
            self.buf.clear();
            Ok(())
        }
        fn prepare_append(&mut self, offset: u64) -> Result<(), VelruError> {
            self.buf = self
                .files
                .lock()
                .unwrap()
                .get(&self.rel)
                .cloned()
                .unwrap_or_default();
            self.buf.truncate(offset as usize);
            Ok(())
        }
        fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), VelruError> {
            self.buf.extend_from_slice(bytes);
            Ok(())
        }
        fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
            if self.fail_flush {
                return Err(VelruError::new(
                    ErrorCode::Io,
                    "injected fsync failure after partial write",
                ));
            }
            self.files
                .lock()
                .unwrap()
                .insert(self.rel.clone(), self.buf.clone());
            Ok(self.buf.len() as u64)
        }
        fn is_cancelled(&self) -> bool {
            self.cancelled
        }
    }
    impl DurableUsbStore for CustomStore {
        fn file_exists(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            rel: &str,
        ) -> Result<bool, VelruError> {
            self.inner.file_exists(s, m, rel)
        }
        fn file_len(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            rel: &str,
        ) -> Result<u64, VelruError> {
            self.inner.file_len(s, m, rel)
        }
        fn read_bounded_file(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            rel: &str,
            max_bytes: usize,
        ) -> Result<Vec<u8>, VelruError> {
            self.inner.read_bounded_file(s, m, rel, max_bytes)
        }
        fn write_atomic_fsync(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            rel: &str,
            bytes: &[u8],
        ) -> Result<(), VelruError> {
            self.inner.write_atomic_fsync(s, m, rel, bytes)
        }
        fn rename_and_sync(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            from_rel: &str,
            to_rel: &str,
        ) -> Result<(), VelruError> {
            self.inner.rename_and_sync(s, m, from_rel, to_rel)
        }
        fn delete_managed_file(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            rel: &str,
        ) -> Result<(), VelruError> {
            self.inner.delete_managed_file(s, m, rel)
        }
        fn list_managed_rel_paths(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            dir_rel: &str,
        ) -> Result<Vec<String>, VelruError> {
            self.inner.list_managed_rel_paths(s, m, dir_rel)
        }
        fn stream_sha256(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            rel: &str,
        ) -> Result<(u64, String), VelruError> {
            self.inner.stream_sha256(s, m, rel)
        }
        fn open_staging_sink(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            staging_rel: &str,
        ) -> Result<Box<dyn DownloadSink>, VelruError> {
            Ok(Box::new(CustomSink {
                files: Arc::clone(&self.inner.files),
                rel: staging_rel.to_string(),
                buf: Vec::new(),
                fail_flush: self.fail_flush.load(Ordering::SeqCst),
                cancelled: self.cancel_after_write.load(Ordering::SeqCst),
            }))
        }
    }

    // 1. Failing flush_checkpoint keeps prior durable_offset and does NOT inflate to file_len or unprinted bytes.
    let probe = SequenceProbe::single(baseline_inventory(true));
    let mounter = FixedMount;
    let store = CustomStore::new();

    let deb = &embedded_fixture_catalogue()[0];
    let existing_id = format!("{}-1000", deb.release_id);
    let sibling_id = format!("{}-1000-1", deb.release_id);
    let existing = JobRecord {
        schema_version: 1,
        job_id: existing_id.clone(),
        release_id: deb.release_id.clone(),
        source_url_redacted: deb.image.mirrors[0].clone(),
        source_url_fetch: deb.image.mirrors[0].clone(),
        expected_size: deb.image.size_bytes,
        expected_sha256: deb.image.sha256.clone(),
        strong_etag: Some("\"etag-v1\"".into()),
        durable_offset: 58,
        state: JobState::Paused,
        attempts: 1,
        created_at_unix: 1000,
        updated_at_unix: 1000,
        error_code: None,
        error_message: None,
        staging_rel_path: format!("downloads/{existing_id}.part"),
        generated_image_name: None,
        trust_tier: Some(TrustTier::PublisherVerified),
        verification_method: velru_core::verification::VerificationMethod::OpenPgpChecksumFile,
        signer_fingerprint: None,
        trusted_catalogue_version: Some(1),
        explicit_acknowledgement: false,
        compatibility_evidence_ids: vec![],
        secure_boot_support: None,
        restart_reason: None,
        has_strong_validator: true,
        resolved_origin: None,
    };
    store
        .inner
        .put(&format!("downloads/{existing_id}.part"), &[0x5A; 58]);
    store.inner.put(
        &format!("state/jobs/{existing_id}.json"),
        &serde_json::to_vec(&existing).unwrap(),
    );

    // Sibling 2% partial on the exact same release_id must remain untouched!
    let sibling_bytes = vec![0x2B; 20];
    let sibling_sha = sha256_hex(&sibling_bytes);
    let sibling = JobRecord {
        job_id: sibling_id.clone(),
        durable_offset: 20,
        staging_rel_path: format!("downloads/{sibling_id}.part"),
        ..existing.clone()
    };
    store
        .inner
        .put(&format!("downloads/{sibling_id}.part"), &sibling_bytes);
    store.inner.put(
        &format!("state/jobs/{sibling_id}.json"),
        &serde_json::to_vec(&sibling).unwrap(),
    );

    struct FlushFailHttp;
    impl HttpDownloadPort for FlushFailHttp {
        fn fetch_bounded_bytes(
            &self,
            _: &str,
            _: &UrlPolicy,
            _: usize,
        ) -> Result<Vec<u8>, VelruError> {
            Ok(Vec::new())
        }
        fn download_stream(
            &self,
            _: &str,
            _: &UrlPolicy,
            plan: &ResumePlan,
            _: Option<u64>,
            _: u64,
            _: u64,
            sink: &mut dyn DownloadSink,
        ) -> Result<StreamTransferOutcome, VelruError> {
            assert_eq!(
                *plan,
                ResumePlan::ResumeRange {
                    offset: 58,
                    if_range_etag: "\"etag-v1\"".into()
                }
            );
            sink.prepare_append(58)?;
            sink.write_chunk(&[0x5A; 20])?;
            let durable = sink.flush_checkpoint()?;
            Ok(StreamTransferOutcome {
                total_written_bytes: durable,
                strong_etag: Some("\"etag-v1\"".into()),
                completed: true,
            })
        }
    }
    struct DummyVerifier;
    impl SignatureVerifierPort for DummyVerifier {
        fn verify_detached(
            &self,
            _: &[u8],
            _: &[u8],
            _: &[u8],
            pinned: &[&str],
        ) -> Result<GpgvOutcome, VelruError> {
            Ok(GpgvOutcome {
                signer_fingerprint: pinned.first().copied().unwrap_or_default().to_string(),
            })
        }
    }
    store.fail_flush.store(true, Ordering::SeqCst);
    let err = resume_job(
        &probe,
        &mounter,
        &FlushFailHttp,
        &DummyVerifier,
        &store,
        &existing_id,
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Io);
    let reloaded_58: JobRecord = serde_json::from_slice(
        &store
            .inner
            .get(&format!("state/jobs/{existing_id}.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        reloaded_58.durable_offset, 58,
        "durable_offset must stay 58 when flush_checkpoint fails"
    );
    assert_eq!(reloaded_58.state, JobState::Failed);
    // Sibling 2% partial must remain completely untouched
    let reloaded_02: JobRecord = serde_json::from_slice(
        &store
            .inner
            .get(&format!("state/jobs/{sibling_id}.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(reloaded_02.durable_offset, 20);
    assert_eq!(
        sha256_hex(
            &store
                .inner
                .get(&format!("downloads/{sibling_id}.part"))
                .unwrap()
        ),
        sibling_sha
    );

    // 2. Bounded auto-retry (<= 2 retries -> 3 HTTP calls max) on NetworkTimeout/StreamInterrupted + 200 fallback replacement.
    struct RetryHttp {
        calls: AtomicUsize,
        payload: Vec<u8>,
        seen_plans: Mutex<Vec<ResumePlan>>,
    }
    impl HttpDownloadPort for RetryHttp {
        fn fetch_bounded_bytes(
            &self,
            _: &str,
            _: &UrlPolicy,
            _: usize,
        ) -> Result<Vec<u8>, VelruError> {
            Ok(Vec::new())
        }
        fn download_stream(
            &self,
            url: &str,
            _: &UrlPolicy,
            plan: &ResumePlan,
            _: Option<u64>,
            _: u64,
            _: u64,
            sink: &mut dyn DownloadSink,
        ) -> Result<StreamTransferOutcome, VelruError> {
            self.seen_plans.lock().unwrap().push(plan.clone());
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            match idx {
                0 => {
                    // Server falls back to 200 OK with a NEW strong validator and interrupts after persisting 25B
                    sink.on_response_accepted(
                        0,
                        Some(self.payload.len() as u64),
                        Some("\"new-etag-v2\""),
                        Some("Server ignored Range and restarted from 0 B (HTTP 200)."),
                        Some(url),
                    )?;
                    sink.prepare_fresh()?;
                    sink.write_chunk(&self.payload[..25])?;
                    let d = sink.flush_checkpoint()?;
                    sink.on_bytes_written(d);
                    Err(VelruError::new(
                        ErrorCode::NetworkTimeout,
                        "chunk timed out",
                    ))
                }
                1 => {
                    // Auto-retry 1 must resume at 25B with the NEW validator, not old-etag!
                    Err(VelruError::new(
                        ErrorCode::StreamInterrupted,
                        "unexpected eof",
                    ))
                }
                _ => {
                    sink.on_response_accepted(
                        25,
                        Some(self.payload.len() as u64),
                        Some("\"new-etag-v2\""),
                        None,
                        Some(url),
                    )?;
                    sink.prepare_append(25)?;
                    sink.write_chunk(&self.payload[25..])?;
                    let d = sink.flush_checkpoint()?;
                    sink.on_bytes_written(d);
                    Ok(StreamTransferOutcome {
                        total_written_bytes: d,
                        strong_etag: Some("\"new-etag-v2\"".into()),
                        completed: true,
                    })
                }
            }
        }
    }

    store.fail_flush.store(false, Ordering::SeqCst);
    let payload = vec![0x77; 100];
    let http_retry = RetryHttp {
        calls: AtomicUsize::new(0),
        payload: payload.clone(),
        seen_plans: Mutex::new(Vec::new()),
    };
    let custom_url_job = JobRecord {
        schema_version: 1,
        job_id: "custom-1000-1".into(),
        release_id: "custom-url-1000".into(),
        source_url_redacted: "https://example.invalid/custom.iso".into(),
        source_url_fetch: "https://example.invalid/custom.iso".into(),
        expected_size: None,
        expected_sha256: Some(sha256_hex(&payload)),
        strong_etag: Some("\"old-etag\"".into()),
        durable_offset: 58,
        state: JobState::Paused,
        attempts: 1,
        created_at_unix: 1000,
        updated_at_unix: 1000,
        error_code: None,
        error_message: None,
        staging_rel_path: "downloads/custom-1000-1.part".into(),
        generated_image_name: None,
        trust_tier: Some(TrustTier::IntegrityChecked),
        verification_method: velru_core::verification::VerificationMethod::UserSha256,
        signer_fingerprint: None,
        trusted_catalogue_version: None,
        explicit_acknowledgement: true,
        compatibility_evidence_ids: vec![],
        secure_boot_support: None,
        restart_reason: None,
        has_strong_validator: true,
        resolved_origin: None,
    };
    store.inner.put("downloads/custom-1000-1.part", &[0x11; 58]);
    store.inner.put(
        "state/jobs/custom-1000-1.json",
        &serde_json::to_vec(&custom_url_job).unwrap(),
    );

    let (done_job, _) = resume_job(
        &probe,
        &mounter,
        &http_retry,
        &DummyVerifier,
        &store,
        "custom-1000-1",
        None,
    )
    .unwrap();
    assert_eq!(http_retry.calls.load(Ordering::SeqCst), 3);
    let plans = http_retry.seen_plans.lock().unwrap();
    assert_eq!(
        plans[0],
        ResumePlan::ResumeRange {
            offset: 58,
            if_range_etag: "\"old-etag\"".into()
        }
    );
    assert_eq!(
        plans[1],
        ResumePlan::ResumeRange {
            offset: 25,
            if_range_etag: "\"new-etag-v2\"".into()
        },
        "after 200 fallback replaced validator, retry must resume from 25B with new-etag-v2"
    );
    assert_eq!(done_job.state, JobState::Ready);
    assert_eq!(done_job.durable_offset, 100);
    // Verify sibling 2% partial remained completely untouched across retries
    assert_eq!(
        sha256_hex(
            &store
                .inner
                .get(&format!("downloads/{sibling_id}.part"))
                .unwrap()
        ),
        sibling_sha
    );

    let _ = TransferProgressSnapshot::default();
}

#[test]
fn issue_32_mirror_ranking_shared_budget_and_cross_origin_redirect_guard() {
    use velru_core::download::TransferProgressSnapshot;

    let probe = SequenceProbe::single(baseline_inventory(true));
    let mounter = FixedMount;
    let store = FaultyStore::with_launcher();
    let payload = vec![0x3Cu8; 100];

    struct RankedOriginHttp {
        payload: Vec<u8>,
        seen_urls: Mutex<Vec<String>>,
        calls: AtomicUsize,
    }
    impl HttpDownloadPort for RankedOriginHttp {
        fn rank_mirrors(&self, mirrors: &[String], _: &UrlPolicy) -> Vec<String> {
            // Prefer mirror[1] (healthy fast mirror) over mirror[0].
            let mut ranked = mirrors.to_vec();
            ranked.reverse();
            ranked
        }
        fn fetch_bounded_bytes(
            &self,
            _: &str,
            _: &UrlPolicy,
            _: usize,
        ) -> Result<Vec<u8>, VelruError> {
            let mint = &embedded_fixture_catalogue()[1];
            let sha = mint.image.sha256.as_deref().unwrap();
            Ok(format!("{sha} *{}\n", mint.image.filename).into_bytes())
        }
        fn download_stream(
            &self,
            url: &str,
            _: &UrlPolicy,
            plan: &ResumePlan,
            _: Option<u64>,
            _: u64,
            _: u64,
            sink: &mut dyn DownloadSink,
        ) -> Result<StreamTransferOutcome, VelruError> {
            self.seen_urls.lock().unwrap().push(url.to_string());
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            match call {
                0 => {
                    // Attempt 1 resolves on cdn1 and writes 40B durably with strong validator.
                    sink.on_response_accepted(
                        0,
                        Some(self.payload.len() as u64),
                        Some("\"etag-cdn1\""),
                        None,
                        Some("https://cdn1.example.org/os.iso"),
                    )?;
                    sink.prepare_fresh()?;
                    sink.write_chunk(&self.payload[..40])?;
                    let _d = sink.flush_checkpoint()?;
                    Err(VelruError::new(ErrorCode::NetworkTimeout, "cdn1 drop"))
                }
                1 => {
                    // Auto-retry resolves via redirect to DIFFERENT origin cdn2 during 206 resume -> MUST refuse splice!
                    assert!(matches!(plan, ResumePlan::ResumeRange { offset: 40, .. }));
                    sink.on_response_accepted(
                        40,
                        Some(self.payload.len() as u64),
                        Some("\"etag-cdn1\""),
                        None,
                        Some("https://cdn2.example.org/os.iso"),
                    )?;
                    unreachable!("cross-origin 206 splice must fail in on_response_accepted")
                }
                _ => unreachable!(),
            }
        }
    }

    struct DummyVerifier;
    impl SignatureVerifierPort for DummyVerifier {
        fn verify_detached(
            &self,
            _: &[u8],
            _: &[u8],
            _: &[u8],
            pinned: &[&str],
        ) -> Result<GpgvOutcome, VelruError> {
            Ok(GpgvOutcome {
                signer_fingerprint: pinned.first().copied().unwrap_or_default().to_string(),
            })
        }
    }

    let http = RankedOriginHttp {
        payload: payload.clone(),
        seen_urls: Mutex::new(Vec::new()),
        calls: AtomicUsize::new(0),
    };
    let err = download_curated_release(
        &probe,
        &mounter,
        &http,
        &DummyVerifier,
        &store,
        "debian-live-13.6.0-amd64-standard",
        None,
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::HttpRangeInvalid);
    let urls = http.seen_urls.lock().unwrap();
    // Preferred ranked mirror[1] (`chuangtzu`) MUST have been selected first!
    assert!(urls[0].contains("chuangtzu"), "got {:?}", *urls);

    // Cleared validator ensures next manual resume falls back cleanly to FreshStart instead of trusting cdn1 ETag!
    let jobs = velru_core::app::list_jobs(&probe, &mounter, &store).unwrap();
    assert_eq!(jobs[0].durable_offset, 0);
    assert!(jobs[0].strong_etag.is_none());
    assert!(jobs[0].resolved_origin.is_none());
    let _ = TransferProgressSnapshot::default();
}

#[test]
fn issue_33_persistent_sequential_queue_dedup_capacity_reorder_stop_and_discard() {
    use std::sync::atomic::AtomicU64;
    use velru_core::app::{
        enqueue_download_item, load_download_queue, mutate_download_queue, reorder_download_item,
        run_next_queued_download_with_observer,
    };
    use velru_core::download::{QueueItemStatus, QueueMutation};

    struct CapMount(AtomicU64);
    impl UsbMountPort for CapMount {
        fn mount_data_partition(
            &self,
            _: &VerifiedUsbSession,
            p: &Path,
            rw: bool,
        ) -> Result<RawMountObservation, VelruError> {
            FixedMount.mount_data_partition(
                &identify_boot_usb(&baseline_inventory(true)).unwrap(),
                p,
                rw,
            )
        }
        fn unmount_data_partition(&self, p: &Path) -> Result<(), VelruError> {
            FixedMount.unmount_data_partition(p)
        }
        fn free_bytes(&self, _: &Path) -> Result<u64, VelruError> {
            Ok(self.0.load(Ordering::SeqCst))
        }
    }

    struct DummyVerifier;
    impl SignatureVerifierPort for DummyVerifier {
        fn verify_detached(
            &self,
            _: &[u8],
            _: &[u8],
            _: &[u8],
            pinned: &[&str],
        ) -> Result<GpgvOutcome, VelruError> {
            Ok(GpgvOutcome {
                signer_fingerprint: pinned.first().copied().unwrap_or_default().to_string(),
            })
        }
    }

    struct OneChunkDropHttp {
        calls: AtomicUsize,
    }
    impl HttpDownloadPort for OneChunkDropHttp {
        fn fetch_bounded_bytes(
            &self,
            _: &str,
            _: &UrlPolicy,
            _: usize,
        ) -> Result<Vec<u8>, VelruError> {
            let mint = &embedded_fixture_catalogue()[1];
            let sha = mint.image.sha256.as_deref().unwrap();
            Ok(format!("{sha} *{}\n", mint.image.filename).into_bytes())
        }
        fn download_stream(
            &self,
            _: &str,
            _: &UrlPolicy,
            _: &ResumePlan,
            _: Option<u64>,
            _: u64,
            _: u64,
            sink: &mut dyn DownloadSink,
        ) -> Result<StreamTransferOutcome, VelruError> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            if idx == 0 {
                sink.prepare_fresh()?;
                sink.write_chunk(&[0x33; 128])?;
                let _ = sink.flush_checkpoint()?;
            }
            Err(VelruError::new(
                ErrorCode::NetworkOffline,
                "injected offline drop in queue item",
            ))
        }
    }

    let probe = SequenceProbe::single(baseline_inventory(true));
    let mounter = CapMount(AtomicU64::new(30_000_000_000));
    let store = FaultyStore::with_launcher();
    let verifier = DummyVerifier;

    // 1. Add Debian & Mint; duplicate add is rejected cleanly.
    let q1 = enqueue_download_item(
        &probe,
        &mounter,
        &verifier,
        &store,
        "debian-live-13.6.0-amd64-standard",
    )
    .unwrap();
    assert_eq!(q1.items.len(), 1);
    assert_eq!(
        enqueue_download_item(
            &probe,
            &mounter,
            &verifier,
            &store,
            "debian-live-13.6.0-amd64-standard",
        )
        .unwrap_err()
        .code,
        ErrorCode::PolicyRejected
    );

    // Tightening available space rejects queue item exceeding cumulative remaining + reserve.
    mounter.0.store(2_500_000_000, Ordering::SeqCst);
    assert_eq!(
        enqueue_download_item(
            &probe,
            &mounter,
            &verifier,
            &store,
            "linuxmint-22.3-cinnamon-x86_64",
        )
        .unwrap_err()
        .code,
        ErrorCode::StorageFull
    );

    mounter.0.store(30_000_000_000, Ordering::SeqCst);
    let q2 = enqueue_download_item(
        &probe,
        &mounter,
        &verifier,
        &store,
        "linuxmint-22.3-cinnamon-x86_64",
    )
    .unwrap();
    assert_eq!(q2.items.len(), 2);

    // 2. Reorder Mint ahead of Debian & verify persistence on reload.
    let mint_id = q2.items[1].item_id.clone();
    let deb_id = q2.items[0].item_id.clone();
    let q3 = reorder_download_item(&probe, &mounter, &store, &mint_id, true).unwrap();
    assert_eq!(q3.items[0].item_id, mint_id);
    assert_eq!(q3.items[1].item_id, deb_id);
    let reloaded = load_download_queue(&probe, &mounter, &store).unwrap();
    assert_eq!(
        reloaded.items[0].release_id,
        "linuxmint-22.3-cinnamon-x86_64"
    );

    // 3. Failure pauses queue advancement cleanly (stops instead of cascading failures).
    let http = OneChunkDropHttp {
        calls: AtomicUsize::new(0),
    };
    let err =
        run_next_queued_download_with_observer(&probe, &mounter, &http, &verifier, &store, None)
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::NetworkOffline);
    let after_err = load_download_queue(&probe, &mounter, &store).unwrap();
    assert!(after_err.paused);
    assert_eq!(after_err.items[0].status, QueueItemStatus::Failed);
    assert_eq!(after_err.items[0].durable_offset, 128);
    assert!(after_err.items[0].job_id.is_some());
    assert!(
        run_next_queued_download_with_observer(&probe, &mounter, &http, &verifier, &store, None)
            .unwrap()
            .is_none(),
        "paused queue must not auto-advance to second item after error"
    );

    // 4. Discard removes item + .part + job record cleanly; Skip/Resume behave cleanly.
    let failed_jid = after_err.items[0].job_id.clone().unwrap();
    assert!(store.get(&format!("downloads/{failed_jid}.part")).is_some());
    let after_discard = mutate_download_queue(
        &probe,
        &mounter,
        &store,
        Some(&mint_id),
        QueueMutation::DiscardItem,
    )
    .unwrap();
    assert_eq!(after_discard.items.len(), 1);
    assert!(store.get(&format!("downloads/{failed_jid}.part")).is_none());
    assert!(store
        .get(&format!("state/jobs/{failed_jid}.json"))
        .is_none());

    let after_skip = mutate_download_queue(
        &probe,
        &mounter,
        &store,
        Some(&deb_id),
        QueueMutation::SkipItem,
    )
    .unwrap();
    assert_eq!(after_skip.items[0].status, QueueItemStatus::Skipped);
}

#[test]
fn issue_34_queue_missing_bound_job_never_substitutes_sibling_and_reconciles_prealloc_restart() {
    use velru_core::app::{
        claim_next_queued_download, finish_queued_job_step, load_download_queue,
        reconcile_usb_state, run_next_queued_download_with_observer,
    };
    use velru_core::download::{DownloadQueue, QueueItemStatus, QueuedDownloadItem};

    let mut clean = baseline_inventory(true);
    clean.boot_mode = BootMode::Normal;
    let probe = SequenceProbe::single(clean.clone());
    let (session, mount) =
        velru_core::app::ensure_verified_usb_mount(&probe, &FixedMount, false, true).unwrap();
    let store = FaultyStore::with_launcher();
    let mounter = FixedMount;

    let deb = &embedded_fixture_catalogue()[0];
    let job_a_id = format!("{}-1000", deb.release_id);
    let job_b_id = format!("{}-1000-1", deb.release_id);
    let bytes_a = vec![0xA5u8; 580];
    let bytes_b = vec![0xB2u8; 200];
    let hash_a_before = sha256_hex(&bytes_a);
    let hash_b_before = sha256_hex(&bytes_b);
    assert_ne!(hash_a_before, hash_b_before);

    store.put(&format!("downloads/{job_a_id}.part"), &bytes_a);
    store.put(&format!("downloads/{job_b_id}.part"), &bytes_b);

    let mk = |jid: &str, off: u64| JobRecord {
        schema_version: 1,
        job_id: jid.into(),
        release_id: deb.release_id.clone(),
        source_url_redacted: deb.image.mirrors[0].clone(),
        source_url_fetch: deb.image.mirrors[0].clone(),
        expected_size: deb.image.size_bytes,
        expected_sha256: deb.image.sha256.clone(),
        strong_etag: Some("\"etag-v1\"".into()),
        durable_offset: off,
        state: JobState::Paused,
        attempts: 1,
        created_at_unix: 1000,
        updated_at_unix: 1000,
        error_code: None,
        error_message: None,
        staging_rel_path: format!("downloads/{jid}.part"),
        generated_image_name: None,
        trust_tier: Some(TrustTier::PublisherVerified),
        verification_method: velru_core::verification::VerificationMethod::OpenPgpChecksumFile,
        signer_fingerprint: deb.publisher_verification.key_fingerprint.clone(),
        trusted_catalogue_version: Some(1),
        explicit_acknowledgement: false,
        compatibility_evidence_ids: vec![],
        secure_boot_support: None,
        restart_reason: None,
        has_strong_validator: true,
        resolved_origin: Some("https://cdimage.debian.org".into()),
    };
    store.put(
        &format!("state/jobs/{job_a_id}.json"),
        &serde_json::to_vec(&mk(&job_a_id, 580)).unwrap(),
    );
    store.put(
        &format!("state/jobs/{job_b_id}.json"),
        &serde_json::to_vec(&mk(&job_b_id, 200)).unwrap(),
    );

    // Queue item explicitly bound to job_a_id, then delete job_a_id before queue Retry!
    let q = DownloadQueue {
        schema_version: 1,
        paused: false,
        stop_reason: None,
        items: vec![QueuedDownloadItem {
            item_id: "q-bound-a".into(),
            release_id: deb.release_id.clone(),
            display_name: deb.display_name.clone(),
            expected_size: deb.image.size_bytes,
            durable_offset: 580,
            job_id: Some(job_a_id.clone()),
            status: QueueItemStatus::Pending,
            error_message: None,
            added_at_unix: 1000,
        }],
    };
    store.put("state/queue.json", &serde_json::to_vec(&q).unwrap());
    store
        .delete_managed_file(&session, &mount, &format!("state/jobs/{job_a_id}.json"))
        .unwrap();

    struct NeverRunHttp;
    impl HttpDownloadPort for NeverRunHttp {
        fn fetch_bounded_bytes(
            &self,
            _: &str,
            _: &UrlPolicy,
            _: usize,
        ) -> Result<Vec<u8>, VelruError> {
            panic!("missing bound job must never trigger HTTP or substitute job-B");
        }
        fn download_stream(
            &self,
            _: &str,
            _: &UrlPolicy,
            _: &ResumePlan,
            _: Option<u64>,
            _: u64,
            _: u64,
            _: &mut dyn DownloadSink,
        ) -> Result<StreamTransferOutcome, VelruError> {
            panic!("missing bound job must never stream or touch job-B");
        }
    }
    struct StubVerifier;
    impl SignatureVerifierPort for StubVerifier {
        fn verify_detached(
            &self,
            _: &[u8],
            _: &[u8],
            _: &[u8],
            pinned: &[&str],
        ) -> Result<GpgvOutcome, VelruError> {
            Ok(GpgvOutcome {
                signer_fingerprint: pinned.first().copied().unwrap_or_default().into(),
            })
        }
    }

    let err = run_next_queued_download_with_observer(
        &probe,
        &mounter,
        &NeverRunHttp,
        &StubVerifier,
        &store,
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::RecoveryRequired);

    // Check both staging hashes: job-B's .part MUST be 100% untouched!
    let hash_b_after = sha256_hex(&store.get(&format!("downloads/{job_b_id}.part")).unwrap());
    assert_eq!(
        hash_b_before, hash_b_after,
        "job-B staging bytes must never change"
    );
    let reloaded = load_download_queue(&probe, &mounter, &store).unwrap();
    assert!(reloaded.paused);
    assert_eq!(reloaded.items[0].status, QueueItemStatus::Failed);
    assert_eq!(
        reloaded.items[0].job_id.as_deref(),
        Some(job_a_id.as_str()),
        "failed queue item must keep bound missing ID instead of swapping to job-B"
    );

    // 2. Simulate restart BEFORE a fresh queued item's first progress event!
    let fresh_q = DownloadQueue {
        schema_version: 1,
        paused: false,
        stop_reason: None,
        items: vec![QueuedDownloadItem {
            item_id: "q-fresh".into(),
            release_id: deb.release_id.clone(),
            display_name: deb.display_name.clone(),
            expected_size: deb.image.size_bytes,
            durable_offset: 0,
            job_id: None,
            status: QueueItemStatus::Pending,
            error_message: None,
            added_at_unix: 2000,
        }],
    };
    store.put("state/queue.json", &serde_json::to_vec(&fresh_q).unwrap());
    let claim1 = claim_next_queued_download(&probe, &mounter, &store, None)
        .unwrap()
        .expect("fresh item must claim cleanly");
    assert!(!claim1.job_id.is_empty());
    // Crash/restart before ANY progress event / JobRecord write -> reconcile_usb_state + load_download_queue.
    let _ = reconcile_usb_state(&probe, &mounter, &store, false).unwrap();
    let post_restart = load_download_queue(&probe, &mounter, &store).unwrap();
    assert_eq!(post_restart.items[0].status, QueueItemStatus::Pending);
    assert_eq!(
        post_restart.items[0].job_id.as_deref(),
        Some(claim1.job_id.as_str())
    );
    // Resuming claim on restart reuses the EXACT pre-allocated job_id!
    let claim2 = claim_next_queued_download(&probe, &mounter, &store, None)
        .unwrap()
        .expect("reconciled prealloc item must re-claim cleanly");
    assert_eq!(claim2.job_id, claim1.job_id);

    // 3. Failed queue persistence inside finish_queued_job_step MUST be surfaced!
    struct FailQueueStore(FaultyStore);
    impl DurableUsbStore for FailQueueStore {
        fn file_exists(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            r: &str,
        ) -> Result<bool, VelruError> {
            self.0.file_exists(s, m, r)
        }
        fn file_len(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            r: &str,
        ) -> Result<u64, VelruError> {
            self.0.file_len(s, m, r)
        }
        fn read_bounded_file(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            r: &str,
            max: usize,
        ) -> Result<Vec<u8>, VelruError> {
            self.0.read_bounded_file(s, m, r, max)
        }
        fn write_atomic_fsync(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            r: &str,
            b: &[u8],
        ) -> Result<(), VelruError> {
            if r == "state/queue.json" {
                return Err(VelruError::new(
                    ErrorCode::Io,
                    "queue json disk write failed",
                ));
            }
            self.0.write_atomic_fsync(s, m, r, b)
        }
        fn rename_and_sync(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            f: &str,
            t: &str,
        ) -> Result<(), VelruError> {
            self.0.rename_and_sync(s, m, f, t)
        }
        fn delete_managed_file(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            r: &str,
        ) -> Result<(), VelruError> {
            self.0.delete_managed_file(s, m, r)
        }
        fn list_managed_rel_paths(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            d: &str,
        ) -> Result<Vec<String>, VelruError> {
            self.0.list_managed_rel_paths(s, m, d)
        }
        fn stream_sha256(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            r: &str,
        ) -> Result<(u64, String), VelruError> {
            self.0.stream_sha256(s, m, r)
        }
        fn open_staging_sink(
            &self,
            s: &VerifiedUsbSession,
            m: &VerifiedMount,
            r: &str,
        ) -> Result<Box<dyn DownloadSink>, VelruError> {
            self.0.open_staging_sink(s, m, r)
        }
    }
    let fail_store = FailQueueStore(store);
    let fin_err = finish_queued_job_step(
        &probe,
        &mounter,
        &fail_store,
        &claim2,
        Err(VelruError::new(
            ErrorCode::CommitInterrupted,
            "paused by user",
        )),
    )
    .unwrap_err();
    assert_eq!(fin_err.code, ErrorCode::Io);
    assert!(
        fin_err.message.contains("queue json disk write failed"),
        "queue persistence failure must be surfaced cleanly: {}",
        fin_err.message
    );
}

struct MicrosoftFixture;
const IMAGE: &[u8] = b"fixture simulating downloaded ISO contents";
impl HttpDownloadPort for MicrosoftFixture {
    fn fetch_bounded_bytes(&self, _: &str, _: &UrlPolicy, _: usize) -> Result<Vec<u8>, VelruError> {
        unreachable!()
    }
    fn download_stream(
        &self,
        url: &str,
        policy: &UrlPolicy,
        plan: &ResumePlan,
        _: Option<u64>,
        _: u64,
        _: u64,
        sink: &mut dyn DownloadSink,
    ) -> Result<StreamTransferOutcome, VelruError> {
        assert!(matches!(plan, ResumePlan::FreshStart));
        let parsed = velru_core::policy::validate_url(url, policy)?;
        assert!(velru_core::policy::url_policy::microsoft_download_host(
            &parsed
        ));
        assert!(url.contains("test-token"));
        sink.prepare_fresh()?;
        for part in IMAGE.chunks(10) {
            sink.write_chunk(part)?;
            sink.flush_checkpoint()?;
        }
        Ok(StreamTransferOutcome {
            total_written_bytes: sink.flush_checkpoint()?,
            strong_etag: None,
            completed: true,
        })
    }
}
#[test]
fn windows_download_verifies_digest_and_never_persists_access_token() {
    for url in ["https://software.download.prss.microsoft.com/dbazure/Win11_25H2_English_x64.iso?t=test-token","https://software-download.microsoft.com/db/Win10_22H2_English_x64v1.iso?t=test-token"]{
        for valid in [true,false]{
            let probe=SequenceProbe::single(baseline_inventory(true));
            let store=FaultyStore::with_launcher();
            let hash=if valid{sha256_hex(IMAGE)}else{"a".repeat(64)};
            let res=velru_core::app::import_custom_url(&probe,&FixedMount,&MicrosoftFixture,&store,url,Some(&hash),true,None);
            if valid{
                let (job,receipt)=res.unwrap();
                assert_eq!(job.state,JobState::Ready);
                assert_eq!(receipt.actual_sha256,hash);
                assert_eq!(receipt.trust_tier,velru_core::verification::TrustTier::IntegrityChecked);
                assert_eq!(store.get(&format!("bootable/images/{}",receipt.generated_name)).unwrap(),IMAGE);
            }else{
                assert_eq!(res.unwrap_err().code,ErrorCode::ImageHashMismatch);
                assert!(!store.files.lock().unwrap().keys().any(|k|k.starts_with("bootable/images/")));
            }
            for (key,bytes) in store.files.lock().unwrap().iter(){
                assert!(!String::from_utf8_lossy(bytes).contains("test-token"),"leaked in {key}");
            }
        }
    }
}
