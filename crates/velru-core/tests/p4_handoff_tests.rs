use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use velru_core::app::{download_curated_release, execute_reboot_plan, prepare_boot_plan};
use velru_core::download::{JobRecord, JobState, ResumePlan};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::handoff::{
    build_managed_ventoy_config, create_boot_plan, parse_and_validate_ventoy_json,
    prepare_for_reboot, sync_ventoy_config, BootPlanMode, BootPlanState,
    VELRU_LAUNCHER_ISO_MENU_PATH, VENTOY_BACKUP_REL_PATH, VENTOY_CONFIG_REL_PATH,
};
use velru_core::library::{
    publish_verified_image, CrashInjectionPoint, PublishIntent, PublishPhase,
};
use velru_core::model::{
    Architecture, BlockDeviceSnapshot, BootMode, DevNo, FirmwareMode, Inventory, MemoryInfo,
    MountEntry, RawMountObservation, SecureBootState, TransportKind, VerifiedMount,
    VerifiedUsbSession,
};
use velru_core::policy::{identify_boot_usb, UrlPolicy, EXPECTED_DATA_MOUNTPOINT};
use velru_core::ports::{
    DeviceProbe, DownloadSink, DurableUsbStore, HttpDownloadPort, RebootPort,
    SignatureVerifierPort, StreamTransferOutcome, UsbMountPort,
};
use velru_core::verification::{
    parse_fedora_checksum_txt, GpgvOutcome, ImageReceipt, TrustTier, VerificationMethod,
};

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

fn build_inventory(
    firmware: FirmwareMode,
    secure_boot: SecureBootState,
    part_uuid: &str,
) -> Inventory {
    Inventory {
        architecture: Architecture::X86_64,
        kernel_release: "6.12.117+deb13-amd64".into(),
        cmdline: "boot=live".into(),
        firmware,
        secure_boot,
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
                part_uuid: Some(part_uuid.into()),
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
                part_uuid: Some(part_uuid.into()),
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

#[derive(Default)]
struct MockMount {
    unmount_calls: AtomicUsize,
}

impl UsbMountPort for MockMount {
    fn mount_data_partition(
        &self,
        _: &VerifiedUsbSession,
        mountpoint: &Path,
        rw: bool,
    ) -> Result<RawMountObservation, VelruError> {
        Ok(RawMountObservation {
            mountpoint: mountpoint.to_path_buf(),
            devno: dev(253, 1),
            fstype: "exfat".into(),
            writable: rw,
        })
    }

    fn unmount_data_partition(&self, _: &Path) -> Result<(), VelruError> {
        self.unmount_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn free_bytes(&self, _: &Path) -> Result<u64, VelruError> {
        Ok(20_000_000_000)
    }
}

#[derive(Default)]
struct MemStore {
    files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
}

impl MemStore {
    fn with_launcher_iso() -> Self {
        let s = Self::default();
        s.put("bootable/velru-launcher.iso", b"LAUNCHER-ISO-BASELINE");
        s
    }

    fn put(&self, rel: &str, data: &[u8]) {
        self.files
            .lock()
            .unwrap()
            .insert(rel.to_string(), data.to_vec());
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
        let existing = self
            .files
            .lock()
            .unwrap()
            .get(&self.rel)
            .cloned()
            .unwrap_or_default();
        self.buf = existing[..offset as usize].to_vec();
        Ok(())
    }
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), VelruError> {
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
    fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
        let len = self.buf.len() as u64;
        self.files
            .lock()
            .unwrap()
            .insert(self.rel.clone(), self.buf.clone());
        Ok(len)
    }
    fn is_cancelled(&self) -> bool {
        false
    }
}

impl DurableUsbStore for MemStore {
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
            .ok_or_else(|| VelruError::new(ErrorCode::Io, format!("missing {rel}")))
    }
    fn read_bounded_file(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        rel: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, VelruError> {
        let b = self
            .files
            .lock()
            .unwrap()
            .get(rel)
            .cloned()
            .ok_or_else(|| VelruError::new(ErrorCode::Io, format!("missing {rel}")))?;
        if b.len() > max_bytes {
            return Err(VelruError::new(
                ErrorCode::BootConfigInvalid,
                "file too large",
            ));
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
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing src"))?;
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
        let prefix = format!("{}/", dir_rel.trim_end_matches('/'));
        Ok(self
            .files
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(&prefix))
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
            .ok_or_else(|| VelruError::new(ErrorCode::Io, format!("missing {rel}")))?;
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

#[derive(Default)]
struct MockRebooter {
    called: AtomicBool,
}

impl RebootPort for MockRebooter {
    fn trigger_reboot(&self) -> Result<(), VelruError> {
        self.called.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn trigger_poweroff(&self) -> Result<(), VelruError> {
        self.called.store(true, Ordering::SeqCst);
        Ok(())
    }
}

fn verified_mount(
    inv: &Inventory,
    mounter: &dyn UsbMountPort,
) -> (VerifiedUsbSession, VerifiedMount) {
    let probe = MockProbe(Mutex::new(inv.clone()));
    velru_core::app::ensure_verified_usb_mount(&probe, mounter, false, true).unwrap()
}

fn seed_published_image(
    store: &MemStore,
    session: &VerifiedUsbSession,
    mount: &VerifiedMount,
    image_id: &str,
    bytes: &[u8],
    trust_tier: TrustTier,
    now_unix: u64,
) -> ImageReceipt {
    let part = format!("downloads/{image_id}.part");
    store.put(&part, bytes);
    let sha = sha256_hex(bytes);
    let mut job = JobRecord {
        schema_version: 1,
        job_id: image_id.to_string(),
        release_id: image_id.to_string(),
        source_url_redacted: format!("https://example.org/{image_id}.iso"),
        source_url_fetch: format!("https://example.org/{image_id}.iso"),
        expected_size: Some(bytes.len() as u64),
        expected_sha256: Some(sha),
        strong_etag: None,
        durable_offset: bytes.len() as u64,
        state: JobState::Publishing,
        attempts: 1,
        created_at_unix: now_unix,
        updated_at_unix: now_unix,
        error_code: None,
        error_message: None,
        staging_rel_path: part,
        generated_image_name: None,
        trust_tier: Some(trust_tier),
        verification_method: if trust_tier == TrustTier::PublisherVerified {
            VerificationMethod::OpenPgpChecksumFile
        } else {
            VerificationMethod::None
        },
        signer_fingerprint: None,
        trusted_catalogue_version: Some(1),
        explicit_acknowledgement: trust_tier == TrustTier::Unverified,
        compatibility_evidence_ids: vec![],
        secure_boot_support: None,
        restart_reason: None,
        has_strong_validator: false,
        resolved_origin: None,
    };
    publish_verified_image(
        store,
        session,
        mount,
        &mut job,
        now_unix,
        CrashInjectionPoint::None,
    )
    .unwrap()
}

#[test]
fn p4_01_ventoy_json_validates_preserves_theme_backs_up_and_rejects_unsafe_controls() {
    let inv = build_inventory(FirmwareMode::Uefi, SecureBootState::Enabled, "11111111-01");
    let mounter = MockMount::default();
    let (session, mount) = verified_mount(&inv, &mounter);

    // Reject missing baseline launcher ISO.
    let empty_store = MemStore::default();
    let err = sync_ventoy_config(
        &empty_store,
        &session,
        &mount,
        BootPlanMode::ManualGuided,
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::RecoveryRequired);

    // Reject unsafe VTOY_SECURE_BOOT_POLICY=0 and Win11 bypasses.
    for unsafe_json in [
        r#"{"control":[{"VTOY_SECURE_BOOT_POLICY":"0"}]}"#,
        r#"{"control":[{"VTOY_WIN11_BYPASS_CHECK":"1"}]}"#,
        r#"{"control":[{"VTOY_DEFAULT_SEARCH_ROOT":"/"}]}"#,
    ] {
        let e = parse_and_validate_ventoy_json(unsafe_json.as_bytes()).unwrap_err();
        assert_eq!(e.code, ErrorCode::BootConfigInvalid);
    }

    // Reject traversal in VTOY_DEFAULT_IMAGE.
    assert_eq!(
        build_managed_ventoy_config(None, Some("/bootable/../../etc/passwd.iso"), None)
            .unwrap_err()
            .code,
        ErrorCode::BootConfigInvalid
    );

    // Preserve unrelated user `theme` key and create backup only once.
    let store = MemStore::with_launcher_iso();
    let initial = br#"{"theme":{"file":"/ventoy/theme/theme.txt"},"control":[{"VTOY_DEFAULT_SEARCH_ROOT":"/bootable"},{"VTOY_SECURE_BOOT_POLICY":"1"}]}"#;
    store.put(VENTOY_CONFIG_REL_PATH, initial);

    let rep1 =
        sync_ventoy_config(&store, &session, &mount, BootPlanMode::ManualGuided, None).unwrap();
    assert!(rep1.backup_written);
    assert_eq!(rep1.default_image, VELRU_LAUNCHER_ISO_MENU_PATH);
    assert_eq!(store.get(VENTOY_BACKUP_REL_PATH).unwrap(), initial);

    let updated =
        parse_and_validate_ventoy_json(&store.get(VENTOY_CONFIG_REL_PATH).unwrap()).unwrap();
    assert!(updated.contains_key("theme"));

    let rep2 =
        sync_ventoy_config(&store, &session, &mount, BootPlanMode::ManualGuided, None).unwrap();
    assert!(!rep2.backup_written);
}

#[test]
fn p4_02_boot_plan_and_reboot_gates_prevent_unsafe_or_unconfirmed_reboot() {
    let inv = build_inventory(FirmwareMode::Uefi, SecureBootState::Enabled, "11111111-01");
    let probe = MockProbe(Mutex::new(inv.clone()));
    let mounter = MockMount::default();
    let rebooter = MockRebooter::default();
    let store = MemStore::with_launcher_iso();
    let (session, mount) = verified_mount(&inv, &mounter);

    let custom_bytes = b"CUSTOM-UNVERIFIED-ISO";
    let custom_rec = seed_published_image(
        &store,
        &session,
        &mount,
        "custom-unverified",
        custom_bytes,
        TrustTier::Unverified,
        1000,
    );
    // Unverified custom image must be blocked while Secure Boot is Enabled.
    let err = prepare_boot_plan(
        &probe,
        &mounter,
        &store,
        &custom_rec.image_id,
        BootPlanMode::ManualGuided,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicyRejected);

    // UEFI with Unknown Secure Boot must refuse managed hand-off.
    let mint_bytes = b"MINT-22-3-ISO-FIXTURE";
    let mint_rec = seed_published_image(
        &store,
        &session,
        &mount,
        "mint-22-3",
        mint_bytes,
        TrustTier::PublisherVerified,
        1001,
    );
    let err_unk = create_boot_plan(
        &store,
        &session,
        &mount,
        &mint_rec.image_id,
        FirmwareMode::Uefi,
        SecureBootState::Unknown,
        BootPlanMode::ManualGuided,
        1005,
    )
    .unwrap_err();
    assert_eq!(err_unk.code, ErrorCode::BootConfigInvalid);

    // Publisher verification alone cannot establish strict boot compatibility.
    assert_eq!(
        prepare_boot_plan(
            &probe,
            &mounter,
            &store,
            &mint_rec.image_id,
            BootPlanMode::ManualGuided
        )
        .unwrap_err()
        .code,
        ErrorCode::PolicyRejected
    );
    probe.0.lock().unwrap().secure_boot = SecureBootState::Disabled;
    // The same verified image can be handed off on a system with enforcement disabled.
    let plan = prepare_boot_plan(
        &probe,
        &mounter,
        &store,
        &mint_rec.image_id,
        BootPlanMode::ManualGuided,
    )
    .unwrap();
    assert_eq!(plan.state, BootPlanState::Ready);

    let config: serde_json::Value =
        serde_json::from_slice(&store.get("ventoy/ventoy.json").unwrap()).unwrap();
    assert!(config["menu_alias"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["image"] == plan.menu_entry_path
            && e["alias"]
                .as_str()
                .unwrap()
                .contains(&mint_rec.actual_sha256[..12])));
    assert!(config["menu_alias"]
        .as_array()
        .unwrap()
        .iter()
        .any(
            |e| e["image"] == format!("/bootable/images/{}", custom_rec.generated_name)
                && e["alias"].as_str().unwrap().starts_with("Imported ISO")
        ));
    // Missing --confirm must fail without unmounting or rebooting.
    assert_eq!(
        execute_reboot_plan(
            &probe,
            &mounter,
            &store,
            &rebooter,
            &plan.plan_id,
            false,
            false
        )
        .unwrap_err()
        .code,
        ErrorCode::AcknowledgmentRequired
    );
    assert!(!rebooter.called.load(Ordering::SeqCst));

    // Pending incomplete commit transaction must block reboot.
    let pending_tx = PublishIntent {
        schema_version: 1,
        transaction_id: "tx-pending".into(),
        job_id: "other".into(),
        release_id: "other".into(),
        staging_rel_path: "downloads/other.part".into(),
        target_rel_path: "bootable/images/other.iso".into(),
        receipt_rel_path: "state/receipts/other.json".into(),
        expected_sha256: sha256_hex(b"x"),
        expected_size: 1,
        trust_tier: TrustTier::PublisherVerified,
        verification_method: VerificationMethod::OpenPgpChecksumFile,
        signer_fingerprint: None,
        trusted_catalogue_version: Some(1),
        explicit_acknowledgement: false,
        compatibility_evidence_ids: vec![],
        secure_boot_support: None,
        phase: PublishPhase::ImageMoved,
        created_at_unix: 1000,
    };
    store.put(
        "state/transactions/tx-pending.json",
        &serde_json::to_vec(&pending_tx).unwrap(),
    );
    assert_eq!(
        execute_reboot_plan(
            &probe,
            &mounter,
            &store,
            &rebooter,
            &plan.plan_id,
            true,
            true
        )
        .unwrap_err()
        .code,
        ErrorCode::CommitInterrupted
    );
    store
        .files
        .lock()
        .unwrap()
        .remove("state/transactions/tx-pending.json");

    // Different USB PARTUUID must block reboot.
    *probe.0.lock().unwrap() =
        build_inventory(FirmwareMode::Uefi, SecureBootState::Enabled, "99999999-01");
    assert_eq!(
        prepare_for_reboot(
            &store,
            &identify_boot_usb(&probe.inventory().unwrap()).unwrap(),
            &mount,
            &plan.plan_id,
            true,
            true,
            (plan.firmware, plan.secure_boot),
        )
        .unwrap_err()
        .code,
        ErrorCode::UsbIdentityAmbiguous
    );
    *probe.0.lock().unwrap() = inv.clone();

    assert_eq!(
        execute_reboot_plan(
            &probe,
            &mounter,
            &store,
            &rebooter,
            &plan.plan_id,
            true,
            true
        )
        .unwrap_err()
        .code,
        ErrorCode::BootConfigInvalid
    );
    probe.0.lock().unwrap().secure_boot = SecureBootState::Disabled;
    // --dry-run must pass without changing state or calling reboot/unmount.
    let dry = execute_reboot_plan(
        &probe,
        &mounter,
        &store,
        &rebooter,
        &plan.plan_id,
        true,
        true,
    )
    .unwrap();
    assert_eq!(dry.state, BootPlanState::Ready);
    assert_eq!(mounter.unmount_calls.load(Ordering::SeqCst), 0);
    assert!(!rebooter.called.load(Ordering::SeqCst));

    // Corrupt ISO on disk right before reboot must abort & quarantine!
    let target_rel = format!("bootable/images/{}", plan.generated_name);
    store.put(&target_rel, b"TAMPERED");
    assert_eq!(
        execute_reboot_plan(
            &probe,
            &mounter,
            &store,
            &rebooter,
            &plan.plan_id,
            true,
            false
        )
        .unwrap_err()
        .code,
        ErrorCode::ImageHashMismatch
    );
    assert!(!rebooter.called.load(Ordering::SeqCst));

    // Re-seed valid ISO & create fresh plan, then execute real confirmed reboot.
    let fresh_rec = seed_published_image(
        &store,
        &session,
        &mount,
        "mint-22-3-fresh",
        mint_bytes,
        TrustTier::PublisherVerified,
        1002,
    );
    let plan2 = prepare_boot_plan(
        &probe,
        &mounter,
        &store,
        &fresh_rec.image_id,
        BootPlanMode::ManualGuided,
    )
    .unwrap();
    let exec = execute_reboot_plan(
        &probe,
        &mounter,
        &store,
        &rebooter,
        &plan2.plan_id,
        true,
        false,
    )
    .unwrap();
    assert_eq!(exec.state, BootPlanState::Executed);
    assert_eq!(mounter.unmount_calls.load(Ordering::SeqCst), 1);
    assert!(rebooter.called.load(Ordering::SeqCst));
}

#[test]
fn p4_04_and_p4_05_fedora_clearsign_parser_and_experimental_default_policy() {
    let fedora_checksum = "\
-----BEGIN PGP SIGNED MESSAGE-----\n\
Hash: SHA256\n\
\n\
# Fedora-Workstation-Live-44-1.7.x86_64.iso: 2851612672 bytes\n\
SHA256 (Fedora-Workstation-Live-44-1.7.x86_64.iso) = 1620295f6a00c27c3208f0c00b8ece4eab1ec69b9002152d97488bf26a426ddf\n\
-----BEGIN PGP SIGNATURE-----\n\
fake\n\
-----END PGP SIGNATURE-----\n";

    let parsed =
        parse_fedora_checksum_txt(fedora_checksum, "Fedora-Workstation-Live-44-1.7.x86_64.iso")
            .unwrap();
    assert_eq!(
        parsed,
        "1620295f6a00c27c3208f0c00b8ece4eab1ec69b9002152d97488bf26a426ddf"
    );
    assert_eq!(
        parse_fedora_checksum_txt(fedora_checksum, "other.iso")
            .unwrap_err()
            .code,
        ErrorCode::SignatureInvalid
    );

    struct MockFedoraHttp {
        cs_body: Vec<u8>,
    }
    impl HttpDownloadPort for MockFedoraHttp {
        fn fetch_bounded_bytes(
            &self,
            _: &str,
            _: &UrlPolicy,
            _: usize,
        ) -> Result<Vec<u8>, VelruError> {
            Ok(self.cs_body.clone())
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
            sink.prepare_fresh()?;
            sink.write_chunk(b"mock-fedora")?;
            let written = sink.flush_checkpoint()?;
            Ok(StreamTransferOutcome {
                total_written_bytes: written,
                strong_etag: None,
                completed: true,
            })
        }
    }
    struct MockClearsignVerifier;
    impl SignatureVerifierPort for MockClearsignVerifier {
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
            Err(VelruError::new(
                ErrorCode::SignatureInvalid,
                "unexpected detached",
            ))
        }
        fn verify_clearsigned(
            &self,
            _: &[u8],
            _: &[u8],
            pinned: &[&str],
        ) -> Result<GpgvOutcome, VelruError> {
            Ok(GpgvOutcome {
                signer_fingerprint: pinned[0].to_string(),
            })
        }
    }

    let inv = build_inventory(FirmwareMode::Uefi, SecureBootState::Disabled, "11111111-01");
    let probe = MockProbe(Mutex::new(inv.clone()));
    let mounter = MockMount::default();
    let store = MemStore::with_launcher_iso();
    let http = MockFedoraHttp {
        cs_body: fedora_checksum.as_bytes().to_vec(),
    };
    let verifier = MockClearsignVerifier;
    let dl_err = download_curated_release(
        &probe,
        &mounter,
        &http,
        &verifier,
        &store,
        "fedora-workstation-44-x86_64",
        None,
        None,
        None,
    )
    .unwrap_err();
    assert_eq!(dl_err.code, ErrorCode::ImageHashMismatch);

    // P4-05 ExperimentalPersistentDefault vs ManualGuided rules with Secure Boot Disabled.
    let (session, mount) = verified_mount(&inv, &mounter);
    let custom_off = seed_published_image(
        &store,
        &session,
        &mount,
        "custom-disabled-sb",
        b"CUSTOM-OK-WITH-SB-OFF",
        TrustTier::Unverified,
        1003,
    );
    assert!(prepare_boot_plan(
        &probe,
        &mounter,
        &store,
        &custom_off.image_id,
        BootPlanMode::ManualGuided,
    )
    .is_ok());
    assert_eq!(
        prepare_boot_plan(
            &probe,
            &mounter,
            &store,
            &custom_off.image_id,
            BootPlanMode::ExperimentalPersistentDefault,
        )
        .unwrap_err()
        .code,
        ErrorCode::PolicyRejected
    );

    let ubu_receipt = seed_published_image(
        &store,
        &session,
        &mount,
        "ubuntu-24",
        b"UBUNTU-ISO",
        TrustTier::PublisherVerified,
        1004,
    );
    let exp_plan = prepare_boot_plan(
        &probe,
        &mounter,
        &store,
        &ubu_receipt.image_id,
        BootPlanMode::ExperimentalPersistentDefault,
    )
    .unwrap();
    let expected_menu = format!("/bootable/images/{}", ubu_receipt.generated_name);
    assert_eq!(exp_plan.menu_entry_path, expected_menu);
    let cfg = String::from_utf8(store.get(VENTOY_CONFIG_REL_PATH).unwrap()).unwrap();
    assert!(cfg.contains(&expected_menu));

    // Read-only launcher existence checks stay allowed while writable launcher path guards stay strictly locked.
    assert!(
        velru_core::policy::validate_readable_managed_rel_path("bootable/velru-launcher.iso")
            .is_ok()
    );
    assert_eq!(
        velru_core::policy::validate_managed_rel_path("bootable/velru-launcher.iso")
            .unwrap_err()
            .code,
        ErrorCode::InvalidManagedPath
    );
}

#[test]
fn removal_rejects_a_mismatched_receipt_and_only_deletes_the_selected_iso() {
    use velru_core::app::remove_library_image;
    let inv = build_inventory(FirmwareMode::Uefi, SecureBootState::Disabled, "11111111-01");
    let probe = MockProbe(Mutex::new(inv.clone()));
    let mounter = MockMount::default();
    let store = MemStore::with_launcher_iso();
    let (session, mount) = verified_mount(&inv, &mounter);
    let rec = seed_published_image(
        &store,
        &session,
        &mount,
        "removal-test",
        b"fixture",
        TrustTier::PublisherVerified,
        123,
    );
    let meta = format!("state/receipts/{}.json", rec.image_id);
    let path = format!("bootable/images/{}", rec.generated_name);
    let mut forged = rec.clone();
    forged.generated_name = "../velru-launcher.iso".into();
    store.put(&meta, &serde_json::to_vec(&forged).unwrap());
    assert_eq!(
        remove_library_image(&probe, &mounter, &store, &rec.image_id)
            .unwrap_err()
            .code,
        ErrorCode::InvalidManagedPath
    );
    assert!(store.get(&path).is_some());
    store.put(&meta, &serde_json::to_vec(&rec).unwrap());
    remove_library_image(&probe, &mounter, &store, &rec.image_id).unwrap();
    assert!(store.get(&path).is_none());
    assert!(store.get(&meta).is_none());
    assert!(store.get("bootable/velru-launcher.iso").is_some());
}

#[test]
fn p16_confirm_once_revalidate_and_export_fixture() {
    let mut inv = build_inventory(FirmwareMode::Uefi, SecureBootState::Disabled, "11111111-01");
    // Optional disposable fixture for the QEMU integration harness.
    let fixture = std::env::var_os("VELRU_P16_FIXTURE").map(std::path::PathBuf::from);
    let bytes = if let Some(dir) = &fixture {
        let uuid = std::fs::read_to_string(dir.join("uuid")).unwrap();
        for b in &mut inv.blocks {
            if b.fs_uuid.as_deref() == Some("1234-5678") {
                b.fs_uuid = Some(uuid.trim().to_string());
            }
        }
        std::fs::read(dir.join("installer.iso")).unwrap()
    } else {
        b"P16 boot test".to_vec()
    };
    let probe = MockProbe(Mutex::new(inv.clone()));
    let mounter = MockMount::default();
    let store = MemStore::with_launcher_iso();
    let (session, mount) = verified_mount(&inv, &mounter);
    let rec = seed_published_image(
        &store,
        &session,
        &mount,
        "debian-installer",
        &bytes,
        TrustTier::Unverified,
        1001,
    );
    let prepare = || {
        prepare_boot_plan(
            &probe,
            &mounter,
            &store,
            &rec.image_id,
            BootPlanMode::BootOnce,
        )
    };
    let plan = prepare().unwrap();
    let ticket = "ventoy/velru-once.env";
    let menu = "ventoy/ventoy_grub.cfg";
    let config = "ventoy/ventoy.json";
    let power = MockRebooter::default();
    assert!(store.get(ticket).is_none());
    let run = |confirm, dry| {
        execute_reboot_plan(
            &probe,
            &mounter,
            &store,
            &power,
            &plan.plan_id,
            confirm,
            dry,
        )
    };
    assert!(run(false, false).is_err());
    run(true, true).unwrap();
    assert!(store.get(ticket).is_none());
    let target = format!("bootable/images/{}", rec.generated_name);
    store.put(&target, b"changed");
    assert!(run(true, false).is_err());
    assert!(store.get(ticket).is_none());
    store.put(&target, &bytes);
    run(true, false).unwrap();
    assert!(power.called.load(Ordering::SeqCst));
    assert!(run(true, false).is_err());
    let cfg = String::from_utf8(store.get(config).unwrap()).unwrap();
    assert!(cfg.contains("F6>0") && !cfg.contains(&rec.generated_name));
    let raw = store.get(ticket).unwrap();
    assert_eq!(raw.len(), 1024);
    let token = std::str::from_utf8(&raw)
        .unwrap()
        .lines()
        .find_map(|s| s.strip_prefix("velru_pending="))
        .unwrap();
    assert_eq!(token.len(), 64);
    let script = String::from_utf8(store.get(menu).unwrap()).unwrap();
    assert!(script.contains(token) && script.contains(&plan.menu_entry_path));
    assert!(script.find("save_env").unwrap() < script.find("iso_common_menuentry").unwrap());
    if let Some(dir) = fixture {
        for file in [menu, ticket, config] {
            std::fs::write(
                dir.join(file.strip_prefix("ventoy/").unwrap()),
                store.get(file).unwrap(),
            )
            .unwrap();
        }
        std::fs::write(dir.join("name"), &rec.generated_name).unwrap();
    }
    store.put(menu, b"custom menu");
    assert!(prepare().is_err());
    assert_eq!(store.get(menu).unwrap(), b"custom menu");
}

#[test]
fn p16_cancel_after_unmount_invalidates_ticket() {
    struct Cancelled;
    impl RebootPort for Cancelled {
        fn trigger_reboot(&self) -> Result<(), VelruError> {
            Err(VelruError::new(ErrorCode::CommitInterrupted, "cancelled"))
        }
        fn trigger_poweroff(&self) -> Result<(), VelruError> {
            unreachable!()
        }
    }
    let inv = build_inventory(FirmwareMode::Uefi, SecureBootState::Disabled, "11111111-01");
    let probe = MockProbe(Mutex::new(inv.clone()));
    let mounter = MockMount::default();
    let store = MemStore::with_launcher_iso();
    let (session, mount) = verified_mount(&inv, &mounter);
    let rec = seed_published_image(
        &store,
        &session,
        &mount,
        "installer",
        b"iso",
        TrustTier::PublisherVerified,
        1001,
    );
    let plan = prepare_boot_plan(
        &probe,
        &mounter,
        &store,
        &rec.image_id,
        BootPlanMode::BootOnce,
    )
    .unwrap();
    let err = execute_reboot_plan(
        &probe,
        &mounter,
        &store,
        &Cancelled,
        &plan.plan_id,
        true,
        false,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::CommitInterrupted);
    let ticket = String::from_utf8(store.get("ventoy/velru-once.env").unwrap()).unwrap();
    assert!(ticket.contains("velru_pending=spent"));
}

#[test]
fn issue_42_late_cancel_preserves_saved_image_and_verify_detects_tampering() {
    let inv = build_inventory(FirmwareMode::Uefi, SecureBootState::Disabled, "11111111-01");
    let probe = MockProbe(Mutex::new(inv.clone()));
    let mounter = MockMount::default();
    let store = MemStore::with_launcher_iso();
    let (session, mount) = verified_mount(&inv, &mounter);
    let id = "release-123";
    let rec = seed_published_image(
        &store,
        &session,
        &mount,
        id,
        b"good",
        TrustTier::PublisherVerified,
        100,
    );
    let cancel = || velru_core::app::cancel_job(&probe, &mounter, &store, id);
    let ready = cancel().unwrap();
    assert_eq!(ready.state, JobState::Ready);
    assert!(velru_core::app::matches_ready_receipt(&ready, &rec));
    let mut mismatched = rec.clone();
    mismatched.actual_sha256 = "0".repeat(64);
    assert!(!velru_core::app::matches_ready_receipt(&ready, &mismatched));
    let mut mismatched = rec.clone();
    mismatched.release_id = "another-release".into();
    assert!(!velru_core::app::matches_ready_receipt(&ready, &mismatched));
    let target = format!("bootable/images/{}", rec.generated_name);
    assert_eq!(store.get(&target).unwrap(), b"good");
    store.put(&target, b"evil");
    assert_eq!(cancel().unwrap().state, JobState::Ready);
    assert_eq!(
        velru_core::library::verify_library_image(&store, &session, &mount, &rec.image_id)
            .unwrap_err()
            .code,
        ErrorCode::ImageHashMismatch
    );
}
