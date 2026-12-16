use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use velru_core::catalogue::{
    assess_compatibility, embedded_fixture_catalogue, validate_release_entry, CompatibilitySupport,
};
use velru_core::download::{
    evaluate_http_response, parse_content_range, plan_resume, ContentRange, HttpResponseAction,
    JobRecord, JobState, ResumePlan,
};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::library::{
    persist_job, publish_verified_image, reconcile_transactions, verify_library_image,
    CrashInjectionPoint, PublishPhase,
};
use velru_core::model::{
    Architecture, BlockDeviceSnapshot, BootMode, DevNo, FirmwareMode, Inventory, MemoryInfo,
    MountEntry, RawMountObservation, SecureBootState, TransportKind, VerifiedMount,
    VerifiedUsbSession,
};
use velru_core::policy::{
    identify_boot_usb, redact_url_for_log, validate_resolved_ips, validate_url, UrlPolicy,
    EXPECTED_DATA_MOUNTPOINT,
};
use velru_core::ports::{DownloadSink, DurableUsbStore};
use velru_core::verification::{
    parse_gpgv_status, parse_sha256sum_txt, TrustTier, VerificationMethod,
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

fn test_inventory_and_mount() -> (Inventory, VerifiedUsbSession, VerifiedMount) {
    let inv = Inventory {
        architecture: Architecture::X86_64,
        kernel_release: "6.12.117+deb13-amd64".into(),
        cmdline: "boot=live".into(),
        firmware: FirmwareMode::Uefi,
        secure_boot: SecureBootState::Enabled,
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
    };
    let session = identify_boot_usb(&inv).unwrap();
    // Use public recovery flow? Construct VerifiedMount indirectly via ensure_verified_usb_mount.
    struct StaticProbe(Inventory);
    impl velru_core::ports::DeviceProbe for StaticProbe {
        fn inventory(&self) -> Result<Inventory, VelruError> {
            Ok(self.0.clone())
        }
    }
    struct DummyMount;
    impl velru_core::ports::UsbMountPort for DummyMount {
        fn mount_data_partition(
            &self,
            _: &VerifiedUsbSession,
            p: &std::path::Path,
            rw: bool,
        ) -> Result<RawMountObservation, VelruError> {
            Ok(RawMountObservation {
                mountpoint: p.to_path_buf(),
                devno: dev(253, 1),
                fstype: "exfat".into(),
                writable: rw,
            })
        }
        fn unmount_data_partition(&self, _: &std::path::Path) -> Result<(), VelruError> {
            Ok(())
        }
        fn free_bytes(&self, _: &std::path::Path) -> Result<u64, VelruError> {
            Ok(10_000_000_000)
        }
    }
    let (sess, mount) = velru_core::app::ensure_verified_usb_mount(
        &StaticProbe(inv.clone()),
        &DummyMount,
        false,
        true,
    )
    .unwrap();
    let _ = session;
    (inv, sess, mount)
}

#[derive(Default, Clone)]
struct MemUsbStore {
    files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
}

impl DurableUsbStore for MemUsbStore {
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
            .map(|b| b.len() as u64)
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing file"))
    }

    fn read_bounded_file(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        rel: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, VelruError> {
        let map = self.files.lock().unwrap();
        let data = map
            .get(rel)
            .ok_or_else(|| VelruError::new(ErrorCode::Io, format!("missing {rel}")))?;
        if data.len() > max_bytes {
            return Err(VelruError::new(ErrorCode::PolicyRejected, "too large"));
        }
        Ok(data.clone())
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
            .insert(rel.into(), bytes.to_vec());
        Ok(())
    }

    fn rename_and_sync(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        from_rel: &str,
        to_rel: &str,
    ) -> Result<(), VelruError> {
        let mut map = self.files.lock().unwrap();
        let data = map
            .remove(from_rel)
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing source"))?;
        map.insert(to_rel.into(), data);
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
        let prefix = format!("{dir_rel}/");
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
        let map = self.files.lock().unwrap();
        let bytes = map
            .get(rel)
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing for hash"))?;
        Ok((bytes.len() as u64, sha256_hex(bytes)))
    }

    fn open_staging_sink(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        _: &str,
    ) -> Result<Box<dyn DownloadSink>, VelruError> {
        unreachable!("unused in direct crash tests")
    }
}

#[test]
fn catalogue_fixture_validates_and_separates_supported_from_untested() {
    let (mut inv, _, _) = test_inventory_and_mount();
    let releases = embedded_fixture_catalogue();
    assert_eq!(releases.len(), 4);

    let debian = &releases[0];
    let mint = &releases[1];
    let ubuntu = &releases[2];
    let fedora = &releases[3];
    assert_eq!(
        assess_compatibility(&inv, debian).verdict,
        CompatibilitySupport::Supported
    );
    // test_inventory_and_mount() has 4_096_000 KiB (~4000 MiB): Untested for 2048 MiB distros, Incompatible for 4096 MiB Ubuntu.
    for rel in [mint, fedora] {
        assert_eq!(
            assess_compatibility(&inv, rel).verdict,
            CompatibilitySupport::Untested
        );
    }
    assert_eq!(
        assess_compatibility(&inv, ubuntu).verdict,
        CompatibilitySupport::Incompatible
    );
    inv.memory.total_kib = 8 * 1024 * 1024;
    assert_eq!(
        assess_compatibility(&inv, ubuntu).verdict,
        CompatibilitySupport::Untested
    );

    inv.secure_boot = SecureBootState::Unknown;
    assert_eq!(
        assess_compatibility(&inv, debian).verdict,
        CompatibilitySupport::Untested
    );

    inv.memory.total_kib = 1024 * 1024; // 1 GiB < 2 GiB minimum
    assert_eq!(
        assess_compatibility(&inv, mint).verdict,
        CompatibilitySupport::Incompatible
    );

    // Incomplete or mutable fixtures must always be rejected.
    let mut bad = mint.clone();
    bad.version = "latest".into();
    assert!(validate_release_entry(&bad).is_err());

    let mut bad_sha = debian.clone();
    bad_sha.image.sha256 = Some("not-a-sha".into());
    assert!(validate_release_entry(&bad_sha).is_err());
}

#[test]
fn url_policy_blocks_ssrf_credentials_http_and_redacts_tokens() {
    let pub_policy = UrlPolicy::StrictPublicHttps;
    assert!(validate_url("https://mirrors.edge.kernel.org/mint.iso", &pub_policy).is_ok());

    for bad in [
        "http://mirrors.edge.kernel.org/mint.iso",
        "file:///etc/passwd",
        "https://user:pass@example.org/mint.iso",
        "https://127.0.0.1/mint.iso",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/mint.iso",
        "https://192.168.1.10/mint.iso",
        "https://[::ffff:127.0.0.1]/mint.iso",
        "https://localhost/mint.iso",
        "https://server.local/mint.iso",
    ] {
        assert!(validate_url(bad, &pub_policy).is_err(), "must reject {bad}");
    }

    assert!(validate_resolved_ips(&["10.1.2.3".parse().unwrap()], &pub_policy).is_err());
    assert!(validate_resolved_ips(&["93.184.216.34".parse().unwrap()], &pub_policy).is_ok());
    assert_eq!(
        redact_url_for_log("https://user:pw@cdn.example.org/os.iso?token=secret#top"),
        "https://cdn.example.org/os.iso"
    );
}

#[test]
fn http_range_and_resume_state_machine_handles_206_200_416_and_validators() {
    assert_eq!(
        parse_content_range("bytes 100-199/500").unwrap(),
        ContentRange::Bytes {
            start: 100,
            end: 199,
            total: Some(500)
        }
    );
    assert_eq!(
        parse_content_range("bytes */500").unwrap(),
        ContentRange::Unsatisfied { total: Some(500) }
    );

    let mut job = JobRecord {
        schema_version: 1,
        job_id: "j1".into(),
        release_id: "mint-22".into(),
        source_url_redacted: "https://example.org/mint.iso".into(),
        source_url_fetch: "https://example.org/mint.iso".into(),
        expected_size: Some(500),
        expected_sha256: None,
        strong_etag: Some("W/\"weak\"".into()),
        durable_offset: 100,
        state: JobState::Paused,
        attempts: 1,
        created_at_unix: 1,
        updated_at_unix: 1,
        error_code: None,
        error_message: None,
        staging_rel_path: "downloads/j1.part".into(),
        generated_image_name: None,
        trust_tier: Some(TrustTier::PublisherVerified),
        verification_method: VerificationMethod::OpenPgpChecksumFile,
        signer_fingerprint: None,
        trusted_catalogue_version: Some(1),
        explicit_acknowledgement: false,
        compatibility_evidence_ids: vec![],
        secure_boot_support: None,
        restart_reason: None,
        has_strong_validator: false,
        resolved_origin: None,
    };
    // Weak ETag must refuse unsafe splice and restart from 0.
    assert_eq!(plan_resume(&job, 100), ResumePlan::FreshStart);

    // Strong ETag resumes safely at min(on_disk, durable_offset).
    job.strong_etag = Some("\"strong-v1\"".into());
    let plan = plan_resume(&job, 150);
    assert_eq!(
        plan,
        ResumePlan::ResumeRange {
            offset: 100,
            if_range_etag: "\"strong-v1\"".into()
        }
    );

    // Valid 206 resumes at 100.
    assert!(matches!(
        evaluate_http_response(
            &plan,
            206,
            Some("\"strong-v1\""),
            Some("bytes 100-499/500"),
            Some(400),
            Some(500),
            150
        )
        .unwrap(),
        HttpResponseAction::AppendFromOffset { offset: 100, .. }
    ));

    // Ignored Range -> 200 OK MUST truncate to 0, never append.
    assert!(matches!(
        evaluate_http_response(
            &plan,
            200,
            Some("\"strong-v2\""),
            None,
            Some(500),
            Some(500),
            150
        )
        .unwrap(),
        HttpResponseAction::TruncateAndWriteFromZero { .. }
    ));

    // Changed ETag on 206 -> reject.
    assert_eq!(
        evaluate_http_response(
            &plan,
            206,
            Some("\"changed\""),
            Some("bytes 100-499/500"),
            Some(400),
            Some(500),
            150
        )
        .unwrap_err()
        .code,
        ErrorCode::HttpRangeInvalid
    );

    // 416 matching complete expected size -> verify from disk.
    assert_eq!(
        evaluate_http_response(&plan, 416, None, Some("bytes */500"), None, Some(500), 500)
            .unwrap(),
        HttpResponseAction::AlreadyCompleteVerify
    );
}

#[test]
fn mint_checksum_and_gpgv_status_parsers_enforce_pinned_identity() {
    let txt = "a081ab202cfda17f6924128dbd2de8b63518ac0531bcfe3f1a1b88097c459bd4 *linuxmint-22.3-cinnamon-64bit.iso\n";
    assert_eq!(
        parse_sha256sum_txt(txt, "linuxmint-22.3-cinnamon-64bit.iso").unwrap(),
        "a081ab202cfda17f6924128dbd2de8b63518ac0531bcfe3f1a1b88097c459bd4"
    );
    assert!(parse_sha256sum_txt(txt, "other.iso").is_err());

    let pin = "27DEB15644C6B3CF3BD7D291300F846BA25BAE09";
    let ok_status = "\
[GNUPG:] NEWSIG\n\
[GNUPG:] GOODSIG 300F846BA25BAE09 Linux Mint\n\
[GNUPG:] VALIDSIG 27DEB15644C6B3CF3BD7D291300F846BA25BAE09 2026-01-11 1768138182 0 4 0 1 10 00 27DEB15644C6B3CF3BD7D291300F846BA25BAE09\n";
    assert_eq!(
        parse_gpgv_status(Some(0), ok_status, &[pin])
            .unwrap()
            .signer_fingerprint,
        pin
    );

    // Exit 0 without GOODSIG+VALIDSIG must fail.
    assert_eq!(
        parse_gpgv_status(Some(0), "[GNUPG:] NEWSIG\n", &[pin])
            .unwrap_err()
            .code,
        ErrorCode::SignatureInvalid
    );
    // Unpinned signer key must fail even with GOODSIG+VALIDSIG.
    assert_eq!(
        parse_gpgv_status(
            Some(0),
            ok_status,
            &["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"]
        )
        .unwrap_err()
        .code,
        ErrorCode::SignatureInvalid
    );
    // REVKEYSIG must fail immediately.
    assert!(parse_gpgv_status(
        Some(0),
        &format!("{ok_status}[GNUPG:] REVKEYSIG 300F846BA25BAE09\n"),
        &[pin]
    )
    .is_err());
}

#[test]
fn durable_publish_recovers_from_crash_at_every_commit_boundary() {
    let (_, session, mount) = test_inventory_and_mount();
    let payload = b"synthetic-iso-bytes-for-p3-05-crash-recovery";
    let digest = sha256_hex(payload);

    let make_job = || JobRecord {
        schema_version: 1,
        job_id: "mint-job".into(),
        release_id: "linuxmint-22.3-cinnamon-x86_64".into(),
        source_url_redacted: "https://example.org/mint.iso".into(),
        source_url_fetch: "https://example.org/mint.iso".into(),
        expected_size: Some(payload.len() as u64),
        expected_sha256: Some(digest.clone()),
        strong_etag: None,
        durable_offset: payload.len() as u64,
        state: JobState::Verifying,
        attempts: 1,
        created_at_unix: 100,
        updated_at_unix: 100,
        error_code: None,
        error_message: None,
        staging_rel_path: "downloads/mint-job.part".into(),
        generated_image_name: None,
        trust_tier: Some(TrustTier::PublisherVerified),
        verification_method: VerificationMethod::OpenPgpChecksumFile,
        signer_fingerprint: Some("27DEB15644C6B3CF3BD7D291300F846BA25BAE09".into()),
        trusted_catalogue_version: Some(1),
        explicit_acknowledgement: false,
        compatibility_evidence_ids: vec![],
        secure_boot_support: None,
        restart_reason: None,
        has_strong_validator: false,
        resolved_origin: None,
    };

    // 1. Crash after Prepared: staging remains intact, target is NOT exposed.
    let store1 = MemUsbStore::default();
    store1
        .write_atomic_fsync(&session, &mount, "downloads/mint-job.part", payload)
        .unwrap();
    let mut job1 = make_job();
    assert_eq!(
        publish_verified_image(
            &store1,
            &session,
            &mount,
            &mut job1,
            200,
            CrashInjectionPoint::AfterIntentPrepared
        )
        .unwrap_err()
        .code,
        ErrorCode::CommitInterrupted
    );
    let rec1 = reconcile_transactions(&store1, &session, &mount, 201).unwrap();
    assert_eq!(rec1.pending_resumable, vec!["mint-job"]);
    assert!(store1
        .list_managed_rel_paths(&session, &mount, "bootable/images")
        .unwrap()
        .is_empty());

    // 2. Crash after ImageMoved (before ReceiptWritten): reconcile verifies SHA-256 and finishes commit!
    let store2 = MemUsbStore::default();
    store2
        .write_atomic_fsync(&session, &mount, "downloads/mint-job.part", payload)
        .unwrap();
    let mut job2 = make_job();
    assert_eq!(
        publish_verified_image(
            &store2,
            &session,
            &mount,
            &mut job2,
            200,
            CrashInjectionPoint::AfterImageMoved
        )
        .unwrap_err()
        .code,
        ErrorCode::CommitInterrupted
    );
    let rec2 = reconcile_transactions(&store2, &session, &mount, 202).unwrap();
    assert_eq!(rec2.completed, vec!["tx-mint-job"]);
    let img_rel = store2
        .list_managed_rel_paths(&session, &mount, "bootable/images")
        .unwrap()[0]
        .clone();
    let img_id = img_rel
        .strip_prefix("bootable/images/")
        .unwrap()
        .trim_end_matches(".iso");
    let verified = verify_library_image(&store2, &session, &mount, img_id).unwrap();
    assert_eq!(verified.actual_sha256, digest);

    // 3. Corrupt image after ImageMoved: reconcile quarantines and rejects.
    let store3 = MemUsbStore::default();
    store3
        .write_atomic_fsync(&session, &mount, "downloads/mint-job.part", payload)
        .unwrap();
    let mut job3 = make_job();
    let _ = publish_verified_image(
        &store3,
        &session,
        &mount,
        &mut job3,
        200,
        CrashInjectionPoint::AfterImageMoved,
    );
    let target_name = store3
        .list_managed_rel_paths(&session, &mount, "bootable/images")
        .unwrap()[0]
        .clone();
    store3
        .write_atomic_fsync(&session, &mount, &target_name, b"corrupted-iso")
        .unwrap();
    let rec3 = reconcile_transactions(&store3, &session, &mount, 203).unwrap();
    assert_eq!(rec3.quarantined, vec!["quarantine/tx-mint-job.bad"]);
    assert!(store3
        .list_managed_rel_paths(&session, &mount, "bootable/images")
        .unwrap()
        .is_empty());

    // 4. Crash after ReceiptWritten completes cleanly.
    let store4 = MemUsbStore::default();
    store4
        .write_atomic_fsync(&session, &mount, "downloads/mint-job.part", payload)
        .unwrap();
    let mut job4 = make_job();
    assert_eq!(
        publish_verified_image(
            &store4,
            &session,
            &mount,
            &mut job4,
            200,
            CrashInjectionPoint::AfterReceiptWritten
        )
        .unwrap_err()
        .code,
        ErrorCode::CommitInterrupted
    );
    let rec4 = reconcile_transactions(&store4, &session, &mount, 204).unwrap();
    assert_eq!(rec4.completed, vec!["tx-mint-job"]);

    // 5. Custom unverified image without explicit acknowledgement is blocked (`P3-06`).
    let mut custom = make_job();
    custom.trust_tier = Some(TrustTier::Unverified);
    custom.verification_method = VerificationMethod::None;
    custom.explicit_acknowledgement = false;
    persist_job(&store4, &session, &mount, &custom).unwrap();
    store4
        .write_atomic_fsync(&session, &mount, "downloads/mint-job.part", payload)
        .unwrap();
    assert_eq!(
        publish_verified_image(
            &store4,
            &session,
            &mount,
            &mut custom,
            205,
            CrashInjectionPoint::None
        )
        .unwrap_err()
        .code,
        ErrorCode::AcknowledgmentRequired
    );
    assert_eq!(PublishPhase::Prepared as u8, PublishPhase::Prepared as u8);
}
