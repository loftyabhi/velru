use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use velru_core::app::{
    download_curated_release, list_active_catalogue_verified, refresh_signed_catalogue,
};
use velru_core::catalogue::{
    embedded_fixture_catalogue, parse_and_validate_catalogue_manifest,
    parse_and_validate_trust_root, validate_catalogue_manifest_schema, CatalogueFreshness,
    CatalogueTrustContext, CatalogueTrustRoot, SignedCatalogueManifest, CACHE_CATALOGUE_REL,
    CACHE_CATALOGUE_SIG_REL, CACHE_TRUST_ROOT_REL,
};
use velru_core::download::ResumePlan;
use velru_core::error::{ErrorCode, VelruError};
use velru_core::model::{
    Architecture, BlockDeviceSnapshot, BootMode, DevNo, FirmwareMode, Inventory, MemoryInfo,
    MountEntry, RawMountObservation, SecureBootState, TransportKind, VerifiedMount,
    VerifiedUsbSession,
};
use velru_core::policy::{UrlPolicy, EXPECTED_DATA_MOUNTPOINT};
use velru_core::ports::{
    DeviceProbe, DownloadSink, DurableUsbStore, HttpDownloadPort, SignatureVerifierPort,
    StreamTransferOutcome, UsbMountPort,
};
use velru_core::verification::GpgvOutcome;

const KEY_ROOT_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const KEY_CAT_A: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const KEY_CAT_B: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

fn dev(major: u32, minor: u32) -> DevNo {
    DevNo { major, minor }
}

fn clean_inventory() -> Inventory {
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
    }
}

struct MockProbe(Inventory);
impl DeviceProbe for MockProbe {
    fn inventory(&self) -> Result<Inventory, VelruError> {
        Ok(self.0.clone())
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
        Ok(25_000_000_000)
    }
}

#[derive(Default)]
struct MemStore(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);

impl MemStore {
    fn put(&self, rel: &str, bytes: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .insert(rel.to_string(), bytes.to_vec());
    }
    fn get(&self, rel: &str) -> Option<Vec<u8>> {
        self.0.lock().unwrap().get(rel).cloned()
    }
}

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
        let d = g
            .remove(from_rel)
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing"))?;
        g.insert(to_rel.to_string(), d);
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

struct MockCatalogueHttp {
    map: BTreeMap<String, Vec<u8>>,
}

impl HttpDownloadPort for MockCatalogueHttp {
    fn fetch_bounded_bytes(
        &self,
        url: &str,
        _: &UrlPolicy,
        max_bytes: usize,
    ) -> Result<Vec<u8>, VelruError> {
        let b =
            self.map.get(url).cloned().ok_or_else(|| {
                VelruError::new(ErrorCode::NetworkOffline, format!("missing {url}"))
            })?;
        if b.len() > max_bytes {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "metadata exceeds bound",
            ));
        }
        Ok(b)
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
        Err(VelruError::new(
            ErrorCode::NetworkOffline,
            "mock stream blocked",
        ))
    }
}

struct MockSigVerifier;
impl SignatureVerifierPort for MockSigVerifier {
    fn verify_detached(
        &self,
        data: &[u8],
        signature: &[u8],
        _: &[u8],
        pinned_fingerprints: &[&str],
    ) -> Result<GpgvOutcome, VelruError> {
        // Synthetic signature format for pure core tests: `SIG:<FINGERPRINT>:<LEN>`
        let sig_str = std::str::from_utf8(signature)
            .map_err(|_| VelruError::new(ErrorCode::SignatureInvalid, "bad sig"))?;
        let parts: Vec<&str> = sig_str.split(':').collect();
        if parts.len() != 3 || parts[0] != "SIG" || parts[2] != data.len().to_string() {
            return Err(VelruError::new(
                ErrorCode::SignatureInvalid,
                "tampered signature",
            ));
        }
        if !pinned_fingerprints.contains(&parts[1]) {
            return Err(VelruError::new(
                ErrorCode::SignatureInvalid,
                "unpinned signer",
            ));
        }
        Ok(GpgvOutcome {
            signer_fingerprint: parts[1].to_string(),
        })
    }
}

fn synthetic_sig(fp: &str, payload: &[u8]) -> Vec<u8> {
    format!("SIG:{fp}:{}", payload.len()).into_bytes()
}

#[test]
fn p7_01_signed_catalogue_validates_expiry_clock_rollback_and_key_rotation() {
    let now = 1_800_000_000u64;
    let bootstrap_root = CatalogueTrustRoot {
        schema_version: 1,
        root_version: 1,
        published_at_unix: now - 100,
        expires_at_unix: now + 86_400,
        root_key_fingerprints: vec![KEY_ROOT_A.into()],
        catalogue_key_fingerprints: vec![KEY_CAT_A.into()],
        retired_key_fingerprints: vec![],
    };

    // 1. Positive refresh of catalogue v2 signed by KEY_CAT_A.
    let manifest_v2 = SignedCatalogueManifest {
        schema_version: 1,
        catalogue_version: 2,
        published_at_unix: now - 50,
        expires_at_unix: now + 3_600,
        releases: embedded_fixture_catalogue(),
    };
    let cat_v2_bytes = serde_json::to_vec(&manifest_v2).unwrap();
    let cat_v2_sig = synthetic_sig(KEY_CAT_A, &cat_v2_bytes);

    let mut urls = BTreeMap::new();
    urls.insert(
        "https://cat.example.org/catalogue.json".into(),
        cat_v2_bytes.clone(),
    );
    urls.insert(
        "https://cat.example.org/catalogue.json.sig".into(),
        cat_v2_sig,
    );

    let probe = MockProbe(clean_inventory());
    let mounter = MockMount;
    let store = MemStore::default();
    let http = MockCatalogueHttp { map: urls };
    let verifier = MockSigVerifier;

    let rep = refresh_signed_catalogue(
        &probe,
        &mounter,
        &http,
        &verifier,
        &store,
        &bootstrap_root,
        b"root-ring",
        b"cat-ring",
        "https://cat.example.org/catalogue.json",
        "https://cat.example.org/catalogue.json.sig",
        None,
        None,
        Some(now),
    )
    .unwrap();
    assert_eq!(rep.catalogue_version, 2);
    assert_eq!(rep.signer_fingerprint, KEY_CAT_A);
    assert!(!rep.rotated_trust_root);
    assert_eq!(store.get(CACHE_CATALOGUE_REL).unwrap(), cat_v2_bytes);

    // A corrupt cache must not reset the rollback floor during a refresh.
    let saved_sig = store.get(CACHE_CATALOGUE_SIG_REL).unwrap();
    store.put(CACHE_CATALOGUE_SIG_REL, b"bad");
    let error = refresh_signed_catalogue(
        &probe,
        &mounter,
        &http,
        &verifier,
        &store,
        &bootstrap_root,
        b"root-ring",
        b"cat-ring",
        "https://cat.example.org/catalogue.json",
        "https://cat.example.org/catalogue.json.sig",
        None,
        None,
        Some(now),
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::SignatureInvalid);
    assert_eq!(store.get(CACHE_CATALOGUE_SIG_REL).unwrap(), b"bad");
    store.put(CACHE_CATALOGUE_SIG_REL, &saved_sig);

    // 2. Rollback to v1 must be REJECTED and prior v2 cache kept intact!
    let manifest_v1 = SignedCatalogueManifest {
        schema_version: 1,
        catalogue_version: 1,
        published_at_unix: now - 10,
        expires_at_unix: now + 3_600,
        releases: embedded_fixture_catalogue(),
    };
    let cat_v1_bytes = serde_json::to_vec(&manifest_v1).unwrap();
    let mut rollback_urls = BTreeMap::new();
    rollback_urls.insert(
        "https://cat.example.org/catalogue.json".into(),
        cat_v1_bytes.clone(),
    );
    rollback_urls.insert(
        "https://cat.example.org/catalogue.json.sig".into(),
        synthetic_sig(KEY_CAT_A, &cat_v1_bytes),
    );
    let err_rb = refresh_signed_catalogue(
        &probe,
        &mounter,
        &MockCatalogueHttp { map: rollback_urls },
        &verifier,
        &store,
        &bootstrap_root,
        b"root-ring",
        b"cat-ring",
        "https://cat.example.org/catalogue.json",
        "https://cat.example.org/catalogue.json.sig",
        None,
        None,
        Some(now),
    )
    .unwrap_err();
    assert_eq!(err_rb.code, ErrorCode::PolicyRejected);
    assert_eq!(store.get(CACHE_CATALOGUE_REL).unwrap(), cat_v2_bytes);

    // 3. Key rotation: root_v2 signed by KEY_ROOT_A retires KEY_CAT_A and activates KEY_CAT_B.
    let rotated_root = CatalogueTrustRoot {
        schema_version: 1,
        root_version: 2,
        published_at_unix: now,
        expires_at_unix: now + 86_400,
        root_key_fingerprints: vec![KEY_ROOT_A.into()],
        catalogue_key_fingerprints: vec![KEY_CAT_B.into()],
        retired_key_fingerprints: vec![KEY_CAT_A.into()],
    };
    let root_v2_bytes = serde_json::to_vec(&rotated_root).unwrap();
    let root_v2_sig = synthetic_sig(KEY_ROOT_A, &root_v2_bytes);

    let manifest_v3 = SignedCatalogueManifest {
        schema_version: 1,
        catalogue_version: 3,
        published_at_unix: now,
        expires_at_unix: now + 7_200,
        releases: embedded_fixture_catalogue(),
    };
    let cat_v3_bytes = serde_json::to_vec(&manifest_v3).unwrap();

    // 3a. Manifest signed by newly retired KEY_CAT_A fails against rotated root!
    let mut old_key_urls = BTreeMap::new();
    old_key_urls.insert(
        "https://cat.example.org/trust-root.json".into(),
        root_v2_bytes.clone(),
    );
    old_key_urls.insert(
        "https://cat.example.org/trust-root.json.sig".into(),
        root_v2_sig.clone(),
    );
    old_key_urls.insert(
        "https://cat.example.org/catalogue.json".into(),
        cat_v3_bytes.clone(),
    );
    old_key_urls.insert(
        "https://cat.example.org/catalogue.json.sig".into(),
        synthetic_sig(KEY_CAT_A, &cat_v3_bytes),
    );
    let err_retired = refresh_signed_catalogue(
        &probe,
        &mounter,
        &MockCatalogueHttp { map: old_key_urls },
        &verifier,
        &store,
        &bootstrap_root,
        b"root-ring",
        b"cat-ring",
        "https://cat.example.org/catalogue.json",
        "https://cat.example.org/catalogue.json.sig",
        Some((
            "https://cat.example.org/trust-root.json",
            "https://cat.example.org/trust-root.json.sig",
        )),
        None,
        Some(now),
    )
    .unwrap_err();
    assert_eq!(err_retired.code, ErrorCode::SignatureInvalid);
    // Neither trust-root nor catalogue was mutated on failure!
    assert_eq!(store.get(CACHE_CATALOGUE_REL).unwrap(), cat_v2_bytes);

    // 3b. Manifest v3 signed by KEY_CAT_B with rotated root_v2 succeeds cleanly!
    let mut rot_urls = BTreeMap::new();
    rot_urls.insert(
        "https://cat.example.org/trust-root.json".into(),
        root_v2_bytes.clone(),
    );
    rot_urls.insert(
        "https://cat.example.org/trust-root.json.sig".into(),
        root_v2_sig,
    );
    rot_urls.insert(
        "https://cat.example.org/catalogue.json".into(),
        cat_v3_bytes.clone(),
    );
    rot_urls.insert(
        "https://cat.example.org/catalogue.json.sig".into(),
        synthetic_sig(KEY_CAT_B, &cat_v3_bytes),
    );
    let rep3 = refresh_signed_catalogue(
        &probe,
        &mounter,
        &MockCatalogueHttp { map: rot_urls },
        &verifier,
        &store,
        &bootstrap_root,
        b"root-ring",
        b"cat-ring",
        "https://cat.example.org/catalogue.json",
        "https://cat.example.org/catalogue.json.sig",
        Some((
            "https://cat.example.org/trust-root.json",
            "https://cat.example.org/trust-root.json.sig",
        )),
        None,
        Some(now),
    )
    .unwrap();
    assert!(rep3.rotated_trust_root);
    assert_eq!(rep3.root_version, 2);
    assert_eq!(rep3.catalogue_version, 3);
    assert_eq!(rep3.signer_fingerprint, KEY_CAT_B);
    assert_eq!(store.get(CACHE_TRUST_ROOT_REL).unwrap(), root_v2_bytes);

    // 4. Reject expired manifest & invalid clock.
    assert_eq!(
        parse_and_validate_catalogue_manifest(&cat_v3_bytes, 1, now + 8_000)
            .unwrap_err()
            .code,
        ErrorCode::PolicyRejected
    );
    assert_eq!(
        parse_and_validate_catalogue_manifest(&cat_v3_bytes, 1, 100)
            .unwrap_err()
            .code,
        ErrorCode::PolicyRejected
    );
    // Reject trust-root that keeps retired key active.
    let bad_root = CatalogueTrustRoot {
        schema_version: 1,
        root_version: 3,
        published_at_unix: now,
        expires_at_unix: now + 86_400,
        root_key_fingerprints: vec![KEY_ROOT_A.into()],
        catalogue_key_fingerprints: vec![KEY_CAT_A.into()],
        retired_key_fingerprints: vec![KEY_CAT_A.into()],
    };
    assert_eq!(
        parse_and_validate_trust_root(&serde_json::to_vec(&bad_root).unwrap(), None, now)
            .unwrap_err()
            .code,
        ErrorCode::SignatureInvalid
    );
}

#[test]
fn p7_01_expired_cache_stays_browsable_offline_but_blocks_new_smart_downloads() {
    let store = MemStore::default();
    let probe = MockProbe(clean_inventory());
    let mounter = MockMount;

    // Seed an already-expired cached manifest (expired at 1_750_000_000 < current real clock ~1.79e9).
    let expired_root = CatalogueTrustRoot {
        schema_version: 1,
        root_version: 1,
        published_at_unix: 1_740_000_000,
        expires_at_unix: 1_750_000_000,
        root_key_fingerprints: vec![KEY_ROOT_A.into()],
        catalogue_key_fingerprints: vec![KEY_CAT_A.into()],
        retired_key_fingerprints: vec![],
    };
    let expired_manifest = SignedCatalogueManifest {
        schema_version: 1,
        catalogue_version: 4,
        published_at_unix: 1_740_000_000,
        expires_at_unix: 1_750_000_000,
        releases: embedded_fixture_catalogue(),
    };
    let raw_cat = serde_json::to_vec(&expired_manifest).unwrap();
    validate_catalogue_manifest_schema(&raw_cat, 1, None).unwrap();
    store.put(
        CACHE_TRUST_ROOT_REL,
        &serde_json::to_vec(&expired_root).unwrap(),
    );
    store.put(CACHE_CATALOGUE_REL, &raw_cat);

    let trust = CatalogueTrustContext {
        bootstrap_root: &expired_root,
        root_keyring: b"root-ring",
        catalogue_keyring: b"cat-ring",
    };
    let list =
        || list_active_catalogue_verified(&probe, &mounter, &store, &MockSigVerifier, &trust);
    assert_eq!(list().unwrap_err().code, ErrorCode::SignatureInvalid);
    store.put(CACHE_CATALOGUE_SIG_REL, &synthetic_sig(KEY_CAT_B, &raw_cat));
    assert_eq!(list().unwrap_err().code, ErrorCode::SignatureInvalid);
    store.put(CACHE_CATALOGUE_SIG_REL, &synthetic_sig(KEY_CAT_A, &raw_cat));
    // Browsing offline succeeds and flags `Expired` clearly.
    let (freshness, items) = list().unwrap();
    assert!(matches!(
        freshness,
        CatalogueFreshness::Expired {
            catalogue_version: 4,
            ..
        }
    ));
    assert_eq!(items.len(), 4);

    // New curated Smart downloads are blocked when cached catalogue is expired (§6.3)!
    let err = download_curated_release(
        &probe,
        &mounter,
        &MockCatalogueHttp {
            map: BTreeMap::new(),
        },
        &MockSigVerifier,
        &store,
        "debian-live-13.6.0-amd64-standard",
        None,
        None,
        Some(&trust),
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::PolicyRejected);
}

#[test]
fn worker_offline_fallback_with_corrupt_cache() {
    use velru_core::app::sync_catalogue;
    use velru_core::catalogue::live;
    let store = MemStore::default();
    let probe = MockProbe(clean_inventory());
    let root = CatalogueTrustRoot {
        schema_version: 1,
        root_version: 1,
        published_at_unix: 1,
        expires_at_unix: 2_000_000_000,
        root_key_fingerprints: vec![KEY_ROOT_A.into()],
        catalogue_key_fingerprints: vec![KEY_CAT_A.into()],
        retired_key_fingerprints: vec![],
    };
    let trust = CatalogueTrustContext {
        bootstrap_root: &root,
        root_keyring: b"test",
        catalogue_keyring: b"test",
    };
    let list = || {
        list_active_catalogue_verified(&probe, &MockMount, &store, &MockSigVerifier, &trust)
            .unwrap()
    };
    let offline = MockCatalogueHttp {
        map: BTreeMap::new(),
    };
    store.put(live::CACHE, b"corrupt");
    assert_eq!(list().0, CatalogueFreshness::EmbeddedBaseline);
    assert!(sync_catalogue(&probe, &MockMount, &offline, &MockSigVerifier, &store).is_err());
    assert_eq!(store.get(live::CACHE).unwrap(), b"corrupt");
}

#[test]
#[ignore = "set VELRU_WORKER_RESPONSE to a currently valid signed Worker response file"]
fn signed_worker_cache_survives_offline_and_rejects_tampering() {
    use velru_core::app::sync_catalogue;
    use velru_core::catalogue::live;
    let probe = MockProbe(clean_inventory());
    let store = MemStore::default();
    let bytes = std::fs::read(std::env::var_os("VELRU_WORKER_RESPONSE").unwrap()).unwrap();
    let http = MockCatalogueHttp {
        map: BTreeMap::from([(live::ENDPOINT.into(), bytes)]),
    };
    let report = sync_catalogue(&probe, &MockMount, &http, &MockSigVerifier, &store).unwrap();
    let root = CatalogueTrustRoot {
        schema_version: 1,
        root_version: 1,
        published_at_unix: 1,
        expires_at_unix: 2_000_000_000,
        root_key_fingerprints: vec![KEY_ROOT_A.into()],
        catalogue_key_fingerprints: vec![KEY_CAT_A.into()],
        retired_key_fingerprints: vec![],
    };
    let trust = CatalogueTrustContext {
        bootstrap_root: &root,
        root_keyring: b"test",
        catalogue_keyring: b"test",
    };
    let list = || {
        list_active_catalogue_verified(&probe, &MockMount, &store, &MockSigVerifier, &trust)
            .unwrap()
    };
    let cached = store.get(live::CACHE).unwrap();
    let offline = MockCatalogueHttp {
        map: BTreeMap::new(),
    };
    assert!(sync_catalogue(&probe, &MockMount, &offline, &MockSigVerifier, &store).is_err());
    assert_eq!(store.get(live::CACHE).unwrap(), cached);
    let (state, entries) = list();
    assert!(
        matches!(state,CatalogueFreshness::Live{catalogue_version,..} if catalogue_version==report.catalogue_version)
    );
    assert_eq!(entries.len(), report.release_count);
    let (mut envelope, _) = live::verify(&cached).unwrap();
    envelope.manifest_json.push(' ');
    let bad = serde_json::to_vec(&envelope).unwrap();
    let tampered = MockCatalogueHttp {
        map: BTreeMap::from([(live::ENDPOINT.into(), bad.clone())]),
    };
    assert!(sync_catalogue(&probe, &MockMount, &tampered, &MockSigVerifier, &store).is_err());
    assert_eq!(store.get(live::CACHE).unwrap(), cached);
    store.put(live::CACHE, &bad);
    assert_eq!(list().0, CatalogueFreshness::EmbeddedBaseline);
}
