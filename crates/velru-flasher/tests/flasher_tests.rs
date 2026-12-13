use std::fs;

use sha2::{Digest, Sha256};
use slint::ComponentHandle;
use velru_core::error::{ErrorCode, VelruError};
use velru_core::handoff::parse_and_validate_ventoy_json;
use velru_core::model::UsbIdentityMarker;
use velru_core::ports::SignatureVerifierPort;
use velru_core::verification::GpgvOutcome;
use velru_flasher::engine::{
    filter_safe_usb_targets, is_safe_usb_target, parse_and_verify_signed_release_manifest,
    validate_artifact_url_and_sha, validate_release_manifest, validate_ventoy_and_iso_artifacts,
    verify_file_sha256, verify_stable_target, versioned_manifest_url, write_managed_usb_payload,
    ReleaseManifest, UsbDrive, EMBEDDED_VENTOY_JSON, MIN_USB_TARGET_BYTES, VELRU_VERSION,
    VENTOY_LINUX_SHA256, VENTOY_LINUX_URL, VENTOY_VERSION, VENTOY_WINDOWS_SHA256,
    VENTOY_WINDOWS_URL,
};
use velru_flasher::{FlashData, FlashTheme, FlashWindow};

fn make_drive(path: &str, transport: &str, removable: bool, sys: bool, size: u64) -> UsbDrive {
    UsbDrive {
        device_path: path.to_string(),
        kname: path.trim_start_matches("/dev/").to_string(),
        vendor: "SanDisk".to_string(),
        model: "Ultra USB 3.0".to_string(),
        size_bytes: size,
        transport: transport.to_string(),
        removable,
        has_system_mount: sys,
        mountpoints: if sys { vec!["/".to_string()] } else { vec![] },
    }
}

#[test]
fn rejects_internal_system_non_usb_and_undersized_drives() {
    let nvme = make_drive(
        "/dev/nvme0n1",
        "nvme",
        false,
        true,
        512 * 1024 * 1024 * 1024,
    );
    let sata_ext = make_drive("/dev/sda", "sata", false, false, 128 * 1024 * 1024 * 1024);
    let sys_usb = make_drive("/dev/sdb", "usb", true, true, 32 * 1024 * 1024 * 1024);
    let tiny_usb = make_drive("/dev/sdc", "usb", true, false, MIN_USB_TARGET_BYTES - 1);
    let good_usb = make_drive("/dev/sdd", "usb", true, false, 32 * 1024 * 1024 * 1024);

    assert_eq!(
        is_safe_usb_target(&nvme).unwrap_err().code,
        ErrorCode::InternalStoragePolicyFailed
    );
    assert_eq!(
        is_safe_usb_target(&sata_ext).unwrap_err().code,
        ErrorCode::InternalStoragePolicyFailed
    );
    assert_eq!(
        is_safe_usb_target(&sys_usb).unwrap_err().code,
        ErrorCode::InternalStoragePolicyFailed
    );
    assert_eq!(
        is_safe_usb_target(&tiny_usb).unwrap_err().code,
        ErrorCode::StorageFull
    );
    assert!(is_safe_usb_target(&good_usb).is_ok());

    let filtered = filter_safe_usb_targets(vec![nvme, sata_ext, sys_usb, tiny_usb, good_usb]);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].device_path, "/dev/sdd");
}

#[test]
fn validates_urls_hashes_and_commits_managed_usb_payload_with_readback() {
    let good_sha = "a".repeat(64);
    assert!(validate_artifact_url_and_sha("https://example.org/velru.iso", &good_sha).is_ok());
    assert!(validate_artifact_url_and_sha("http://example.org/velru.iso", &good_sha).is_err());
    assert!(validate_artifact_url_and_sha("https://127.0.0.1/velru.iso", &good_sha).is_err());
    assert!(validate_artifact_url_and_sha("https://example.org/velru.iso", "short").is_err());

    let tmp = std::env::temp_dir().join(format!("velru-flasher-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("mkdir tmp");
    let src_iso = tmp.join("velru-launcher.iso");
    let usb_root = tmp.join("usb_mount");
    fs::create_dir_all(&usb_root).expect("mkdir usb_mount");

    let sample_bytes = b"velru-p8-test-iso-payload-0123456789";
    fs::write(&src_iso, sample_bytes).expect("write iso");
    let digest = format!("{:x}", Sha256::digest(sample_bytes));

    // Reject wrong checksum
    assert_eq!(
        verify_file_sha256(&src_iso, &"0".repeat(64))
            .unwrap_err()
            .code,
        ErrorCode::ImageHashMismatch
    );

    // Stage USB payload and verify marker + ventoy.json + ISO readback
    write_managed_usb_payload(
        &usb_root,
        &src_iso,
        &digest,
        EMBEDDED_VENTOY_JSON,
        "velru-test-marker",
        Some("part-123"),
    )
    .expect("commit usb payload");

    let copied_iso = usb_root.join("bootable/velru-launcher.iso");
    assert_eq!(verify_file_sha256(&copied_iso, &digest).unwrap(), digest);

    let vjson_bytes = fs::read(usb_root.join("ventoy/ventoy.json")).expect("read ventoy.json");
    assert!(parse_and_validate_ventoy_json(&vjson_bytes).is_ok());

    let marker_raw = fs::read(usb_root.join("state/usb-identity.json")).expect("read marker");
    let marker: UsbIdentityMarker = serde_json::from_slice(&marker_raw).expect("parse marker");
    assert_eq!(marker.schema_version, 1);
    assert_eq!(marker.marker_id, "velru-test-marker");
    assert_eq!(marker.expected_part_uuid.as_deref(), Some("part-123"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn flasher_slint_window_initializes_cleanly_in_light_and_dark() {
    i_slint_backend_testing::init_no_event_loop();
    let window = FlashWindow::new().expect("FlashWindow");
    let theme = window.global::<FlashTheme>();
    let data = window.global::<FlashData>();
    assert!(!theme.get_dark());
    window.set_dark_mode(true);
    assert!(theme.get_dark());
    assert!(!data.get_can_start());
}

struct StubVerifier;
impl SignatureVerifierPort for StubVerifier {
    fn verify_detached(
        &self,
        _data: &[u8],
        sig: &[u8],
        _keyring: &[u8],
        _fps: &[&str],
    ) -> Result<GpgvOutcome, VelruError> {
        if sig == b"valid-sig" {
            Ok(GpgvOutcome {
                signer_fingerprint: "AABBCCDD".into(),
            })
        } else {
            Err(VelruError::new(ErrorCode::SignatureInvalid, "bad sig"))
        }
    }
}

#[test]
fn p10_01_stable_target_revalidation_and_artifact_digest_boundary_checks() {
    let expected = make_drive("/dev/sdb", "usb", true, false, 32 * 1024 * 1024 * 1024);

    // Reject missing/disconnected drive
    assert_eq!(
        verify_stable_target(&expected, &[]).unwrap_err().code,
        ErrorCode::UsbIdentityMissing
    );

    // Reject ambiguous duplicate match
    assert_eq!(
        verify_stable_target(&expected, &[expected.clone(), expected.clone()])
            .unwrap_err()
            .code,
        ErrorCode::UsbIdentityAmbiguous
    );

    // Reject swapped hardware (same path, different capacity/vendor)
    let mut swapped = expected.clone();
    swapped.size_bytes = 64 * 1024 * 1024 * 1024;
    assert_eq!(
        verify_stable_target(&expected, &[swapped])
            .unwrap_err()
            .code,
        ErrorCode::UsbRemoved
    );

    // Reject newly mounted system partition
    let mut mounted = expected.clone();
    mounted.has_system_mount = true;
    assert_eq!(
        verify_stable_target(&expected, &[mounted])
            .unwrap_err()
            .code,
        ErrorCode::InternalStoragePolicyFailed
    );

    // Accept exact stable target
    assert_eq!(
        verify_stable_target(&expected, std::slice::from_ref(&expected)).unwrap(),
        expected
    );

    // Boundary artifact verification rejects tampered Ventoy archive before elevation
    let tmp = std::env::temp_dir().join(format!("velru-p10-art-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let ventoy_tgz = tmp.join("ventoy.tar.gz");
    let iso_file = tmp.join("velru.iso");
    fs::write(&ventoy_tgz, b"fake-ventoy-archive").unwrap();
    fs::write(&iso_file, b"fake-iso").unwrap();
    let iso_sha = format!("{:x}", Sha256::digest(b"fake-iso"));
    assert_eq!(
        validate_ventoy_and_iso_artifacts(&ventoy_tgz, &"0".repeat(64), &iso_file, &iso_sha)
            .unwrap_err()
            .code,
        ErrorCode::ImageHashMismatch
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn p10_02_versioned_release_manifest_blocks_latest_urls_and_stale_hashes() {
    let manifest_url = versioned_manifest_url(VELRU_VERSION);
    assert!(!manifest_url.contains("/releases/latest/"));
    assert!(manifest_url.contains(VELRU_VERSION));

    let valid = ReleaseManifest {
        schema_version: 1,
        version: VELRU_VERSION.to_string(),
        artifact_name: format!("velru-launcher-{VELRU_VERSION}-amd64.iso"),
        iso_url: format!(
            "https://github.com/loftyabhi/velru/releases/download/v{VELRU_VERSION}/velru-launcher-{VELRU_VERSION}-amd64.iso"
        ),
        iso_sha256: "b".repeat(64),
        ventoy_version: VENTOY_VERSION.to_string(),
        ventoy_linux_url: VENTOY_LINUX_URL.to_string(),
        ventoy_linux_sha256: VENTOY_LINUX_SHA256.to_string(),
        ventoy_windows_url: VENTOY_WINDOWS_URL.to_string(),
        ventoy_windows_sha256: VENTOY_WINDOWS_SHA256.to_string(),
    };
    let spec = validate_release_manifest(&valid, VELRU_VERSION).expect("valid manifest");
    assert_eq!(spec.version, VELRU_VERSION);

    // Reject mutable `/releases/latest/` ISO URLs
    let mut mutable = valid.clone();
    mutable.iso_url = format!(
        "https://github.com/loftyabhi/velru/releases/latest/download/velru-launcher-{VELRU_VERSION}-amd64.iso"
    );
    assert_eq!(
        validate_release_manifest(&mutable, VELRU_VERSION)
            .unwrap_err()
            .code,
        ErrorCode::PolicyRejected
    );

    // Reject mismatched version or tampered Ventoy digest
    assert_eq!(
        validate_release_manifest(&valid, "9.9.9").unwrap_err().code,
        ErrorCode::PolicyRejected
    );
    let mut bad_ventoy = valid.clone();
    bad_ventoy.ventoy_linux_sha256 = "f".repeat(64);
    assert_eq!(
        validate_release_manifest(&bad_ventoy, VELRU_VERSION)
            .unwrap_err()
            .code,
        ErrorCode::SignatureInvalid
    );

    // Signature verification gate
    let bytes = serde_json::to_vec(&valid).unwrap();
    assert_eq!(
        parse_and_verify_signed_release_manifest(
            &bytes,
            b"forged",
            b"ring",
            &["AABBCCDD"],
            VELRU_VERSION,
            &StubVerifier
        )
        .unwrap_err()
        .code,
        ErrorCode::SignatureInvalid
    );
    assert!(parse_and_verify_signed_release_manifest(
        &bytes,
        b"valid-sig",
        b"ring",
        &["AABBCCDD"],
        VELRU_VERSION,
        &StubVerifier
    )
    .is_ok());
}
