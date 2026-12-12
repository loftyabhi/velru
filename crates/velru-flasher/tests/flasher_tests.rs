use std::fs;

use sha2::{Digest, Sha256};
use slint::ComponentHandle;
use velru_core::error::ErrorCode;
use velru_core::handoff::parse_and_validate_ventoy_json;
use velru_core::model::UsbIdentityMarker;
use velru_flasher::engine::{
    filter_safe_usb_targets, is_safe_usb_target, validate_artifact_url_and_sha, verify_file_sha256,
    write_managed_usb_payload, UsbDrive, EMBEDDED_VENTOY_JSON, MIN_USB_TARGET_BYTES,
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
