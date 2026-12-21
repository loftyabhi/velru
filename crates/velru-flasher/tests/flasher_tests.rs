use std::fs;

use sha2::{Digest, Sha256};
use slint::ComponentHandle;
use velru_core::error::{ErrorCode, VelruError};
use velru_core::handoff::parse_and_validate_ventoy_json;
use velru_core::model::UsbIdentityMarker;
use velru_core::ports::SignatureVerifierPort;
use velru_core::verification::GpgvOutcome;
use velru_flasher::engine::{
    build_flasher_telemetry_event, build_windows_elevated_ps_script, filter_safe_usb_targets,
    is_safe_usb_target, parse_and_verify_signed_release_manifest, parse_lsblk_drives,
    validate_artifact_url_and_sha, validate_release_manifest, validate_ventoy_and_iso_artifacts,
    validate_ventoy_cli_done, verify_file_sha256, verify_stable_target, versioned_manifest_sig_url,
    versioned_manifest_url, windows_ventoy_cli_args, write_managed_usb_payload,
    write_managed_usb_payload_with_telemetry, FlashUiState, ReleaseManifest, UsbDrive,
    EMBEDDED_VENTOY_JSON, MIN_USB_TARGET_BYTES, VELRU_VERSION, VENTOY_LINUX_SHA256,
    VENTOY_LINUX_URL, VENTOY_VERSION, VENTOY_WINDOWS_SHA256, VENTOY_WINDOWS_URL,
};
use velru_flasher::{FlashData, FlashTheme, FlashWindow};

fn make_drive(path: &str, transport: &str, removable: bool, sys: bool, size: u64) -> UsbDrive {
    UsbDrive {
        device_path: path.to_string(),
        kname: path.trim_start_matches("/dev/").to_string(),
        media_id: "41".into(),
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

    let sample_bytes = b"velru-usb-test-iso-payload-0123456789";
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
    let menu = parse_and_validate_ventoy_json(&vjson_bytes).unwrap();
    assert_eq!(menu["theme"]["file"], "/ventoy/velru/theme.txt");
    for asset in ["theme.txt", "boot.png", "pick_c.png"] {
        assert!(usb_root.join("ventoy/velru").join(asset).is_file());
    }
    let rebuilt =
        velru_core::handoff::build_managed_ventoy_config(Some(&menu), None, None).unwrap();
    assert_eq!(parse_and_validate_ventoy_json(&rebuilt).unwrap(), menu);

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

#[test]
fn p14_lsblk_parser_detects_mounted_child_partitions_in_tree_and_flat_outputs() {
    // Nested lsblk -J tree output where disk itself has null mountpoints, but child partition holds /boot/efi and /
    let tree_json = br#"{
        "blockdevices": [
            {
                "name": "/dev/sdb",
                "path": "/dev/sdb",
                "kname": "/dev/sdb",
                "type": "disk",
                "rm": true,
                "tran": "usb",
                "size": 32000000000,
                "vendor": "SanDisk ",
                "model": "Extreme USB",
                "mountpoints": [null],
                "children": [
                    {
                        "name": "/dev/sdb1",
                        "path": "/dev/sdb1",
                        "kname": "/dev/sdb1",
                        "type": "part",
                        "mountpoints": ["/boot/efi"]
                    },
                    {
                        "name": "/dev/sdb2",
                        "path": "/dev/sdb2",
                        "kname": "/dev/sdb2",
                        "type": "part",
                        "mountpoints": ["/"]
                    }
                ]
            },
            {
                "name": "/dev/sdc",
                "path": "/dev/sdc",
                "kname": "/dev/sdc",
                "type": "disk",
                "rm": true,
                "tran": "usb",
                "size": 32000000000,
                "vendor": "Samsung",
                "model": "FIT Plus",
                "mountpoints": [null],
                "children": [
                    {
                        "name": "/dev/sdc1",
                        "path": "/dev/sdc1",
                        "kname": "/dev/sdc1",
                        "type": "part",
                        "mountpoints": ["/media/user/MYUSB"]
                    }
                ]
            }
        ]
    }"#;
    let parsed = parse_lsblk_drives(tree_json).unwrap();
    assert_eq!(parsed.len(), 2);
    assert!(parsed[0].has_system_mount);
    assert_eq!(
        is_safe_usb_target(&parsed[0]).unwrap_err().code,
        ErrorCode::InternalStoragePolicyFailed
    );
    assert!(!parsed[1].has_system_mount);
    assert!(is_safe_usb_target(&parsed[1]).is_ok());

    // Flat lsblk output with pkname (e.g. if NAME was omitted or flat mode used) + [SWAP] child
    let flat_json = br#"{
        "blockdevices": [
            {
                "path": "/dev/sdd",
                "kname": "/dev/sdd",
                "pkname": null,
                "type": "disk",
                "rm": true,
                "tran": "usb",
                "size": 32000000000,
                "vendor": "Kingston",
                "model": "DataTraveler",
                "mountpoints": [null]
            },
            {
                "path": "/dev/sdd1",
                "kname": "/dev/sdd1",
                "pkname": "/dev/sdd",
                "type": "part",
                "mountpoints": ["[SWAP]"]
            }
        ]
    }"#;
    let flat_parsed = parse_lsblk_drives(flat_json).unwrap();
    assert_eq!(flat_parsed.len(), 1);
    assert!(flat_parsed[0].has_system_mount);
    assert_eq!(
        is_safe_usb_target(&flat_parsed[0]).unwrap_err().code,
        ErrorCode::InternalStoragePolicyFailed
    );
}

#[test]
fn p14_erase_confirmation_resets_when_changing_or_refreshing_to_different_drive() {
    let d1 = make_drive("/dev/sdb", "usb", true, false, 32 * 1024 * 1024 * 1024);
    let mut d2 = make_drive("/dev/sdc", "usb", true, false, 64 * 1024 * 1024 * 1024);
    d2.model = "Other USB".to_string();

    let mut ui = FlashUiState::new(vec![d1.clone(), d2.clone()]);
    assert_eq!(ui.selected_device, "/dev/sdb");
    ui.confirm_erase = true;

    // Selecting a different drive MUST reset confirm_erase
    ui.select_drive("/dev/sdc");
    assert_eq!(ui.selected_device, "/dev/sdc");
    assert!(!ui.confirm_erase);

    // Refreshing with identical hardware keeps confirmation; swapped hardware on same path resets it
    ui.confirm_erase = true;
    ui.apply_refreshed_drives(vec![d1.clone(), d2.clone()]);
    assert!(ui.confirm_erase);
    let mut replacement = ui.drives.clone();
    let d = replacement
        .iter_mut()
        .find(|d| d.device_path == ui.selected_device)
        .unwrap();
    d.media_id = "42".into();
    ui.apply_refreshed_drives(replacement);
    assert!(!ui.confirm_erase);
    ui.confirm_erase = true;

    let mut swapped_d2 = d2.clone();
    swapped_d2.size_bytes = 128 * 1024 * 1024 * 1024;
    ui.apply_refreshed_drives(vec![d1, swapped_d2]);
    assert!(!ui.confirm_erase);
}

#[test]
fn p14_windows_ventoy_cli_args_and_completion_validation() {
    let args = windows_ventoy_cli_args(2);
    assert_eq!(args, vec!["VTOYCLI", "/I", "/PhyDrive:2", "/GPT"]);
    assert!(!args.iter().any(|a| a.eq_ignore_ascii_case("/SECB")));

    assert!(validate_ventoy_cli_done("0\r\n").is_ok());
    assert_eq!(
        validate_ventoy_cli_done("1").unwrap_err().code,
        ErrorCode::CommandFailed
    );
    assert_eq!(
        validate_ventoy_cli_done("").unwrap_err().code,
        ErrorCode::CommandFailed
    );

    let drive = make_drive(
        "\\\\.\\PhysicalDrive2",
        "usb",
        true,
        false,
        32 * 1024 * 1024 * 1024,
    );
    let script =
        build_windows_elevated_ps_script(std::path::Path::new("C:\\tmp\\ventoy.zip"), &drive, 2);
    assert!(script.contains("Get-Disk -Number 2"));
    assert!(script.contains("BusType -ne 'USB'"));
    assert!(script.contains("Capabilities -notcontains 7"));
    assert!(script.contains("cli_done.txt"));
    assert!(script.contains("VTOYCLI"));
    assert!(!script.contains("/SECB"));

    let sig_url = versioned_manifest_sig_url(VELRU_VERSION);
    assert!(sig_url.ends_with("/velru-release-manifest.json.sig"));
    assert!(!sig_url.contains("/releases/latest/"));
}

#[test]
fn p17_flasher_telemetry_opt_out_persists_to_usb_and_redacts_errors() {
    let dir = std::env::temp_dir().join(format!("velru-flasher-p17-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let src_iso = dir.join("launcher.iso");
    let iso_bytes = b"velru-p17-flasher-iso";
    fs::write(&src_iso, iso_bytes).unwrap();
    let sha = format!("{:x}", Sha256::digest(iso_bytes));

    let usb_root = dir.join("usb");
    write_managed_usb_payload_with_telemetry(
        &usb_root,
        &src_iso,
        &sha,
        EMBEDDED_VENTOY_JSON,
        "marker-p17",
        None,
        false,
    )
    .unwrap();
    let pref: velru_core::telemetry::TelemetryPreference = serde_json::from_slice(
        &fs::read(usb_root.join(velru_core::telemetry::TELEMETRY_PREF_REL)).unwrap(),
    )
    .unwrap();
    assert!(!pref.enabled);

    let ui = FlashUiState::new(vec![]);
    assert!(!ui.telemetry_opt_in);

    let err = VelruError::new(
        ErrorCode::CommandFailed,
        "Failed reading /home/bob/test.iso from 10.0.0.5",
    );
    let (_key, ev) = build_flasher_telemetry_event(
        velru_core::telemetry::TelemetryHardwareSummary::default(),
        true,
        velru_core::telemetry::TelemetryDurations::default(),
        Some(("usb_provision".into(), &err)),
    );
    let sig = ev.error.unwrap().signature;
    assert!(!sig.contains("bob") && !sig.contains("10.0.0.5"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p17_flasher_latest_release_selector_and_sha256sums_parser() {
    let releases_json = br#"[
        {"tag_name": "v0.2.0", "draft": false, "prerelease": false},
        {"tag_name": "v0.3.0-rc1", "draft": false, "prerelease": true},
        {"tag_name": "v0.2.2", "draft": true, "prerelease": false},
        {"tag_name": "v0.2.1", "draft": false, "prerelease": false}
    ]"#;
    assert_eq!(
        velru_flasher::engine::select_latest_stable_release_version(releases_json).unwrap(),
        "0.2.1"
    );

    let sha_a = "a".repeat(64);
    let sha_b = "b".repeat(64);
    let sums = format!(
        "{sha_a}  velru-launcher-0.2.1-amd64.iso\n{sha_b}  velru-flasher-0.2.1-windows-x86_64.zip\n"
    );
    let parsed = velru_flasher::engine::parse_signed_sha256sums(sums.as_bytes()).unwrap();
    assert_eq!(parsed.get("velru-launcher-0.2.1-amd64.iso"), Some(&sha_a));
    assert!(velru_flasher::engine::parse_signed_sha256sums(b"bad-line").is_err());
    assert!(
        velru_flasher::engine::parse_signed_sha256sums(format!("{sha_a}  ../evil").as_bytes())
            .is_err()
    );
}

#[test]
fn issue_28_flasher_writes_telemetry_preference_atomically_without_leftover_tmp() {
    use sha2::{Digest, Sha256};

    let tmp = std::env::temp_dir().join("velru-issue-28-atomic-pref");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let iso = tmp.join("velru-launcher.iso");
    fs::write(&iso, b"velru-iso-fixture").unwrap();
    let digest = format!("{:x}", Sha256::digest(b"velru-iso-fixture"));

    let default_usb = tmp.join("no-choice");
    fs::create_dir_all(&default_usb).unwrap();
    write_managed_usb_payload(
        &default_usb,
        &iso,
        &digest,
        EMBEDDED_VENTOY_JSON,
        "marker-default",
        None,
    )
    .unwrap();
    let default_pref: velru_core::telemetry::TelemetryPreference =
        serde_json::from_slice(&fs::read(default_usb.join("state/telemetry.json")).unwrap())
            .unwrap();
    assert!(!default_pref.enabled);

    for enabled in [false, true] {
        let usb = tmp.join(format!("usb-{enabled}"));
        fs::create_dir_all(&usb).unwrap();
        write_managed_usb_payload_with_telemetry(
            &usb,
            &iso,
            &digest,
            EMBEDDED_VENTOY_JSON,
            "marker-28",
            None,
            enabled,
        )
        .unwrap();
        let pref: velru_core::telemetry::TelemetryPreference =
            serde_json::from_slice(&fs::read(usb.join("state/telemetry.json")).unwrap()).unwrap();
        assert_eq!(pref.schema_version, 1);
        assert_eq!(pref.enabled, enabled);
        // No leftover temp files in state/
        let leftovers: Vec<_> = fs::read_dir(usb.join("state"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "leftover tmp files: {leftovers:?}");
    }

    // Crash/replacement safety: replacing existing enabled=true with enabled=false leaves no .tmp
    // and keeps valid JSON on pre-existing leftover .tmp from an earlier interrupted write.
    let replace_usb = tmp.join("usb-true");
    fs::write(
        replace_usb.join("state/.telemetry.json.tmp.99999"),
        b"{\"broken_partial_crash\":",
    )
    .unwrap();
    let prior_pref: velru_core::telemetry::TelemetryPreference =
        serde_json::from_slice(&fs::read(replace_usb.join("state/telemetry.json")).unwrap())
            .unwrap();
    assert!(prior_pref.enabled);
    write_managed_usb_payload_with_telemetry(
        &replace_usb,
        &iso,
        &digest,
        EMBEDDED_VENTOY_JSON,
        "marker-28",
        None,
        false,
    )
    .unwrap();
    let updated_pref: velru_core::telemetry::TelemetryPreference =
        serde_json::from_slice(&fs::read(replace_usb.join("state/telemetry.json")).unwrap())
            .unwrap();
    assert!(!updated_pref.enabled);

    let _ = fs::remove_dir_all(&tmp);
}
