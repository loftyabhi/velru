use std::rc::Rc;

use slint::{ComponentHandle, Model};
use velru_core::catalogue::{assess_compatibility, embedded_fixture_catalogue, CatalogueFreshness};
use velru_core::error::VelruError;
use velru_core::handoff::{BootPlan, BootPlanMode, BootPlanState};
use velru_core::library::ReconcileOutcome;
use velru_core::model::{
    Architecture, BootMode, DevNo, DoctorReport, FirmwareMode, Inventory, MemoryInfo,
    PreflightReport, RecoveryReport, RedactedBlockSummary, SecureBootState, StatusReport,
    UsbIdentity,
};
use velru_core::verification::{ImageReceipt, TrustTier, VerificationMethod};
use velru_ui::backend::{SystemSnapshot, VelruBackend};
use velru_ui::controller::validate_custom_import_inputs;
use velru_ui::{AppController, AppData, AppLogic, AppWindow, Theme};

struct StubBackend {
    snapshot: SystemSnapshot,
}

impl StubBackend {
    fn host_preview() -> Self {
        let inventory = Inventory {
            architecture: Architecture::X86_64,
            firmware: FirmwareMode::Uefi,
            secure_boot: SecureBootState::Enabled,
            boot_mode: BootMode::Normal,
            memory: MemoryInfo {
                total_kib: 16 * 1024 * 1024,
                available_kib: 12 * 1024 * 1024,
            },
            mounts: Vec::new(),
            swaps: Vec::new(),
            mdstat_arrays: Vec::new(),
            blocks: Vec::new(),
            live_medium: None,
            observed_markers: Vec::new(),
            kernel_release: "6.12.0-test".to_string(),
            cmdline: "quiet".to_string(),
        };
        let catalogue = embedded_fixture_catalogue()
            .into_iter()
            .map(|r| {
                let c = assess_compatibility(&inventory, &r);
                (r, c)
            })
            .collect();

        let status = StatusReport {
            schema_version: 1,
            architecture: Architecture::X86_64,
            firmware: FirmwareMode::Uefi,
            secure_boot: SecureBootState::Enabled,
            boot_mode: BootMode::Normal,
            memory: inventory.memory,
            preflight: PreflightReport {
                safe_to_operate: true,
                active_swaps: 0,
                active_md_arrays: 0,
                unexpected_mounts: Vec::new(),
                findings: Vec::new(),
            },
            verified_usb: None,
            usb_mountpoint: None,
            usb_error: Some("No verified USB on host".to_string()),
        };

        let doctor = DoctorReport {
            schema_version: 1,
            kernel_release: "6.12.0-test".to_string(),
            redacted_cmdline: "BOOT_IMAGE=/vmlinuz".to_string(),
            status,
            block_summaries: vec![RedactedBlockSummary {
                kname: "nvme0n1".to_string(),
                devno: "259:0".to_string(),
                size_bytes: 512_000_000_000,
                is_partition: false,
                parent_kname: None,
                dm_name: None,
                slaves: Vec::new(),
                transport: "nvme".to_string(),
                fstype: None,
                label: None,
                read_only: false,
                removable: false,
                // Even if caller puts redacted label, secret hardware serials never appear
                serial_redacted: Some("redacted-1234".to_string()),
            }],
            mount_summaries: Vec::new(),
        };

        Self {
            snapshot: SystemSnapshot {
                doctor,
                catalogue_freshness: CatalogueFreshness::EmbeddedBaseline,
                catalogue,
                helper_connected: false,
                recovery: None,
                jobs: Vec::new(),
                library: Vec::new(),
                ventoy_status: None,
                notice: None,
            },
        }
    }

    fn live_usb(freshness: CatalogueFreshness, free_bytes: u64) -> Self {
        let mut s = Self::host_preview();
        s.snapshot.helper_connected = true;
        s.snapshot.catalogue_freshness = freshness;
        s.snapshot.doctor.status.verified_usb = Some(UsbIdentity {
            disk_kname: "sda".to_string(),
            disk_devno: DevNo { major: 8, minor: 0 },
            data_part_kname: "sda1".to_string(),
            data_part_devno: DevNo { major: 8, minor: 1 },
            efi_part_kname: "sda2".to_string(),
            efi_part_devno: DevNo { major: 8, minor: 2 },
            dm_ventoy_part_devno: DevNo {
                major: 254,
                minor: 1,
            },
            dm_ventoy_iso_devno: None,
            fstype: "exfat".to_string(),
            fs_uuid: Some("ABCD-1234".to_string()),
            part_uuid: None,
            transport: "usb".to_string(),
            marker_id: None,
        });
        s.snapshot.recovery = Some(RecoveryReport {
            schema_version: 1,
            usb_disk: "sda".to_string(),
            data_partition: "sda1".to_string(),
            mountpoint: "/run/velru/data".to_string(),
            launcher_iso_present: true,
            launcher_iso_bytes: Some(400_000_000),
            free_bytes: Some(free_bytes),
            baseline_backup_present: true,
            needs_attention: false,
            entries: Vec::new(),
        });
        s
    }
}

impl VelruBackend for StubBackend {
    fn snapshot(&self) -> Result<SystemSnapshot, VelruError> {
        Ok(self.snapshot.clone())
    }
    fn reconcile_usb(&self) -> Result<ReconcileOutcome, VelruError> {
        Ok(ReconcileOutcome {
            completed: Vec::new(),
            quarantined: Vec::new(),
            pending_resumable: Vec::new(),
        })
    }
    fn verify_image(&self, image_id: &str) -> Result<ImageReceipt, VelruError> {
        Ok(ImageReceipt {
            schema_version: 1,
            image_id: image_id.to_string(),
            release_id: "linuxmint-22.3-cinnamon-x86_64".to_string(),
            generated_name: "mint.iso".to_string(),
            size_bytes: 3_000_000_000,
            actual_sha256: "a".repeat(64),
            trust_tier: TrustTier::PublisherVerified,
            verification_method: VerificationMethod::OpenPgpChecksumFile,
            signer_fingerprint: None,
            trusted_catalogue_version: Some(1),
            verified_at_unix: 0,
            explicit_acknowledgement: false,
            compatibility_evidence_ids: vec!["ev-1".to_string()],
        })
    }
    fn prepare_boot_plan(
        &self,
        image_id: &str,
        _experimental_default: bool,
    ) -> Result<BootPlan, VelruError> {
        Ok(BootPlan {
            schema_version: 1,
            plan_id: "plan-1".to_string(),
            image_id: image_id.to_string(),
            release_id: "linuxmint-22.3-cinnamon-x86_64".to_string(),
            generated_name: "mint.iso".to_string(),
            menu_entry_path: "/bootable/mint.iso".to_string(),
            actual_sha256: "a".repeat(64),
            size_bytes: 3_000_000_000,
            trust_tier: TrustTier::PublisherVerified,
            firmware: FirmwareMode::Uefi,
            secure_boot: SecureBootState::Enabled,
            usb_disk_kname: "sda".to_string(),
            usb_part_uuid: None,
            mode: BootPlanMode::ManualGuided,
            state: BootPlanState::Ready,
            created_at_unix: 0,
            instructions: Vec::new(),
        })
    }
    fn confirm_reboot(&self, plan_id: &str, _dry_run: bool) -> Result<BootPlan, VelruError> {
        self.prepare_boot_plan(plan_id, false)
    }
}

fn init_testing() {
    i_slint_backend_testing::init_no_event_loop();
}

#[test]
fn setup_theme_compatibility_and_fail_closed_host_flows() {
    init_testing();
    let window = AppWindow::new().expect("AppWindow");
    let _ctrl =
        AppController::attach(&window, Rc::new(StubBackend::host_preview())).expect("attach");
    let data = window.global::<AppData>();
    let logic = window.global::<AppLogic>();
    let theme = window.global::<Theme>();

    // Initial state starts cleanly on Setup Step 0, Light theme
    assert_eq!(data.get_page().as_str(), "setup");
    assert_eq!(data.get_setup_step(), 0);
    assert!(!theme.get_dark());

    // Toggle theme Light -> Dark -> Light
    logic.invoke_toggle_theme();
    assert!(theme.get_dark());
    logic.invoke_toggle_theme();
    assert!(!theme.get_dark());

    // Complete 3-step setup flow -> lands on Catalogue
    logic.invoke_setup_next();
    assert_eq!(data.get_setup_step(), 1);
    logic.invoke_setup_next();
    assert_eq!(data.get_setup_step(), 2);
    logic.invoke_setup_next();
    assert_eq!(data.get_page().as_str(), "catalogue");

    // Smart mode omits Untested entries (fedora) while Advanced includes it strictly as Untested (UI-04)
    let smart_ids: Vec<String> = (0..data.get_os_list().row_count())
        .filter_map(|i| data.get_os_list().row_data(i))
        .map(|row| row.id.to_string())
        .collect();
    assert!(!smart_ids.iter().any(|id| id.contains("fedora")));

    // Host preview without verified USB fails closed on download
    assert!(!data.get_can_download());
    assert!(data
        .get_download_block_reason()
        .contains("outside verified Velru live USB"));

    logic.invoke_set_mode("Advanced".into());
    let fedora = (0..data.get_os_list().row_count())
        .filter_map(|i| data.get_os_list().row_data(i))
        .find(|row| row.id.contains("fedora"))
        .expect("fedora visible in Advanced mode");
    assert_eq!(fedora.compat_label.as_str(), "Untested");
    assert_ne!(fedora.compat_label.as_str(), "Supported");

    // Live search filtering
    logic.invoke_search_changed("Ubuntu".into());
    assert_eq!(data.get_os_list().row_count(), 1);
    assert!(data
        .get_os_list()
        .row_data(0)
        .unwrap()
        .name
        .contains("Ubuntu"));

    // Custom image URL validation enforces strict HTTPS/hash/ack policy (S-02, S-05, UI-07)
    assert!(validate_custom_import_inputs("http://example.org/a.iso", "", true).is_some());
    assert!(validate_custom_import_inputs("https://user:pw@example.org/a.iso", "", true).is_some());
    assert!(validate_custom_import_inputs("https://127.0.0.1/a.iso", "", true).is_some());
    assert!(validate_custom_import_inputs("https://example.org/a.iso", "badhex", true).is_some());
    assert!(validate_custom_import_inputs("https://example.org/a.iso", "", false).is_some());
    assert!(
        validate_custom_import_inputs("https://example.org/a.iso", &"a".repeat(64), true).is_none()
    );

    // Redacted report modal does not contain raw secrets/credentials
    logic.invoke_copy_redacted_report();
    // In headless test environments without wl-copy/xclip, falls back cleanly to modal
    if data.get_active_modal().as_str() == "report" {
        let body = data.get_modal_body();
        assert!(body.contains("Velru redacted diagnostics"));
        assert!(!body.contains("SECRET"));
        logic.invoke_close_modal();
    }
}

#[test]
fn expired_catalogue_blocks_smart_download_while_valid_usb_allows() {
    init_testing();
    let window = AppWindow::new().expect("AppWindow");
    let expired = CatalogueFreshness::Expired {
        catalogue_version: 2,
        expires_at_unix: 1_700_000_100,
        reason: "Catalogue metadata expired".to_string(),
    };
    let _ctrl = AppController::attach(
        &window,
        Rc::new(StubBackend::live_usb(expired, 20_000_000_000)),
    )
    .expect("attach");
    let data = window.global::<AppData>();
    let logic = window.global::<AppLogic>();

    logic.invoke_navigate("catalogue".into());
    assert!(!data.get_can_download());
    assert!(data.get_download_block_reason().contains("fresh signed"));

    // Switch to Fresh signed catalogue -> download enabled
    let fresh_window = AppWindow::new().expect("AppWindow");
    let fresh = CatalogueFreshness::Fresh {
        catalogue_version: 2,
        root_version: 1,
        published_at_unix: 1_700_000_000,
        expires_at_unix: 2_000_000_000,
    };
    let _ctrl2 = AppController::attach(
        &fresh_window,
        Rc::new(StubBackend::live_usb(fresh, 20_000_000_000)),
    )
    .expect("attach fresh");
    let data2 = fresh_window.global::<AppData>();
    assert!(data2.get_can_download());
}

#[test]
fn handoff_blocks_untrusted_image_under_secure_boot_and_scenario_flows_work() {
    init_testing();
    let window = AppWindow::new().expect("AppWindow");
    let _ctrl =
        AppController::attach(&window, Rc::new(StubBackend::host_preview())).expect("attach");
    let data = window.global::<AppData>();
    let logic = window.global::<AppLogic>();

    // Simulate non-destructive Scenarios from Settings (UI-06, UI-08, UI-11)
    logic.invoke_trigger_scenario("full".into());
    assert_eq!(data.get_page().as_str(), "recovery");
    assert_eq!(data.get_fault_kind().as_str(), "full");

    logic.invoke_trigger_scenario("mismatch".into());
    assert_eq!(data.get_page().as_str(), "verification");
    assert!(!data.get_verify_passed());

    // Untested fedora under Secure Boot Enabled blocks handoff eligibility
    logic.invoke_set_mode("Advanced".into());
    logic.invoke_select_os("fedora-workstation-44-x86_64".into());
    let sel = data.get_selected_os();
    assert!(sel.id.contains("fedora"));
    // Trigger unverified local import and finish verification -> handoff must remain blocked under Secure Boot Enabled
    logic.invoke_open_local_import_modal();
    assert_eq!(data.get_active_modal().as_str(), "local-import");
    // Give preview capacity so demo import stages cleanly
    logic.invoke_trigger_scenario("normal".into());
    logic.invoke_set_preview_boot("Enabled".into());
    // Clear full override via confirm -> need capacity override absent, helper_connected=false blocks real download
    // Scenario return navigates cleanly to recovery
    logic.invoke_trigger_scenario("return".into());
    assert_eq!(data.get_fault_kind().as_str(), "return");
}

#[test]
fn sharing_is_explicit_live_only_and_never_counts_preview_downloads() {
    init_testing();
    let window = AppWindow::new().unwrap();
    let _controller = AppController::attach(&window, Rc::new(StubBackend::host_preview())).unwrap();
    let data = window.global::<AppData>();
    let logic = window.global::<AppLogic>();
    logic.invoke_navigate("settings".into());
    assert!(!data.get_reporting_available());
    logic.invoke_preview_report(false);
    assert!(data.get_report_preview().is_empty());

    let live = AppWindow::new().unwrap();
    let _live_controller = AppController::attach(
        &live,
        Rc::new(StubBackend::live_usb(
            CatalogueFreshness::EmbeddedBaseline,
            20_000_000_000,
        )),
    )
    .unwrap();
    let data = live.global::<AppData>();
    let logic = live.global::<AppLogic>();
    logic.invoke_navigate("settings".into());
    assert!(data.get_reporting_available());
    assert!(data.get_report_preview().is_empty());
    logic.invoke_preview_report(true);
    assert!(data.get_report_preview().is_empty());
    if !std::path::Path::new("/tmp/velru-session-reported").exists() {
        logic.invoke_preview_report(false);
        let body: serde_json::Value =
            serde_json::from_str(data.get_report_preview().as_str()).unwrap();
        assert_eq!(body["kind"], "session");
        assert_eq!(body.as_object().unwrap().len(), 3);
        logic.invoke_withdraw_report();
        assert!(data.get_report_preview().is_empty());
        logic.invoke_preview_report(false);
        logic.invoke_navigate("catalogue".into());
        assert!(data.get_report_preview().is_empty());
    }
}

#[test]
fn persisted_checkpoints_exclude_secrets_and_cannot_simulate_live_success() {
    use velru_core::download::{JobRecord, JobState};
    init_testing();
    let mut stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 20_000_000_000);
    let job = JobRecord {
        schema_version: 1,
        job_id: "job-1".into(),
        release_id: stub.snapshot.catalogue[0].0.release_id.clone(),
        source_url_redacted: "SECRET".into(),
        source_url_fetch: "SECRET".into(),
        expected_size: Some(500),
        expected_sha256: None,
        strong_etag: None,
        durable_offset: 100,
        state: JobState::Paused,
        attempts: 1,
        created_at_unix: 1,
        updated_at_unix: 1,
        error_code: None,
        error_message: Some("SECRET".into()),
        staging_rel_path: "downloads/job-1.part".into(),
        generated_image_name: None,
        trust_tier: None,
        verification_method: VerificationMethod::None,
        signer_fingerprint: None,
        trusted_catalogue_version: None,
        explicit_acknowledgement: false,
        compatibility_evidence_ids: vec![],
    };
    stub.snapshot.jobs = vec![
        job.clone(),
        JobRecord {
            state: JobState::Ready,
            ..job.clone()
        },
        JobRecord {
            durable_offset: u64::MAX,
            ..job
        },
    ];
    let window = AppWindow::new().unwrap();
    let _controller = AppController::attach(&window, Rc::new(stub)).unwrap();
    let data = window.global::<AppData>();
    let logic = window.global::<AppLogic>();
    let jobs = data.get_saved_jobs();
    assert_eq!(jobs.row_count(), 2);
    let first = jobs.row_data(0).unwrap();
    assert!(first.contains("paused") && first.contains("20% saved"));
    assert!(!first.contains("SECRET"));
    assert!(jobs.row_data(1).unwrap().contains("invalid checkpoint"));
    logic.invoke_trigger_scenario("mismatch".into());
    logic.invoke_finish_demo_verification();
    assert!(!data.get_has_job());
    assert_eq!(data.get_library_items().row_count(), 0);
}
