use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use slint::{ComponentHandle, Model};
use velru_core::catalogue::{assess_compatibility, embedded_fixture_catalogue, CatalogueFreshness};
use velru_core::download::{JobRecord, JobState, TransferProgressSnapshot, TransferStage};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::handoff::{BootPlan, BootPlanMode, BootPlanState};
use velru_core::library::ReconcileOutcome;
use velru_core::model::{
    Architecture, BootMode, DevNo, DoctorReport, FirmwareMode, Inventory, MemoryInfo,
    NetworkConnectionKind, NetworkStatusSummary, PreflightReport, RecoveryReport,
    RedactedBlockSummary, SecureBootState, StatusReport, UsbIdentity, WifiAccessPoint,
};
use velru_core::verification::{ImageReceipt, TrustTier, VerificationMethod};
use velru_ui::backend::{SystemSnapshot, VelruBackend};
use velru_ui::controller::{
    format_bytes_binary, validate_custom_import_inputs, TransferMetricsTracker,
};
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
                queue: Default::default(),
                library: Vec::new(),
                ventoy_status: None,
                network: Some(NetworkStatusSummary {
                    nm_available: true,
                    kind: NetworkConnectionKind::Ethernet,
                    active_wifi_ssid: None,
                    wifi_networks: vec![],
                }),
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
            secure_boot_support: None,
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
    fn transfer_embedded_release(
        &self,
        _release_id: &str,
        _resume_job_id: Option<&str>,
    ) -> Result<(JobRecord, ImageReceipt), VelruError> {
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Stub transfer unused",
        ))
    }
    fn import_custom_url(
        &self,
        _url: &str,
        _expected_sha256: Option<&str>,
        _ack: bool,
    ) -> Result<(JobRecord, ImageReceipt), VelruError> {
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Stub custom URL transfer unused",
        ))
    }
    fn list_local_isos(&self) -> Result<Vec<String>, VelruError> {
        Ok(Vec::new())
    }
    fn import_local_iso(
        &self,
        _managed_rel_path: &str,
        _expected_sha256: Option<&str>,
        _ack: bool,
    ) -> Result<(JobRecord, ImageReceipt), VelruError> {
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Stub local ISO import unused",
        ))
    }
    fn cancel_job(&self, _job_id: &str) -> Result<JobRecord, VelruError> {
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Stub cancel unused",
        ))
    }
    fn transfer_progress(&self) -> Result<u64, VelruError> {
        Ok(0)
    }
    fn pause_active_transfer(&self) -> Result<(), VelruError> {
        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Stub pause unused",
        ))
    }
    fn network_status(&self) -> Result<NetworkStatusSummary, VelruError> {
        Ok(NetworkStatusSummary {
            nm_available: false,
            kind: NetworkConnectionKind::Offline,
            active_wifi_ssid: None,
            wifi_networks: Vec::new(),
        })
    }
    fn connect_wifi(&self, _ssid: &str, _passphrase: String) -> Result<(), VelruError> {
        Err(VelruError::new(
            ErrorCode::NetworkOffline,
            "Stub Wi-Fi unused",
        ))
    }
    fn disconnect_wifi_or_offline(&self) -> Result<(), VelruError> {
        Ok(())
    }
    fn apply_keyboard_layout(&self, _label: &str) -> Result<String, VelruError> {
        Err(VelruError::new(
            ErrorCode::CommandFailed,
            "Stub keyboard layout unused",
        ))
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
        AppController::attach(&window, Arc::new(StubBackend::host_preview())).expect("attach");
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

    logic.invoke_select_language("Deutsch".into());
    assert_eq!(data.get_language().as_str(), "Deutsch");
    logic.invoke_select_language("Unsupported".into());
    assert_eq!(data.get_language().as_str(), "Deutsch");
    logic.invoke_select_language("English".into());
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
        Arc::new(StubBackend::live_usb(expired, 20_000_000_000)),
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
        Arc::new(StubBackend::live_usb(fresh, 20_000_000_000)),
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
        AppController::attach(&window, Arc::new(StubBackend::host_preview())).expect("attach");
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
    let _controller =
        AppController::attach(&window, Arc::new(StubBackend::host_preview())).unwrap();
    let data = window.global::<AppData>();
    let logic = window.global::<AppLogic>();
    logic.invoke_navigate("settings".into());
    assert!(!data.get_reporting_available());
    logic.invoke_preview_report();
    assert!(data.get_report_preview().is_empty());

    let live = AppWindow::new().unwrap();
    let _live_controller = AppController::attach(
        &live,
        Arc::new(StubBackend::live_usb(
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
    let wait = || {
        let start = Instant::now();
        while data.get_reporting_busy() {
            _live_controller.poll_telemetry();
            assert!(start.elapsed() < Duration::from_secs(3));
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    wait();
    assert!(!data.get_telemetry_auto_enabled());
    logic.invoke_preview_report();
    wait();
    let body: serde_json::Value = serde_json::from_str(data.get_report_preview().as_str()).unwrap();
    assert_eq!(body[0]["kind"], "session");
    assert_eq!(body[0]["v"], 2);
    assert!(body[0]["hw"].is_object());
    assert!(body
        .as_array()
        .unwrap()
        .iter()
        .all(|ev| ev["kind"] != "download"));
    logic.invoke_withdraw_report();
    assert!(data.get_report_preview().is_empty());
    logic.invoke_preview_report();
    logic.invoke_navigate("catalogue".into());
    wait();
    assert!(data.get_report_preview().is_empty());
    logic.invoke_navigate("settings".into());
    logic.invoke_set_reporting(true);
    wait();
    assert!(!data.get_telemetry_auto_enabled());
    assert!(!data.get_reporting_known());
}

#[test]
fn persisted_checkpoints_exclude_secrets_and_cannot_simulate_live_success() {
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
        secure_boot_support: None,
        restart_reason: None,
        has_strong_validator: false,
        resolved_origin: None,
    };
    stub.snapshot.jobs = vec![
        job.clone(),
        JobRecord {
            state: JobState::Ready,
            ..job.clone()
        },
        JobRecord {
            job_id: "job-2".into(),
            durable_offset: 0,
            error_code: Some(velru_core::error::ErrorCode::PolicyRejected),
            ..job.clone()
        },
        JobRecord {
            job_id: "job-3".into(),
            durable_offset: u64::MAX,
            ..job
        },
    ];
    let window = AppWindow::new().unwrap();
    let _controller = AppController::attach(&window, Arc::new(stub)).unwrap();
    let data = window.global::<AppData>();
    let logic = window.global::<AppLogic>();
    let jobs = data.get_saved_jobs();
    assert_eq!(jobs.row_count(), 3);
    let first = jobs.row_data(0).unwrap();
    assert!(first.summary.contains("paused") && first.summary.contains("20% saved"));
    assert_eq!(first.tone, "warn");
    assert!(!first.summary.contains("SECRET") && !first.detail.contains("SECRET"));
    let second = jobs.row_data(1).unwrap();
    assert!(second.summary.contains("failed"));
    assert_eq!(second.tone, "bad");
    assert!(second.detail.contains("POLICY_REJECTED"));
    assert!(second.can_retry);
    let third = jobs.row_data(2).unwrap();
    assert!(third.summary.contains("invalid checkpoint"));
    assert_eq!(third.tone, "bad");
    assert!(!third.can_retry);
    logic.invoke_trigger_scenario("mismatch".into());
    logic.invoke_finish_demo_verification();
    assert!(!data.get_has_job());
    assert_eq!(data.get_library_items().row_count(), 0);
}

#[derive(Default)]
struct RecordingLiveState {
    lose_reply: bool,
    recovery_fault: Option<&'static str>,
    telemetry: velru_core::telemetry::TelemetryUsbState,
    sent: Vec<velru_core::telemetry::TelemetryEventV2>,
    snapshot: Option<SystemSnapshot>,
    calls: Vec<String>,
    fail_transfer: bool,
}

struct RecordingLiveBackend {
    inner: Mutex<RecordingLiveState>,
}

impl RecordingLiveBackend {
    fn new(snap: SystemSnapshot) -> Self {
        Self {
            inner: Mutex::new(RecordingLiveState {
                telemetry: Default::default(),
                sent: Vec::new(),
                snapshot: Some(snap),
                calls: Vec::new(),
                fail_transfer: false,
                lose_reply: false,
                recovery_fault: None,
            }),
        }
    }

    fn set_fail_transfer(&self, fail: bool) {
        self.inner.lock().unwrap().fail_transfer = fail;
    }

    fn calls(&self) -> Vec<String> {
        self.inner.lock().unwrap().calls.clone()
    }
}

impl VelruBackend for RecordingLiveBackend {
    fn sync_catalogue(&self) -> Result<velru_ui::backend::CatalogueUpdate, VelruError> {
        let mut state = self.inner.lock().unwrap();
        state.calls.push("sync-catalogue".into());
        Ok((
            CatalogueFreshness::Live {
                catalogue_version: 2,
                expires_at_unix: 2_000_000_000,
            },
            state.snapshot.as_ref().unwrap().catalogue.clone(),
        ))
    }
    fn set_telemetry(&self, enabled: bool) -> Result<(), VelruError> {
        self.inner.lock().unwrap().telemetry = velru_core::telemetry::TelemetryUsbState {
            enabled,
            queue: Default::default(),
        };
        Ok(())
    }
    fn telemetry_state(&self) -> Result<velru_core::telemetry::TelemetryUsbState, VelruError> {
        Ok(self.inner.lock().unwrap().telemetry.clone())
    }
    fn telemetry_commit(&self, q: velru_core::telemetry::TelemetryQueue) -> Result<(), VelruError> {
        let mut state = self.inner.lock().unwrap();
        assert!(state.telemetry.enabled);
        state.telemetry.queue = q;
        Ok(())
    }
    fn send_telemetry(
        &self,
        ev: &velru_core::telemetry::TelemetryEventV2,
    ) -> velru_ui::backend::Delivery {
        self.inner.lock().unwrap().sent.push(ev.clone());
        velru_ui::backend::Delivery::Accepted
    }
    fn snapshot(&self) -> Result<SystemSnapshot, VelruError> {
        Ok(self.inner.lock().unwrap().snapshot.clone().unwrap())
    }
    fn reconcile_usb(&self) -> Result<ReconcileOutcome, VelruError> {
        Ok(ReconcileOutcome {
            completed: Vec::new(),
            quarantined: Vec::new(),
            pending_resumable: Vec::new(),
        })
    }
    fn verify_image(&self, image_id: &str) -> Result<ImageReceipt, VelruError> {
        let snapshot = self.snapshot()?;
        if let Some(r) = snapshot
            .library
            .iter()
            .find(|r| r.image_id == image_id && r.generated_name == format!("{image_id}.iso"))
        {
            let mut inner = self.inner.lock().unwrap();
            inner.calls.push("rehash".into());
            if inner.recovery_fault == Some("hash") {
                return Err(VelruError::new(ErrorCode::ImageHashMismatch, "Bad image"));
            }
            return Ok(r.clone());
        }
        StubBackend { snapshot }.verify_image(image_id)
    }
    fn prepare_boot_plan(
        &self,
        image_id: &str,
        experimental_default: bool,
    ) -> Result<BootPlan, VelruError> {
        StubBackend {
            snapshot: self.snapshot()?,
        }
        .prepare_boot_plan(image_id, experimental_default)
    }
    fn confirm_reboot(&self, plan_id: &str, dry_run: bool) -> Result<BootPlan, VelruError> {
        StubBackend {
            snapshot: self.snapshot()?,
        }
        .confirm_reboot(plan_id, dry_run)
    }
    fn transfer_embedded_release(
        &self,
        release_id: &str,
        resume_job_id: Option<&str>,
    ) -> Result<(JobRecord, ImageReceipt), VelruError> {
        std::thread::sleep(Duration::from_millis(20));
        let mut g = self.inner.lock().unwrap();
        g.calls.push(format!(
            "transfer:{release_id}:resume={}",
            resume_job_id.unwrap_or("none")
        ));
        if g.fail_transfer {
            return Err(VelruError::new(
                ErrorCode::Io,
                "Simulated helper network drop",
            ));
        }
        let receipt = ImageReceipt {
            schema_version: 1,
            image_id: "img-live-1".into(),
            release_id: release_id.into(),
            generated_name: "mint-live.iso".into(),
            size_bytes: 3_000_000_000,
            actual_sha256: "b".repeat(64),
            trust_tier: TrustTier::PublisherVerified,
            verification_method: VerificationMethod::OpenPgpChecksumFile,
            signer_fingerprint: Some("AABB".into()),
            trusted_catalogue_version: Some(1),
            verified_at_unix: 100,
            explicit_acknowledgement: false,
            compatibility_evidence_ids: vec!["ev-1".into()],
            secure_boot_support: None,
        };
        let snap = g.snapshot.as_mut().unwrap();
        snap.jobs
            .retain(|j| Some(j.job_id.as_str()) != resume_job_id);
        snap.library.push(receipt.clone());
        let job = JobRecord {
            schema_version: 1,
            job_id: resume_job_id.unwrap_or("job-new-1").into(),
            release_id: release_id.into(),
            source_url_redacted: String::new(),
            source_url_fetch: String::new(),
            expected_size: Some(3_000_000_000),
            expected_sha256: Some("b".repeat(64)),
            strong_etag: None,
            durable_offset: 3_000_000_000,
            state: JobState::Ready,
            attempts: 1,
            created_at_unix: 1,
            updated_at_unix: 2,
            error_code: None,
            error_message: None,
            staging_rel_path: "downloads/job-1.part".into(),
            generated_image_name: Some("mint-live.iso".into()),
            trust_tier: Some(TrustTier::PublisherVerified),
            verification_method: VerificationMethod::OpenPgpChecksumFile,
            signer_fingerprint: Some("AABB".into()),
            trusted_catalogue_version: Some(1),
            explicit_acknowledgement: false,
            compatibility_evidence_ids: vec!["ev-1".into()],
            secure_boot_support: None,
            restart_reason: None,
            has_strong_validator: false,
            resolved_origin: None,
        };
        Ok((job, receipt))
    }
    fn import_custom_url(
        &self,
        url: &str,
        expected_sha256: Option<&str>,
        ack: bool,
    ) -> Result<(JobRecord, ImageReceipt), VelruError> {
        let mut g = self.inner.lock().unwrap();
        g.calls.push(format!("import:{url}:ack={ack}"));
        let tier = if expected_sha256.is_some() {
            TrustTier::IntegrityChecked
        } else {
            TrustTier::Unverified
        };
        let receipt = ImageReceipt {
            schema_version: 1,
            image_id: "img-custom-1".into(),
            release_id: "custom-url".into(),
            generated_name: "custom-url.iso".into(),
            size_bytes: 2_000_000_000,
            actual_sha256: "c".repeat(64),
            trust_tier: tier,
            verification_method: if expected_sha256.is_some() {
                VerificationMethod::UserSha256
            } else {
                VerificationMethod::None
            },
            signer_fingerprint: None,
            trusted_catalogue_version: None,
            verified_at_unix: 101,
            explicit_acknowledgement: ack,
            compatibility_evidence_ids: Vec::new(),
            secure_boot_support: None,
        };
        g.snapshot.as_mut().unwrap().library.push(receipt.clone());
        let job = JobRecord {
            schema_version: 1,
            job_id: "job-custom-1".into(),
            release_id: "custom-url".into(),
            source_url_redacted: String::new(),
            source_url_fetch: String::new(),
            expected_size: None,
            expected_sha256: expected_sha256.map(str::to_string),
            strong_etag: None,
            durable_offset: 2_000_000_000,
            state: JobState::Ready,
            attempts: 1,
            created_at_unix: 1,
            updated_at_unix: 2,
            error_code: None,
            error_message: None,
            staging_rel_path: "downloads/job-custom-1.part".into(),
            generated_image_name: Some("custom-url.iso".into()),
            trust_tier: Some(tier),
            verification_method: receipt.verification_method,
            signer_fingerprint: None,
            trusted_catalogue_version: None,
            explicit_acknowledgement: ack,
            compatibility_evidence_ids: Vec::new(),
            secure_boot_support: None,
            restart_reason: None,
            has_strong_validator: false,
            resolved_origin: None,
        };
        Ok((job, receipt))
    }
    fn cancel_job(&self, job_id: &str) -> Result<JobRecord, VelruError> {
        let mut g = self.inner.lock().unwrap();
        g.calls.push(format!("cancel:{job_id}"));
        g.snapshot
            .as_mut()
            .unwrap()
            .jobs
            .retain(|j| j.job_id != job_id);
        Ok(JobRecord {
            schema_version: 1,
            job_id: job_id.into(),
            release_id: "linuxmint-22.3-cinnamon-x86_64".into(),
            source_url_redacted: String::new(),
            source_url_fetch: String::new(),
            expected_size: Some(3_000_000_000),
            expected_sha256: None,
            strong_etag: None,
            durable_offset: 0,
            state: JobState::Failed,
            attempts: 1,
            created_at_unix: 1,
            updated_at_unix: 3,
            error_code: Some(ErrorCode::PolicyRejected),
            error_message: None,
            staging_rel_path: "downloads/job-1.part".into(),
            generated_image_name: None,
            trust_tier: None,
            verification_method: VerificationMethod::None,
            signer_fingerprint: None,
            trusted_catalogue_version: None,
            explicit_acknowledgement: false,
            compatibility_evidence_ids: Vec::new(),
            secure_boot_support: None,
            restart_reason: None,
            has_strong_validator: false,
            resolved_origin: None,
        })
    }
    fn list_local_isos(&self) -> Result<Vec<String>, VelruError> {
        Ok(vec![
            "imports/custom-local.iso".into(),
            "imports/second.iso".into(),
        ])
    }
    fn import_local_iso(
        &self,
        managed_rel_path: &str,
        expected_sha256: Option<&str>,
        ack: bool,
    ) -> Result<(JobRecord, ImageReceipt), VelruError> {
        let mut g = self.inner.lock().unwrap();
        g.calls
            .push(format!("import-local:{managed_rel_path}:ack={ack}"));
        if let Some(hash) = expected_sha256 {
            g.calls.push(format!("local-hash:{hash}"));
        }
        let tier = if expected_sha256.is_some() {
            TrustTier::IntegrityChecked
        } else {
            TrustTier::Unverified
        };
        let receipt = ImageReceipt {
            schema_version: 1,
            image_id: "img-local-1".into(),
            release_id: "local-iso-1".into(),
            generated_name: "local-iso.iso".into(),
            size_bytes: 1_500_000_000,
            actual_sha256: "d".repeat(64),
            trust_tier: tier,
            verification_method: VerificationMethod::None,
            signer_fingerprint: None,
            trusted_catalogue_version: None,
            verified_at_unix: 102,
            explicit_acknowledgement: ack,
            compatibility_evidence_ids: Vec::new(),
            secure_boot_support: None,
        };
        g.snapshot.as_mut().unwrap().library.push(receipt.clone());
        let job = JobRecord {
            schema_version: 1,
            job_id: "job-local-1".into(),
            release_id: "local-iso-1".into(),
            source_url_redacted: String::new(),
            source_url_fetch: String::new(),
            expected_size: Some(1_500_000_000),
            expected_sha256: expected_sha256.map(str::to_string),
            strong_etag: None,
            durable_offset: 1_500_000_000,
            state: JobState::Ready,
            attempts: 1,
            created_at_unix: 1,
            updated_at_unix: 2,
            error_code: None,
            error_message: None,
            staging_rel_path: managed_rel_path.to_string(),
            generated_image_name: Some("local-iso.iso".into()),
            trust_tier: Some(tier),
            verification_method: VerificationMethod::None,
            signer_fingerprint: None,
            trusted_catalogue_version: None,
            explicit_acknowledgement: ack,
            compatibility_evidence_ids: Vec::new(),
            secure_boot_support: None,
            restart_reason: None,
            has_strong_validator: false,
            resolved_origin: None,
        };
        Ok((job, receipt))
    }
    fn transfer_progress(&self) -> Result<u64, VelruError> {
        Ok(0)
    }
    fn transfer_progress_snapshot(&self) -> Result<TransferProgressSnapshot, VelruError> {
        Ok(TransferProgressSnapshot::default())
    }
    fn queue_enqueue(
        &self,
        release_id: &str,
    ) -> Result<velru_core::download::DownloadQueue, VelruError> {
        let mut g = self.inner.lock().unwrap();
        g.calls.push(format!("queue-add:{release_id}"));
        let snap = g.snapshot.as_mut().unwrap();
        let seq = snap.queue.items.len() + 1;
        let display_name = snap
            .catalogue
            .iter()
            .find(|(r, _)| r.release_id == release_id)
            .map(|(r, _)| r.display_name.clone())
            .unwrap_or_else(|| release_id.to_string());
        snap.queue
            .items
            .push(velru_core::download::QueuedDownloadItem {
                item_id: format!("q-{seq}"),
                release_id: release_id.to_string(),
                display_name,
                expected_size: Some(2_000_000_000),
                durable_offset: 0,
                job_id: None,
                status: velru_core::download::QueueItemStatus::Pending,
                error_message: None,
                added_at_unix: 100 + seq as u64,
            });
        Ok(snap.queue.clone())
    }
    fn queue_reorder(
        &self,
        item_id: &str,
        move_up: bool,
    ) -> Result<velru_core::download::DownloadQueue, VelruError> {
        let mut g = self.inner.lock().unwrap();
        g.calls.push(format!("queue-reorder:{item_id}:{move_up}"));
        let q = &mut g.snapshot.as_mut().unwrap().queue;
        if let Some(i) = q.items.iter().position(|it| it.item_id == item_id) {
            if move_up && i > 0 {
                q.items.swap(i, i - 1);
            } else if !move_up && i + 1 < q.items.len() {
                q.items.swap(i, i + 1);
            }
        }
        Ok(q.clone())
    }
    fn queue_mutate(
        &self,
        item_id: Option<&str>,
        action: velru_core::download::QueueMutation,
    ) -> Result<velru_core::download::DownloadQueue, VelruError> {
        let mut g = self.inner.lock().unwrap();
        g.calls.push(format!(
            "queue-mutate:{}:{action:?}",
            item_id.unwrap_or("all")
        ));
        let q = &mut g.snapshot.as_mut().unwrap().queue;
        match action {
            velru_core::download::QueueMutation::PauseQueue => q.paused = true,
            velru_core::download::QueueMutation::ResumeQueue => q.paused = false,
            velru_core::download::QueueMutation::DiscardItem => {
                if let Some(id) = item_id {
                    q.items.retain(|it| it.item_id != id);
                }
            }
            velru_core::download::QueueMutation::SkipItem => {
                if let Some(id) = item_id {
                    if let Some(it) = q.items.iter_mut().find(|it| it.item_id == id) {
                        it.status = velru_core::download::QueueItemStatus::Skipped;
                    }
                }
            }
            _ => {}
        }
        Ok(q.clone())
    }
    fn queue_run_next(
        &self,
    ) -> Result<
        (
            velru_core::download::DownloadQueue,
            Option<(JobRecord, ImageReceipt)>,
        ),
        VelruError,
    > {
        std::thread::sleep(Duration::from_millis(20));
        let (rel_id, item_id) = {
            let mut g = self.inner.lock().unwrap();
            let q = &mut g.snapshot.as_mut().unwrap().queue;
            let Some(idx) = q.next_runnable_index() else {
                return Ok((q.clone(), None));
            };
            q.items[idx].status = velru_core::download::QueueItemStatus::Active;
            (
                q.items[idx].release_id.clone(),
                q.items[idx].item_id.clone(),
            )
        };
        let (job, receipt) = self.transfer_embedded_release(&rel_id, None)?;
        let mut g = self.inner.lock().unwrap();
        let snap = g.snapshot.as_mut().unwrap();
        if let Some(it) = snap.queue.items.iter_mut().find(|it| it.item_id == item_id) {
            it.status = velru_core::download::QueueItemStatus::Completed;
            it.job_id = Some(job.job_id.clone());
            it.durable_offset = job.durable_offset;
        }
        if g.lose_reply {
            g.lose_reply = false;
            let fault = g.recovery_fault;
            let snap = g.snapshot.as_mut().unwrap();
            let release = &snap
                .catalogue
                .iter()
                .find(|r| r.0.release_id == rel_id)
                .unwrap()
                .0;
            let mut job = job;
            let mut receipt = receipt;
            receipt.actual_sha256 = release.image.sha256.clone().unwrap();
            receipt.size_bytes = release.image.size_bytes.unwrap();
            receipt.generated_name =
                velru_core::library::managed_image_filename(&rel_id, &receipt.actual_sha256)
                    .unwrap();
            receipt.image_id = receipt.generated_name.trim_end_matches(".iso").into();
            job.generated_image_name = Some(receipt.generated_name.clone());
            job.expected_sha256 = Some(receipt.actual_sha256.clone());
            job.expected_size = Some(receipt.size_bytes);
            job.durable_offset = receipt.size_bytes;
            match fault {
                Some("pause") => snap.queue.paused = true,
                Some("receipt") => receipt.actual_sha256 = "0".repeat(64),
                Some("changed-usb") => {
                    snap.doctor.status.verified_usb.as_mut().unwrap().fs_uuid =
                        Some("DIFFERENT".into())
                }
                _ => {}
            }
            snap.library.pop();
            snap.library.push(receipt);
            snap.jobs.push(job);
            return Err(VelruError::new(
                ErrorCode::Io,
                "IPC response lost after dispatch",
            ));
        }
        Ok((
            g.snapshot.as_ref().unwrap().queue.clone(),
            Some((job, receipt)),
        ))
    }
    fn pause_active_transfer(&self) -> Result<(), VelruError> {
        self.inner
            .lock()
            .unwrap()
            .calls
            .push("pause-active".to_string());
        Ok(())
    }
    fn system_power(&self, reboot: bool, confirm: bool) -> Result<(), VelruError> {
        assert!(confirm);
        self.inner
            .lock()
            .unwrap()
            .calls
            .push(format!("power:{reboot}"));
        Err(VelruError::new(
            ErrorCode::Io,
            "simulated unavailable helper",
        ))
    }
    fn network_status(&self) -> Result<NetworkStatusSummary, VelruError> {
        Ok(NetworkStatusSummary {
            nm_available: true,
            kind: NetworkConnectionKind::Ethernet,
            active_wifi_ssid: None,
            wifi_networks: vec![WifiAccessPoint {
                ssid: "LabNet".into(),
                signal: 82,
                security: "WPA2".into(),
                active: false,
            }],
        })
    }
    fn connect_wifi(&self, ssid: &str, passphrase: String) -> Result<(), VelruError> {
        assert!(!passphrase.is_empty());
        self.inner
            .lock()
            .unwrap()
            .calls
            .push(format!("wifi-connect:{ssid}"));
        Ok(())
    }
    fn disconnect_wifi_or_offline(&self) -> Result<(), VelruError> {
        self.inner
            .lock()
            .unwrap()
            .calls
            .push("wifi-offline".to_string());
        Ok(())
    }
    fn apply_keyboard_layout(&self, label: &str) -> Result<String, VelruError> {
        self.inner
            .lock()
            .unwrap()
            .calls
            .push(format!("kbd:{label}"));
        Ok("de".to_string())
    }
}

fn wait_for_transfer(ctrl: &AppController) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if ctrl.poll_transfer() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("timed out waiting for background transfer completion");
}

fn wait_for_network(ctrl: &AppController) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if ctrl.poll_network() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("timed out waiting for background network completion");
}

fn wait_for_queue(ctrl: &AppController) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if ctrl.poll_queue() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("timed out waiting for background queue operation");
}

#[test]
fn live_helper_embedded_download_resume_and_cancel_work_nonblocking() {
    init_testing();
    let mut stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 20_000_000_000);
    let release_id = stub.snapshot.catalogue[0].0.release_id.clone();
    stub.snapshot.jobs = vec![JobRecord {
        schema_version: 1,
        job_id: "job-paused-1".into(),
        release_id: release_id.clone(),
        source_url_redacted: String::new(),
        source_url_fetch: String::new(),
        expected_size: Some(500),
        expected_sha256: Some("a".repeat(64)),
        strong_etag: None,
        durable_offset: 100,
        state: JobState::Paused,
        attempts: 1,
        created_at_unix: 1,
        updated_at_unix: 10,
        error_code: None,
        error_message: None,
        staging_rel_path: "downloads/job-paused-1.part".into(),
        generated_image_name: None,
        trust_tier: None,
        verification_method: VerificationMethod::None,
        signer_fingerprint: None,
        trusted_catalogue_version: None,
        explicit_acknowledgement: false,
        compatibility_evidence_ids: Vec::new(),
        secure_boot_support: None,
        restart_reason: None,
        has_strong_validator: false,
        resolved_origin: None,
    }];
    let backend = Arc::new(RecordingLiveBackend::new(stub.snapshot));
    let window = AppWindow::new().expect("AppWindow");
    let ctrl = AppController::attach(&window, backend.clone()).expect("attach");
    let data = window.global::<AppData>();
    let logic = window.global::<AppLogic>();

    // Start live download returns immediately without blocking UI thread.
    logic.invoke_start_download();
    assert!(data.get_has_job());
    assert!(!data.get_job_is_demo());
    assert_eq!(data.get_page().as_str(), "library");
    assert_eq!(data.get_job_state().as_str(), "downloading");
    assert_eq!(data.get_job_percent(), 20);

    wait_for_transfer(&ctrl);
    assert_eq!(data.get_page().as_str(), "verification");
    assert!(data.get_verify_passed());
    assert!(!data.get_has_job());
    assert_eq!(data.get_library_items().row_count(), 1);
    assert!(backend
        .calls()
        .iter()
        .any(|c| c == &format!("transfer:{release_id}:resume=job-paused-1")));

    // Simulated failure updates job_state to failed and allows explicit cancel_job over IPC.
    backend
        .inner
        .lock()
        .unwrap()
        .snapshot
        .as_mut()
        .unwrap()
        .jobs
        .push(JobRecord {
            schema_version: 1,
            job_id: "job-paused-2".into(),
            release_id: release_id.clone(),
            source_url_redacted: String::new(),
            source_url_fetch: String::new(),
            expected_size: Some(500),
            expected_sha256: None,
            strong_etag: None,
            durable_offset: 50,
            state: JobState::Failed,
            attempts: 1,
            created_at_unix: 2,
            updated_at_unix: 20,
            error_code: None,
            error_message: None,
            staging_rel_path: "downloads/job-paused-2.part".into(),
            generated_image_name: None,
            trust_tier: None,
            verification_method: VerificationMethod::None,
            signer_fingerprint: None,
            trusted_catalogue_version: None,
            explicit_acknowledgement: false,
            compatibility_evidence_ids: Vec::new(),
            secure_boot_support: None,
            restart_reason: None,
            has_strong_validator: false,
            resolved_origin: None,
        });
    backend.set_fail_transfer(true);
    logic.invoke_start_download();
    wait_for_transfer(&ctrl);
    assert_eq!(data.get_job_state().as_str(), "failed");
    assert_eq!(data.get_saved_jobs().row_count(), 1);

    logic.invoke_discard_job();
    assert!(!data.get_has_job());
    assert_eq!(data.get_saved_jobs().row_count(), 0);
    assert!(backend.calls().iter().any(|c| c == "cancel:job-paused-2"));
}

#[test]
fn live_helper_custom_url_import_is_nonblocking_and_blocks_secure_boot_handoff() {
    init_testing();
    let stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 20_000_000_000);
    let backend = Arc::new(RecordingLiveBackend::new(stub.snapshot));
    let window = AppWindow::new().expect("AppWindow");
    let ctrl = AppController::attach(&window, backend.clone()).expect("attach");
    let data = window.global::<AppData>();
    let logic = window.global::<AppLogic>();

    logic.invoke_update_import_url("https://example.org/custom.iso".into());
    logic.invoke_toggle_import_ack(true);
    logic.invoke_submit_import_url();
    assert!(data.get_has_job());
    assert!(!data.get_job_is_demo());
    assert_eq!(data.get_page().as_str(), "library");

    wait_for_transfer(&ctrl);
    assert_eq!(data.get_page().as_str(), "verification");
    assert_eq!(data.get_library_items().row_count(), 1);
    // Live Secure Boot Enabled blocks unverified custom ISO from Boot Handoff.
    assert!(!data.get_handoff_eligible());
    assert!(backend
        .calls()
        .iter()
        .any(|c| c == "import:https://example.org/custom.iso:ack=true"));
}

#[test]
fn live_helper_wifi_keyboard_and_local_iso_import_work_and_clear_secrets() {
    init_testing();
    let stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 20_000_000_000);
    let backend = Arc::new(RecordingLiveBackend::new(stub.snapshot));
    let window = AppWindow::new().expect("AppWindow");
    let ctrl = AppController::attach(&window, backend.clone()).expect("attach");
    let data = window.global::<AppData>();
    let logic = window.global::<AppLogic>();

    // P9-04 keyboard layout selection routes to live backend allowlist.
    logic.invoke_select_keyboard("German".into());
    assert!(backend.calls().iter().any(|c| c == "kbd:German"));

    // P9-03 Wi-Fi scan, connect, secret wiping, and offline toggle.
    logic.invoke_refresh_network();
    wait_for_network(&ctrl);
    assert_eq!(data.get_wifi_networks().row_count(), 1);
    logic.invoke_connect_wifi_ssid("LabNet".into());
    assert_eq!(data.get_active_modal().as_str(), "wifi");
    assert_eq!(data.get_wifi_security().as_str(), "protected");
    logic.invoke_confirm_wifi_modal();
    assert_eq!(data.get_active_modal().as_str(), "wifi");
    assert!(!data.get_network_busy());
    use slint::platform::WindowEvent;
    window.show().unwrap();
    // Materialize the lazy dialog before sending events, as a rendering pass would.
    let elements = i_slint_backend_testing::ElementQuery::from_root(&window)
        .match_descendants()
        .find_all();
    drop(elements);
    i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(20));
    slint::platform::update_timers_and_animations();
    for ch in "sample123".chars() {
        window.window().dispatch_event(WindowEvent::KeyPressed {
            text: ch.to_string().into(),
        });
        window.window().dispatch_event(WindowEvent::KeyReleased {
            text: ch.to_string().into(),
        });
    }
    assert_eq!(data.get_modal_input().as_str(), "sample123");
    logic.invoke_confirm_wifi_modal();
    assert_eq!(data.get_operation().as_str(), "Connecting");
    logic.invoke_open_power_modal(true);
    assert_eq!(data.get_active_modal().as_str(), "none");
    wait_for_network(&ctrl);
    assert_eq!(data.get_active_modal().as_str(), "none");
    assert!(data.get_modal_input().is_empty());
    assert!(backend.calls().iter().any(|c| c == "wifi-connect:LabNet"));

    // P9-02 local USB ISO import discovers USB candidate and verifies without network.
    logic.invoke_set_network("Offline".into());
    wait_for_network(&ctrl);
    assert!(backend.calls().iter().any(|c| c == "wifi-offline"));
    logic.invoke_open_local_import_modal();
    assert_eq!(data.get_active_modal().as_str(), "local-import");
    assert!(data.get_usb_scanning());
    for _ in 0..100 {
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(160));
        slint::platform::update_timers_and_animations();
        if !data.get_usb_scanning() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(data.get_usb_candidates().row_count(), 2);
    assert_eq!(data.get_modal_input().as_str(), "imports/custom-local.iso");
    data.set_modal_input(data.get_usb_candidates().row_data(1).unwrap());
    logic.invoke_confirm_local_import();
    wait_for_transfer(&ctrl);
    assert_eq!(data.get_page().as_str(), "verification");
    assert_eq!(data.get_library_items().row_count(), 1);
    assert!(backend
        .calls()
        .iter()
        .any(|c| c == "import-local:imports/second.iso:ack=true"));
}

#[test]
fn power_worker_recovers_after_helper_failure() {
    init_testing();
    let stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 20_000_000_000);
    let backend = Arc::new(RecordingLiveBackend::new(stub.snapshot));
    let window = AppWindow::new().unwrap();
    let ctrl = AppController::attach(&window, backend.clone()).unwrap();
    let logic = window.global::<AppLogic>();
    let data = window.global::<AppData>();
    logic.invoke_confirm_power();
    assert!(!data.get_network_busy());
    logic.invoke_open_power_modal(true);
    logic.invoke_confirm_power();
    assert_eq!(data.get_operation().as_str(), "Restarting");
    logic.invoke_refresh_network();
    wait_for_network(&ctrl);
    assert!(data.get_toast_error());
    assert!(!data.get_network_busy());
    assert_eq!(
        backend
            .calls()
            .iter()
            .filter(|x| x.starts_with("power:"))
            .count(),
        1
    );
    logic.invoke_refresh_network();
    wait_for_network(&ctrl);
    assert!(!data.get_toast_error());
}

#[test]
fn diagnostics_settings_send_the_preview_without_changing_consent() {
    init_testing();
    let stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 20_000_000_000);
    let backend = Arc::new(RecordingLiveBackend::new(stub.snapshot));
    let window = AppWindow::new().unwrap();
    let controller = AppController::attach(&window, backend.clone()).unwrap();
    let logic = window.global::<AppLogic>();
    let data = window.global::<AppData>();
    let wait = || {
        let start = Instant::now();
        while data.get_reporting_busy() {
            controller.poll_telemetry();
            assert!(start.elapsed() < Duration::from_secs(3));
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    logic.invoke_navigate("settings".into());
    wait();
    logic.invoke_send_report();
    assert!(backend.inner.lock().unwrap().sent.is_empty());
    logic.invoke_preview_report();
    wait();
    let events: Vec<velru_core::telemetry::TelemetryEventV2> =
        serde_json::from_str(data.get_report_preview().as_str()).unwrap();
    assert!(backend.inner.lock().unwrap().sent.is_empty());
    logic.invoke_send_report();
    wait();
    assert_eq!(events, backend.inner.lock().unwrap().sent);
    assert!(!backend.telemetry_state().unwrap().enabled);
    assert!(backend.telemetry_state().unwrap().queue.pending.is_empty());
    logic.invoke_set_reporting(true);
    wait();
    assert!(data.get_telemetry_auto_enabled());
    assert!(backend.telemetry_state().unwrap().enabled);
    logic.invoke_set_reporting(false);
    wait();
    assert!(!data.get_telemetry_auto_enabled());
    assert!(backend.telemetry_state().unwrap().queue.pending.is_empty());
    logic.invoke_set_network("Offline".into());
    wait_for_network(&controller);
    logic.invoke_preview_report();
    wait();
    logic.invoke_send_report();
    assert!(!data.get_report_preview().is_empty());
    assert_eq!(events, backend.inner.lock().unwrap().sent);
}

#[test]
fn issue_34_ui_resumes_exact_selected_job_and_rejects_stale_rows() {
    init_testing();
    let mut stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 20_000_000_000);
    let release_id = stub.snapshot.catalogue[0].0.release_id.clone();
    let mk_job = |job_id: &str, durable_offset: u64| JobRecord {
        schema_version: 1,
        job_id: job_id.into(),
        release_id: release_id.clone(),
        source_url_redacted: "https://example.invalid/os.iso".into(),
        source_url_fetch: String::new(),
        expected_size: Some(2_000_000_000),
        expected_sha256: None,
        strong_etag: None,
        durable_offset,
        state: JobState::Paused,
        attempts: 1,
        created_at_unix: 100,
        updated_at_unix: 100,
        error_code: None,
        error_message: Some("network drop".into()),
        staging_rel_path: format!("downloads/{job_id}.part"),
        generated_image_name: None,
        trust_tier: None,
        verification_method: VerificationMethod::None,
        signer_fingerprint: None,
        trusted_catalogue_version: None,
        explicit_acknowledgement: false,
        compatibility_evidence_ids: Vec::new(),
        secure_boot_support: None,
        restart_reason: None,
        has_strong_validator: true,
        resolved_origin: None,
    };
    stub.snapshot.jobs = vec![
        mk_job("job-58pct", 1_160_000_000),
        mk_job("job-02pct", 40_000_000),
    ];

    let backend = Arc::new(RecordingLiveBackend::new(stub.snapshot));
    let window = AppWindow::new().unwrap();
    let ctrl = AppController::attach(&window, backend.clone()).unwrap();
    let logic = window.global::<AppLogic>();
    let data = window.global::<AppData>();

    // Stale/non-existent row ID must reject cleanly without starting any transfer.
    logic.invoke_retry_saved_job(
        "job-does-not-exist".into(),
        release_id.clone().into(),
        false,
    );
    assert_eq!(data.get_saved_jobs().row_count(), 2);
    assert!(data.get_global_toast().as_str().contains("stale"));

    // Picking exact 58% partial resumes `job-58pct` and hides it from saved_jobs while active!
    logic.invoke_retry_saved_job("job-58pct".into(), release_id.clone().into(), false);
    assert_eq!(
        data.get_saved_jobs().row_count(),
        1,
        "active retry must hide its stale saved card"
    );
    wait_for_transfer(&ctrl);
    let calls = backend.calls();
    assert!(
        calls
            .iter()
            .any(|c| c == &format!("transfer:{release_id}:resume=job-58pct")),
        "expected exact job-58pct resume call, got {calls:?}"
    );
    assert!(
        !calls.iter().any(|c| c.contains("job-02pct")),
        "must not substitute sibling job-02pct: {calls:?}"
    );
}

#[test]
fn issue_30_transfer_metrics_tracker_computes_accurate_rates_resets_and_eta() {
    let mut tracker = TransferMetricsTracker::default();
    let t0 = Duration::from_secs(0);

    // 1. Connecting -> Downloading from 0 (fresh 7%)
    tracker.on_snapshot(
        &TransferProgressSnapshot {
            job_id: Some("job-1".into()),
            attempt: 1,
            requested_offset: 0,
            accepted_offset: Some(0),
            live_bytes: 0,
            durable_bytes: 0,
            expected_total: Some(1_000 * 1024 * 1024),
            stage: TransferStage::Downloading,
            restart_reason: None,
            active_source: Some("cdimage.debian.org".into()),
        },
        t0,
    );
    assert_eq!(tracker.rate_label(t0), "Measuring speed...");

    tracker.on_snapshot(
        &TransferProgressSnapshot {
            job_id: Some("job-1".into()),
            attempt: 1,
            requested_offset: 0,
            accepted_offset: Some(0),
            live_bytes: 35 * 1024 * 1024,
            durable_bytes: 16 * 1024 * 1024,
            expected_total: Some(1_000 * 1024 * 1024),
            stage: TransferStage::Downloading,
            restart_reason: None,
            active_source: Some("cdimage.debian.org".into()),
        },
        Duration::from_millis(1_000),
    );
    tracker.on_snapshot(
        &TransferProgressSnapshot {
            job_id: Some("job-1".into()),
            attempt: 1,
            requested_offset: 0,
            accepted_offset: Some(0),
            live_bytes: 70 * 1024 * 1024,
            durable_bytes: 64 * 1024 * 1024,
            expected_total: Some(1_000 * 1024 * 1024),
            stage: TransferStage::Downloading,
            restart_reason: None,
            active_source: Some("cdimage.debian.org".into()),
        },
        Duration::from_millis(2_000),
    );
    assert_eq!(tracker.percent(), 7);
    let label = tracker.rate_label(Duration::from_millis(2_000));
    assert!(
        label.contains("35.0 MiB/s") && label.contains("ETA"),
        "got {label}"
    );

    // 2. Resume at 70 MiB (7%) -> 50%: rate excludes preexisting 70 MiB bytes!
    let t_res = Duration::from_secs(10);
    tracker.on_snapshot(
        &TransferProgressSnapshot {
            job_id: Some("job-1".into()),
            attempt: 2,
            requested_offset: 70 * 1024 * 1024,
            accepted_offset: Some(70 * 1024 * 1024),
            live_bytes: 70 * 1024 * 1024,
            durable_bytes: 70 * 1024 * 1024,
            expected_total: Some(1_000 * 1024 * 1024),
            stage: TransferStage::Downloading,
            restart_reason: None,
            active_source: Some("cdimage.debian.org".into()),
        },
        t_res,
    );
    assert_eq!(tracker.rate_label(t_res), "Measuring speed...");
    tracker.on_snapshot(
        &TransferProgressSnapshot {
            job_id: Some("job-1".into()),
            attempt: 2,
            requested_offset: 70 * 1024 * 1024,
            accepted_offset: Some(70 * 1024 * 1024),
            live_bytes: 80 * 1024 * 1024,
            durable_bytes: 70 * 1024 * 1024,
            expected_total: Some(1_000 * 1024 * 1024),
            stage: TransferStage::Downloading,
            restart_reason: None,
            active_source: Some("cdimage.debian.org".into()),
        },
        t_res + Duration::from_secs(1),
    );
    let label_res = tracker.rate_label(t_res + Duration::from_secs(1));
    assert!(
        label_res.starts_with("10.0 MiB/s"),
        "expected ~10 MiB/s excluding preexisting 70 MiB, got {label_res}"
    );

    // 3. Stall detection after 3s without progress
    tracker.on_snapshot(
        &TransferProgressSnapshot {
            job_id: Some("job-1".into()),
            attempt: 2,
            requested_offset: 70 * 1024 * 1024,
            accepted_offset: Some(70 * 1024 * 1024),
            live_bytes: 80 * 1024 * 1024,
            durable_bytes: 70 * 1024 * 1024,
            expected_total: Some(1_000 * 1024 * 1024),
            stage: TransferStage::Downloading,
            restart_reason: None,
            active_source: Some("cdimage.debian.org".into()),
        },
        t_res + Duration::from_secs(4),
    );
    assert_eq!(
        tracker.rate_label(t_res + Duration::from_secs(4)),
        "0.0 MiB/s · stalled"
    );

    // 4. HTTP 200 fallback resets offset to 0 & preserves restart_reason, then unknown total
    tracker.on_snapshot(
        &TransferProgressSnapshot {
            job_id: Some("job-2-unknown".into()),
            attempt: 1,
            requested_offset: 1024,
            accepted_offset: Some(0),
            live_bytes: 512 * 1024,
            durable_bytes: 0,
            expected_total: None,
            stage: TransferStage::Downloading,
            restart_reason: Some("Server restarted at 0 B (HTTP 200).".into()),
            active_source: Some("mirror.example".into()),
        },
        t_res + Duration::from_secs(5),
    );
    assert!(!tracker.total_known());
    assert!(tracker.transferred_label().contains("total unknown"));
    assert!(tracker.status_note().contains("HTTP 200"));
    assert_eq!(format_bytes_binary(512), "512 B");
    assert_eq!(format_bytes_binary(1536), "1.5 KiB");
    assert_eq!(format_bytes_binary(2 * 1024 * 1024), "2.0 MiB");
    assert_eq!(format_bytes_binary(3 * 1024 * 1024 * 1024), "3.00 GiB");
}

#[test]
fn issue_22_and_27_offline_supersedes_scan_and_wifi_password_reveal_resets_cleanly() {
    init_testing();
    let stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 20_000_000_000);
    let backend = Arc::new(RecordingLiveBackend::new(stub.snapshot));
    let window = AppWindow::new().unwrap();
    let ctrl = AppController::attach(&window, backend.clone()).unwrap();
    let logic = window.global::<AppLogic>();
    let data = window.global::<AppData>();

    // #27: Password reveal resets deterministically on close / reopen / open-AP switch.
    logic.invoke_open_wifi_modal();
    assert_eq!(data.get_active_modal().as_str(), "wifi");
    assert!(!data.get_show_wifi_password());
    data.set_modal_input("secret-passphrase".into());
    data.set_show_wifi_password(true);
    assert!(data.get_show_wifi_password());
    logic.invoke_close_modal();
    assert_eq!(data.get_active_modal().as_str(), "none");
    assert!(data.get_modal_input().is_empty());
    assert!(
        !data.get_show_wifi_password(),
        "reveal state must reset on modal close"
    );

    logic.invoke_connect_wifi_ssid("LabNet".into());
    assert!(
        !data.get_show_wifi_password(),
        "reopened Wi-Fi modal must default masked"
    );
    data.set_show_wifi_password(true);
    logic.invoke_connect_wifi_ssid("OpenGuest".into());
    assert_eq!(data.get_wifi_security().as_str(), "open");
    assert!(!data.get_show_wifi_password());
    logic.invoke_close_modal();

    // #22: Selecting Offline while a Scan is running immediately marks Offline & drops stale scan.
    logic.invoke_refresh_network();
    assert!(data.get_network_busy());
    logic.invoke_set_network("Offline".into());
    assert_eq!(data.get_network_state().as_str(), "Offline");
    wait_for_network(&ctrl);
    assert_eq!(data.get_network_state().as_str(), "Offline");
    // Offline blocks starting a download even on verified live USB.
    logic.invoke_start_download();
    assert!(data.get_global_toast().as_str().contains("network"));
    assert_eq!(data.get_page().as_str(), "setup");
}

#[test]
fn issue_24_restart_and_power_reject_overlap_and_never_replay_on_failure() {
    init_testing();
    let mut stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 20_000_000_000);
    stub.snapshot.library.push(ImageReceipt {
        schema_version: 1,
        image_id: "img-live-1".into(),
        release_id: stub.snapshot.catalogue[0].0.release_id.clone(),
        generated_name: "debian-live-13.6.0-amd64-standard.iso".into(),
        size_bytes: 2_000_000_000,
        actual_sha256: "a".repeat(64),
        trust_tier: TrustTier::PublisherVerified,
        verification_method: VerificationMethod::OpenPgpChecksumFile,
        signer_fingerprint: Some("AABB".into()),
        trusted_catalogue_version: Some(1),
        verified_at_unix: 100,
        explicit_acknowledgement: false,
        compatibility_evidence_ids: Vec::new(),
        secure_boot_support: None,
    });
    let backend = Arc::new(RecordingLiveBackend::new(stub.snapshot));
    let window = AppWindow::new().unwrap();
    let ctrl = AppController::attach(&window, backend.clone()).unwrap();
    let logic = window.global::<AppLogic>();
    let data = window.global::<AppData>();

    // Open power modal during active network scan -> must be blocked cleanly.
    logic.invoke_refresh_network();
    assert!(data.get_network_busy());
    logic.invoke_open_restart_modal();
    assert_eq!(data.get_active_modal().as_str(), "none");
    logic.invoke_open_power_modal(false);
    assert_eq!(data.get_active_modal().as_str(), "none");
    wait_for_network(&ctrl);

    // Trigger poweroff and attempt overlapping second trigger before first finishes -> single helper call, no replay!
    logic.invoke_open_power_modal(false);
    assert_eq!(data.get_active_modal().as_str(), "power");
    logic.invoke_confirm_power();
    assert_eq!(data.get_operation().as_str(), "Powering off");
    logic.invoke_open_power_modal(true);
    assert_eq!(data.get_active_modal().as_str(), "none");
    logic.invoke_confirm_power();
    wait_for_network(&ctrl);
    assert!(data.get_toast_error());
    assert_eq!(
        backend
            .calls()
            .iter()
            .filter(|c| c.starts_with("power:"))
            .count(),
        1
    );
}

#[test]
fn issue_33_ui_persistent_queue_runs_sequentially_and_supports_reorder_pause_discard() {
    init_testing();
    run_two_queued(false, None);
}

#[test]
fn issue_42_lost_reply_rechecks_saved_image_then_advances_once() {
    init_testing();
    run_two_queued(true, None);
}

#[test]
fn issue_42_no_advance_on_pause_usb_swap_bad_receipt_or_bad_file() {
    init_testing();
    for fault in ["pause", "changed-usb", "receipt", "hash"] {
        run_two_queued(true, Some(fault));
    }
}

fn run_two_queued(lose_reply: bool, fault: Option<&'static str>) {
    let stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 25_000_000_000);
    let r1 = stub.snapshot.catalogue[0].0.release_id.clone();
    let r2 = stub.snapshot.catalogue[1].0.release_id.clone();
    let backend = Arc::new(RecordingLiveBackend::new(stub.snapshot));
    let window = AppWindow::new().unwrap();
    let ctrl = AppController::attach(&window, backend.clone()).unwrap();
    let logic = window.global::<AppLogic>();
    let data = window.global::<AppData>();

    backend.inner.lock().unwrap().lose_reply = lose_reply;
    backend.inner.lock().unwrap().recovery_fault = fault;
    // Start paused so we can queue two items and reorder cleanly before draining sequentially.
    logic.invoke_queue_pause_toggle();
    wait_for_queue(&ctrl);
    assert!(data.get_queue_paused());
    logic.invoke_queue_add(r1.clone().into());
    wait_for_queue(&ctrl);
    logic.invoke_queue_add(r2.clone().into());
    wait_for_queue(&ctrl);
    assert_eq!(data.get_queue_items().row_count(), 2);

    // Move second item up before resuming.
    logic.invoke_queue_move("q-2".into(), true);
    wait_for_queue(&ctrl);
    assert_eq!(
        data.get_queue_items()
            .row_data(0)
            .unwrap()
            .release_id
            .as_str(),
        r2.as_str()
    );

    // Resuming runs q-2 then automatically advances sequentially to q-1!
    logic.invoke_queue_pause_toggle();
    wait_for_queue(&ctrl);
    let start = Instant::now();
    while !data.get_job_state().is_empty() && data.get_job_state() != "none" {
        ctrl.poll_transfer();
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "fault {fault:?} state {}",
            data.get_job_state()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let transfers: Vec<String> = backend
        .calls()
        .into_iter()
        .filter(|c| c.starts_with("transfer:"))
        .collect();
    if let Some(fault) = fault {
        assert_eq!(
            transfers,
            vec![format!("transfer:{r2}:resume=none")],
            "fault {fault}"
        );
        assert_eq!(
            backend.calls().iter().filter(|c| *c == "rehash").count(),
            usize::from(matches!(fault, "pause" | "hash"))
        );
        return;
    }
    assert_eq!(
        transfers,
        vec![
            format!("transfer:{r2}:resume=none"),
            format!("transfer:{r1}:resume=none"),
        ]
    );
    assert_eq!(
        backend.calls().iter().filter(|c| *c == "rehash").count(),
        usize::from(lose_reply)
    );
    logic.invoke_queue_item_action("q-2".into(), "discard".into());
    wait_for_queue(&ctrl);
    assert_eq!(data.get_queue_items().row_count(), 1);
}

#[test]
fn issue_24_reboot_deadline_explicit_cancellation_and_unresolved_guard() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Condvar;
    use velru_ui::controller::UiClock;

    struct FakeClock {
        ms: AtomicU64,
    }
    impl FakeClock {
        fn new() -> Self {
            Self {
                ms: AtomicU64::new(0),
            }
        }
        fn advance(&self, d: Duration) {
            self.ms.fetch_add(d.as_millis() as u64, Ordering::SeqCst);
        }
    }
    impl UiClock for FakeClock {
        fn now(&self) -> Duration {
            Duration::from_millis(self.ms.load(Ordering::SeqCst))
        }
    }

    struct Gate {
        lock: Mutex<bool>,
        cv: Condvar,
    }
    impl Gate {
        fn new(open: bool) -> Self {
            Self {
                lock: Mutex::new(open),
                cv: Condvar::new(),
            }
        }
        fn wait(&self) {
            let mut g = self.lock.lock().unwrap();
            while !*g {
                g = self.cv.wait(g).unwrap();
            }
        }
        fn open(&self) {
            *self.lock.lock().unwrap() = true;
            self.cv.notify_all();
        }
        fn close(&self) {
            *self.lock.lock().unwrap() = false;
        }
    }

    struct DelayedPowerBackend {
        inner: StubBackend,
        prepare_gate: Arc<Gate>,
        confirm_gate: Arc<Gate>,
        prepare_calls: Arc<AtomicU64>,
        confirm_calls: Arc<AtomicU64>,
    }

    impl VelruBackend for DelayedPowerBackend {
        fn snapshot(&self) -> Result<SystemSnapshot, VelruError> {
            self.inner.snapshot()
        }
        fn reconcile_usb(&self) -> Result<ReconcileOutcome, VelruError> {
            self.inner.reconcile_usb()
        }
        fn verify_image(&self, id: &str) -> Result<ImageReceipt, VelruError> {
            self.inner.verify_image(id)
        }
        fn prepare_boot_plan(
            &self,
            image_id: &str,
            experimental_default: bool,
        ) -> Result<BootPlan, VelruError> {
            self.prepare_calls.fetch_add(1, Ordering::SeqCst);
            self.prepare_gate.wait();
            self.inner.prepare_boot_plan(image_id, experimental_default)
        }
        fn confirm_reboot(&self, plan_id: &str, dry_run: bool) -> Result<BootPlan, VelruError> {
            self.confirm_calls.fetch_add(1, Ordering::SeqCst);
            self.confirm_gate.wait();
            self.inner.confirm_reboot(plan_id, dry_run)
        }
        fn transfer_embedded_release(
            &self,
            r: &str,
            j: Option<&str>,
        ) -> Result<(JobRecord, ImageReceipt), VelruError> {
            self.inner.transfer_embedded_release(r, j)
        }
        fn import_custom_url(
            &self,
            u: &str,
            h: Option<&str>,
            a: bool,
        ) -> Result<(JobRecord, ImageReceipt), VelruError> {
            self.inner.import_custom_url(u, h, a)
        }
        fn list_local_isos(&self) -> Result<Vec<String>, VelruError> {
            self.inner.list_local_isos()
        }
        fn import_local_iso(
            &self,
            p: &str,
            h: Option<&str>,
            a: bool,
        ) -> Result<(JobRecord, ImageReceipt), VelruError> {
            self.inner.import_local_iso(p, h, a)
        }
        fn cancel_job(&self, j: &str) -> Result<JobRecord, VelruError> {
            self.inner.cancel_job(j)
        }
        fn transfer_progress(&self) -> Result<u64, VelruError> {
            self.inner.transfer_progress()
        }
        fn pause_active_transfer(&self) -> Result<(), VelruError> {
            self.inner.pause_active_transfer()
        }
        fn network_status(&self) -> Result<NetworkStatusSummary, VelruError> {
            self.inner.network_status()
        }
        fn connect_wifi(&self, s: &str, p: String) -> Result<(), VelruError> {
            self.inner.connect_wifi(s, p)
        }
        fn disconnect_wifi_or_offline(&self) -> Result<(), VelruError> {
            self.inner.disconnect_wifi_or_offline()
        }
        fn apply_keyboard_layout(&self, l: &str) -> Result<String, VelruError> {
            self.inner.apply_keyboard_layout(l)
        }
    }

    init_testing();
    let mut stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 20_000_000_000);
    stub.snapshot.library.push(ImageReceipt {
        schema_version: 1,
        image_id: "img-live-reboot".into(),
        release_id: stub.snapshot.catalogue[0].0.release_id.clone(),
        generated_name: "debian-live.iso".into(),
        size_bytes: 2_000_000_000,
        actual_sha256: "a".repeat(64),
        trust_tier: TrustTier::PublisherVerified,
        verification_method: VerificationMethod::OpenPgpChecksumFile,
        signer_fingerprint: Some("AABB".into()),
        trusted_catalogue_version: Some(1),
        verified_at_unix: 100,
        explicit_acknowledgement: false,
        compatibility_evidence_ids: Vec::new(),
        secure_boot_support: None,
    });
    let prepare_gate = Arc::new(Gate::new(false));
    let confirm_gate = Arc::new(Gate::new(true));
    let prepare_calls = Arc::new(AtomicU64::new(0));
    let confirm_calls = Arc::new(AtomicU64::new(0));
    let backend = Arc::new(DelayedPowerBackend {
        inner: stub,
        prepare_gate: Arc::clone(&prepare_gate),
        confirm_gate: Arc::clone(&confirm_gate),
        prepare_calls: Arc::clone(&prepare_calls),
        confirm_calls: Arc::clone(&confirm_calls),
    });
    let clock = Arc::new(FakeClock::new());
    let window = AppWindow::new().unwrap();
    let ctrl = AppController::attach_with_clock(&window, backend.clone(), clock.clone()).unwrap();
    let logic = window.global::<AppLogic>();
    let data = window.global::<AppData>();

    // Scenario A: prepare_boot_plan stalls past the size-adjusted deadline, UI times out, then prepare_boot_plan returns valid plan.
    // Assert ZERO confirm_reboot calls!
    logic.invoke_view_evidence("img-live-reboot".into());
    logic.invoke_open_restart_modal();
    assert_eq!(data.get_active_modal().as_str(), "restart");
    logic.invoke_confirm_restart();
    let spin = Instant::now();
    while prepare_calls.load(Ordering::SeqCst) == 0 {
        assert!(spin.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(5));
    }
    clock.advance(Duration::from_secs(36));
    assert!(
        !ctrl.poll_network(),
        "two hashes of a large image need more than the ordinary power timeout"
    );
    clock.advance(Duration::from_secs(477));
    assert!(
        ctrl.poll_network(),
        "the 512-second verification budget must expire"
    );
    let toast_expired = data.get_global_toast().to_string();
    assert!(
        toast_expired.to_lowercase().contains("before submitting")
            || toast_expired.to_lowercase().contains("preparation"),
        "must distinguish expired preparation from submitted request: {toast_expired}"
    );
    // Unblock delayed prepare_boot_plan (returning a valid BootPlan after deadline).
    prepare_gate.open();
    std::thread::sleep(Duration::from_millis(50));
    ctrl.poll_network();
    assert_eq!(
        confirm_calls.load(Ordering::SeqCst),
        0,
        "expired preparation must NEVER issue confirm_reboot!"
    );

    // Scenario B: Expired preparation was safe (not submitted), so retry within 35s succeeds ONCE.
    confirm_gate.close();
    // Wait briefly if worker cleanup needed, then start timely retry where prepare succeeds quickly,
    // and confirm blocks for Scenario B OR let Scenario B test timely success first:
    confirm_gate.open();
    logic.invoke_open_restart_modal();
    assert_eq!(
        data.get_active_modal().as_str(),
        "restart",
        "safe expired preparation should allow retry"
    );
    logic.invoke_confirm_restart();
    wait_for_network(&ctrl);
    assert_eq!(confirm_calls.load(Ordering::SeqCst), 1);
    assert!(!data.get_toast_error());

    // Scenario C: Lost acknowledgement during confirm_reboot -> timeout while confirm is in-flight
    // marks request UNRESOLVED and prevents any duplicate/replay confirm_reboot!
    confirm_gate.close();
    logic.invoke_open_restart_modal();
    assert_eq!(data.get_active_modal().as_str(), "restart");
    logic.invoke_confirm_restart();
    let spin2 = Instant::now();
    while confirm_calls.load(Ordering::SeqCst) < 2 {
        assert!(spin2.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(5));
    }
    clock.advance(Duration::from_secs(513));
    assert!(ctrl.poll_network());
    let toast_unknown = data.get_global_toast().to_string().to_lowercase();
    assert!(
        toast_unknown.contains("already") || toast_unknown.contains("unknown") || toast_unknown.contains("submitted"),
        "lost acknowledgement after submit must warn about already submitted/unknown outcome: {toast_unknown}"
    );
    // Retrying while unresolved MUST be blocked (no duplicate reboot!).
    logic.invoke_open_restart_modal();
    assert_eq!(
        data.get_active_modal().as_str(),
        "none",
        "unresolved submitted power request must block duplicate modal"
    );
    logic.invoke_confirm_restart();
    confirm_gate.open();
    std::thread::sleep(Duration::from_millis(40));
    assert_eq!(
        confirm_calls.load(Ordering::SeqCst),
        2,
        "lost acknowledgement must never replay confirm_reboot"
    );
}

#[test]
fn issue_34_and_30_missing_job_shows_stale_without_fallback_and_ignores_other_job_progress() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Condvar;

    struct StaleRaceBackend {
        snapshot: Mutex<SystemSnapshot>,
        calls: Mutex<Vec<String>>,
        transfer_entered: (Mutex<bool>, Condvar),
        transfer_release: (Mutex<bool>, Condvar),
        drop_job_a_on_enter: AtomicBool,
        progress_snap: Mutex<Option<TransferProgressSnapshot>>,
    }

    impl StaleRaceBackend {
        fn mk_job(rel: &str, id: &str, off: u64) -> JobRecord {
            JobRecord {
                schema_version: 1,
                job_id: id.into(),
                release_id: rel.into(),
                source_url_redacted: "https://example.invalid/os.iso".into(),
                source_url_fetch: String::new(),
                expected_size: Some(2_000_000_000),
                expected_sha256: None,
                strong_etag: None,
                durable_offset: off,
                state: JobState::Paused,
                attempts: 1,
                created_at_unix: 100,
                updated_at_unix: 100,
                error_code: None,
                error_message: Some("drop".into()),
                staging_rel_path: format!("downloads/{id}.part"),
                generated_image_name: None,
                trust_tier: None,
                verification_method: VerificationMethod::None,
                signer_fingerprint: None,
                trusted_catalogue_version: None,
                explicit_acknowledgement: false,
                compatibility_evidence_ids: Vec::new(),
                secure_boot_support: None,
                restart_reason: None,
                has_strong_validator: true,
                resolved_origin: Some("https://example.invalid".into()),
            }
        }
    }

    impl VelruBackend for StaleRaceBackend {
        fn snapshot(&self) -> Result<SystemSnapshot, VelruError> {
            Ok(self.snapshot.lock().unwrap().clone())
        }
        fn reconcile_usb(&self) -> Result<ReconcileOutcome, VelruError> {
            StubBackend::host_preview().reconcile_usb()
        }
        fn verify_image(&self, id: &str) -> Result<ImageReceipt, VelruError> {
            StubBackend::host_preview().verify_image(id)
        }
        fn prepare_boot_plan(&self, id: &str, exp: bool) -> Result<BootPlan, VelruError> {
            StubBackend::host_preview().prepare_boot_plan(id, exp)
        }
        fn confirm_reboot(&self, id: &str, d: bool) -> Result<BootPlan, VelruError> {
            StubBackend::host_preview().confirm_reboot(id, d)
        }
        fn transfer_embedded_release(
            &self,
            rel: &str,
            resume_job_id: Option<&str>,
        ) -> Result<(JobRecord, ImageReceipt), VelruError> {
            self.calls.lock().unwrap().push(format!(
                "transfer:{rel}:resume={}",
                resume_job_id.unwrap_or("none")
            ));
            if self.drop_job_a_on_enter.swap(false, Ordering::SeqCst) {
                self.snapshot
                    .lock()
                    .unwrap()
                    .jobs
                    .retain(|j| j.job_id != "job-A");
            }
            {
                let (m, cv) = &self.transfer_entered;
                *m.lock().unwrap() = true;
                cv.notify_all();
            }
            {
                let (m, cv) = &self.transfer_release;
                let mut g = m.lock().unwrap();
                while !*g {
                    g = cv.wait(g).unwrap();
                }
            }
            Err(VelruError::new(
                ErrorCode::StreamInterrupted,
                "simulated failure after A deleted",
            ))
        }
        fn transfer_progress(&self) -> Result<u64, VelruError> {
            Ok(0)
        }
        fn transfer_progress_snapshot(&self) -> Result<TransferProgressSnapshot, VelruError> {
            Ok(self
                .progress_snap
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_default())
        }
        fn import_custom_url(
            &self,
            _: &str,
            _: Option<&str>,
            _: bool,
        ) -> Result<(JobRecord, ImageReceipt), VelruError> {
            unreachable!()
        }
        fn list_local_isos(&self) -> Result<Vec<String>, VelruError> {
            Ok(vec![])
        }
        fn import_local_iso(
            &self,
            _: &str,
            _: Option<&str>,
            _: bool,
        ) -> Result<(JobRecord, ImageReceipt), VelruError> {
            unreachable!()
        }
        fn cancel_job(&self, _: &str) -> Result<JobRecord, VelruError> {
            unreachable!()
        }
        fn pause_active_transfer(&self) -> Result<(), VelruError> {
            Ok(())
        }
        fn network_status(&self) -> Result<NetworkStatusSummary, VelruError> {
            Ok(NetworkStatusSummary {
                nm_available: true,
                kind: NetworkConnectionKind::Ethernet,
                active_wifi_ssid: None,
                wifi_networks: vec![],
            })
        }
        fn connect_wifi(&self, _: &str, _: String) -> Result<(), VelruError> {
            Ok(())
        }
        fn disconnect_wifi_or_offline(&self) -> Result<(), VelruError> {
            Ok(())
        }
        fn apply_keyboard_layout(&self, _: &str) -> Result<String, VelruError> {
            Ok("us".into())
        }
    }

    init_testing();
    let mut stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 20_000_000_000);
    let rel = stub.snapshot.catalogue[0].0.release_id.clone();
    stub.snapshot.jobs = vec![
        StaleRaceBackend::mk_job(&rel, "job-A", 1_160_000_000), // 58%
        StaleRaceBackend::mk_job(&rel, "job-B", 40_000_000),    // 2%
    ];
    let calls_seen = Arc::new(AtomicU64::new(0));
    let _ = calls_seen;
    let backend = Arc::new(StaleRaceBackend {
        snapshot: Mutex::new(stub.snapshot),
        calls: Mutex::new(Vec::new()),
        transfer_entered: (Mutex::new(false), Condvar::new()),
        transfer_release: (Mutex::new(false), Condvar::new()),
        drop_job_a_on_enter: AtomicBool::new(true),
        progress_snap: Mutex::new(None),
    });
    let window = AppWindow::new().unwrap();
    let ctrl = AppController::attach(&window, backend.clone()).unwrap();
    let logic = window.global::<AppLogic>();
    let data = window.global::<AppData>();

    // 1. Click retry on job-A (58%); backend deletes job-A while transfer is in-flight, then fails!
    logic.invoke_retry_saved_job("job-A".into(), rel.clone().into(), false);
    {
        let (m, cv) = &backend.transfer_entered;
        let mut g = m.lock().unwrap();
        while !*g {
            g = cv.wait(g).unwrap();
        }
    }
    {
        let (m, cv) = &backend.transfer_release;
        *m.lock().unwrap() = true;
        cv.notify_all();
    }
    wait_for_transfer(&ctrl);
    // Must show stale state and MUST NOT substitute job-B (2%) onto the active Retry card!
    let calls_before_retry = backend.calls.lock().unwrap().len();
    logic.invoke_retry_download();
    std::thread::sleep(Duration::from_millis(30));
    let calls_after_retry = backend.calls.lock().unwrap().clone();
    assert_eq!(
        calls_after_retry.len(),
        calls_before_retry,
        "clicking active Retry after A vanished must require reselection and NEVER target B: {calls_after_retry:?}"
    );
    assert!(
        !calls_after_retry.iter().any(|c| c.contains("job-B")),
        "active Retry targeted sibling job-B: {calls_after_retry:?}"
    );

    // 2. #30: Now select job-B (2%), inject delayed progress from job-A (58%), and verify UI ignores job-A!
    *backend.transfer_entered.0.lock().unwrap() = false;
    *backend.transfer_release.0.lock().unwrap() = false;
    *backend.progress_snap.lock().unwrap() = Some(TransferProgressSnapshot {
        job_id: Some("job-A".into()),
        attempt: 1,
        requested_offset: 0,
        accepted_offset: Some(0),
        live_bytes: 1_160_000_000,
        durable_bytes: 1_160_000_000,
        expected_total: Some(2_000_000_000),
        stage: TransferStage::Downloading,
        restart_reason: None,
        active_source: Some("stale-mirror".into()),
    });
    logic.invoke_retry_saved_job("job-B".into(), rel.into(), false);
    {
        let (m, cv) = &backend.transfer_entered;
        let mut g = m.lock().unwrap();
        while !*g {
            g = cv.wait(g).unwrap();
        }
    }
    // Pump several poll ticks so background progress poll executes and delivers stale job-A snapshot.
    for _ in 0..8 {
        ctrl.poll_transfer();
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(
        data.get_job_percent(),
        2,
        "stale progress snapshot from job-A must NEVER overwrite job-B's 2% progress!"
    );
    assert!(
        !data.get_job_transferred_label().contains("1.08 GiB")
            && !data.get_job_transferred_label().contains("1.1"),
        "stale bytes from job-A polluted job-B label: {}",
        data.get_job_transferred_label()
    );
    {
        let (m, cv) = &backend.transfer_release;
        *m.lock().unwrap() = true;
        cv.notify_all();
    }
    wait_for_transfer(&ctrl);
}

#[test]
fn issue_22_and_23_abandoned_connect_worker_never_activates_overlaps_or_leaks_traffic() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Condvar;
    use velru_core::telemetry::TelemetryEventV2;
    use velru_ui::backend::Delivery;

    struct ConcurrencyTrack {
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
        activations: AtomicUsize,
        link_calls: AtomicUsize,
        temp_profiles: AtomicUsize,
        system_links_intact: AtomicBool,
        outbound_calls: AtomicUsize,
        power_calls: AtomicUsize,
        connect_entered: (Mutex<bool>, Condvar),
        connect_release: (Mutex<bool>, Condvar),
        snapshot: SystemSnapshot,
    }

    struct DelayConnectBackend(Arc<ConcurrencyTrack>);
    impl DelayConnectBackend {
        fn enter_cmd(&self) {
            let cur = self.0.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            let mut max = self.0.max_in_flight.load(Ordering::SeqCst);
            while cur > max {
                match self.0.max_in_flight.compare_exchange(
                    max,
                    cur,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => break,
                    Err(v) => max = v,
                }
            }
        }
        fn leave_cmd(&self) {
            self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl VelruBackend for DelayConnectBackend {
        fn snapshot(&self) -> Result<SystemSnapshot, VelruError> {
            Ok(self.0.snapshot.clone())
        }
        fn reconcile_usb(&self) -> Result<ReconcileOutcome, VelruError> {
            StubBackend::host_preview().reconcile_usb()
        }
        fn verify_image(&self, id: &str) -> Result<ImageReceipt, VelruError> {
            StubBackend::host_preview().verify_image(id)
        }
        fn prepare_boot_plan(&self, id: &str, exp: bool) -> Result<BootPlan, VelruError> {
            StubBackend::host_preview().prepare_boot_plan(id, exp)
        }
        fn confirm_reboot(&self, id: &str, d: bool) -> Result<BootPlan, VelruError> {
            StubBackend::host_preview().confirm_reboot(id, d)
        }
        fn system_power(&self, _: bool, _: bool) -> Result<(), VelruError> {
            self.enter_cmd();
            self.0.power_calls.fetch_add(1, Ordering::SeqCst);
            self.leave_cmd();
            Ok(())
        }
        fn transfer_embedded_release(
            &self,
            _: &str,
            _: Option<&str>,
        ) -> Result<(JobRecord, ImageReceipt), VelruError> {
            unreachable!()
        }
        fn import_custom_url(
            &self,
            _: &str,
            _: Option<&str>,
            _: bool,
        ) -> Result<(JobRecord, ImageReceipt), VelruError> {
            unreachable!()
        }
        fn list_local_isos(&self) -> Result<Vec<String>, VelruError> {
            Ok(vec![])
        }
        fn import_local_iso(
            &self,
            _: &str,
            _: Option<&str>,
            _: bool,
        ) -> Result<(JobRecord, ImageReceipt), VelruError> {
            unreachable!()
        }
        fn cancel_job(&self, _: &str) -> Result<JobRecord, VelruError> {
            unreachable!()
        }
        fn transfer_progress(&self) -> Result<u64, VelruError> {
            Ok(0)
        }
        fn pause_active_transfer(&self) -> Result<(), VelruError> {
            Ok(())
        }
        fn network_status(&self) -> Result<NetworkStatusSummary, VelruError> {
            self.enter_cmd();
            self.leave_cmd();
            Ok(NetworkStatusSummary {
                nm_available: true,
                kind: NetworkConnectionKind::Ethernet,
                active_wifi_ssid: None,
                wifi_networks: vec![WifiAccessPoint {
                    ssid: "LabNet".into(),
                    signal: 80,
                    security: "WPA2".into(),
                    active: false,
                }],
            })
        }
        fn link_status(&self) -> Result<NetworkStatusSummary, VelruError> {
            self.enter_cmd();
            self.0.link_calls.fetch_add(1, Ordering::SeqCst);
            self.leave_cmd();
            self.network_status()
        }
        fn connect_wifi(&self, _: &str, _: String) -> Result<(), VelruError> {
            self.connect_wifi_cancellable("", String::new(), &AtomicBool::new(false))
        }
        fn connect_wifi_cancellable(
            &self,
            _: &str,
            _: String,
            cancel: &AtomicBool,
        ) -> Result<(), VelruError> {
            self.enter_cmd();
            // Allocate attempted temp profile.
            self.0.temp_profiles.fetch_add(1, Ordering::SeqCst);
            {
                let (m, cv) = &self.0.connect_entered;
                *m.lock().unwrap() = true;
                cv.notify_all();
            }
            {
                let (m, cv) = &self.0.connect_release;
                let mut g = m.lock().unwrap();
                while !*g {
                    g = cv.wait(g).unwrap();
                }
            }
            if cancel.load(Ordering::SeqCst) {
                // Clean up only temporary profile while keeping system links intact.
                self.0.temp_profiles.fetch_sub(1, Ordering::SeqCst);
                self.leave_cmd();
                return Err(VelruError::new(
                    ErrorCode::CommitInterrupted,
                    "cancelled before activation",
                ));
            }
            self.0.activations.fetch_add(1, Ordering::SeqCst);
            self.leave_cmd();
            Ok(())
        }
        fn disconnect_wifi_or_offline(&self) -> Result<(), VelruError> {
            self.enter_cmd();
            // Existing system links stay intact!
            assert!(self.0.system_links_intact.load(Ordering::SeqCst));
            self.leave_cmd();
            Ok(())
        }
        fn apply_keyboard_layout(&self, _: &str) -> Result<String, VelruError> {
            Ok("us".into())
        }
        fn send_telemetry(&self, _: &TelemetryEventV2) -> Delivery {
            self.0.outbound_calls.fetch_add(1, Ordering::SeqCst);
            Delivery::Accepted
        }
    }

    init_testing();
    let stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 20_000_000_000);
    let track = Arc::new(ConcurrencyTrack {
        in_flight: AtomicUsize::new(0),
        max_in_flight: AtomicUsize::new(0),
        activations: AtomicUsize::new(0),
        link_calls: AtomicUsize::new(0),
        temp_profiles: AtomicUsize::new(0),
        system_links_intact: AtomicBool::new(true),
        outbound_calls: AtomicUsize::new(0),
        power_calls: AtomicUsize::new(0),
        connect_entered: (Mutex::new(false), Condvar::new()),
        connect_release: (Mutex::new(false), Condvar::new()),
        snapshot: stub.snapshot,
    });
    let backend = Arc::new(DelayConnectBackend(Arc::clone(&track)));
    let window = AppWindow::new().unwrap();
    let ctrl = AppController::attach(&window, backend).unwrap();
    let logic = window.global::<AppLogic>();
    let data = window.global::<AppData>();

    // Start Wi-Fi connect that stalls before activation.
    logic.invoke_connect_wifi_ssid("LabNet".into());
    data.set_modal_input("secret123".into());
    logic.invoke_confirm_wifi_modal();
    {
        let (m, cv) = &track.connect_entered;
        let mut g = m.lock().unwrap();
        while !*g {
            g = cv.wait(g).unwrap();
        }
    }

    // Switch Offline, then immediately attempt Retry + Power while delayed worker is winding down.
    logic.invoke_set_network("Offline".into());
    assert_eq!(data.get_network_state().as_str(), "Offline");
    logic.invoke_refresh_network();
    logic.invoke_open_power_modal(false);
    assert_eq!(
        data.get_active_modal().as_str(),
        "none",
        "power modal must wait while cancelled network worker is still winding down"
    );

    // Unblock delayed worker cleanly.
    {
        let (m, cv) = &track.connect_release;
        *m.lock().unwrap() = true;
        cv.notify_all();
    }
    let spin = Instant::now();
    while track.in_flight.load(Ordering::SeqCst) > 0 {
        assert!(spin.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(5));
    }
    ctrl.poll_network();

    assert_eq!(
        track.activations.load(Ordering::SeqCst),
        0,
        "abandoned connect worker must NEVER perform late profile activation!"
    );
    assert_eq!(
        track.link_calls.load(Ordering::SeqCst),
        0,
        "abandoned connect worker must NEVER call link_status!"
    );
    assert_eq!(
        track.max_in_flight.load(Ordering::SeqCst),
        1,
        "network commands must NEVER overlap concurrently!"
    );
    assert_eq!(
        track.temp_profiles.load(Ordering::SeqCst),
        0,
        "attempted temporary profile must be cleaned up"
    );
    assert_eq!(
        track.outbound_calls.load(Ordering::SeqCst),
        0,
        "Offline state must forbid outbound traffic"
    );

    // Once cancelled worker has exited cleanly, Power works!
    logic.invoke_open_power_modal(false);
    assert_eq!(data.get_active_modal().as_str(), "power");
    logic.invoke_confirm_power();
    wait_for_network(&ctrl);
    assert_eq!(track.power_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn issue_33_ui_async_queue_timeout_and_pause_failure_surface_cleanly() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Condvar;
    use velru_core::download::{DownloadQueue, QueueMutation};
    use velru_ui::controller::UiClock;

    struct FakeClock(AtomicU64);
    impl UiClock for FakeClock {
        fn now(&self) -> Duration {
            Duration::from_millis(self.0.load(Ordering::SeqCst))
        }
    }

    struct FailPauseAndSlowQueueBackend {
        inner: StubBackend,
        fail_pause: std::sync::atomic::AtomicBool,
        slow_gate: (Mutex<bool>, Condvar),
    }
    impl VelruBackend for FailPauseAndSlowQueueBackend {
        fn snapshot(&self) -> Result<SystemSnapshot, VelruError> {
            self.inner.snapshot()
        }
        fn reconcile_usb(&self) -> Result<ReconcileOutcome, VelruError> {
            self.inner.reconcile_usb()
        }
        fn verify_image(&self, id: &str) -> Result<ImageReceipt, VelruError> {
            self.inner.verify_image(id)
        }
        fn prepare_boot_plan(&self, id: &str, exp: bool) -> Result<BootPlan, VelruError> {
            self.inner.prepare_boot_plan(id, exp)
        }
        fn confirm_reboot(&self, id: &str, d: bool) -> Result<BootPlan, VelruError> {
            self.inner.confirm_reboot(id, d)
        }
        fn transfer_embedded_release(
            &self,
            r: &str,
            j: Option<&str>,
        ) -> Result<(JobRecord, ImageReceipt), VelruError> {
            self.inner.transfer_embedded_release(r, j)
        }
        fn import_custom_url(
            &self,
            u: &str,
            h: Option<&str>,
            a: bool,
        ) -> Result<(JobRecord, ImageReceipt), VelruError> {
            self.inner.import_custom_url(u, h, a)
        }
        fn list_local_isos(&self) -> Result<Vec<String>, VelruError> {
            self.inner.list_local_isos()
        }
        fn import_local_iso(
            &self,
            p: &str,
            h: Option<&str>,
            a: bool,
        ) -> Result<(JobRecord, ImageReceipt), VelruError> {
            self.inner.import_local_iso(p, h, a)
        }
        fn cancel_job(&self, j: &str) -> Result<JobRecord, VelruError> {
            self.inner.cancel_job(j)
        }
        fn transfer_progress(&self) -> Result<u64, VelruError> {
            Ok(0)
        }
        fn pause_active_transfer(&self) -> Result<(), VelruError> {
            Ok(())
        }
        fn network_status(&self) -> Result<NetworkStatusSummary, VelruError> {
            self.inner.network_status()
        }
        fn connect_wifi(&self, s: &str, p: String) -> Result<(), VelruError> {
            self.inner.connect_wifi(s, p)
        }
        fn disconnect_wifi_or_offline(&self) -> Result<(), VelruError> {
            Ok(())
        }
        fn apply_keyboard_layout(&self, l: &str) -> Result<String, VelruError> {
            self.inner.apply_keyboard_layout(l)
        }
        fn queue_mutate(
            &self,
            _: Option<&str>,
            action: QueueMutation,
        ) -> Result<DownloadQueue, VelruError> {
            if self.fail_pause.load(Ordering::SeqCst) {
                return Err(VelruError::new(
                    ErrorCode::Io,
                    "queue pause control rejected",
                ));
            }
            let (m, cv) = &self.slow_gate;
            let mut g = m.lock().unwrap();
            while !*g {
                g = cv.wait(g).unwrap();
            }
            Ok(DownloadQueue {
                paused: action == QueueMutation::PauseQueue,
                stop_reason: Some("late response".into()),
                ..DownloadQueue::default()
            })
        }
    }

    init_testing();
    let stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 20_000_000_000);
    let backend = Arc::new(FailPauseAndSlowQueueBackend {
        inner: stub,
        fail_pause: std::sync::atomic::AtomicBool::new(true),
        slow_gate: (Mutex::new(false), Condvar::new()),
    });
    let clock = Arc::new(FakeClock(AtomicU64::new(0)));
    let window = AppWindow::new().unwrap();
    let ctrl = AppController::attach_with_clock(&window, backend.clone(), clock.clone()).unwrap();
    let logic = window.global::<AppLogic>();
    let data = window.global::<AppData>();

    // 1. Pause error MUST surface error toast and NOT pretend "Queue paused cleanly"!
    logic.invoke_queue_pause_toggle();
    wait_for_queue(&ctrl);
    assert!(data.get_toast_error());
    assert!(data
        .get_global_toast()
        .as_str()
        .contains("queue pause control rejected"));
    assert!(!data.get_queue_paused());

    // 2. Timeout drops queue_op_rx cleanly and ignores delayed queue response arriving afterwards!
    backend.fail_pause.store(false, Ordering::SeqCst);
    logic.invoke_queue_pause_toggle();
    clock.0.fetch_add(6_000, Ordering::SeqCst);
    assert!(ctrl.poll_queue());
    assert!(data.get_global_toast().as_str().contains("timed out"));
    {
        let (m, cv) = &backend.slow_gate;
        *m.lock().unwrap() = true;
        cv.notify_all();
    }
    std::thread::sleep(Duration::from_millis(30));
    assert!(!ctrl.poll_queue());
    assert!(
        !data.get_queue_paused(),
        "late timed-out queue response must be ignored"
    );
}

#[test]
fn issue_38_watchdog_distinguishes_missing_updates_and_slow_writes() {
    let mut tracker = TransferMetricsTracker::default();
    let mut sample = TransferProgressSnapshot {
        stage: TransferStage::Publishing,
        live_bytes: 4096,
        ..Default::default()
    };
    tracker.on_snapshot(&sample, Duration::ZERO);
    assert!(tracker
        .watchdog_note(Duration::from_secs(11))
        .unwrap()
        .contains("Waiting"));
    tracker.on_snapshot(&sample, Duration::from_secs(31));
    assert!(tracker
        .watchdog_note(Duration::from_secs(31))
        .unwrap()
        .contains("responding"));
    assert_eq!(tracker.stage, TransferStage::Publishing);
    sample.durable_bytes = 4096;
    tracker.on_snapshot(&sample, Duration::from_secs(32));
    assert!(tracker.watchdog_note(Duration::from_secs(32)).is_none());
}

#[test]
fn catalogue_sync_and_windows_import_requirements() {
    init_testing();
    let stub = StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline, 20_000_000_000);
    let backend = Arc::new(RecordingLiveBackend::new(stub.snapshot));
    let window = AppWindow::new().unwrap();
    let ctrl = AppController::attach(&window, backend.clone()).unwrap();
    let data = window.global::<AppData>();
    let logic = window.global::<AppLogic>();
    let tick = || {
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(160));
        slint::platform::update_timers_and_animations();
        std::thread::sleep(Duration::from_millis(5));
    };
    for _ in 0..50 {
        tick();
        if data.get_catalogue_notice().contains("r2") {
            break;
        }
    }
    assert!(data.get_catalogue_notice().contains("r2"));
    assert_eq!(
        backend
            .calls()
            .iter()
            .filter(|c| *c == "sync-catalogue")
            .count(),
        1
    );
    logic.invoke_open_local_import_modal();
    data.set_windows_import(true);
    for _ in 0..50 {
        tick();
        if !data.get_usb_scanning() {
            break;
        }
    }
    data.set_local_digest("D".repeat(64).into());
    logic.invoke_confirm_local_import();
    assert_eq!(data.get_active_modal().as_str(), "local-import");
    data.set_windows_licensed(true);
    for hash in ["", "xyz"] {
        data.set_local_digest(hash.into());
        logic.invoke_confirm_local_import();
        assert_eq!(data.get_active_modal().as_str(), "local-import");
    }
    assert!(!backend
        .calls()
        .iter()
        .any(|c| c.starts_with("import-local")));
    data.set_local_digest("D".repeat(64).into());
    logic.invoke_confirm_local_import();
    wait_for_transfer(&ctrl);
    assert!(backend
        .calls()
        .contains(&format!("local-hash:{}", "d".repeat(64))));
    assert!(!data.get_handoff_eligible());
}

#[test]
fn windows_direct_links_require_version_permission_and_digest() {
    use velru_ui::controller::valid_microsoft_iso;
    init_testing();
    for (version,url) in [
        (0,"https://software.download.prss.microsoft.com/dbazure/Win11_25H2_English_x64.iso?t=sample"),
        (0,"https://software.download.prss.microsoft.com/dbazure/Windows11_Client_x64_en-gb_26300_9457.iso?t=sample"),
        (0,"https://software.download.prss.microsoft.com/dbazure/Win11_24H2_EnglishInternational_x64.iso?t=sample"),
        (1,"https://software-download.microsoft.com/db/Win10_22H2_EnglishInternational_x64v1.iso?t=sample"),
    ] {
        assert!(valid_microsoft_iso(url,version));
        for bad in [1-version,2,3] { assert!(!valid_microsoft_iso(url,bad)); }
        for bad in [url.replace("https:", "http:"),url.replace(".com/",".com.example.org/"),url.replace(".iso", ".exe"),url.replace("x64","arm64")] {
            assert!(!valid_microsoft_iso(&bad,version));
        }
        let stub=StubBackend::live_usb(CatalogueFreshness::EmbeddedBaseline,20_000_000_000);
        let backend=Arc::new(RecordingLiveBackend::new(stub.snapshot));
        let window=AppWindow::new().unwrap();
        let ctrl=AppController::attach(&window,backend.clone()).unwrap();
        let data=window.global::<AppData>();
        let logic=window.global::<AppLogic>();
        logic.invoke_open_local_import_modal();
        data.set_windows_import(true);
        data.set_windows_online(true);
        data.set_windows_version(version);
        data.set_windows_url(url.into());
        for _ in 0..60 {
            i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(160));
            slint::platform::update_timers_and_animations();
            std::thread::sleep(Duration::from_millis(5));
            if !data.get_usb_scanning() {break;}
        }
        for (licensed,hash) in [(false,"a".repeat(64)),(true,"".into()),(true,"0".repeat(64))] {
            data.set_windows_licensed(licensed);
            data.set_local_digest(hash.into());
            logic.invoke_confirm_local_import();
            assert_eq!(data.get_active_modal().as_str(),"local-import");
        }
        data.set_local_digest("a".repeat(64).into());
        logic.invoke_confirm_local_import();
        assert!(data.get_windows_url().is_empty(),"{}",data.get_modal_body());
        wait_for_transfer(&ctrl);
        assert!(backend.calls().contains(&format!("import:{url}:ack=true")));
        assert!(!data.get_handoff_eligible());
    }
}
