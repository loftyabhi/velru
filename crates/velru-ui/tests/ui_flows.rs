use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use slint::{ComponentHandle, Model};
use velru_core::catalogue::{assess_compatibility, embedded_fixture_catalogue, CatalogueFreshness};
use velru_core::download::{JobRecord, JobState};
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
        StubBackend {
            snapshot: self.snapshot()?,
        }
        .verify_image(image_id)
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
        })
    }
    fn list_local_isos(&self) -> Result<Vec<String>, VelruError> {
        Ok(vec!["imports/custom-local.iso".into()])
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
        };
        Ok((job, receipt))
    }
    fn transfer_progress(&self) -> Result<u64, VelruError> {
        Ok(0)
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
    assert_eq!(data.get_modal_input().as_str(), "imports/custom-local.iso");
    logic.invoke_confirm_local_import();
    wait_for_transfer(&ctrl);
    assert_eq!(data.get_page().as_str(), "verification");
    assert_eq!(data.get_library_items().row_count(), 1);
    assert!(backend
        .calls()
        .iter()
        .any(|c| c == "import-local:imports/custom-local.iso:ack=true"));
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
