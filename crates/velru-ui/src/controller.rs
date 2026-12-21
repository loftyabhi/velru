use std::cell::RefCell;
use std::collections::HashSet;
use std::process::Command;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use slint::{ComponentHandle, ModelRc, Timer, TimerMode, VecModel, Weak};
use url::Url;
use velru_core::catalogue::{
    CatalogueFreshness, CompatibilityAssessment, CompatibilitySupport, ReleaseEntry,
};
use velru_core::download::{
    DownloadQueue, JobRecord, JobState, QueueItemStatus, QueueMutation, TransferProgressSnapshot,
    TransferStage,
};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::model::{
    BootMode, FirmwareMode, NetworkConnectionKind, SecureBootState, WifiAccessPoint,
};
use velru_core::policy::{validate_url, UrlPolicy};
use velru_core::verification::{is_valid_sha256_hex, ImageReceipt, TrustTier};

use crate::backend::{SystemSnapshot, VelruBackend};
use crate::reports::{live, Activity, TelemetryDispatcher};
use crate::{
    AppData, AppLogic, AppWindow, LibraryItem, OsCardItem, QueueCardItem, SavedJobItem, WifiItem,
};

/// Monotonic clock source injectable for deterministic timeout/deadline tests.
pub trait UiClock: Send + Sync {
    fn now(&self) -> Duration;
}

#[derive(Debug)]
pub struct MonotonicClock {
    origin: Instant,
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl UiClock for MonotonicClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }
}

pub trait BackendClockExt {
    fn as_dyn(&self) -> Arc<dyn UiClock>;
}

#[derive(Debug, Clone, Copy)]
enum DemoJobState {
    Downloading,
    Paused,
    Verify,
    Ready,
    Failed,
}

#[derive(Debug, Clone)]
struct ActiveJob {
    id: String,
    name: String,
    edition: String,
    version: String,
    size_gib: f64,
    mark_text: String,
    mark_kind: String,
    filename: String,
    percent: i32,
    state: DemoJobState,
    trust_tier: TrustTier,
    sha256_note: String,
    signature_note: String,
    source_note: String,
    is_supported: bool,
    is_demo: bool,
}

#[derive(Debug, Clone)]
struct SavedLibraryEntry {
    id: String,
    name: String,
    version: String,
    size_gib: f64,
    mark_text: String,
    mark_kind: String,
    trust_tier: TrustTier,
    trust_label: String,
    filename: String,
    sha256: String,
    signature_note: String,
    source_note: String,
    is_supported: bool,
}

enum LiveTransferTask {
    Embedded {
        release_id: String,
        resume_job_id: Option<String>,
    },
    QueuedNext {
        release_id: String,
        resume_job_id: Option<String>,
    },
    ResumeJob {
        job_id: String,
    },
    CustomUrl {
        url: String,
        expected_sha256: Option<String>,
        acknowledge: bool,
    },
    LocalIso {
        managed_rel_path: String,
        expected_sha256: Option<String>,
        acknowledge: bool,
    },
}

struct LiveTransferOutcome {
    refreshed: Result<SystemSnapshot, VelruError>,
    catalogue_release: Option<String>,
    target_job_id: Option<String>,
    from_queue: bool,
    label: String,
    result: Result<(JobRecord, ImageReceipt), VelruError>,
}

/// Pure, monotonic-clock-driven transfer progress tracker for accurate live/durable bytes,
/// smoothed MiB/s rate, and meaningful ETA (#30).
#[derive(Debug, Clone)]
pub struct TransferMetricsTracker {
    pub job_id: Option<String>,
    pub attempt: u32,
    pub requested_offset: u64,
    pub accepted_offset: Option<u64>,
    pub live_bytes: u64,
    pub durable_bytes: u64,
    pub expected_total: Option<u64>,
    pub stage: TransferStage,
    pub restart_reason: Option<String>,
    pub active_source: Option<String>,
    attempt_started_at: Option<Duration>,
    last_sample_at: Option<Duration>,
    last_sample_bytes: u64,
    last_progress_at: Option<Duration>,
    last_response: Option<Duration>,
    last_change: Duration,
    pub smoothed_bps: Option<f64>,
    pub samples: u32,
}

impl Default for TransferMetricsTracker {
    fn default() -> Self {
        Self {
            job_id: None,
            attempt: 0,
            requested_offset: 0,
            accepted_offset: None,
            live_bytes: 0,
            durable_bytes: 0,
            expected_total: None,
            stage: TransferStage::Idle,
            restart_reason: None,
            active_source: None,
            attempt_started_at: None,
            last_sample_at: None,
            last_sample_bytes: 0,
            last_progress_at: None,
            last_response: None,
            last_change: Duration::ZERO,
            smoothed_bps: None,
            samples: 0,
        }
    }
}

impl TransferMetricsTracker {
    pub fn reset_rate(&mut self, now: Duration, baseline_bytes: u64) {
        self.attempt_started_at = Some(now);
        self.last_sample_at = Some(now);
        self.last_progress_at = Some(now);
        self.last_sample_bytes = baseline_bytes;
        self.smoothed_bps = None;
        self.samples = 0;
    }

    pub fn on_snapshot(&mut self, snap: &TransferProgressSnapshot, now: Duration) {
        self.last_response = Some(now);
        if (
            self.stage,
            self.live_bytes,
            self.durable_bytes,
            self.attempt,
        ) != (
            snap.stage,
            snap.live_bytes,
            snap.durable_bytes,
            snap.attempt,
        ) {
            self.last_change = now;
        }
        let identity_changed = snap.job_id.is_some() && snap.job_id != self.job_id;
        let attempt_changed = snap.attempt != self.attempt;
        let offset_changed =
            snap.accepted_offset.is_some() && snap.accepted_offset != self.accepted_offset;
        let source_changed =
            snap.active_source.is_some() && snap.active_source != self.active_source;
        let reset_stage = matches!(
            snap.stage,
            TransferStage::Connecting
                | TransferStage::Retrying
                | TransferStage::Paused
                | TransferStage::Failed
        ) && snap.stage != self.stage;

        if identity_changed || attempt_changed || offset_changed || source_changed || reset_stage {
            if let Some(id) = &snap.job_id {
                self.job_id = Some(id.clone());
            }
            self.attempt = snap.attempt;
            if snap.accepted_offset.is_some() {
                self.accepted_offset = snap.accepted_offset;
            } else if identity_changed || attempt_changed {
                self.accepted_offset = None;
            }
            if let Some(src) = &snap.active_source {
                self.active_source = Some(src.clone());
            }
            let baseline = self
                .accepted_offset
                .unwrap_or(snap.live_bytes)
                .min(snap.live_bytes);
            self.reset_rate(now, baseline);
        }

        self.requested_offset = snap.requested_offset;
        if let Some(tot) = snap.expected_total {
            self.expected_total = Some(tot);
        } else if identity_changed {
            self.expected_total = None;
        }
        if let Some(reason) = &snap.restart_reason {
            self.restart_reason = Some(reason.clone());
        } else if identity_changed {
            self.restart_reason = None;
        }

        self.stage = snap.stage;
        let baseline = self.accepted_offset.unwrap_or(0);
        let live = if self.accepted_offset.is_some() {
            snap.live_bytes.max(baseline)
        } else {
            snap.live_bytes
        };
        self.live_bytes = live;
        self.durable_bytes = snap.durable_bytes.min(live);

        if snap.stage == TransferStage::Downloading && self.accepted_offset.is_some() {
            if live > self.last_sample_bytes {
                self.last_progress_at = Some(now);
                let dt = now
                    .saturating_sub(self.last_sample_at.unwrap_or(now))
                    .as_secs_f64();
                if dt >= 0.25 {
                    let delta = (live - self.last_sample_bytes) as f64;
                    let inst_bps = delta / dt;
                    self.smoothed_bps = Some(match self.smoothed_bps {
                        Some(prev) if prev > 0.0 => 0.3 * inst_bps + 0.7 * prev,
                        _ => inst_bps,
                    });
                    self.samples = self.samples.saturating_add(1);
                    self.last_sample_at = Some(now);
                    self.last_sample_bytes = live;
                }
            } else if now.saturating_sub(self.last_progress_at.unwrap_or(now))
                >= Duration::from_secs(3)
            {
                self.smoothed_bps = Some(0.0);
            }
        }
    }

    pub fn percent(&self) -> i32 {
        if self.stage == TransferStage::Ready {
            return 100;
        }
        match self.expected_total.filter(|&t| t > 0) {
            Some(tot) => ((u128::from(self.live_bytes) * 100) / u128::from(tot)).min(99) as i32,
            None => 0,
        }
    }

    pub fn total_known(&self) -> bool {
        self.expected_total.is_some_and(|t| t > 0)
    }

    pub fn transferred_label(&self) -> String {
        match self.expected_total.filter(|&t| t > 0) {
            Some(tot) => format!(
                "{} / {} · {} saved",
                format_bytes_binary(self.live_bytes),
                format_bytes_binary(tot),
                format_bytes_binary(self.durable_bytes)
            ),
            None => format!(
                "{} downloaded · {} saved · total unknown",
                format_bytes_binary(self.live_bytes),
                format_bytes_binary(self.durable_bytes)
            ),
        }
    }

    pub fn rate_label(&self, now: Duration) -> String {
        match self.stage {
            TransferStage::Connecting | TransferStage::Preflight => {
                "Connecting to mirror...".to_string()
            }
            TransferStage::Retrying => {
                format!("Reconnecting (attempt {})...", self.attempt)
            }
            TransferStage::Verifying => "Checking SHA-256 and OpenPGP signature".to_string(),
            TransferStage::Publishing => "Publishing verified ISO to Ventoy library".to_string(),
            TransferStage::Paused => {
                format!("Paused · {} saved", format_bytes_binary(self.durable_bytes))
            }
            TransferStage::Failed => "Interrupted / failed".to_string(),
            TransferStage::Ready => "Verified".to_string(),
            TransferStage::Downloading | TransferStage::Idle => {
                let Some(bps) = self.smoothed_bps else {
                    return "Measuring speed...".to_string();
                };
                if bps < 1.0 {
                    return "0.0 MiB/s · stalled".to_string();
                }
                let mib_s = bps / (1024.0 * 1024.0);
                let enough_history = self.samples >= 2
                    && now.saturating_sub(self.attempt_started_at.unwrap_or(now))
                        >= Duration::from_secs(1);
                if let Some(tot) = self.expected_total.filter(|&t| t > self.live_bytes) {
                    if enough_history {
                        let rem_secs = ((tot - self.live_bytes) as f64 / bps).round() as u64;
                        return format!("{mib_s:.1} MiB/s · ETA {}", format_eta_secs(rem_secs));
                    }
                }
                format!("{mib_s:.1} MiB/s")
            }
        }
    }

    // Observe only. A quiet sync or verification must never trigger a
    // second transfer, forced unmount, or process restart.
    pub fn watchdog_note(&self, now: Duration) -> Option<&'static str> {
        if now.saturating_sub(self.last_response.unwrap_or_default()) >= Duration::from_secs(10) {
            Some("Waiting for helper updates. Keep the USB connected.")
        } else if now.saturating_sub(self.last_change) >= Duration::from_secs(30) {
            Some("Helper responding, progress unchanged for 30 seconds. Keep the USB connected.")
        } else {
            None
        }
    }

    pub fn status_note(&self) -> String {
        if matches!(
            self.stage,
            TransferStage::Verifying | TransferStage::Publishing | TransferStage::Ready
        ) {
            return String::new();
        }
        if let Some(reason) = &self.restart_reason {
            return reason.clone();
        }
        match self.accepted_offset {
            Some(off) if off > 0 => format!(
                "Resumed at {} (HTTP 206){}",
                format_bytes_binary(off),
                self.active_source
                    .as_deref()
                    .map(|s| format!(" · {s}"))
                    .unwrap_or_default()
            ),
            Some(0) => format!(
                "Fresh transfer from 0 B{}",
                self.active_source
                    .as_deref()
                    .map(|s| format!(" · {s}"))
                    .unwrap_or_default()
            ),
            _ if self.requested_offset > 0 => format!(
                "Requesting resume at {}",
                format_bytes_binary(self.requested_offset)
            ),
            _ => String::new(),
        }
    }
}

pub fn format_bytes_binary(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < GIB {
        format!("{:.1} MiB", b / MIB)
    } else {
        format!("{:.2} GiB", b / GIB)
    }
}

fn format_eta_secs(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

enum SessionTask {
    SyncTime,
    Status,
    Power {
        reboot: bool,
        target: Option<String>,
    },
    Scan,
    ConnectWifi {
        ssid: String,
        passphrase: String,
    },
    SetOffline,
}

enum SessionOutcome {
    TimeSync(bool),
    Status(Result<velru_core::model::NetworkStatusSummary, VelruError>),
    Power {
        result: Result<(), VelruError>,
        submitted: bool,
        expired_before_submit: bool,
    },
    Scan(Result<velru_core::model::NetworkStatusSummary, VelruError>),
    ConnectWifi {
        ssid: String,
        result: Result<velru_core::model::NetworkStatusSummary, VelruError>,
    },
    SetOffline(Result<(), VelruError>),
}

enum QueueTask {
    Add(String),
    Reorder {
        item_id: String,
        move_up: bool,
    },
    PauseToggle {
        pause: bool,
        expected_job_id: Option<String>,
    },
    ItemAction {
        item_id: String,
        action: QueueMutation,
    },
}

enum QueueOutcome {
    Add(Result<DownloadQueue, VelruError>),
    Reorder(Result<DownloadQueue, VelruError>),
    PauseToggle {
        pause: bool,
        expected_queue_transfer: bool,
        res: Result<DownloadQueue, VelruError>,
    },
    ItemAction {
        action: QueueMutation,
        res: Result<DownloadQueue, VelruError>,
        refreshed_snap: Option<SystemSnapshot>,
    },
}

const QUEUE_IPC_TIMEOUT: Duration = Duration::from_secs(5);

struct ControllerState {
    clock: Arc<dyn UiClock>,
    health: crate::health::Panel,
    telemetry: TelemetryDispatcher,
    backend: Arc<dyn VelruBackend>,
    snapshot: SystemSnapshot,
    page: String,
    setup_step: i32,
    mode: String,
    network: String,
    active_wifi_ssid: Option<String>,
    selected_wifi_ssid: String,
    wifi_networks: Vec<WifiAccessPoint>,
    language: String,
    keyboard: String,
    search: String,
    selected_id: String,
    dark_mode: bool,
    preview_boot_override: Option<SecureBootState>,
    preview_capacity_override: Option<f64>,
    import_url: String,
    import_hash: String,
    import_ack: bool,
    fault_kind: String,
    job: Option<ActiveJob>,
    active_job_id: Option<String>,
    transfer_from_queue: bool,
    transfer_preexisting_jobs: HashSet<String>,
    transfer_metrics: TransferMetricsTracker,
    transfer_rx: Option<mpsc::Receiver<LiveTransferOutcome>>,
    progress_poll_rx: Option<mpsc::Receiver<Result<TransferProgressSnapshot, VelruError>>>,
    transfer_started: Option<Duration>,
    transfer_expected_bytes: Option<u64>,
    progress_poll_ticks: u8,
    poll_timer: Timer,
    queue_op_rx: Option<mpsc::Receiver<(u64, QueueOutcome)>>,
    queue_op_gen: u64,
    queue_op_started: Option<Duration>,
    queue_op_deadline: Duration,
    catalogue_rx: Option<mpsc::Receiver<Result<crate::backend::CatalogueUpdate, VelruError>>>,
    catalogue_due: Duration,
    catalogue_online: bool,
    explicit_offline: bool,
    catalogue_failed: bool,
    usb_scan: Option<mpsc::Receiver<Result<Vec<String>, VelruError>>>,
    queue_timer: Timer,
    operation: &'static str,
    network_rx: Option<mpsc::Receiver<(u64, SessionOutcome)>>,
    network_gen: u64,
    network_started: Option<Duration>,
    network_deadline: Duration,
    network_is_power: bool,
    network_cancel: Option<Arc<AtomicBool>>,
    network_worker_active: Arc<AtomicBool>,
    power_submitted: Option<Arc<AtomicBool>>,
    power_unresolved: bool,
    network_timer: Timer,
    telemetry_timer: Timer,
    demo_library: Vec<SavedLibraryEntry>,
    selected_verify_id: Option<String>,
    pending_remove_id: Option<String>,
    toast: String,
}

pub struct AppController {
    ui: Weak<AppWindow>,
    state: Rc<RefCell<ControllerState>>,
}

impl AppController {
    pub fn attach(window: &AppWindow, backend: Arc<dyn VelruBackend>) -> Result<Self, VelruError> {
        Self::attach_with_clock(window, backend, Arc::new(MonotonicClock::default()))
    }

    pub fn attach_with_clock(
        window: &AppWindow,
        backend: Arc<dyn VelruBackend>,
        clock: Arc<dyn UiClock>,
    ) -> Result<Self, VelruError> {
        let snapshot = backend.snapshot()?;
        Ok(Self::attach_snapshot(window, backend, clock, snapshot))
    }

    fn attach_snapshot(
        window: &AppWindow,
        backend: Arc<dyn VelruBackend>,
        clock: Arc<dyn UiClock>,
        snapshot: SystemSnapshot,
    ) -> Self {
        let default_selected = pick_default_selected(&snapshot.catalogue, "Smart");
        let (initial_net, active_wifi_ssid, wifi_networks) = if let Some(net) = &snapshot.network {
            let kind_str = match net.kind {
                NetworkConnectionKind::Ethernet => "Ethernet",
                NetworkConnectionKind::Wifi => "Wi-Fi",
                NetworkConnectionKind::Offline => "Offline",
            };
            (
                kind_str.to_string(),
                net.active_wifi_ssid.clone(),
                net.wifi_networks.clone(),
            )
        } else {
            ("Offline".to_string(), None, Vec::new())
        };

        let telemetry = TelemetryDispatcher::init(backend.clone(), &snapshot);
        let state = Rc::new(RefCell::new(ControllerState {
            clock: Arc::clone(&clock),
            health: Default::default(),
            telemetry,
            backend,
            snapshot,
            page: "setup".to_string(),
            setup_step: 0,
            mode: "Smart".to_string(),
            network: initial_net,
            active_wifi_ssid,
            selected_wifi_ssid: String::new(),
            wifi_networks,
            language: "English".to_string(),
            keyboard: "English (US)".to_string(),
            search: String::new(),
            selected_id: default_selected,
            dark_mode: false,
            preview_boot_override: None,
            preview_capacity_override: None,
            import_url: String::new(),
            import_hash: String::new(),
            import_ack: false,
            fault_kind: "none".to_string(),
            job: None,
            active_job_id: None,
            transfer_from_queue: false,
            transfer_preexisting_jobs: HashSet::new(),
            transfer_metrics: TransferMetricsTracker::default(),
            transfer_rx: None,
            progress_poll_rx: None,
            transfer_started: None,
            transfer_expected_bytes: None,
            progress_poll_ticks: 0,
            poll_timer: Timer::default(),
            queue_op_rx: None,
            queue_op_gen: 0,
            queue_op_started: None,
            queue_op_deadline: QUEUE_IPC_TIMEOUT,
            catalogue_rx: None,
            catalogue_due: Duration::ZERO,
            catalogue_online: false,
            explicit_offline: false,
            catalogue_failed: false,
            usb_scan: None,
            queue_timer: Timer::default(),
            operation: "",
            network_rx: None,
            network_gen: 0,
            network_started: None,
            network_deadline: Duration::from_secs(15),
            network_is_power: false,
            network_cancel: None,
            network_worker_active: Arc::new(AtomicBool::new(false)),
            power_submitted: None,
            power_unresolved: false,
            network_timer: Timer::default(),
            telemetry_timer: Timer::default(),
            demo_library: Vec::new(),
            selected_verify_id: None,
            pending_remove_id: None,
            toast: String::new(),
        }));

        let controller = Self {
            ui: window.as_weak(),
            state: Rc::clone(&state),
        };
        controller.bind_callbacks(window);
        if live(&state.borrow().snapshot) {
            let weak_state = Rc::downgrade(&state);
            let weak_ui = window.as_weak();
            let mut last = clock.now();
            let mut last_link_check = last;
            state.borrow().telemetry_timer.start(
                TimerMode::Repeated,
                Duration::from_millis(150),
                move || {
                    let Some(st) = weak_state.upgrade() else {
                        return;
                    };
                    let mut s = st.borrow_mut();
                    // A cable can be plugged in after startup. Query link state
                    // without a radio scan and respect an explicit offline choice.
                    let tick = s.clock.now();
                    if s.network == "Offline" && !s.explicit_offline && s.network_rx.is_none()
                        && s.transfer_rx.is_none() && !s.network_is_power
                        && tick.saturating_sub(last_link_check) >= Duration::from_secs(60)
                    {
                        last_link_check = tick;
                        spawn_session_task(&st, &weak_ui, &mut s, SessionTask::Status);
                    }
                    if poll_catalogue(&mut s) {
                        if let Some(ui)=weak_ui.upgrade(){sync_window(&ui,&s);}
                    }
                    if let Some(rx) = &s.usb_scan {
                        let result = rx.try_recv();
                        if !matches!(result, Err(mpsc::TryRecvError::Empty)) {
                            s.usb_scan = None;
                            if let Some(ui) = weak_ui.upgrade() {
                                let data = ui.global::<AppData>();
                                data.set_usb_scanning(false);
                                if data.get_active_modal() == "local-import" {
                                    let online=data.get_windows_online();
                                    match result {
                                        Ok(Ok(paths)) if !paths.is_empty() => {
                                            data.set_modal_input(paths[0].clone().into());
                                            let model = paths.into_iter().map(slint::SharedString::from).collect::<Vec<_>>();
                                            data.set_usb_candidates(ModelRc::new(VecModel::from(model)));
                                            data.set_modal_body("Select an ISO from this USB. Importing does not verify the publisher. Boot restrictions still apply.".into());
                                        }
                                        Ok(Ok(_)) => data.set_modal_body("No ISO files found. Copy an image into /imports or /downloads on your Velru USB and scan again.".into()),
                                        _ => data.set_modal_body("Could not scan the USB. Check the drive in Diagnostics and try again.".into()),
                                    }
                                    if online {data.set_modal_body("Official Microsoft links expire. Use a fresh link for each download.".into());}
                                }
                            }
                        }
                    }
                    let settings = s.page == "settings" && live(&s.snapshot);
                    if s.telemetry.poll(settings) {
                        if let Some(ui) = weak_ui.upgrade() {
                            sync_window(&ui, &s);
                        }
                    }
                    let avail = live(&s.snapshot)
                        && s.network != "Offline"
                        && s.network_rx.is_none()
                        && !s.network_worker_active.load(Ordering::SeqCst);
                    s.telemetry.online(avail);
 let previous=s.health.alert.clone();
 if s.health.poll(avail){
 if !s.health.alert.is_empty()&&previous!=s.health.alert{s.toast=s.health.alert.clone();}
 if let Some(ui)=weak_ui.upgrade(){sync_window(&ui,&s);}
 }
                    let now = s.clock.now();
                    if now.saturating_sub(last) >= Duration::from_secs(30)
                        && s.transfer_rx.is_none()
                        && s.network_rx.is_none()
                        && !s.network_worker_active.load(Ordering::SeqCst)
                        && s.network != "Offline"
                    {
                        last = now;
                        s.telemetry.tick_flush();
                    }
                },
            );
        }
        controller.sync_ui();
        controller
    }

    /// Keep the launcher drawable even when a previous transfer still owns the USB.
    /// Retry only the read-only snapshot, with at most one worker in flight.
    pub fn start(window: &AppWindow, backend: Arc<dyn VelruBackend>) {
        let weak = window.as_weak();
        window.on_retry_startup({
            let backend = backend.clone();
            move || {
                if let Some(window) = weak.upgrade() {
                    Self::load_initial(&window, backend.clone());
                }
            }
        });
        Self::load_initial(window, backend);
    }

    fn load_initial(window: &AppWindow, backend: Arc<dyn VelruBackend>) {
        window.set_startup_retry(false);
        window.set_startup_message("Checking USB and helper status…".into());
        let weak = window.as_weak();
        std::thread::spawn(move || {
            let result = backend.snapshot();
            let _ = weak.upgrade_in_event_loop(move |window| match result {
                Ok(snapshot) => {
                    window.set_startup_message("".into());
                    let controller = Self::attach_snapshot(
                        &window,
                        backend,
                        Arc::new(MonotonicClock::default()),
                        snapshot,
                    );
                    controller.probe_network();
                }
                Err(err) => {
                    window.set_startup_message(err.message.into());
                    window.set_startup_retry(true);
                }
            });
        });
    }

    /// Read existing link state after the live window is attached. Never
    /// turn on a radio or rescan just because the application started.
    pub fn probe_network(&self) {
        let mut s = self.state.borrow_mut();
        if is_live_helper_session(&s) {
            s.network = "Offline".into();
            spawn_session_task(&self.state, &self.ui, &mut s, SessionTask::Status);
        }
        drop(s);
        self.sync_ui();
    }

    pub fn poll_transfer(&self) -> bool {
        let (completed, updated) = {
            let mut s = self.state.borrow_mut();
            let prev_bytes = s.transfer_metrics.live_bytes;
            let prev_stage = s.transfer_metrics.stage;
            let (done, advance_queue) = poll_live_transfer(&mut s);
            if done {
                s.poll_timer.stop();
            }
            if advance_queue {
                maybe_start_next_queued(&self.state, &self.ui, &mut s);
            }
            let changed = done
                || s.transfer_metrics.live_bytes != prev_bytes
                || s.transfer_metrics.stage != prev_stage;
            (done, changed)
        };
        if updated {
            self.sync_ui();
        }
        completed
    }

    pub fn poll_queue(&self) -> bool {
        let (done, start_next) = {
            let mut s = self.state.borrow_mut();
            let (done, start_next) = poll_live_queue(&mut s);
            if done {
                s.queue_timer.stop();
            }
            if start_next {
                maybe_start_next_queued(&self.state, &self.ui, &mut s);
            }
            (done, start_next)
        };
        if done || start_next {
            self.sync_ui();
        }
        done
    }

    pub fn poll_network(&self) -> bool {
        let completed = {
            let mut s = self.state.borrow_mut();
            let done = poll_live_network(&mut s)
                || (s.network_rx.is_none() && !s.network_worker_active.load(Ordering::SeqCst));
            if done {
                s.network_timer.stop();
            }
            done
        };
        if completed {
            self.sync_ui();
        }
        completed
    }

    pub fn poll_telemetry(&self) -> bool {
        let done = {
            let mut s = self.state.borrow_mut();
            let settings = s.page == "settings" && live(&s.snapshot);
            s.telemetry.poll(settings)
        };
        if done {
            self.sync_ui();
        }
        done
    }

    pub fn sync_ui(&self) {
        if let Some(ui) = self.ui.upgrade() {
            sync_window(&ui, &self.state.borrow());
        }
    }

    fn bind_callbacks(&self, window: &AppWindow) {
        let logic = window.global::<AppLogic>();
        {
            let weak = self.ui.clone();
            logic.on_microsoft_download(move |index| {
                let Some(ui)=weak.upgrade() else{return};
                let data=ui.global::<AppData>();
                if !data.get_live_helper() || data.get_network_state()=="Offline" || !data.get_windows_online() || !data.get_windows_import() || data.get_active_modal()!="local-import" {return;}
                let url = match index {
                    0 => "https://www.microsoft.com/en-us/software-download/windows11",
                    1 => "https://www.microsoft.com/en-us/software-download/windows10ISO",
                    _ => return,
                };
                let weak = weak.clone();
                std::thread::spawn(move || {
                    let opened = Command::new("/usr/bin/firefox-esr")
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .arg("--private-window")
                        .arg(url).status().is_ok_and(|status| status.success());
                    if !opened {
                        let _ = weak.upgrade_in_event_loop(|ui| {
                            let data = ui.global::<AppData>();
                            if data.get_active_modal() == "local-import" && data.get_windows_import() {
                                data.set_modal_body("Open the official Microsoft download page on another PC or use local media.".into());
                            }
                        });
                    }
                });
            });
        }
        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_refresh_catalogue(move || {
                let mut s = st.borrow_mut();
                s.catalogue_due = Duration::ZERO;
                if s.network == "Offline" && !s.explicit_offline && is_live_helper_session(&s) {
                    spawn_session_task(&st, &weak, &mut s, SessionTask::Status);
                } else if s.explicit_offline {
                    s.toast = "Enable networking to refresh the catalogue.".into();
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }
        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_preview_report(move || {
                let mut s = st.borrow_mut();
                if s.page == "settings" && live(&s.snapshot) {
                    s.telemetry.preview();
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }
        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_set_health_reporting(move |enabled| {
                let mut s = st.borrow_mut();
                if s.page == "settings" && live(&s.snapshot) {
                    s.health.set(enabled);
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
            let st = Rc::clone(&self.state);
            logic.on_send_health(move || {
                let mut s = st.borrow_mut();
                if s.page == "settings"
                    && live(&s.snapshot)
                    && s.network != "Offline"
                    && s.network_rx.is_none()
                {
                    s.health.send();
                }
            });
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_set_reporting(move |enabled| {
                let mut s = st.borrow_mut();
                if s.page == "settings" && live(&s.snapshot) {
                    s.telemetry.set(enabled);
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }
        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_withdraw_report(move || {
                let mut s = st.borrow_mut();
                s.telemetry.withdraw();
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }
        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_send_report(move || {
                let mut s = st.borrow_mut();
                if s.page == "settings" && live(&s.snapshot) && s.network != "Offline" {
                    s.telemetry.send_once();
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }
        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_toggle_theme(move || {
                let mut s = st.borrow_mut();
                s.dark_mode = !s.dark_mode;
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_navigate(move |target| {
                let mut s = st.borrow_mut();
                s.telemetry.withdraw();
                s.page = target.to_string();
                s.toast.clear();
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_setup_next(move || {
                let mut s = st.borrow_mut();
                if s.setup_step < 2 {
                    s.setup_step += 1;
                } else {
                    s.page = "catalogue".to_string();
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_setup_back(move || {
                let mut s = st.borrow_mut();
                if s.setup_step > 0 {
                    s.setup_step -= 1;
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_setup_reset(move || {
                let mut s = st.borrow_mut();
                s.setup_step = 0;
                s.page = "setup".to_string();
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_select_language(move |lang| {
                let mut s = st.borrow_mut();
                if velru_linux::locale_for_language_label(&lang).is_ok() {
                    s.language = lang.to_string();
                    s.toast.clear();
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_select_keyboard(move |kb| {
                let mut s = st.borrow_mut();
                s.keyboard = kb.to_string();
                if s.snapshot.helper_connected {
                    match s.backend.apply_keyboard_layout(&s.keyboard) {
                        Ok(code) => {
                            s.toast = format!("Applied keyboard layout ({code}).");
                        }
                        Err(err) => {
                            s.toast = err.message;
                        }
                    }
                    if let Some(ui) = weak.upgrade() {
                        sync_window(&ui, &s);
                    }
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_set_mode(move |m| {
                let mut s = st.borrow_mut();
                s.mode = m.to_string();
                if s.mode == "Smart" {
                    let is_supported = s.snapshot.catalogue.iter().any(|(r, c)| {
                        r.release_id == s.selected_id
                            && c.verdict == CompatibilitySupport::Supported
                    });
                    if !is_supported {
                        s.selected_id = pick_default_selected(&s.snapshot.catalogue, "Smart");
                    }
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_set_network(move |net| {
                let mut s = st.borrow_mut();
                if s.transfer_rx.is_some() || s.network_is_power {
                    return;
                }
                s.explicit_offline = net == "Offline";
                if net == "Offline" {
                    // Cancel any active network scan/status/connect worker explicitly so late
                    // profile activation or link_status calls cannot happen, and do NOT spawn an
                    // overlapping SetOffline command while that worker winds down.
                    let busy_worker = s.network_worker_active.load(Ordering::SeqCst);
                    if let Some(cancel) = s.network_cancel.take() {
                        cancel.store(true, Ordering::SeqCst);
                    }
                    if s.network_rx.is_some() {
                        s.network_gen = s.network_gen.wrapping_add(1);
                        s.network_rx = None;
                        s.network_started = None;
                        s.operation = "";
                    }
                    s.network = "Offline".to_string();
                    s.telemetry.online(false);
                    s.health.offline();
                    if is_live_helper_session(&s) && !busy_worker {
                        spawn_session_task(&st, &weak, &mut s, SessionTask::SetOffline);
                    } else if is_live_helper_session(&s) {
                        s.toast = "Cancelling pending network task; Velru is offline.".into();
                    } else {
                        s.toast = "Velru is offline. System network links are unchanged.".into();
                    }
                } else if s.network_rx.is_some() || s.network_worker_active.load(Ordering::SeqCst) {
                    return;
                } else if is_live_helper_session(&s) && net == "Ethernet" {
                    spawn_session_task(&st, &weak, &mut s, SessionTask::Status);
                } else {
                    s.network = net.to_string();
                    s.toast.clear();
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_search_changed(move |query| {
                let mut s = st.borrow_mut();
                s.search = query.to_string();
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_select_os(move |id| {
                let mut s = st.borrow_mut();
                if !id.is_empty() {
                    s.selected_id = id.to_string();
                }
                s.toast.clear();
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_start_download(move || {
                let mut s = st.borrow_mut();
                if is_live_helper_session(&s) {
                    start_live_selected_download(&st, &weak, &mut s);
                } else {
                    start_selected_download(&mut s);
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_toggle_pause(move || {
                let mut s = st.borrow_mut();
                if s.snapshot.helper_connected {
                    if s.transfer_rx.is_some() {
                        match s.backend.pause_active_transfer() {
                            Ok(()) => {
                                s.toast = "Pausing transfer at clean USB boundary...".to_string();
                            }
                            Err(err) => {
                                s.toast = format!("Pause failed: {}", err.message);
                            }
                        }
                    } else if s
                        .job
                        .as_ref()
                        .is_some_and(|j| !j.is_demo && matches!(j.state, DemoJobState::Paused))
                    {
                        retry_active_live_job(&st, &weak, &mut s);
                    }
                } else if let Some(job) = s.job.as_mut() {
                    job.state = match job.state {
                        DemoJobState::Paused => DemoJobState::Downloading,
                        DemoJobState::Downloading => DemoJobState::Paused,
                        other => other,
                    };
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_advance_demo_download(move || {
                let mut s = st.borrow_mut();
                if !s.snapshot.helper_connected {
                    if let Some(job) = s.job.as_mut() {
                        if job.is_demo && matches!(job.state, DemoJobState::Downloading) {
                            job.percent = (job.percent + 41).min(100);
                            if job.percent >= 100 {
                                job.state = DemoJobState::Verify;
                            }
                        }
                    }
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_finish_demo_verification(move || {
                let mut s = st.borrow_mut();
                finish_job_verification(&mut s);
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let weak = self.ui.clone();
            logic.on_open_cancel_modal(move || {
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    data.set_active_modal("cancel-job".into());
                    data.set_modal_title("Cancel download?".into());
                    data.set_modal_body(
                        "Keep the partial download file for later resume or discard it.".into(),
                    );
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_keep_partial(move || {
                let mut s = st.borrow_mut();
                if s.snapshot.helper_connected {
                    if s.transfer_rx.is_some() {
                        let _ = s.backend.pause_active_transfer();
                        s.toast = "Pausing transfer and keeping partial USB file...".to_string();
                    }
                } else if let Some(job) = s.job.as_mut() {
                    if job.is_demo {
                        job.state = DemoJobState::Paused;
                    }
                }
                if let Some(ui) = weak.upgrade() {
                    ui.global::<AppData>().set_active_modal("none".into());
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_discard_job(move || {
                let mut s = st.borrow_mut();
                if is_live_helper_session(&s) {
                    if s.transfer_rx.is_some() {
                        s.toast = "Cannot discard while helper transfer is in progress.".to_string();
                    } else {
                        let job_id = s.active_job_id.take().or_else(|| {
                            find_resumable_job_for_release(&s.snapshot.jobs, &s.selected_id)
                                .map(|j| j.job_id.clone())
                        });
                        if let Some(id) = job_id {
                            match s.backend.cancel_job(&id) {
                                Ok(job) if job.state==JobState::Ready=>{
                                    if s.active_job_id.as_deref()==Some(&id)||s.active_job_id.is_none(){
                                        s.active_job_id=None;
                                        s.job=None;
                                    }
                                    s.snapshot.jobs.retain(|j|j.job_id!=id);
                                    s.snapshot.jobs.push(job);
                                    s.page="library".into();
                                    s.toast="Already saved. No files removed. Verify the image in Library.".into();
                                }
                                Ok(_) => {
                                    if let Ok(snap) = s.backend.snapshot() {
                                        s.snapshot = snap;
                                    } else {
                                        s.snapshot.jobs.retain(|j| j.job_id != id);
                                    }
                                    s.job = None;
                                    s.toast = "Cancelled saved checkpoint and removed partial staging file."
                                        .to_string();
                                }
                                Err(err) => {
                                    s.active_job_id = Some(id);
                                    s.toast = err.message;
                                }
                            }
                        } else {
                            s.job = None;
                        }
                    }
                } else {
                    s.job = None;
                }
                if let Some(ui) = weak.upgrade() {
                    ui.global::<AppData>().set_active_modal("none".into());
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_retry_download(move || {
                let mut s = st.borrow_mut();
                if is_live_helper_session(&s) {
                    retry_active_live_job(&st, &weak, &mut s);
                } else if let Some(job) = s.job.as_mut() {
                    if job.percent >= 100 {
                        job.percent = 0;
                    }
                    job.state = DemoJobState::Downloading;
                    s.page = "library".to_string();
                } else {
                    start_selected_download(&mut s);
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_retry_saved_job(move |job_id, release_id, is_custom| {
                let mut s = st.borrow_mut();
                if is_live_helper_session(&s) {
                    if s.transfer_rx.is_some() {
                        s.toast = "A download is already running in velrud.".to_string();
                    } else {
                        let clicked_id = job_id.to_string();
                        let matched = s
                            .snapshot
                            .jobs
                            .iter()
                            .find(|j| j.job_id == clicked_id)
                            .cloned();
                        match matched {
                            Some(saved)
                                if saved.schema_version == 1
                                    && matches!(
                                        saved.state,
                                        JobState::Paused
                                            | JobState::Failed
                                            | JobState::Downloading
                                            | JobState::Preflight
                                    )
                                    && (is_custom || saved.release_id == release_id.as_str()) =>
                            {
                                if is_custom {
                                    if saved.job_id.starts_with("custom-") {
                                        start_live_resume_custom_job(&st, &weak, &mut s, saved);
                                    } else {
                                        s.page = "import".to_string();
                                        s.toast = "Re-enter the verified custom ISO URL and SHA-256 to retry."
                                            .to_string();
                                    }
                                } else {
                                    s.selected_id = saved.release_id.clone();
                                    start_live_embedded_job(&st, &weak, &mut s, Some(saved));
                                }
                            }
                            _ => {
                                if let Ok(snap) = s.backend.snapshot() {
                                    s.snapshot = snap;
                                }
                                s.toast = "Selected checkpoint is stale or unavailable; refreshed library."
                                    .to_string();
                            }
                        }
                    }
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_discard_saved_job(move |job_id| {
                let mut s = st.borrow_mut();
                if is_live_helper_session(&s) {
                    if s.transfer_rx.is_some() {
                        s.toast =
                            "Cannot discard while helper transfer is in progress.".to_string();
                    } else {
                        let id = job_id.to_string();
                        match s.backend.cancel_job(&id) {
                            Ok(job) if job.state == JobState::Ready => {
                                if s.active_job_id.as_deref() == Some(&id)
                                    || s.active_job_id.is_none()
                                {
                                    s.active_job_id = None;
                                    s.job = None;
                                }
                                s.snapshot.jobs.retain(|j| j.job_id != id);
                                s.snapshot.jobs.push(job);
                                s.page = "library".into();
                                s.toast =
                                    "Already saved. No files removed. Verify the image in Library."
                                        .into();
                            }
                            Ok(_) => {
                                if s.active_job_id.as_deref() == Some(&id) {
                                    s.active_job_id = None;
                                    s.job = None;
                                }
                                if let Ok(snap) = s.backend.snapshot() {
                                    s.snapshot = snap;
                                } else {
                                    s.snapshot.jobs.retain(|j| j.job_id != id);
                                }
                                s.toast = "Discarded saved checkpoint and partial staging file."
                                    .to_string();
                            }
                            Err(err) => {
                                s.toast = err.message;
                            }
                        }
                    }
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_reconcile_usb(move || {
                let mut s = st.borrow_mut();
                match s.backend.reconcile_usb() {
                    Ok(outcome) => {
                        if let Ok(snap) = s.backend.snapshot() {
                            s.snapshot = snap;
                        }
                        s.toast = format!(
                            "USB library reconciled ({} completed, {} quarantined, {} pending).",
                            outcome.completed.len(),
                            outcome.quarantined.len(),
                            outcome.pending_resumable.len()
                        );
                    }
                    Err(err) => {
                        s.toast = err.message;
                    }
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_view_evidence(move |id| {
                let mut s = st.borrow_mut();
                s.selected_verify_id = Some(id.to_string());
                s.page = "verification".to_string();
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_request_remove_item(move |id| {
                let mut s = st.borrow_mut();
                s.pending_remove_id = Some(id.to_string());
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    data.set_active_modal("remove-item".into());
                    data.set_modal_title("Remove cached image?".into());
                    data.set_modal_body(
                        if s.snapshot.helper_connected {
                            "Permanently delete this ISO and its receipt from the Velru USB?"
                        } else {
                            "Remove the selected preview entry?"
                        }
                        .into(),
                    );
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_confirm_remove_item(move || {
                let mut s = st.borrow_mut();
                if let Some(id) = s.pending_remove_id.take() {
                    if s.snapshot.helper_connected {
                        match s.backend.remove_image(&id) {
                            Ok(()) => {
                                s.snapshot.library.retain(|r| r.image_id != id);
                                if s.selected_verify_id.as_deref() == Some(&id) {
                                    s.selected_verify_id = None;
                                }
                                s.toast = "Removed image from the USB.".into();
                                if let Ok(snap) = s.backend.snapshot() {
                                    s.snapshot = snap;
                                }
                            }
                            Err(err) => s.toast = err.message,
                        }
                    } else {
                        s.demo_library.retain(|e| e.id != id);
                    }
                    if s.job.as_ref().is_some_and(|j| j.id == id) {
                        s.job = None;
                    }
                }
                if let Some(ui) = weak.upgrade() {
                    ui.global::<AppData>().set_active_modal("none".into());
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_open_restart_modal(move || {
                let s = st.borrow();
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    if s.power_unresolved {
                        data.set_global_toast(
                            "A previous power request already submitted with unknown outcome. Verify USB and system status before retrying."
                                .into(),
                        );
                        return;
                    }
                    if s.transfer_rx.is_some()
                        || s.network_rx.is_some()
                        || s.network_worker_active.load(Ordering::SeqCst)
                    {
                        data.set_global_toast(
                            "Wait for network activity to finish or pause your transfer first."
                                .into(),
                        );
                        return;
                    }
                    let msg = if s.snapshot.helper_connected && s.preview_boot_override.is_none() {
                        format!("Velru will verify {} and start it once. Keep the USB connected. The next time this PC boots from the USB, Velru will open again.", data.get_handoff_menu_file())
                    } else {
                        "Host preview mode: no verified USB reboot or internal disk modification will occur. Confirm to test the post-boot return recovery flow.".to_string()
                    };
                    data.set_active_modal("restart".into());
                    data.set_modal_title("Restart into the installer?".into());
                    data.set_modal_body(msg.into());
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_confirm_restart(move || {
                let mut s = st.borrow_mut();
                if s.power_unresolved {
                    s.toast = "A previous power request already submitted with unknown outcome. Verify USB and system status before retrying."
                        .to_string();
                    if let Some(ui) = weak.upgrade() {
                        ui.global::<AppData>().set_active_modal("none".into());
                        sync_window(&ui, &s);
                    }
                    return;
                }
                if s.transfer_rx.is_some()
                    || s.network_rx.is_some()
                    || s.network_worker_active.load(Ordering::SeqCst)
                {
                    s.toast = "Wait for network activity to finish or pause your transfer first."
                        .to_string();
                    if let Some(ui) = weak.upgrade() {
                        ui.global::<AppData>().set_active_modal("none".into());
                        sync_window(&ui, &s);
                    }
                    return;
                }
                if s.snapshot.helper_connected && s.preview_boot_override.is_none() {
                    if let Some(target_id) = active_handoff_id(&s) {
                        spawn_session_task(
                            &st,
                            &weak,
                            &mut s,
                            SessionTask::Power {
                                reboot: true,
                                target: Some(target_id),
                            },
                        );
                    }
                } else {
                    s.fault_kind = "return".to_string();
                    s.page = "recovery".to_string();
                }
                if let Some(ui) = weak.upgrade() {
                    ui.global::<AppData>().set_active_modal("none".into());
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_report_boot_worked(move || {
                let mut s = st.borrow_mut();
                if live(&s.snapshot) {
                    if let Some(target_id) = active_handoff_id(&s) {
                        if let Some(rel) = s
                            .snapshot
                            .library
                            .iter()
                            .find(|r| r.image_id == target_id)
                            .map(|r| r.release_id.clone())
                            .filter(|rid| {
                                s.snapshot
                                    .catalogue
                                    .iter()
                                    .any(|(e, _)| e.release_id == *rid)
                            })
                        {
                            s.telemetry.record(Activity::BootConfirmed { release: rel });
                            s.toast =
                                "Boot compatibility noted for this OS and firmware.".to_string();
                        } else {
                            s.toast = "Select a verified catalogue OS to report compatibility."
                                .to_string();
                        }
                    } else {
                        s.toast = "Select a verified catalogue OS first.".to_string();
                    }
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_open_power_modal(move |reboot| {
                let s = st.borrow();
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    if s.power_unresolved {
                        data.set_global_toast(
                            "A previous power request already submitted with unknown outcome. Verify USB and system status before retrying."
                                .into(),
                        );
                        return;
                    }
                    if s.transfer_rx.is_some()
                        || s.network_rx.is_some()
                        || s.network_worker_active.load(Ordering::SeqCst)
                    {
                        data.set_global_toast(
                            "Wait for network activity to finish or pause your transfer first.".into(),
                        );
                        return;
                    }
                    data.set_modal_item_id(if reboot { "reboot" } else { "poweroff" }.into());
                    data.set_active_modal("power".into());
                    data.set_modal_title(
                        if reboot {
                            "Restart computer?"
                        } else {
                            "Power off computer?"
                        }
                        .into(),
                    );
                    data.set_modal_body(
                        if reboot {
                            "Velru will safely unmount the verified USB storage partition and restart the PC."
                        } else {
                            "Velru will safely unmount the verified USB storage partition and shut down the PC."
                        }
                        .into(),
                    );
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_confirm_power(move || {
                let mut s = st.borrow_mut();
                let Some(ui) = weak.upgrade() else {
                    return;
                };
                let data = ui.global::<AppData>();
                if data.get_active_modal() != "power" || !is_live_helper_session(&s) {
                    return;
                }
                if s.power_unresolved {
                    data.set_active_modal("none".into());
                    s.toast = "A previous power request already submitted with unknown outcome. Verify USB and system status before retrying."
                        .to_string();
                    sync_window(&ui, &s);
                    return;
                }
                if s.transfer_rx.is_some()
                    || s.network_rx.is_some()
                    || s.network_worker_active.load(Ordering::SeqCst)
                {
                    data.set_active_modal("none".into());
                    s.toast = "Wait for network activity to finish or pause your transfer first."
                        .to_string();
                    sync_window(&ui, &s);
                    return;
                }
                let reboot = match data.get_modal_item_id().as_str() {
                    "reboot" => true,
                    "poweroff" => false,
                    _ => return,
                };
                data.set_active_modal("none".into());
                spawn_session_task(
                    &st,
                    &weak,
                    &mut s,
                    SessionTask::Power {
                        reboot,
                        target: None,
                    },
                );
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_sync_time(move || {
                let mut s = st.borrow_mut();
                if !is_live_helper_session(&s)
                    || s.explicit_offline
                    || s.network == "Offline"
                    || s.catalogue_rx.is_some()
                    || s.power_unresolved
                {
                    s.toast = "Connect Ethernet and wait for active operations to finish.".into();
                } else {
                    spawn_session_task(&st, &weak, &mut s, SessionTask::SyncTime);
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }
        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_refresh_network(move || {
                let mut s = st.borrow_mut();
                if is_live_helper_session(&s) {
                    s.toast = "Scanning wireless networks...".to_string();
                    spawn_session_task(&st, &weak, &mut s, SessionTask::Scan);
                    if let Some(ui) = weak.upgrade() {
                        sync_window(&ui, &s);
                    }
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_connect_wifi_ssid(move |ssid| {
                let mut s = st.borrow_mut();
                s.selected_wifi_ssid = ssid.to_string();
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    let protected = s.wifi_networks.iter().any(|ap| {
                        ap.ssid == ssid.as_str() && !ap.security.is_empty() && ap.security != "--"
                    });
                    data.set_wifi_security(if protected { "protected" } else { "open" }.into());
                    data.set_selected_wifi_ssid(ssid);
                    data.set_active_modal("wifi".into());
                    data.set_modal_title("Connect to Wi-Fi".into());
                    data.set_show_wifi_password(false);
                    data.set_modal_body(
                        "Passphrases are used ephemerally with autoconnect disabled and never written to the Velru USB."
                            .into(),
                    );
                    data.set_modal_input("".into());
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_open_wifi_modal(move || {
                let mut s = st.borrow_mut();
                let live = s.snapshot.helper_connected;
                s.selected_wifi_ssid.clear();
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    data.set_selected_wifi_ssid("".into());
                    data.set_wifi_security("manual".into());
                    data.set_show_wifi_password(false);
                    data.set_active_modal("wifi".into());
                    data.set_modal_title(
                        if live {
                            "Connect to Wi-Fi"
                        } else {
                            "Connect to Wi-Fi (preview)"
                        }
                        .into(),
                    );
                    data.set_modal_body(
                        if live {
                            "Enter the network SSID and optional passphrase. Velru never persists Wi-Fi credentials."
                        } else {
                            "Test keyboard input only. Do not enter a real network passphrase; desktop preview does not configure system Wi-Fi."
                        }
                        .into(),
                    );
                    data.set_modal_input("".into());
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_confirm_wifi_modal(move || {
                let mut s = st.borrow_mut();
                let mut passphrase = String::new();
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    if data.get_active_modal() != "wifi" || s.network_rx.is_some() {
                        return;
                    }
                    if data.get_wifi_security() == "protected" && data.get_modal_input().is_empty()
                    {
                        data.set_modal_body(
                            "Enter the password for this protected network.".into(),
                        );
                        return;
                    }
                    if data.get_wifi_security() != "open" {
                        passphrase = data.get_modal_input().to_string();
                    }
                    let typed_ssid = data.get_selected_wifi_ssid().to_string();
                    if !typed_ssid.trim().is_empty() {
                        s.selected_wifi_ssid = typed_ssid;
                    }
                    data.set_modal_input("".into());
                    data.set_windows_url("".into());
                    data.set_show_wifi_password(false);
                    data.set_active_modal("none".into());
                }
                if is_live_helper_session(&s) {
                    let ssid = s.selected_wifi_ssid.trim().to_string();
                    s.toast = format!("Connecting to Wi-Fi `{ssid}`...");
                    spawn_session_task(
                        &st,
                        &weak,
                        &mut s,
                        SessionTask::ConnectWifi { ssid, passphrase },
                    );
                } else {
                    drop(passphrase);
                    s.explicit_offline = false;
                    s.network = "Wi-Fi".to_string();
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let weak = self.ui.clone();
            logic.on_close_modal(move || {
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    data.set_modal_input("".into());
                    data.set_windows_url("".into());
                    data.set_show_wifi_password(false);
                    data.set_active_modal("none".into());
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_copy_redacted_report(move || {
                let s = st.borrow();
                let report = format_redacted_report(&s);
                let copied = try_copy_to_clipboard(&report);
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    if copied {
                        data.set_global_toast(
                            "Redacted diagnostics report copied to clipboard.".into(),
                        );
                    } else {
                        data.set_active_modal("report".into());
                        data.set_modal_title("Redacted system diagnostics".into());
                        data.set_modal_body(report.into());
                    }
                }
            });
        }

        {
            let weak = self.ui.clone();
            logic.on_copy_sha256(move || {
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    let digest = data.get_verify_sha256().to_string();
                    if digest.is_empty() {
                        data.set_global_toast("No SHA-256 digest available to copy.".into());
                    } else if try_copy_to_clipboard(&digest) {
                        data.set_global_toast("SHA-256 digest copied to clipboard.".into());
                    } else {
                        data.set_global_toast(
                            "Select the SHA-256 field to copy manually (clipboard tool unavailable)."
                                .into(),
                        );
                    }
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_refresh_diagnostics(move || {
                let mut s = st.borrow_mut();
                if s.network_rx.is_some() || s.transfer_rx.is_some() {
                    return;
                }
                let (transfer_done, _) = poll_live_transfer(&mut s);
                if transfer_done {
                    s.poll_timer.stop();
                } else {
                    match s.backend.snapshot() {
                        Ok(snap) => {
                            s.snapshot = snap;
                            s.toast = "Diagnostics refreshed from live host probes.".to_string();
                        }
                        Err(err) => {
                            s.toast = format!("Refresh failed: {}", err.message);
                        }
                    }
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_launch_terminal(move || {
                let mut s = st.borrow_mut();
                let status = spawn_unprivileged_terminal(&s.language);
                s.toast = status.clone();
                if let Some(ui) = weak.upgrade() {
                    ui.global::<AppData>().set_terminal_status(status.into());
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            logic.on_update_import_url(move |u| {
                st.borrow_mut().import_url = u.to_string();
            });
        }

        {
            let st = Rc::clone(&self.state);
            logic.on_update_import_hash(move |h| {
                st.borrow_mut().import_hash = h.to_string();
            });
        }

        {
            let st = Rc::clone(&self.state);
            logic.on_toggle_import_ack(move |checked| {
                st.borrow_mut().import_ack = checked;
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_submit_import_url(move || {
                let mut s = st.borrow_mut();
                let err_msg = validate_custom_import(&s);
                if let Some(msg) = err_msg {
                    if let Some(ui) = weak.upgrade() {
                        ui.global::<AppData>().set_import_toast(msg.into());
                    }
                    return;
                }
                if is_live_helper_session(&s) {
                    start_live_custom_import(&st, &weak, &mut s);
                } else {
                    let hash_present = !s.import_hash.trim().is_empty();
                    let custom = custom_import_job(hash_present, 18, true);
                    start_job(&mut s, custom);
                }
                if let Some(ui) = weak.upgrade() {
                    ui.global::<AppData>().set_import_toast("".into());
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_open_local_import_modal(move || {
                let mut s = st.borrow_mut();
                s.import_ack = false;
                let live = is_live_helper_session(&s);
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    data.set_windows_import(false);
                    data.set_windows_online(false);
                    data.set_windows_version(0);
                    data.set_windows_url("".into());
                    data.set_local_digest("".into());
                    data.set_windows_licensed(false);
                    data.set_usb_candidates(ModelRc::default());
                    data.set_usb_scanning(live);
                    let body = if live {
                        if s.transfer_rx.is_some() || s.network_is_power {
                            data.set_usb_scanning(false);
                            "Wait for the current operation to finish, then scan again."
                        } else {
                            if s.usb_scan.is_none() {
                                let backend = Arc::clone(&s.backend);
                                let (tx, rx) = mpsc::channel();
                                s.usb_scan = Some(rx);
                                std::thread::spawn(move || {
                                    let _ = tx.send(backend.list_local_isos());
                                });
                            }
                            "Looking for ISO files on your Velru USB…"
                        }
                    } else {
                        "Preview only. Boot from a verified Velru USB to import local media."
                    };
                    data.set_active_modal("local-import".into());
                    data.set_modal_title(if live {
                        "Import USB ISO".into()
                    } else {
                        "Sample local image".into()
                    });
                    data.set_modal_body(body.into());
                    data.set_modal_input("".into());
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_confirm_local_import(move || {
                let mut s = st.borrow_mut();
                let Some(ui) = weak.upgrade() else { return };
                let data = ui.global::<AppData>();
                let modal_path = data.get_modal_input().to_string();
                let digest = data.get_local_digest().trim().to_ascii_lowercase();
                let live = is_live_helper_session(&s);
                if data.get_windows_import()
                    && (!live || !data.get_windows_licensed() || digest.is_empty())
                {
                    data.set_modal_body(
                        "Use a live USB, confirm media rights and enter the trusted SHA-256."
                            .into(),
                    );
                    return;
                }
                if !digest.is_empty() && !is_valid_sha256_hex(&digest) {
                    data.set_modal_body(
                        "SHA-256 must contain exactly 64 hexadecimal characters.".into(),
                    );
                    return;
                }
                if data.get_windows_import() && data.get_windows_online(){
                    let url=data.get_windows_url().trim().to_string();
                    if !valid_microsoft_iso(&url,data.get_windows_version()) || digest.bytes().all(|b|b==b'0'){
                        data.set_modal_body("Paste a direct HTTPS .iso link for the selected version from Microsoft and a trusted SHA-256.".into());
                        return;
                    }
                    if s.usb_scan.is_some() || s.network=="Offline" || s.explicit_offline || s.transfer_rx.is_some() || s.network_rx.is_some(){
                        data.set_modal_body("Connect to the network and wait for active operations to finish.".into());return;
                    }
                    let mut job=custom_import_job(true,0,false);
                    job.id="windows-iso".into();
                    job.name=if data.get_windows_version()==0 {"Windows 11".into()} else {"Windows 10".into()};
                    s.active_job_id=None;
                    s.transfer_expected_bytes=None;
                    s.transfer_metrics=TransferMetricsTracker{stage:TransferStage::Connecting,..Default::default()};
                    data.set_windows_url("".into());
                    data.set_active_modal("none".into());
                    spawn_live_transfer(&st,&weak,&mut s,job,"Windows ISO".into(),true,LiveTransferTask::CustomUrl{url,expected_sha256:Some(digest),acknowledge:true});
                    sync_window(&ui,&s);
                    return;
                }
                if live && (modal_path.is_empty() || s.usb_scan.is_some()) {
                    return;
                }
                data.set_modal_input("".into());
                data.set_active_modal("none".into());
                if live {
                    let local_hash = (!digest.is_empty()).then_some(digest);
                    s.import_ack = true;
                    start_live_local_import(&st, &weak, &mut s, &modal_path, local_hash);
                } else {
                    s.import_hash.clear();
                    s.import_ack = true;
                    let custom = ActiveJob {
                        id: "custom-local".to_string(),
                        name: "Custom ISO".to_string(),
                        edition: String::new(),
                        version: "Local USB image".to_string(),
                        size_gib: 4.0,
                        mark_text: "ISO".to_string(),
                        mark_kind: "custom".to_string(),
                        filename: "custom-local.iso".to_string(),
                        percent: 18,
                        state: DemoJobState::Downloading,
                        trust_tier: TrustTier::Unverified,
                        sha256_note: "Not supplied".to_string(),
                        signature_note: "Not independently established".to_string(),
                        source_note: "Local USB partition".to_string(),
                        is_supported: false,
                        is_demo: true,
                    };
                    start_job(&mut s, custom);
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_set_preview_boot(move |val| {
                let mut s = st.borrow_mut();
                if s.snapshot.helper_connected {
                    return;
                }
                s.preview_boot_override = match val.as_str() {
                    "Enabled" => Some(SecureBootState::Enabled),
                    "Disabled" => Some(SecureBootState::Disabled),
                    "Unknown" => Some(SecureBootState::Unknown),
                    _ => None,
                };
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_trigger_scenario(move |scenario| {
                let mut s = st.borrow_mut();
                if s.snapshot.helper_connected {
                    return;
                }
                match scenario.as_str() {
                    "full" => {
                        s.preview_capacity_override = Some(0.8);
                        s.fault_kind = "full".to_string();
                        s.page = "recovery".to_string();
                    }
                    "normal" => {
                        s.preview_capacity_override = None;
                        s.toast =
                            "Storage simulation cleared; showing host USB capacity.".to_string();
                    }
                    "interrupted" => {
                        let sel = find_release(&s.snapshot.catalogue, &s.selected_id);
                        s.job = Some(job_from_release(sel, 42, DemoJobState::Failed, true));
                        s.fault_kind = "interrupted".to_string();
                        s.page = "recovery".to_string();
                    }
                    "mismatch" => {
                        let sel = find_release(&s.snapshot.catalogue, &s.selected_id);
                        s.job = Some(job_from_release(sel, 100, DemoJobState::Failed, true));
                        s.selected_verify_id = None;
                        s.page = "verification".to_string();
                    }
                    "return" => {
                        s.fault_kind = "return".to_string();
                        s.page = "recovery".to_string();
                    }
                    _ => {}
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_queue_add(move |release_id| {
                let mut s = st.borrow_mut();
                if !is_live_helper_session(&s) {
                    s.toast = "Persistent download queue requires verified live USB.".to_string();
                } else if s.mode == "Smart"
                    && matches!(
                        s.snapshot.catalogue_freshness,
                        CatalogueFreshness::Expired { .. }
                    )
                {
                    s.toast =
                        "Smart downloads require fresh signed catalogue metadata.".to_string();
                } else {
                    spawn_queue_task(&st, &weak, &mut s, QueueTask::Add(release_id.to_string()));
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_queue_move(move |item_id, move_up| {
                let mut s = st.borrow_mut();
                if is_live_helper_session(&s) {
                    spawn_queue_task(
                        &st,
                        &weak,
                        &mut s,
                        QueueTask::Reorder {
                            item_id: item_id.to_string(),
                            move_up,
                        },
                    );
                }
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_queue_pause_toggle(move || {
                let mut s = st.borrow_mut();
                if !is_live_helper_session(&s) {
                    return;
                }
                let pause = !s.snapshot.queue.paused;
                let expected_job_id = if pause && s.transfer_from_queue {
                    s.active_job_id.clone()
                } else {
                    None
                };
                spawn_queue_task(
                    &st,
                    &weak,
                    &mut s,
                    QueueTask::PauseToggle {
                        pause,
                        expected_job_id,
                    },
                );
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_queue_item_action(move |item_id, act| {
                let mut s = st.borrow_mut();
                if !is_live_helper_session(&s) {
                    return;
                }
                let action = match act.as_str() {
                    "retry" => QueueMutation::RetryItem,
                    "skip" => QueueMutation::SkipItem,
                    "remove" => QueueMutation::RemoveKeepPartial,
                    "discard" => QueueMutation::DiscardItem,
                    _ => return,
                };
                spawn_queue_task(
                    &st,
                    &weak,
                    &mut s,
                    QueueTask::ItemAction {
                        item_id: item_id.to_string(),
                        action,
                    },
                );
                if let Some(ui) = weak.upgrade() {
                    sync_window(&ui, &s);
                }
            });
        }
    }
}

pub fn validate_custom_import_inputs(url: &str, hash: &str, ack: bool) -> Option<String> {
    if let Err(err) = validate_url(url.trim(), &UrlPolicy::StrictPublicHttps) {
        return Some(err.message);
    }
    if let Ok(parsed) = Url::parse(url.trim()) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Some("Use HTTPS without embedded credentials.".to_string());
        }
    }
    let trimmed_hash = hash.trim().to_ascii_lowercase();
    if !trimmed_hash.is_empty() && !is_valid_sha256_hex(&trimmed_hash) {
        return Some("SHA-256 must be 64 hexadecimal characters.".to_string());
    }
    if !ack {
        return Some("Acknowledge the trust warning first.".to_string());
    }
    None
}

fn validate_custom_import(s: &ControllerState) -> Option<String> {
    validate_custom_import_inputs(&s.import_url, &s.import_hash, s.import_ack)
}

fn pick_default_selected(
    catalogue: &[(ReleaseEntry, CompatibilityAssessment)],
    mode: &str,
) -> String {
    if mode == "Smart" {
        if let Some((r, _)) = catalogue
            .iter()
            .find(|(_, c)| c.verdict == CompatibilitySupport::Supported)
        {
            return r.release_id.clone();
        }
    }
    catalogue
        .first()
        .map(|(r, _)| r.release_id.clone())
        .unwrap_or_default()
}

fn find_release_exact<'a>(
    catalogue: &'a [(ReleaseEntry, CompatibilityAssessment)],
    id: &str,
) -> Option<&'a (ReleaseEntry, CompatibilityAssessment)> {
    catalogue.iter().find(|(r, _)| r.release_id == id)
}

fn find_release<'a>(
    catalogue: &'a [(ReleaseEntry, CompatibilityAssessment)],
    id: &str,
) -> Option<&'a (ReleaseEntry, CompatibilityAssessment)> {
    find_release_exact(catalogue, id).or_else(|| catalogue.first())
}

fn job_from_release(
    pair: Option<&(ReleaseEntry, CompatibilityAssessment)>,
    percent: i32,
    state: DemoJobState,
    is_demo: bool,
) -> ActiveJob {
    if let Some((r, c)) = pair {
        let size_gib = size_gib(r.image.size_bytes);
        let (mark_text, mark_kind) = distro_mark(&r.distribution);
        ActiveJob {
            id: r.release_id.clone(),
            name: r.display_name.clone(),
            edition: String::new(),
            version: r.version.clone(),
            size_gib,
            mark_text,
            mark_kind,
            filename: r.image.filename.clone(),
            percent,
            state,
            trust_tier: TrustTier::PublisherVerified,
            sha256_note: if matches!(state, DemoJobState::Failed) {
                "Mismatch — rejected".to_string()
            } else {
                r.image
                    .sha256
                    .clone()
                    .unwrap_or_else(|| "Matched (checksum file)".to_string())
            },
            signature_note: if matches!(state, DemoJobState::Failed) {
                "Not accepted".to_string()
            } else {
                "Valid OpenPGP metadata".to_string()
            },
            source_note: format!("Signed {} metadata", r.distribution),
            is_supported: c.verdict == CompatibilitySupport::Supported,
            is_demo,
        }
    } else {
        ActiveJob {
            id: "unknown".to_string(),
            name: "Installer Image".to_string(),
            edition: String::new(),
            version: "1.0".to_string(),
            size_gib: 3.0,
            mark_text: "ISO".to_string(),
            mark_kind: "custom".to_string(),
            filename: "installer.iso".to_string(),
            percent,
            state,
            trust_tier: TrustTier::Unverified,
            sha256_note: "Unavailable".to_string(),
            signature_note: "Unavailable".to_string(),
            source_note: "Unknown".to_string(),
            is_supported: false,
            is_demo,
        }
    }
}

// Never do network or USB work on Slint's event loop. Only replace catalogue
// fields so a delayed refresh cannot rewind unrelated jobs or session state.
fn poll_catalogue(s: &mut ControllerState) -> bool {
    let now = s.clock.now();
    let online = s.network != "Offline" && !s.explicit_offline;
    if online && !s.catalogue_online {
        s.catalogue_due = now;
    }
    s.catalogue_online = online;
    if let Some(rx) = &s.catalogue_rx {
        match rx.try_recv() {
            Err(mpsc::TryRecvError::Empty) => return false,
            Ok(Ok((freshness, items))) => {
                s.snapshot.catalogue_freshness = freshness;
                s.snapshot.catalogue = items;
                if find_release_exact(&s.snapshot.catalogue, &s.selected_id).is_none() {
                    s.selected_id = pick_default_selected(&s.snapshot.catalogue, &s.mode);
                }
                s.catalogue_failed = false;
                s.catalogue_due = now + Duration::from_secs(6 * 3600);
            }
            _ => {
                s.catalogue_failed = true;
                s.catalogue_due = now + Duration::from_secs(300);
            }
        }
        s.catalogue_rx = None;
        return true;
    }
    if online
        && now >= s.catalogue_due
        && live(&s.snapshot)
        && is_live_helper_session(s)
        && s.transfer_rx.is_none()
        && s.network_rx.is_none()
        && !s.network_is_power
        && s.usb_scan.is_none()
        && s.queue_op_rx.is_none()
    {
        let (tx, rx) = mpsc::channel();
        s.catalogue_rx = Some(rx);
        let backend = s.backend.clone();
        std::thread::spawn(move || {
            let _ = tx.send(backend.sync_catalogue());
        });
        return true;
    }
    false
}

fn is_live_helper_session(s: &ControllerState) -> bool {
    s.snapshot.helper_connected
        && s.preview_boot_override.is_none()
        && s.preview_capacity_override.is_none()
}

fn find_resumable_job_for_release<'a>(
    jobs: &'a [JobRecord],
    release_id: &str,
) -> Option<&'a JobRecord> {
    jobs.iter()
        .filter(|j| {
            j.schema_version == 1
                && j.release_id == release_id
                && matches!(j.state, JobState::Paused | JobState::Failed)
                && !matches!(j.expected_size, Some(exp) if j.durable_offset > exp)
        })
        .max_by_key(|j| j.updated_at_unix)
}

/// Accept only user-generated, direct Microsoft download links. No scraping or rehosting.
pub fn valid_microsoft_iso(raw: &str, index: i32) -> bool {
    let Ok(u) = validate_url(raw, &UrlPolicy::StrictPublicHttps) else {
        return false;
    };
    let prefixes = match index {
        0 => ["win11_", "windows11_"],
        1 => ["win10_", "windows10_"],
        _ => return false,
    };
    let path = u.path().to_ascii_lowercase();
    let file = path.rsplit('/').next().unwrap_or("");
    velru_core::policy::url_policy::microsoft_download_host(&u)
        && u.fragment().is_none()
        && u.as_str() == raw
        && prefixes.iter().any(|prefix| file.starts_with(prefix))
        && file.ends_with(".iso")
        && file.contains("x64")
}

fn custom_import_job(hash_present: bool, percent: i32, is_demo: bool) -> ActiveJob {
    ActiveJob {
        id: "custom-url".to_string(),
        name: "Custom ISO".to_string(),
        edition: String::new(),
        version: "User-provided image".to_string(),
        size_gib: 4.0,
        mark_text: "ISO".to_string(),
        mark_kind: "custom".to_string(),
        filename: "custom-image.iso".to_string(),
        percent,
        state: DemoJobState::Downloading,
        trust_tier: if hash_present {
            TrustTier::IntegrityChecked
        } else {
            TrustTier::Unverified
        },
        sha256_note: if is_demo {
            if hash_present {
                "Supplied digest matched (demo)".to_string()
            } else {
                "Not supplied".to_string()
            }
        } else if hash_present {
            "Pending helper SHA-256 verification".to_string()
        } else {
            "Unverified custom URL (helper transfer)".to_string()
        },
        signature_note: "Not independently established".to_string(),
        source_note: "User-supplied HTTPS URL".to_string(),
        is_supported: false,
        is_demo,
    }
}

fn apply_network_summary(s: &mut ControllerState, net: velru_core::model::NetworkStatusSummary) {
    s.network = match net.kind {
        NetworkConnectionKind::Ethernet => "Ethernet",
        NetworkConnectionKind::Wifi => "Wi-Fi",
        NetworkConnectionKind::Offline => "Offline",
    }
    .to_string();
    s.active_wifi_ssid = net.active_wifi_ssid.clone();
    s.wifi_networks = net.wifi_networks.clone();
    s.snapshot.network = Some(net);
}

fn spawn_session_task(
    st: &Rc<RefCell<ControllerState>>,
    weak: &Weak<AppWindow>,
    s: &mut ControllerState,
    task: SessionTask,
) {
    if s.power_unresolved && matches!(task, SessionTask::Power { .. }) {
        s.toast = "A previous power request already submitted with unknown outcome. Verify USB and system status manually."
            .to_string();
        return;
    }
    if s.network_rx.is_some() || s.network_worker_active.load(Ordering::SeqCst) {
        s.toast = "Network operation already in progress or cancelling.".to_string();
        return;
    }
    if s.transfer_rx.is_some() {
        s.toast = "Pause the active transfer first.".into();
        return;
    }
    s.network_gen = s.network_gen.wrapping_add(1);
    let gen_id = s.network_gen;
    let started = s.clock.now();
    s.network_started = Some(started);
    s.network_is_power = matches!(task, SessionTask::Power { .. });
    let deadline_dur = match &task {
        SessionTask::SyncTime => Duration::from_secs(25),
        SessionTask::Scan => Duration::from_secs(16),
        SessionTask::ConnectWifi { .. } => Duration::from_secs(26),
        SessionTask::Power {
            target: Some(id), ..
        } => {
            // Preparation and confirmation each rehash the image. Allow two reads
            // at 8 MiB/s plus the normal power budget, with a finite upper bound.
            let bytes = s
                .snapshot
                .library
                .iter()
                .find(|r| r.image_id == *id)
                .map_or(0, |r| r.size_bytes);
            Duration::from_secs(35 + bytes.div_ceil(4 * 1024 * 1024).min(1765))
        }
        SessionTask::Power { .. } => Duration::from_secs(35),
        SessionTask::Status | SessionTask::SetOffline => Duration::from_secs(10),
    };
    s.network_deadline = deadline_dur;
    let deadline_at = started.saturating_add(deadline_dur);
    let cancel = Arc::new(AtomicBool::new(false));
    s.network_cancel = Some(Arc::clone(&cancel));
    s.network_worker_active.store(true, Ordering::SeqCst);
    let worker_active_flag = Arc::clone(&s.network_worker_active);
    let submitted_flag = Arc::new(AtomicBool::new(false));
    s.power_submitted = if s.network_is_power {
        Some(Arc::clone(&submitted_flag))
    } else {
        None
    };
    if matches!(task, SessionTask::SetOffline) {
        s.network = "Offline".to_string();
        s.telemetry.online(false);
        s.health.offline();
    }
    s.operation = match &task {
        SessionTask::Power {
            target: Some(_), ..
        } => "Verifying installer before restart",
        SessionTask::Power { reboot, .. } => {
            if *reboot {
                "Restarting"
            } else {
                "Powering off"
            }
        }
        SessionTask::ConnectWifi { .. } => "Connecting",
        SessionTask::SyncTime => "Syncing system time",
        SessionTask::Status => "Checking network",
        SessionTask::Scan => "Scanning",
        SessionTask::SetOffline => "Going offline",
    };
    s.toast = format!("{}…", s.operation);
    let (tx, rx) = mpsc::channel::<(u64, SessionOutcome)>();
    s.network_rx = Some(rx);
    let backend = Arc::clone(&s.backend);
    let clock = Arc::clone(&s.clock);
    std::thread::spawn(move || {
        struct ActiveGuard(Arc<AtomicBool>);
        impl Drop for ActiveGuard {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _active_guard = ActiveGuard(worker_active_flag);
        let outcome = match task {
            SessionTask::Power { reboot, target } => match target {
                Some(id) => {
                    let rem = deadline_at.saturating_sub(clock.now());
                    if cancel.load(Ordering::SeqCst) || rem.is_zero() {
                        SessionOutcome::Power {
                            result: Err(VelruError::new(
                                ErrorCode::NetworkTimeout,
                                "Restart preparation expired before submitting reboot.",
                            )),
                            submitted: false,
                            expired_before_submit: true,
                        }
                    } else {
                        match backend.prepare_boot_plan_with_timeout(&id, false, rem) {
                            Ok(plan) => {
                                let rem_confirm = deadline_at.saturating_sub(clock.now());
                                if cancel.load(Ordering::SeqCst) || rem_confirm.is_zero() {
                                    SessionOutcome::Power {
                                        result: Err(VelruError::new(
                                            ErrorCode::NetworkTimeout,
                                            "Restart preparation timed out before submitting reboot.",
                                        )),
                                        submitted: false,
                                        expired_before_submit: true,
                                    }
                                } else {
                                    submitted_flag.store(true, Ordering::SeqCst);
                                    let res = backend
                                        .confirm_reboot_with_timeout(
                                            &plan.plan_id,
                                            false,
                                            rem_confirm,
                                            &cancel,
                                        )
                                        .map(|_| ());
                                    SessionOutcome::Power {
                                        result: res,
                                        submitted: true,
                                        expired_before_submit: false,
                                    }
                                }
                            }
                            Err(e) => SessionOutcome::Power {
                                result: Err(e),
                                submitted: false,
                                expired_before_submit: false,
                            },
                        }
                    }
                }
                None => {
                    let rem = deadline_at.saturating_sub(clock.now());
                    if cancel.load(Ordering::SeqCst) || rem.is_zero() {
                        SessionOutcome::Power {
                            result: Err(VelruError::new(
                                ErrorCode::NetworkTimeout,
                                "Power request cancelled before submission.",
                            )),
                            submitted: false,
                            expired_before_submit: true,
                        }
                    } else {
                        submitted_flag.store(true, Ordering::SeqCst);
                        SessionOutcome::Power {
                            result: backend.system_power_with_timeout(reboot, true, rem, &cancel),
                            submitted: true,
                            expired_before_submit: false,
                        }
                    }
                }
            },
            SessionTask::SyncTime => SessionOutcome::TimeSync(
                !cancel.load(Ordering::SeqCst) && crate::clock::sync_live(),
            ),
            SessionTask::Status => SessionOutcome::Status(backend.link_status_cancellable(&cancel)),
            SessionTask::Scan => SessionOutcome::Scan(backend.network_status_cancellable(&cancel)),
            SessionTask::ConnectWifi { ssid, passphrase } => {
                let conn_res = backend.connect_wifi_cancellable(&ssid, passphrase, &cancel);
                if cancel.load(Ordering::SeqCst) || clock.now() >= deadline_at {
                    let _ = backend.disconnect_wifi_or_offline();
                    SessionOutcome::ConnectWifi {
                        ssid,
                        result: Err(VelruError::new(
                            ErrorCode::CommitInterrupted,
                            "Wi-Fi connect cancelled before completion.",
                        )),
                    }
                } else {
                    let res = conn_res.and_then(|_| backend.link_status_cancellable(&cancel));
                    SessionOutcome::ConnectWifi { ssid, result: res }
                }
            }
            SessionTask::SetOffline => {
                SessionOutcome::SetOffline(backend.disconnect_wifi_or_offline())
            }
        };
        let _ = tx.send((gen_id, outcome));
    });

    let st_poll = Rc::clone(st);
    let weak_poll = weak.clone();
    s.network_timer
        .start(TimerMode::Repeated, Duration::from_millis(80), move || {
            let mut st_mut = st_poll.borrow_mut();
            let done = poll_live_network(&mut st_mut);
            if done {
                st_mut.network_timer.stop();
                if let Some(ui) = weak_poll.upgrade() {
                    sync_window(&ui, &st_mut);
                }
            }
        });
}

fn poll_live_network(s: &mut ControllerState) -> bool {
    let Some(rx) = s.network_rx.as_ref() else {
        return false;
    };
    let (gen_id, outcome) = match rx.try_recv() {
        Ok(item) => item,
        Err(mpsc::TryRecvError::Empty) => {
            if s.network_started
                .is_some_and(|started| s.clock.now().saturating_sub(started) >= s.network_deadline)
            {
                let was_power = s.network_is_power;
                let was_submitted = s
                    .power_submitted
                    .as_ref()
                    .is_some_and(|f| f.load(Ordering::SeqCst));
                if let Some(flag) = s.network_cancel.take() {
                    flag.store(true, Ordering::SeqCst);
                }
                s.power_submitted = None;
                s.network_gen = s.network_gen.wrapping_add(1);
                s.network_rx = None;
                s.network_started = None;
                s.network_is_power = false;
                s.operation = "";
                s.telemetry.record(Activity::Error {
                    stage: if was_power { "power" } else { "network" },
                    code: ErrorCode::NetworkTimeout,
                    release: None,
                    elapsed: None,
                });
                s.toast = if was_power && was_submitted {
                    s.power_unresolved = true;
                    "Power request was already submitted with unknown outcome (lost helper acknowledgement). Verify USB and system status manually before retrying."
                        .to_string()
                } else if was_power {
                    "Restart preparation timed out before submitting reboot. No reboot was triggered; verify USB and retry safely."
                        .to_string()
                } else {
                    "Network operation timed out. Retry or continue offline.".to_string()
                };
                return true;
            }
            return false;
        }
        Err(mpsc::TryRecvError::Disconnected) => {
            let was_power = s.network_is_power;
            let was_submitted = s
                .power_submitted
                .as_ref()
                .is_some_and(|f| f.load(Ordering::SeqCst));
            s.operation = "";
            s.network_rx = None;
            s.network_started = None;
            s.network_is_power = false;
            s.network_cancel = None;
            s.power_submitted = None;
            if was_power && was_submitted {
                s.power_unresolved = true;
                s.toast = "Power helper worker disconnected after submitting request; outcome is unknown. Duplicate requests are blocked."
                    .to_string();
            } else {
                s.toast = "Network worker disconnected unexpectedly.".to_string();
            }
            return true;
        }
    };
    if gen_id != s.network_gen {
        return false;
    }
    s.network_rx = None;
    s.network_started = None;
    s.network_is_power = false;
    s.network_cancel = None;
    s.power_submitted = None;
    s.operation = "";
    match outcome {
        SessionOutcome::Power {
            result,
            submitted,
            expired_before_submit,
        } => {
            s.toast = match result {
                Ok(()) => "Power request accepted. Leave the USB connected.".into(),
                Err(e) => {
                    s.telemetry.record(Activity::Error {
                        stage: "power",
                        code: e.code,
                        release: None,
                        elapsed: None,
                    });
                    if submitted
                        && matches!(
                            e.code,
                            ErrorCode::NetworkTimeout
                                | ErrorCode::Io
                                | ErrorCode::CommandFailed
                                | ErrorCode::CommitInterrupted
                        )
                    {
                        s.power_unresolved = true;
                        format!(
                            "Power request already submitted with unknown outcome ({}). Verify USB and system status before retrying.",
                            e.message
                        )
                    } else if expired_before_submit {
                        "Restart preparation timed out before submitting reboot. No reboot was triggered; retry safely."
                            .to_string()
                    } else {
                        format!(
                            "Power request failed: {}. Check system status before retrying.",
                            e.message
                        )
                    }
                }
            };
        }
        SessionOutcome::TimeSync(ok) => {
            if ok {
                crate::clock::synced();
                s.catalogue_due = Duration::ZERO;
                s.toast = "System clock synchronized. Refreshing catalogue.".into();
            } else {
                s.toast="Time sync unavailable. Check Ethernet, network restrictions and firmware date.".into();
            }
        }
        SessionOutcome::Status(Ok(net)) => {
            apply_network_summary(s, net);
            s.toast.clear();
        }
        SessionOutcome::Status(Err(err)) => {
            s.network = "Offline".into();
            s.toast = format!("Network check failed: {}", err.message);
        }
        SessionOutcome::Scan(Ok(net)) => {
            let empty_wifi = net.wifi_networks.is_empty() && net.active_wifi_ssid.is_none();
            apply_network_summary(s, net);
            s.toast = if empty_wifi {
                "Wi-Fi scan finished: no wireless networks found.".to_string()
            } else {
                "Wi-Fi scan updated.".to_string()
            };
        }
        SessionOutcome::Scan(Err(err)) => {
            s.wifi_networks.clear();
            s.telemetry.record(Activity::Error {
                stage: "wifi",
                code: err.code,
                release: None,
                elapsed: None,
            });
            s.toast = format!("Network scan failed: {}", err.message);
        }
        SessionOutcome::ConnectWifi { ssid, result } => match result {
            Ok(net) => {
                apply_network_summary(s, net);
                s.explicit_offline = false;
                s.toast = format!("Connected to Wi-Fi `{ssid}` (non-persistent).");
            }
            Err(err) => {
                s.telemetry.record(Activity::Error {
                    stage: "wifi",
                    code: err.code,
                    release: None,
                    elapsed: None,
                });
                s.toast = format!("Wi-Fi connect failed: {}", err.message);
            }
        },
        SessionOutcome::SetOffline(Err(err)) => {
            s.toast = format!("Offline switch warning: {}", err.message);
        }
        SessionOutcome::SetOffline(Ok(())) => {
            s.network = "Offline".into();
            s.toast = "Velru is offline. System network links are unchanged.".into();
        }
    }
    true
}

fn start_live_selected_download(
    st: &Rc<RefCell<ControllerState>>,
    weak: &Weak<AppWindow>,
    s: &mut ControllerState,
) {
    let Some(pair) = find_release_exact(&s.snapshot.catalogue, &s.selected_id).cloned() else {
        s.toast = "Select a release from the catalogue first.".to_string();
        return;
    };
    let resumable = find_resumable_job_for_release(&s.snapshot.jobs, &pair.0.release_id).cloned();
    start_live_embedded_job(st, weak, s, resumable);
}

fn retry_active_live_job(
    st: &Rc<RefCell<ControllerState>>,
    weak: &Weak<AppWindow>,
    s: &mut ControllerState,
) {
    if s.job.as_ref().is_some_and(|j| j.id == "windows-iso") {
        s.toast = "Open Windows in Catalogue and supply a fresh Microsoft link and SHA-256.".into();
        s.page = "catalogue".into();
        s.job = None;
        s.active_job_id = None;
        return;
    }
    if let Some(active_id) = s.active_job_id.clone() {
        if let Some(saved) = s
            .snapshot
            .jobs
            .iter()
            .find(|j| j.job_id == active_id)
            .cloned()
        {
            if saved.job_id.starts_with("custom-") {
                start_live_resume_custom_job(st, weak, s, saved);
            } else {
                s.selected_id = saved.release_id.clone();
                start_live_embedded_job(st, weak, s, Some(saved));
            }
            return;
        }
        if let Ok(snap) = s.backend.snapshot() {
            s.snapshot = snap;
        }
        if let Some(saved) = s
            .snapshot
            .jobs
            .iter()
            .find(|j| j.job_id == active_id)
            .cloned()
        {
            if saved.job_id.starts_with("custom-") {
                start_live_resume_custom_job(st, weak, s, saved);
            } else {
                s.selected_id = saved.release_id.clone();
                start_live_embedded_job(st, weak, s, Some(saved));
            }
            return;
        }
        s.toast = "Active checkpoint no longer exists on USB; refreshed library.".to_string();
        return;
    }
    if s.job
        .as_ref()
        .is_some_and(|j| j.id == "custom-url" && !j.is_demo)
        && !s.import_url.trim().is_empty()
    {
        start_live_custom_import(st, weak, s);
    } else {
        start_live_selected_download(st, weak, s);
    }
}

fn start_live_embedded_job(
    st: &Rc<RefCell<ControllerState>>,
    weak: &Weak<AppWindow>,
    s: &mut ControllerState,
    resumable: Option<JobRecord>,
) {
    if s.mode == "Smart"
        && matches!(
            s.snapshot.catalogue_freshness,
            CatalogueFreshness::Expired { .. }
        )
    {
        s.toast = "Smart downloads require fresh signed catalogue metadata.".to_string();
        return;
    }
    let target_release_id = resumable
        .as_ref()
        .map(|j| j.release_id.as_str())
        .unwrap_or(s.selected_id.as_str());
    let Some(pair) = find_release_exact(&s.snapshot.catalogue, target_release_id).cloned() else {
        s.toast = "Selected release is not in the active signed catalogue.".to_string();
        return;
    };
    let initial_percent = resumable
        .as_ref()
        .and_then(|j| {
            j.expected_size
                .filter(|&sz| sz > 0 && j.durable_offset <= sz)
                .map(|sz| ((u128::from(j.durable_offset) * 100) / u128::from(sz)).min(99) as i32)
        })
        .unwrap_or(0);
    let mut job = job_from_release(
        Some(&pair),
        initial_percent,
        DemoJobState::Downloading,
        false,
    );
    if resumable.is_some() {
        job.sha256_note = "Resuming partial transfer & verifying via velrud...".to_string();
    } else {
        job.sha256_note = "Streaming & verifying via velrud helper...".to_string();
    }
    let resume_job_id = resumable.as_ref().map(|j| j.job_id.clone());
    let init_offset = resumable.as_ref().map_or(0, |j| j.durable_offset);
    s.active_job_id = resume_job_id.clone();
    s.transfer_expected_bytes = pair.0.image.size_bytes;
    s.transfer_metrics = TransferMetricsTracker {
        job_id: resume_job_id.clone(),
        requested_offset: init_offset,
        live_bytes: init_offset,
        durable_bytes: init_offset,
        expected_total: pair.0.image.size_bytes,
        stage: TransferStage::Connecting,
        restart_reason: resumable.as_ref().and_then(|j| j.restart_reason.clone()),
        ..TransferMetricsTracker::default()
    };
    let label = pair.0.display_name.clone();
    spawn_live_transfer(
        st,
        weak,
        s,
        job,
        label,
        true,
        LiveTransferTask::Embedded {
            release_id: pair.0.release_id,
            resume_job_id,
        },
    );
}

fn start_live_resume_custom_job(
    st: &Rc<RefCell<ControllerState>>,
    weak: &Weak<AppWindow>,
    s: &mut ControllerState,
    saved: JobRecord,
) {
    let job_id = saved.job_id.clone();
    let job = custom_import_job(saved.expected_sha256.is_some(), 0, false);
    s.active_job_id = Some(job_id.clone());
    s.transfer_expected_bytes = saved.expected_size;
    s.transfer_metrics = TransferMetricsTracker {
        job_id: Some(job_id.clone()),
        requested_offset: saved.durable_offset,
        live_bytes: saved.durable_offset,
        durable_bytes: saved.durable_offset,
        expected_total: saved.expected_size,
        stage: TransferStage::Connecting,
        restart_reason: saved.restart_reason.clone(),
        ..TransferMetricsTracker::default()
    };
    spawn_live_transfer(
        st,
        weak,
        s,
        job,
        "Custom ISO".to_string(),
        true,
        LiveTransferTask::ResumeJob { job_id },
    );
}

fn start_live_custom_import(
    st: &Rc<RefCell<ControllerState>>,
    weak: &Weak<AppWindow>,
    s: &mut ControllerState,
) {
    let url = s.import_url.trim().to_string();
    let hash_trimmed = s.import_hash.trim().to_ascii_lowercase();
    let expected_sha256 = if hash_trimmed.is_empty() {
        None
    } else {
        Some(hash_trimmed)
    };
    let job = custom_import_job(expected_sha256.is_some(), 0, false);
    s.active_job_id = None;
    s.transfer_expected_bytes = None;
    s.transfer_metrics = TransferMetricsTracker {
        stage: TransferStage::Connecting,
        ..TransferMetricsTracker::default()
    };
    spawn_live_transfer(
        st,
        weak,
        s,
        job,
        "Custom ISO".to_string(),
        true,
        LiveTransferTask::CustomUrl {
            url,
            expected_sha256,
            acknowledge: s.import_ack,
        },
    );
}

fn start_live_local_import(
    st: &Rc<RefCell<ControllerState>>,
    weak: &Weak<AppWindow>,
    s: &mut ControllerState,
    rel_path: &str,
    expected_sha256: Option<String>,
) {
    let clean = rel_path.trim().to_string();
    let mut job = custom_import_job(expected_sha256.is_some(), 0, false);
    job.id = "custom-local".to_string();
    job.version = "Local USB image".to_string();
    job.source_note = "Local USB partition".to_string();
    s.active_job_id = None;
    s.transfer_expected_bytes = None;
    spawn_live_transfer(
        st,
        weak,
        s,
        job,
        "Local USB ISO".to_string(),
        false,
        LiveTransferTask::LocalIso {
            managed_rel_path: clean,
            expected_sha256,
            acknowledge: s.import_ack,
        },
    );
}

fn maybe_start_next_queued(
    st: &Rc<RefCell<ControllerState>>,
    weak: &Weak<AppWindow>,
    s: &mut ControllerState,
) {
    if !is_live_helper_session(s)
        || s.transfer_rx.is_some()
        || s.network_rx.is_some()
        || s.network == "Offline"
        || s.explicit_offline
        || s.network_is_power
        || s.snapshot.queue.paused
    {
        return;
    }
    if s.mode == "Smart"
        && matches!(
            s.snapshot.catalogue_freshness,
            CatalogueFreshness::Expired { .. }
        )
    {
        return;
    }
    let Some(idx) = s.snapshot.queue.next_runnable_index() else {
        return;
    };
    let item = s.snapshot.queue.items[idx].clone();
    let Some(pair) = find_release_exact(&s.snapshot.catalogue, &item.release_id).cloned() else {
        return;
    };
    let init_offset = item.durable_offset;
    let init_pct = item
        .expected_size
        .filter(|&sz| sz > 0 && init_offset <= sz)
        .map(|sz| ((u128::from(init_offset) * 100) / u128::from(sz)).min(99) as i32)
        .unwrap_or(0);
    let mut job = job_from_release(Some(&pair), init_pct, DemoJobState::Downloading, false);
    job.sha256_note = format!(
        "Queued transfer ({}/{}) via velrud...",
        idx + 1,
        s.snapshot.queue.items.len()
    );
    s.active_job_id = item.job_id.clone();
    s.transfer_expected_bytes = pair.0.image.size_bytes;
    s.transfer_metrics = TransferMetricsTracker {
        job_id: item.job_id.clone(),
        requested_offset: init_offset,
        live_bytes: init_offset,
        durable_bytes: init_offset,
        expected_total: pair.0.image.size_bytes,
        stage: TransferStage::Connecting,
        ..TransferMetricsTracker::default()
    };
    spawn_live_transfer(
        st,
        weak,
        s,
        job,
        format!("{} (queued)", pair.0.display_name),
        true,
        LiveTransferTask::QueuedNext {
            release_id: item.release_id,
            resume_job_id: item.job_id,
        },
    );
}

fn spawn_live_transfer(
    st: &Rc<RefCell<ControllerState>>,
    weak: &Weak<AppWindow>,
    s: &mut ControllerState,
    job: ActiveJob,
    label: String,
    requires_network: bool,
    task: LiveTransferTask,
) {
    if s.network_rx.is_some() {
        s.toast = "Wait for the current operation to finish.".into();
        return;
    }
    if s.transfer_rx.is_some() {
        s.toast = "A download is already running in velrud.".to_string();
        s.page = "library".to_string();
        return;
    }
    if requires_network && s.network == "Offline" {
        s.toast = "Connect to a network first.".to_string();
        return;
    }
    if let Some(free_gb) = effective_free_gb(s) {
        if free_gb < job.size_gib {
            s.fault_kind = "full".to_string();
            s.page = "recovery".to_string();
            return;
        }
    }

    let (tx, rx) = mpsc::channel::<LiveTransferOutcome>();
    s.transfer_rx = Some(rx);
    s.progress_poll_rx = None;
    s.transfer_from_queue = matches!(task, LiveTransferTask::QueuedNext { .. });
    s.transfer_preexisting_jobs = s.snapshot.jobs.iter().map(|j| j.job_id.clone()).collect();
    s.transfer_started = Some(s.clock.now());
    s.progress_poll_ticks = 0;
    s.job = Some(job);
    s.selected_verify_id = None;
    s.page = "library".to_string();
    s.toast.clear();

    let backend = Arc::clone(&s.backend);
    let usb = s.snapshot.doctor.status.verified_usb.clone();
    let queue_id = s
        .snapshot
        .queue
        .next_runnable_index()
        .map(|i| s.snapshot.queue.items[i].item_id.clone());
    let known = s.transfer_preexisting_jobs.clone();
    std::thread::spawn(move || {
        let catalogue_release = match &task {
            LiveTransferTask::Embedded { release_id, .. }
            | LiveTransferTask::QueuedNext { release_id, .. } => Some(release_id.clone()),
            _ => None,
        };
        let target_job_id = match &task {
            LiveTransferTask::Embedded { resume_job_id, .. }
            | LiveTransferTask::QueuedNext { resume_job_id, .. } => resume_job_id.clone(),
            LiveTransferTask::ResumeJob { job_id } => Some(job_id.clone()),
            _ => None,
        };
        let from_queue = matches!(task, LiveTransferTask::QueuedNext { .. });
        let result = match task {
            LiveTransferTask::Embedded {
                release_id,
                resume_job_id,
            } => backend.transfer_embedded_release(&release_id, resume_job_id.as_deref()),
            LiveTransferTask::QueuedNext { .. } => {
                backend.queue_run_next().and_then(|(_, step)| {
                    step.ok_or_else(|| {
                        VelruError::new(
                            ErrorCode::CommitInterrupted,
                            "Queue paused or empty before transfer started",
                        )
                    })
                })
            }
            LiveTransferTask::ResumeJob { job_id } => backend.resume_job(&job_id),
            LiveTransferTask::CustomUrl {
                url,
                expected_sha256,
                acknowledge,
            } => backend.import_custom_url(&url, expected_sha256.as_deref(), acknowledge),
            LiveTransferTask::LocalIso {
                managed_rel_path,
                expected_sha256,
                acknowledge,
            } => {
                backend.import_local_iso(&managed_rel_path, expected_sha256.as_deref(), acknowledge)
            }
        };
        let mut result = result;
        let mut target_job_id = target_job_id;
        let mut refreshed = backend.snapshot();
        if result.as_ref().is_err_and(|e| {
            matches!(e.code, ErrorCode::Io | ErrorCode::NetworkTimeout)
                && (e.message.contains("IPC")
                    || e.message.contains("Helper reply")
                    || e.message.contains("helper response"))
        }) {
            // Never resubmit an ambiguous operation. Only read back the exact claim.
            for wait in [0, 150, 450, 1000] {
                if wait > 0 {
                    std::thread::sleep(Duration::from_millis(wait));
                    refreshed = backend.snapshot();
                }
                let Ok(snap) = &refreshed else { continue };
                if !snap.helper_connected || usb.is_none() || snap.doctor.status.verified_usb != usb
                {
                    result = Err(VelruError::new(
                        ErrorCode::UsbRemoved,
                        "Cannot reconcile transfer on a different USB",
                    ));
                    break;
                }
                if from_queue {
                    let Some(item) = snap.queue.items.iter().find(|q| {
                        Some(&q.item_id) == queue_id.as_ref()
                            && Some(&q.release_id) == catalogue_release.as_ref()
                    }) else {
                        continue;
                    };
                    if target_job_id.is_some() && target_job_id != item.job_id {
                        break;
                    }
                    target_job_id = item.job_id.clone();
                } else if target_job_id.is_none() {
                    target_job_id = backend
                        .transfer_progress_snapshot()
                        .ok()
                        .and_then(|s| s.job_id)
                        .filter(|id| !known.contains(id));
                }
                let Some(id) = target_job_id.as_ref() else {
                    continue;
                };
                let Some(job) = snap.jobs.iter().find(|j| {
                    &j.job_id == id
                        && catalogue_release
                            .as_ref()
                            .is_none_or(|r| r == &j.release_id)
                }) else {
                    continue;
                };
                match job.state {
                    JobState::Ready => {
                        let Some(receipt) = snap
                            .library
                            .iter()
                            .find(|r| velru_core::app::matches_ready_receipt(job, r))
                        else {
                            continue;
                        };
                        if from_queue
                            && !snap.queue.items.iter().any(|q| {
                                Some(&q.item_id) == queue_id.as_ref()
                                    && q.status == QueueItemStatus::Completed
                            })
                        {
                            continue;
                        }
                        if let Some((release, _)) =
                            find_release_exact(&snap.catalogue, &job.release_id)
                        {
                            if release.image.sha256 != job.expected_sha256
                                || release.image.size_bytes != job.expected_size
                            {
                                break;
                            }
                        } else if from_queue || catalogue_release.is_some() {
                            break;
                        }
                        match backend.verify_image(&receipt.image_id) {
                            Ok(checked) if checked == *receipt => {
                                let confirmed = backend.snapshot();
                                if confirmed.as_ref().is_ok_and(|v| {
                                    v.helper_connected
                                        && v.doctor.status.verified_usb == usb
                                        && v.jobs.iter().any(|j| {
                                            j.job_id == *id
                                                && velru_core::app::matches_ready_receipt(
                                                    j, &checked,
                                                )
                                        })
                                        && v.library.contains(&checked)
                                        && (!from_queue
                                            || v.queue.items.iter().any(|q| {
                                                Some(&q.item_id) == queue_id.as_ref()
                                                    && q.job_id.as_ref() == Some(id)
                                                    && q.status == QueueItemStatus::Completed
                                                    && q.release_id == job.release_id
                                            }))
                                }) {
                                    result = Ok((job.clone(), checked));
                                    refreshed = confirmed;
                                }
                            }
                            Err(e) if e.code == ErrorCode::HelperBusy => continue,
                            _ => {
                                result = Err(VelruError::new(
                                    ErrorCode::RecoveryRequired,
                                    "Ready image could not be verified",
                                ))
                            }
                        }
                        break;
                    }
                    JobState::Paused => {
                        result = Err(VelruError::new(
                            ErrorCode::CommitInterrupted,
                            "Checkpoint paused",
                        ));
                        break;
                    }
                    JobState::Failed | JobState::Rejected => break,
                    _ => continue,
                }
            }
        }
        let _ = tx.send(LiveTransferOutcome {
            refreshed,
            catalogue_release,
            target_job_id,
            from_queue,
            label,
            result,
        });
    });

    let st_poll = Rc::clone(st);
    let weak_poll = weak.clone();
    s.poll_timer
        .start(TimerMode::Repeated, Duration::from_millis(100), move || {
            let mut st_mut = st_poll.borrow_mut();
            let (done, advance_queue) = poll_live_transfer(&mut st_mut);
            if done {
                st_mut.poll_timer.stop();
            }
            if advance_queue {
                maybe_start_next_queued(&st_poll, &weak_poll, &mut st_mut);
            }
            if done || advance_queue || st_mut.progress_poll_ticks == 0 {
                if let Some(ui) = weak_poll.upgrade() {
                    sync_window(&ui, &st_mut);
                }
            }
        });
}

fn spawn_queue_task(
    st: &Rc<RefCell<ControllerState>>,
    weak: &Weak<AppWindow>,
    s: &mut ControllerState,
    task: QueueTask,
) {
    if s.queue_op_rx.is_some() {
        s.toast = "Queue update already in progress.".to_string();
        return;
    }
    s.queue_op_gen = s.queue_op_gen.wrapping_add(1);
    let gen_id = s.queue_op_gen;
    let deadline = QUEUE_IPC_TIMEOUT;
    s.queue_op_started = Some(s.clock.now());
    s.queue_op_deadline = deadline;
    let is_queued_transfer = s.transfer_rx.is_some() && s.transfer_from_queue;
    let (tx, rx) = mpsc::channel::<(u64, QueueOutcome)>();
    s.queue_op_rx = Some(rx);
    let backend = Arc::clone(&s.backend);
    std::thread::spawn(move || {
        let outcome = match task {
            QueueTask::Add(release_id) => {
                QueueOutcome::Add(backend.queue_enqueue_with_timeout(&release_id, deadline))
            }
            QueueTask::Reorder { item_id, move_up } => QueueOutcome::Reorder(
                backend.queue_reorder_with_timeout(&item_id, move_up, deadline),
            ),
            QueueTask::PauseToggle {
                pause,
                expected_job_id,
            } => {
                let res = if pause {
                    backend.queue_pause_control(expected_job_id.as_deref(), deadline)
                } else {
                    backend.queue_mutate_with_timeout(None, QueueMutation::ResumeQueue, deadline)
                };
                QueueOutcome::PauseToggle {
                    pause,
                    expected_queue_transfer: pause && is_queued_transfer,
                    res,
                }
            }
            QueueTask::ItemAction { item_id, action } => {
                let res = backend.queue_mutate_with_timeout(Some(&item_id), action, deadline);
                let refreshed_snap = if res.is_ok()
                    && matches!(
                        action,
                        QueueMutation::DiscardItem | QueueMutation::RemoveKeepPartial
                    ) {
                    backend.snapshot().ok()
                } else {
                    None
                };
                QueueOutcome::ItemAction {
                    action,
                    res,
                    refreshed_snap,
                }
            }
        };
        let _ = tx.send((gen_id, outcome));
    });

    let st_poll = Rc::clone(st);
    let weak_poll = weak.clone();
    s.queue_timer
        .start(TimerMode::Repeated, Duration::from_millis(40), move || {
            let mut st_mut = st_poll.borrow_mut();
            let (done, start_next) = poll_live_queue(&mut st_mut);
            if done {
                st_mut.queue_timer.stop();
            }
            if start_next {
                maybe_start_next_queued(&st_poll, &weak_poll, &mut st_mut);
            }
            if done || start_next {
                if let Some(ui) = weak_poll.upgrade() {
                    sync_window(&ui, &st_mut);
                }
            }
        });
}

fn poll_live_queue(s: &mut ControllerState) -> (bool, bool) {
    let Some(rx) = s.queue_op_rx.as_ref() else {
        return (false, false);
    };
    let (gen_id, outcome) = match rx.try_recv() {
        Ok(item) => item,
        Err(mpsc::TryRecvError::Empty) => {
            if s.queue_op_started
                .is_some_and(|started| s.clock.now().saturating_sub(started) >= s.queue_op_deadline)
            {
                s.queue_op_gen = s.queue_op_gen.wrapping_add(1);
                s.queue_op_rx = None;
                s.queue_op_started = None;
                s.toast = "Queue operation failed: timed out waiting for helper.".to_string();
                return (true, false);
            }
            return (false, false);
        }
        Err(mpsc::TryRecvError::Disconnected) => {
            s.queue_op_rx = None;
            s.queue_op_started = None;
            s.toast = "Queue worker failed: helper channel disconnected.".to_string();
            return (true, false);
        }
    };
    if gen_id != s.queue_op_gen {
        return (false, false);
    }
    s.queue_op_rx = None;
    s.queue_op_started = None;
    let mut start_next = false;
    match outcome {
        QueueOutcome::Add(res) => match res {
            Ok(queue) => {
                s.snapshot.queue = queue;
                s.page = "library".to_string();
                s.toast = "Added ISO to persistent USB download queue.".to_string();
                start_next = true;
            }
            Err(err) if err.code == ErrorCode::HelperBusy => s.toast = err.message,
            Err(err) => s.toast = format!("Queue add failed: {}", err.message),
        },
        QueueOutcome::Reorder(res) => match res {
            Ok(queue) => {
                s.snapshot.queue = queue;
                s.toast.clear();
            }
            Err(err) if err.code == ErrorCode::HelperBusy => s.toast = err.message,
            Err(err) => s.toast = format!("Reorder failed: {}", err.message),
        },
        QueueOutcome::PauseToggle {
            pause,
            expected_queue_transfer,
            res,
        } => match res {
            Ok(queue) => {
                s.snapshot.queue = queue;
                if pause {
                    s.toast = if expected_queue_transfer {
                        "Queue paused; stopping active queued download at checkpoint…".to_string()
                    } else {
                        "Queue paused cleanly; advancement stopped.".to_string()
                    };
                } else {
                    s.toast = "Resuming download queue.".to_string();
                    start_next = true;
                }
            }
            Err(err) if err.code == ErrorCode::HelperBusy => s.toast = err.message,
            Err(err) => s.toast = format!("Queue pause/toggle failed: {}", err.message),
        },
        QueueOutcome::ItemAction {
            action,
            res,
            refreshed_snap,
        } => match res {
            Ok(queue) => {
                if let Some(snap) = refreshed_snap {
                    s.snapshot = snap;
                } else {
                    s.snapshot.queue = queue;
                }
                if matches!(action, QueueMutation::RetryItem | QueueMutation::SkipItem) {
                    start_next = true;
                }
            }
            Err(err) if err.code == ErrorCode::HelperBusy => s.toast = err.message,
            Err(err) => s.toast = format!("Queue update failed: {}", err.message),
        },
    }
    (true, start_next)
}

fn poll_live_transfer(s: &mut ControllerState) -> (bool, bool) {
    let Some(rx) = s.transfer_rx.as_ref() else {
        return (false, false);
    };
    let outcome = match rx.try_recv() {
        Ok(outcome) => outcome,
        Err(mpsc::TryRecvError::Empty) => {
            if let Some(prx) = s.progress_poll_rx.as_ref() {
                match prx.try_recv() {
                    Ok(Ok(mut snap)) => {
                        s.progress_poll_rx = None;
                        if snap.stage == TransferStage::Idle && snap.job_id.is_none() {
                            return (false, false);
                        }
                        if let Some(ref active_id) = s.active_job_id {
                            if snap.job_id.as_deref() != Some(active_id.as_str()) {
                                // Ignore delayed/stale snapshots belonging to a different job (#30).
                                return (false, false);
                            }
                        } else if let Some(ref jid) = snap.job_id {
                            if s.transfer_preexisting_jobs.contains(jid) {
                                return (false, false);
                            }
                            s.active_job_id = Some(jid.clone());
                        }
                        if snap.expected_total.is_none() {
                            snap.expected_total = s.transfer_expected_bytes;
                        }
                        let elapsed = s
                            .transfer_started
                            .map(|t| s.clock.now().saturating_sub(t))
                            .unwrap_or_default();
                        s.transfer_metrics.on_snapshot(&snap, elapsed);
                        if let Some(job) = s.job.as_mut() {
                            job.percent = s.transfer_metrics.percent();
                            if snap.stage == TransferStage::Verifying
                                || snap.stage == TransferStage::Publishing
                            {
                                job.state = DemoJobState::Verify;
                            }
                        }
                    }
                    Ok(Err(_)) | Err(mpsc::TryRecvError::Disconnected) => {
                        s.progress_poll_rx = None;
                    }
                    Err(mpsc::TryRecvError::Empty) => {}
                }
            }
            s.progress_poll_ticks = s.progress_poll_ticks.wrapping_add(1) % 4;
            if s.progress_poll_ticks == 0 && s.progress_poll_rx.is_none() {
                let (ptx, prx) = mpsc::channel();
                s.progress_poll_rx = Some(prx);
                let backend = Arc::clone(&s.backend);
                std::thread::spawn(move || {
                    let _ = ptx.send(backend.transfer_progress_snapshot());
                });
            }
            return (false, false);
        }
        Err(mpsc::TryRecvError::Disconnected) => {
            s.transfer_rx = None;
            s.progress_poll_rx = None;
            s.transfer_from_queue = false;
            s.transfer_expected_bytes = None;
            s.transfer_metrics.stage = TransferStage::Failed;
            if let Some(job) = s.job.as_mut() {
                job.state = DemoJobState::Failed;
            }
            s.toast = "Helper transfer worker disconnected unexpectedly.".to_string();
            return (true, false);
        }
    };
    s.transfer_rx = None;
    s.progress_poll_rx = None;
    s.transfer_from_queue = false;
    let elapsed_ms = s
        .transfer_started
        .take()
        .map(|t| s.clock.now().saturating_sub(t).as_millis() as u64)
        .unwrap_or(0);
    let total_expected = s.transfer_expected_bytes.take();
    let mut advance_queue = false;
    // Never attach a late result or offer Retry/Discard on another device.
    if outcome.refreshed.as_ref().is_ok_and(|snap| {
        !snap.helper_connected
            || snap.doctor.status.verified_usb != s.snapshot.doctor.status.verified_usb
    }) || outcome
        .result
        .as_ref()
        .is_err_and(|e| e.code == ErrorCode::UsbRemoved)
    {
        if let Ok(snapshot) = outcome.refreshed {
            s.snapshot = snapshot;
        }
        s.active_job_id = None;
        s.job = None;
        s.selected_verify_id = None;
        s.transfer_metrics = TransferMetricsTracker::default();
        s.page = "library".into();
        s.toast = "USB or helper changed. Reconnect the original USB and refresh Library.".into();
        return (true, false);
    }
    match outcome.result {
        Ok((job_rec, receipt)) => {
            if let Some((release, _)) = s.snapshot.catalogue.iter().find(|(r, _)| {
                Some(&r.release_id) == outcome.catalogue_release.as_ref()
                    && r.release_id == receipt.release_id
                    && job_rec.release_id == r.release_id
                    && receipt.trust_tier == TrustTier::PublisherVerified
                    && job_rec.state == JobState::Ready
                    && job_rec.durable_offset == receipt.size_bytes
                    && receipt.size_bytes > 0
                    && job_rec.expected_sha256.as_ref() == Some(&receipt.actual_sha256)
                    && is_valid_sha256_hex(&receipt.actual_sha256)
            }) {
                let mirror =
                    velru_core::telemetry::sanitize_mirror_host(&job_rec.source_url_redacted)
                        .filter(|host| {
                            release.image.mirrors.iter().any(|url| {
                                velru_core::telemetry::sanitize_mirror_host(url).as_ref()
                                    == Some(host)
                            })
                        });
                s.telemetry.record(Activity::Download {
                    release: release.release_id.clone(),
                    mirror,
                    elapsed: elapsed_ms,
                    key: job_rec.job_id.clone(),
                });
            }
            let refreshed = outcome.refreshed.as_ref().is_ok_and(|snapshot| {
                snapshot.helper_connected
                    && snapshot.doctor.status.verified_usb.is_some()
                    && snapshot.doctor.status.verified_usb == s.snapshot.doctor.status.verified_usb
            });
            if let Ok(snap) = outcome.refreshed {
                s.snapshot = snap;
            }
            if !s
                .snapshot
                .library
                .iter()
                .any(|r| r.image_id == receipt.image_id)
            {
                s.snapshot.library.push(receipt.clone());
            }
            s.active_job_id = None;
            s.transfer_metrics = TransferMetricsTracker::default();
            let trust_label = trust_tier_label(receipt.trust_tier);
            s.selected_verify_id = Some(receipt.image_id);
            s.job = None;
            advance_queue = refreshed
                && outcome.from_queue
                && !s.snapshot.queue.paused
                && s.network != "Offline"
                && !s.explicit_offline
                && !s.network_is_power
                && s.snapshot.queue.next_runnable_index().is_some();
            if !advance_queue {
                s.page = "verification".to_string();
            } else {
                s.page = "library".to_string();
            }
            s.toast = format!("{} saved to USB library. {trust_label}.", outcome.label);
        }
        Err(err) if err.code == ErrorCode::HelperBusy => {
            // Admission failed before dispatch. Preserve the persisted queue
            // and checkpoint identity. Do not infer failure or replay a write.
            s.job = None;
            s.toast = err.message;
            s.page = "library".into();
        }
        Err(err) => {
            s.telemetry.record(Activity::Error {
                stage: "transfer",
                code: err.code,
                release: outcome.catalogue_release.clone(),
                elapsed: Some(elapsed_ms),
            });
            let preferred_id = s.active_job_id.clone().or(outcome.target_job_id);
            let mut missing_preferred: Option<String> = None;
            if let Ok(snap) = outcome.refreshed {
                let matched = if let Some(ref id) = preferred_id {
                    snap.jobs.iter().find(|j| j.job_id == *id)
                } else {
                    outcome.catalogue_release.as_deref().and_then(|rel| {
                        snap.jobs
                            .iter()
                            .filter(|j| {
                                j.release_id == rel
                                    && !s.transfer_preexisting_jobs.contains(&j.job_id)
                                    && matches!(
                                        j.state,
                                        JobState::Paused
                                            | JobState::Failed
                                            | JobState::Downloading
                                            | JobState::Preflight
                                    )
                            })
                            .max_by_key(|j| (j.durable_offset, j.updated_at_unix))
                    })
                };
                if let Some(saved) = matched {
                    if matches!(
                        saved.state,
                        JobState::Ready
                            | JobState::Publishing
                            | JobState::Verifying
                            | JobState::Recovering
                    ) {
                        s.toast = if saved.state == JobState::Ready {
                            "Saved checkpoint needs verification. Check the library before continuing.".into()
                        } else {
                            format!(
                                "Checkpoint {:?}. Refresh the library to confirm the result.",
                                saved.state
                            )
                        };
                        s.active_job_id = None;
                        s.job = None;
                        s.snapshot = snap;
                        s.page = "library".into();
                        return (true, false);
                    }
                    s.active_job_id = Some(saved.job_id.clone());
                    s.transfer_metrics.job_id = Some(saved.job_id.clone());
                    s.transfer_metrics.live_bytes = saved.durable_offset;
                    s.transfer_metrics.durable_bytes = saved.durable_offset;
                    s.transfer_metrics.expected_total = saved.expected_size.or(total_expected);
                    s.transfer_metrics.restart_reason = saved.restart_reason.clone();
                    if let (Some(job), Some(exp)) = (
                        s.job.as_mut(),
                        saved.expected_size.or(total_expected).filter(|&t| t > 0),
                    ) {
                        job.percent = ((u128::from(saved.durable_offset) * 100) / u128::from(exp))
                            .min(99) as i32;
                    }
                } else if let Some(missing) = preferred_id {
                    s.active_job_id = Some(missing.clone());
                    s.transfer_metrics = TransferMetricsTracker::default();
                    s.transfer_metrics.restart_reason = Some(format!(
                        "Checkpoint '{missing}' no longer exists on USB; select a saved job or discard."
                    ));
                    missing_preferred = Some(missing);
                }
                s.snapshot = snap;
            }
            let paused = err.code == ErrorCode::CommitInterrupted && missing_preferred.is_none();
            s.transfer_metrics.stage = if paused {
                TransferStage::Paused
            } else {
                TransferStage::Failed
            };
            if let Some(job) = s.job.as_mut() {
                job.state = if paused {
                    DemoJobState::Paused
                } else {
                    DemoJobState::Failed
                };
                job.sha256_note = if let Some(ref missing) = missing_preferred {
                    format!("Checkpoint '{missing}' is stale or missing; re-select a saved row or discard.")
                } else {
                    err.message.clone()
                };
            }
            s.toast = if let Some(missing) = missing_preferred {
                format!(
                    "Checkpoint '{missing}' no longer exists on USB; reselection required ({}).",
                    err.message
                )
            } else if paused {
                "Transfer paused cleanly at durable USB checkpoint.".to_string()
            } else {
                format!("Transfer failed: {}", err.message)
            };
        }
    }
    (true, advance_queue)
}

fn start_selected_download(s: &mut ControllerState) {
    let pair = find_release(&s.snapshot.catalogue, &s.selected_id).cloned();
    let job = job_from_release(
        pair.as_ref(),
        18,
        DemoJobState::Downloading,
        !s.snapshot.helper_connected,
    );
    start_job(s, job);
}

fn start_job(s: &mut ControllerState, job: ActiveJob) {
    if s.snapshot.helper_connected || !job.is_demo {
        s.toast = "This preview cannot start a live transfer. Use the Velru CLI.".into();
        return;
    }
    if let Some(free_gb) = effective_free_gb(s) {
        if free_gb < job.size_gib {
            s.fault_kind = "full".to_string();
            s.page = "recovery".to_string();
            return;
        }
    } else if !s.snapshot.helper_connected && s.preview_capacity_override.is_none() {
        s.toast =
            "No verified Velru USB mounted; real downloads require verified live USB storage."
                .to_string();
        return;
    }
    if s.network == "Offline" {
        s.toast = "Connect to a network first.".to_string();
        return;
    }
    s.job = Some(job);
    s.selected_verify_id = None;
    s.page = "library".to_string();
}

fn finish_job_verification(s: &mut ControllerState) {
    if s.snapshot.helper_connected || !s.job.as_ref().is_some_and(|job| job.is_demo) {
        return;
    }
    if let Some(job) = s.job.as_mut() {
        job.state = DemoJobState::Ready;
        job.percent = 100;
        let entry = SavedLibraryEntry {
            id: job.id.clone(),
            name: job.name.clone(),
            version: job.version.clone(),
            size_gib: job.size_gib,
            mark_text: job.mark_text.clone(),
            mark_kind: job.mark_kind.clone(),
            trust_tier: job.trust_tier,
            trust_label: trust_tier_label(job.trust_tier).to_string(),
            filename: job.filename.clone(),
            sha256: job.sha256_note.clone(),
            signature_note: job.signature_note.clone(),
            source_note: job.source_note.clone(),
            is_supported: job.is_supported,
        };
        if !s.demo_library.iter().any(|x| x.id == entry.id) {
            s.demo_library.push(entry);
        }
        s.selected_verify_id = Some(job.id.clone());
        s.page = "verification".to_string();
    }
}

fn effective_secure_boot(s: &ControllerState) -> SecureBootState {
    s.preview_boot_override
        .unwrap_or(s.snapshot.doctor.status.secure_boot)
}

fn effective_free_gb(s: &ControllerState) -> Option<f64> {
    if let Some(ov) = s.preview_capacity_override {
        let used: f64 = s.demo_library.iter().map(|e| e.size_gib).sum();
        return Some((ov - used).max(0.0));
    }
    s.snapshot
        .recovery
        .as_ref()
        .and_then(|r| r.free_bytes)
        .map(|b| (b as f64) / 1_073_741_824.0)
}

fn active_handoff_id(s: &ControllerState) -> Option<String> {
    if s.snapshot.helper_connected {
        return s
            .selected_verify_id
            .as_ref()
            .filter(|id| s.snapshot.library.iter().any(|r| r.image_id == **id))
            .cloned();
    }
    s.selected_verify_id
        .clone()
        .or_else(|| s.job.as_ref().map(|j| j.id.clone()))
        .or_else(|| s.demo_library.first().map(|e| e.id.clone()))
        .or_else(|| s.snapshot.library.first().map(|r| r.image_id.clone()))
}

fn distro_mark(distribution: &str) -> (String, String) {
    match distribution {
        "linuxmint" => ("lm".into(), "mint".into()),
        "ubuntu" => ("U".into(), "ubuntu".into()),
        "fedora" => ("f".into(), "fedora".into()),
        "debian" => ("D".into(), "debian".into()),
        _ => ("ISO".into(), "custom".into()),
    }
}

fn size_gib(bytes: Option<u64>) -> f64 {
    bytes.map(|b| (b as f64) / 1_073_741_824.0).unwrap_or(3.0)
}

fn compat_badge(verdict: CompatibilitySupport) -> (&'static str, &'static str) {
    match verdict {
        CompatibilitySupport::Supported => ("Supported", "good"),
        CompatibilitySupport::NotRecommended => ("Not recommended", "warn"),
        CompatibilitySupport::Untested => ("Untested", "warn"),
        CompatibilitySupport::Incompatible => ("Incompatible", "bad"),
    }
}

fn trust_tier_label(tier: TrustTier) -> &'static str {
    match tier {
        TrustTier::PublisherVerified => "Publisher verified",
        TrustTier::CatalogueVerified => "Catalogue verified",
        TrustTier::IntegrityChecked => "Integrity checked",
        TrustTier::Unverified => "Unverified",
        TrustTier::Rejected => "Rejected",
    }
}

fn handoff_eligible(boot: SecureBootState, supported: bool) -> (bool, String) {
    match boot {
        SecureBootState::Enabled if !supported => (
            false,
            "This image is untested or unverified for strict Secure Boot. Velru never disables Secure Boot on your behalf; select a Supported image or change firmware policy manually.".to_string(),
        ),
        SecureBootState::Unknown => (
            false,
            "Secure Boot enforcement state is Unknown. Resolve firmware state in Diagnostics before managed hand-off.".to_string(),
        ),
        _ => (true, String::new()),
    }
}

fn receipt_display_name_and_version(
    r: &ImageReceipt,
    catalogue: &[(ReleaseEntry, CompatibilityAssessment)],
) -> (String, String) {
    if let Some((rel, _)) = find_release(catalogue, &r.release_id) {
        let name = rel.display_name.clone();
        let version = if name.contains(&rel.version) {
            String::new()
        } else {
            rel.version.clone()
        };
        (name, version)
    } else {
        (r.generated_name.clone(), String::new())
    }
}

fn saved_from_receipt(
    r: &ImageReceipt,
    catalogue: &[(ReleaseEntry, CompatibilityAssessment)],
) -> SavedLibraryEntry {
    let lower = r.release_id.to_ascii_lowercase();
    let (mark_text, mark_kind) = if lower.contains("mint") {
        distro_mark("linuxmint")
    } else if lower.contains("ubuntu") {
        distro_mark("ubuntu")
    } else if lower.contains("fedora") {
        distro_mark("fedora")
    } else if lower.contains("debian") {
        distro_mark("debian")
    } else {
        distro_mark("custom")
    };
    let (name, version) = receipt_display_name_and_version(r, catalogue);
    SavedLibraryEntry {
        id: r.image_id.clone(),
        name,
        version,
        size_gib: size_gib(Some(r.size_bytes)),
        mark_text,
        mark_kind,
        trust_tier: r.trust_tier,
        trust_label: trust_tier_label(r.trust_tier).to_string(),
        filename: r.generated_name.clone(),
        sha256: r.actual_sha256.clone(),
        signature_note: r
            .signer_fingerprint
            .clone()
            .unwrap_or_else(|| format!("{:?}", r.verification_method)),
        source_note: format!("Receipt verified ({:?})", r.verification_method),
        is_supported: velru_core::verification::receipt_secure_boot_support(
            r,
            &velru_core::catalogue::embedded_fixture_catalogue(),
        ) == CompatibilitySupport::Supported,
    }
}

fn receipt_to_library_item(
    r: &ImageReceipt,
    catalogue: &[(ReleaseEntry, CompatibilityAssessment)],
) -> LibraryItem {
    let lower = r.release_id.to_ascii_lowercase();
    let (mark_text, mark_kind) = if lower.contains("mint") {
        distro_mark("linuxmint")
    } else if lower.contains("ubuntu") {
        distro_mark("ubuntu")
    } else if lower.contains("fedora") {
        distro_mark("fedora")
    } else if lower.contains("debian") {
        distro_mark("debian")
    } else {
        distro_mark("custom")
    };
    let tone = match r.trust_tier {
        TrustTier::PublisherVerified | TrustTier::CatalogueVerified => "good",
        TrustTier::IntegrityChecked | TrustTier::Unverified => "warn",
        TrustTier::Rejected => "bad",
    };
    let (name, version) = receipt_display_name_and_version(r, catalogue);
    LibraryItem {
        id: r.image_id.clone().into(),
        name: name.into(),
        version: version.into(),
        size_label: format!("{:.1} GB", size_gib(Some(r.size_bytes))).into(),
        mark_text: mark_text.into(),
        mark_kind: mark_kind.into(),
        trust_label: trust_tier_label(r.trust_tier).into(),
        trust_tone: tone.into(),
        filename: r.generated_name.clone().into(),
    }
}

fn build_os_card(
    release: &ReleaseEntry,
    compat: &CompatibilityAssessment,
    selected_id: &str,
    free_gb: Option<f64>,
) -> OsCardItem {
    let (mark_text, mark_kind) = distro_mark(&release.distribution);
    let (compat_label, compat_tone) = compat_badge(compat.verdict);
    let gb = size_gib(release.image.size_bytes);
    let (fit, fit_label, fit_tone) = match free_gb {
        Some(avail) if avail >= gb => (true, "Fits USB", "good"),
        Some(_) => (false, "Storage full", "bad"),
        None => (false, "No verified USB", "neutral"),
    };
    let (parts_name, parts_edition) = match release.display_name.rsplit_once(' ') {
        Some((n, e)) if !n.is_empty() && e != "LTS" => (n.to_string(), e.to_string()),
        _ => (release.display_name.clone(), String::new()),
    };
    OsCardItem {
        id: release.release_id.clone().into(),
        name: parts_name.into(),
        edition: parts_edition.into(),
        version: release.version.clone().into(),
        arch: release.architecture.clone().into(),
        size_label: format!("{gb:.1} GB").into(),
        mark_text: mark_text.into(),
        mark_kind: mark_kind.into(),
        desc: format!(
            "Signed catalogue entry ({}) · Verification: {}.",
            release.distribution, release.publisher_verification.method
        )
        .into(),
        fit,
        fit_label: fit_label.into(),
        fit_tone: fit_tone.into(),
        compat_label: compat_label.into(),
        compat_tone: compat_tone.into(),
        publisher_label: if velru_core::catalogue::live::extended(&release.distribution) {
            "Signed SHA-256"
        } else {
            "Verified metadata"
        }
        .into(),
        source_label: release
            .image
            .mirrors
            .first()
            .and_then(|raw| Url::parse(raw).ok())
            .and_then(|u| u.host_str().map(|h| format!("Mirror · {h}")))
            .unwrap_or_else(|| "Official mirror".into())
            .into(),
        secure_boot_label: match release.tested_compatibility.secure_boot_strict {
            CompatibilitySupport::Supported => "Tested compatible",
            CompatibilitySupport::Untested => "Untested",
            CompatibilitySupport::NotRecommended => "Not recommended",
            CompatibilitySupport::Incompatible => "Incompatible",
        }
        .into(),
        evidence_label: if compat.evidence_ids.is_empty() {
            "None recorded".into()
        } else {
            compat.evidence_ids.join(", ").into()
        },
        selected: release.release_id == selected_id,
    }
}

pub fn format_redacted_report_from_snapshot(
    snap: &SystemSnapshot,
    boot_override: Option<SecureBootState>,
) -> String {
    let d = &snap.doctor;
    let st = &d.status;
    let boot = boot_override.unwrap_or(st.secure_boot);
    let mounts = if st.preflight.unexpected_mounts.is_empty() {
        "None".to_string()
    } else {
        format!(
            "{} unexpected mount(s)",
            st.preflight.unexpected_mounts.len()
        )
    };
    let usb_line = st
        .verified_usb
        .as_ref()
        .map(|u| format!("{} (transport={}, fs={})", u.disk_kname, "usb", u.fstype))
        .unwrap_or_else(|| "Not verified".to_string());
    format!(
        "Velru redacted diagnostics (schema v{})\nKernel: {}\nArchitecture: {:?}\nFirmware: {:?}\nSecure Boot: {:?}\nBoot mode: {:?}\nRAM: {:.1} GiB\nPreflight safe: {}\nUnexpected mounts: {}\nActive swaps: {}\nActive MD arrays: {}\nVerified USB: {}",
        d.schema_version,
        d.kernel_release,
        st.architecture,
        st.firmware,
        boot,
        st.boot_mode,
        (st.memory.total_kib as f64) / 1_048_576.0,
        st.preflight.safe_to_operate,
        mounts,
        st.preflight.active_swaps,
        st.preflight.active_md_arrays,
        usb_line
    )
}

fn format_redacted_report(s: &ControllerState) -> String {
    format_redacted_report_from_snapshot(&s.snapshot, s.preview_boot_override)
}

fn try_copy_to_clipboard(text: &str) -> bool {
    use std::io::Write;
    for (bin, args) in [
        ("wl-copy", &[][..]),
        ("xclip", &["-selection", "clipboard"][..]),
        ("xsel", &["--clipboard", "--input"][..]),
    ] {
        if let Ok(mut child) = Command::new(bin)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                if stdin.write_all(text.as_bytes()).is_ok() {
                    drop(stdin);
                    if let Ok(status) = child.wait() {
                        if status.success() {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn spawn_unprivileged_terminal(language: &str) -> String {
    let locale = velru_linux::locale_for_language_label(language).unwrap_or("en_US.UTF-8");
    let custom = std::env::var("VELRU_TERMINAL").ok();
    let candidates: Vec<&str> = match custom.as_deref() {
        Some(bin) if !bin.trim().is_empty() => vec![bin],
        _ => vec![
            "x-terminal-emulator",
            "xdg-terminal-exec",
            "gnome-terminal",
            "xfce4-terminal",
            "konsole",
            "xterm",
        ],
    };
    for bin in candidates {
        if let Ok(_child) = Command::new(bin)
            .env("LANG", locale)
            .env("LC_ALL", locale)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            return format!("Opened unprivileged system terminal ({bin}).");
        }
    }
    "No graphical terminal emulator found in PATH (available inside Velru live ISO session)."
        .to_string()
}

// A persisted checkpoint says how much survived a restart. It is not
// evidence of an active connection or a successful verification.
fn saved_jobs(snapshot: &SystemSnapshot, hide_active_id: Option<&str>) -> Vec<SavedJobItem> {
    if !snapshot.helper_connected || snapshot.doctor.status.verified_usb.is_none() {
        return Vec::new();
    }
    let mut jobs = snapshot
        .jobs
        .iter()
        .filter(|j| {
            j.state != JobState::Ready
                && j.schema_version == 1
                && hide_active_id != Some(j.job_id.as_str())
        })
        .collect::<Vec<_>>();
    jobs.sort_by_key(|j| std::cmp::Reverse(j.updated_at_unix));
    jobs.into_iter()
        .take(8)
        .map(|j| {
            let release = find_release_exact(&snapshot.catalogue, &j.release_id);
            let label = release.map_or("Custom image", |(r, _)| r.display_name.as_str());
            let has_error =
                j.error_code.is_some() || matches!(j.state, JobState::Failed | JobState::Rejected);
            let stage = match j.state {
                JobState::Paused if j.error_code.is_some() => "failed",
                JobState::Paused => "paused",
                JobState::Failed => "failed",
                JobState::Rejected => "rejected",
                JobState::Publishing | JobState::Recovering => "recovery needed",
                _ => "unfinished",
            };
            let invalid_offset =
                matches!(j.expected_size, Some(size) if size == 0 || j.durable_offset > size);
            let amount = match j.expected_size {
                Some(size) if size > 0 && j.durable_offset <= size => format!(
                    "{}% saved ({} / {})",
                    u128::from(j.durable_offset) * 100 / u128::from(size),
                    format_bytes_binary(j.durable_offset),
                    format_bytes_binary(size),
                ),
                None => format!("{} saved", format_bytes_binary(j.durable_offset)),
                _ => "invalid checkpoint".into(),
            };
            let tone = if has_error || invalid_offset {
                "bad"
            } else {
                "warn"
            };
            let mut detail_parts = Vec::new();
            if let Some(code) = j.error_code {
                detail_parts.push(format!("{}: {}", code.label(), code.user_summary()));
            } else if matches!(j.state, JobState::Publishing | JobState::Recovering) {
                detail_parts.push(
                    "Interrupted while publishing ISO to Ventoy; retry or discard to free space."
                        .to_string(),
                );
            } else if invalid_offset {
                detail_parts.push(
                    "Checkpoint metadata is inconsistent; discard to clean staging storage."
                        .to_string(),
                );
            }
            if j.durable_offset > 0 && !j.has_strong_validator && j.strong_etag.is_none() {
                detail_parts.push(
                    "No strong validator recorded; Retry will restart safely from 0.".to_string(),
                );
            }
            if let Some(reason) = &j.restart_reason {
                detail_parts.push(reason.clone());
            }
            let detail = detail_parts.join(" · ");
            let is_custom = j.release_id == "custom" || release.is_none();
            let can_retry = (!is_custom || j.job_id.starts_with("custom-"))
                && !invalid_offset
                && !matches!(j.state, JobState::Rejected);
            SavedJobItem {
                job_id: j.job_id.clone().into(),
                release_id: j.release_id.clone().into(),
                summary: format!("USB checkpoint · {label} · {stage} · {amount}").into(),
                detail: detail.into(),
                tone: tone.into(),
                can_retry,
                is_custom,
            }
        })
        .collect()
}

fn sync_window(ui: &AppWindow, s: &ControllerState) {
    ui.set_dark_mode(s.dark_mode);
    let data = ui.global::<AppData>();

    data.set_live_helper(s.snapshot.helper_connected);
    let hide_active = if s.transfer_rx.is_some() {
        s.active_job_id.as_deref()
    } else {
        None
    };
    data.set_saved_jobs(ModelRc::new(VecModel::from(saved_jobs(
        &s.snapshot,
        hide_active,
    ))));
    let q_total = s.snapshot.queue.items.len();
    let q_items: Vec<QueueCardItem> = s
        .snapshot
        .queue
        .items
        .iter()
        .enumerate()
        .map(|(i, it)| {
            let (st_label, tone) = match it.status {
                QueueItemStatus::Pending => ("Queued", "info"),
                QueueItemStatus::Active => ("Downloading", "info"),
                QueueItemStatus::Paused => ("Paused", "warn"),
                QueueItemStatus::Failed => ("Failed", "bad"),
                QueueItemStatus::Completed => ("Completed", "good"),
                QueueItemStatus::Skipped => ("Skipped", "warn"),
            };
            let rem = it
                .expected_size
                .map(|sz| {
                    format!(
                        "{} / {}",
                        format_bytes_binary(it.durable_offset),
                        format_bytes_binary(sz)
                    )
                })
                .unwrap_or_else(|| format_bytes_binary(it.durable_offset));
            let detail = match &it.error_message {
                Some(err) if !err.is_empty() => format!("{rem} · {err}"),
                _ => rem,
            };
            QueueCardItem {
                item_id: it.item_id.clone().into(),
                release_id: it.release_id.clone().into(),
                name: it.display_name.clone().into(),
                status: st_label.into(),
                detail: detail.into(),
                tone: tone.into(),
                can_up: i > 0 && it.status != QueueItemStatus::Active,
                can_down: i + 1 < q_total && it.status != QueueItemStatus::Active,
                can_retry: matches!(
                    it.status,
                    QueueItemStatus::Failed | QueueItemStatus::Paused | QueueItemStatus::Skipped
                ),
                can_skip: matches!(
                    it.status,
                    QueueItemStatus::Failed | QueueItemStatus::Paused | QueueItemStatus::Pending
                ),
            }
        })
        .collect();
    data.set_queue_items(ModelRc::new(VecModel::from(q_items)));
    data.set_queue_paused(s.snapshot.queue.paused);
    let q_rem = s.snapshot.queue.remaining_bytes();
    let q_summary = match &s.snapshot.queue.stop_reason {
        Some(r) => format!(
            "{} items · {} remaining · Paused: {r}",
            q_total,
            format_bytes_binary(q_rem)
        ),
        None => format!(
            "{} items · {} remaining · Sequential (1 active)",
            q_total,
            format_bytes_binary(q_rem)
        ),
    };
    data.set_queue_summary(q_summary.into());
    let available = live(&s.snapshot);
    s.telemetry
        .online(available && s.network != "Offline" && s.network_rx.is_none());
    data.set_report_preview(if available && s.page == "settings" {
        s.telemetry.body().into()
    } else {
        "".into()
    });
    data.set_health_enabled(s.health.enabled);
    data.set_health_preview(s.health.preview.as_str().into());
    data.set_health_status(format!("{} {}", s.health.alert, s.health.status).into());
    data.set_reporting_available(available);
    data.set_reporting_busy(s.telemetry.busy);
    data.set_reporting_status(s.telemetry.status.into());
    data.set_reporting_known(s.telemetry.enabled.is_some());
    data.set_telemetry_auto_enabled(s.telemetry.enabled == Some(true));
    data.set_page(s.page.clone().into());
    data.set_setup_step(s.setup_step);
    data.set_mode(s.mode.clone().into());
    data.set_network_state(s.network.clone().into());
    data.set_network_busy(s.network_rx.is_some());
    data.set_operation(s.operation.into());
    data.set_toast_error(
        s.toast.contains("failed")
            || s.toast.contains("warning:")
            || s.toast.contains("timed out")
            || s.toast.contains("unknown outcome"),
    );
    data.set_active_wifi_ssid(s.active_wifi_ssid.clone().unwrap_or_default().into());
    let wifi_models: Vec<WifiItem> = s
        .wifi_networks
        .iter()
        .map(|ap| WifiItem {
            ssid: ap.ssid.clone().into(),
            detail: format!(
                "{}% · {}",
                ap.signal,
                if ap.security.is_empty() {
                    "Open"
                } else {
                    ap.security.as_str()
                }
            )
            .into(),
            active: ap.active,
        })
        .collect();
    data.set_wifi_networks(ModelRc::new(VecModel::from(wifi_models)));
    data.set_language(s.language.clone().into());
    data.set_keyboard(s.keyboard.clone().into());
    data.set_search_query(s.search.clone().into());
    data.set_fault_kind(s.fault_kind.clone().into());
    data.set_global_toast(s.toast.clone().into());

    let effective_boot = effective_secure_boot(s);
    let (boot_label, boot_tone) = match effective_boot {
        SecureBootState::Enabled => ("Enabled", "good"),
        SecureBootState::Disabled => ("Disabled", "warn"),
        SecureBootState::Unknown => ("Unknown", "warn"),
    };
    data.set_secure_boot_label(boot_label.into());
    data.set_secure_boot_tone(boot_tone.into());

    let free_gb = effective_free_gb(s);
    if let Some(avail) = free_gb {
        data.set_usb_free_label(format!("{avail:.1} GB").into());
        data.set_usb_capacity_label("Verified USB data partition free capacity".into());
        data.set_usb_used_ratio(((32.0 - avail).clamp(0.0, 32.0) / 32.0) as f32);
    } else if let Some(usb) = &s.snapshot.doctor.status.verified_usb {
        data.set_usb_free_label("USB verified".into());
        data.set_usb_capacity_label(
            format!(
                "Verified USB {} ({}) — refresh diagnostics or library to query free space",
                usb.disk_kname, usb.fstype
            )
            .into(),
        );
        data.set_usb_used_ratio(0.0);
    } else {
        data.set_usb_free_label("No verified USB".into());
        data.set_usb_capacity_label("USB storage unavailable outside verified Velru media".into());
        data.set_usb_used_ratio(0.0);
    }

    if s.snapshot.helper_connected && s.preview_boot_override.is_none() {
        data.set_session_badge("LIVE SESSION · HELPER CONNECTED".into());
        data.set_footer_note("velrud connected · strict policy active".into());
    } else {
        data.set_session_badge("HOST PREVIEW · FAIL-CLOSED".into());
        data.set_footer_note("Read-only inspection · no verified USB".into());
    }

    // Catalogue freshness notice
    let (cat_notice, cat_tone, smart_expired_block) = match &s.snapshot.catalogue_freshness {
        CatalogueFreshness::Live {catalogue_version,..} => (
            format!("Verified USB cache · r{catalogue_version} · {} images. Advanced shows untested editions.",s.snapshot.catalogue.len()),
            "info",false,
        ),
        CatalogueFreshness::EmbeddedBaseline => (
            "Built-in catalogue · Advanced shows untested editions."
                .to_string(),
            "info",
            false,
        ),
        CatalogueFreshness::Fresh {
            catalogue_version,
            root_version,
            ..
        } => (
            format!(
                "Verified signed catalogue v{catalogue_version} (trust root v{root_version})."
            ),
            "info",
            false,
        ),
        CatalogueFreshness::Expired {
            catalogue_version,
            reason,
            ..
        } => (
            format!(
                "Signed catalogue v{catalogue_version} expired or clock invalid ({reason}). New Smart downloads are blocked."
            ),
            "warn",
            true,
        ),
    };
    let cat_notice = if s.catalogue_rx.is_some() {
        format!("Updating… {cat_notice}")
    } else if s.catalogue_failed {
        format!("Update failed. {cat_notice}")
    } else {
        cat_notice
    };
    data.set_catalogue_busy(s.catalogue_rx.is_some());
    data.set_catalogue_notice(cat_notice.into());
    data.set_catalogue_notice_tone(cat_tone.into());

    let query = s.search.trim().to_ascii_lowercase();
    let cards: Vec<OsCardItem> = s
        .snapshot
        .catalogue
        .iter()
        .filter(|(r, c)| {
            (s.mode == "Advanced" || c.verdict == CompatibilitySupport::Supported)
                && (query.is_empty()
                    || r.display_name.to_ascii_lowercase().contains(&query)
                    || r.version.to_ascii_lowercase().contains(&query)
                    || r.distribution.to_ascii_lowercase().contains(&query))
        })
        .map(|(r, c)| build_os_card(r, c, &s.selected_id, free_gb))
        .collect();

    let rec = s
        .snapshot
        .catalogue
        .iter()
        .find(|(_, c)| c.verdict == CompatibilitySupport::Supported);
    if let Some((r, _)) = rec {
        let (mt, mk) = distro_mark(&r.distribution);
        data.set_show_recommendation(true);
        data.set_rec_title(r.display_name.clone().into());
        data.set_rec_mark_text(mt.into());
        data.set_rec_mark_kind(mk.into());
        let sub = match free_gb {
            Some(a) if a >= size_gib(r.image.size_bytes) => {
                "Recommended Supported release for this PC"
            }
            Some(_) => "Supported release · insufficient USB space",
            None => "Supported release · insert/boot verified Velru USB to download",
        };
        data.set_rec_subtitle(sub.into());
    } else {
        data.set_show_recommendation(false);
    }

    if let Some((sel_r, sel_c)) = find_release(&s.snapshot.catalogue, &s.selected_id) {
        let card = build_os_card(sel_r, sel_c, &s.selected_id, free_gb);
        data.set_selected_os(card);
        data.set_has_selected_os(true);

        let (can_dl, block_reason) = if s.network == "Offline" {
            (
                false,
                "Connect to a network or use cached images in your library.".to_string(),
            )
        } else if s.mode == "Smart" && smart_expired_block {
            (
                false,
                "Smart downloads require fresh signed catalogue metadata.".to_string(),
            )
        } else if !s.snapshot.helper_connected && s.preview_capacity_override.is_none() {
            (
                false,
                "Download disabled outside verified Velru live USB.".to_string(),
            )
        } else if let Some(avail) = free_gb {
            if avail < size_gib(sel_r.image.size_bytes) {
                (false, "Not enough free space on verified USB.".to_string())
            } else {
                (true, String::new())
            }
        } else {
            (true, String::new())
        };
        data.set_can_download(can_dl);
        data.set_download_block_reason(block_reason.into());
    } else {
        data.set_has_selected_os(false);
        data.set_can_download(false);
    }

    data.set_os_list(ModelRc::new(VecModel::from(cards)));

    // Active job mapping
    if let Some(job) = &s.job {
        data.set_has_job(true);
        data.set_job_name(format!("{} {}", job.name, job.edition).trim().into());
        data.set_job_version_size(format!("{} · {:.1} GiB", job.version, job.size_gib).into());
        data.set_job_mark_text(job.mark_text.clone().into());
        data.set_job_mark_kind(job.mark_kind.clone().into());
        data.set_job_percent(job.percent);
        data.set_job_is_demo(job.is_demo);
        let (state_str, tag_str, tag_tone) = match job.state {
            DemoJobState::Ready => ("ready", "Ready", "good"),
            DemoJobState::Failed => ("failed", "Failed", "bad"),
            DemoJobState::Paused => ("paused", "Paused", "neutral"),
            DemoJobState::Verify => ("verify", "Verifying", "warn"),
            DemoJobState::Downloading => ("downloading", "Downloading", "neutral"),
        };
        data.set_job_state(state_str.into());
        data.set_job_tag_label(tag_str.into());
        data.set_job_tag_tone(tag_tone.into());
        if job.is_demo {
            data.set_job_total_known(true);
            data.set_job_transferred_label(
                format!(
                    "{:.2} / {:.2} GiB",
                    job.size_gib * (job.percent as f64) / 100.0,
                    job.size_gib
                )
                .into(),
            );
            data.set_job_rate_label(
                match job.state {
                    DemoJobState::Downloading => "Streaming HTTPS (RFC 9110)",
                    DemoJobState::Paused => "Paused",
                    DemoJobState::Verify => "Checking SHA-256 and OpenPGP signature",
                    DemoJobState::Failed => "Interrupted / failed",
                    DemoJobState::Ready => "Verified",
                }
                .into(),
            );
            data.set_job_status_note("".into());
        } else {
            let now = s
                .transfer_started
                .map(|t| s.clock.now().saturating_sub(t))
                .unwrap_or_default();
            data.set_job_total_known(s.transfer_metrics.total_known());
            data.set_job_transferred_label(s.transfer_metrics.transferred_label().into());
            data.set_job_rate_label(s.transfer_metrics.rate_label(now).into());
            let warning = s
                .transfer_metrics
                .watchdog_note(now)
                .filter(|_| s.transfer_rx.is_some());
            data.set_job_status_note(
                warning
                    .map(str::to_owned)
                    .unwrap_or_else(|| s.transfer_metrics.status_note())
                    .into(),
            );
        }
    } else {
        data.set_has_job(false);
        data.set_job_state("none".into());
        data.set_job_total_known(true);
        data.set_job_status_note("".into());
    }

    // Library list: live helper receipts + any preview receipts
    let mut lib_items: Vec<LibraryItem> = s
        .snapshot
        .library
        .iter()
        .map(|r| receipt_to_library_item(r, &s.snapshot.catalogue))
        .collect();
    for e in &s.demo_library {
        let trust_tone = match e.trust_tier {
            TrustTier::PublisherVerified | TrustTier::CatalogueVerified => "good",
            TrustTier::IntegrityChecked | TrustTier::Unverified => "warn",
            TrustTier::Rejected => "bad",
        };
        lib_items.push(LibraryItem {
            id: e.id.clone().into(),
            name: e.name.clone().into(),
            version: e.version.clone().into(),
            size_label: format!("{:.1} GB", e.size_gib).into(),
            mark_text: e.mark_text.clone().into(),
            mark_kind: e.mark_kind.clone().into(),
            trust_label: e.trust_label.clone().into(),
            trust_tone: trust_tone.into(),
            filename: e.filename.clone().into(),
        });
    }
    data.set_library_items(ModelRc::new(VecModel::from(lib_items)));

    // Verification + Handoff details
    let verify_target = s.selected_verify_id.as_ref().and_then(|id| {
        s.demo_library
            .iter()
            .find(|e| &e.id == id)
            .cloned()
            .or_else(|| {
                s.snapshot
                    .library
                    .iter()
                    .find(|r| &r.image_id == id)
                    .map(|r| saved_from_receipt(r, &s.snapshot.catalogue))
            })
    });
    if let Some(entry) = verify_target {
        let (elig, reason) = handoff_eligible(effective_boot, entry.is_supported);
        data.set_verify_name(entry.name.clone().into());
        data.set_verify_version(entry.version.clone().into());
        data.set_verify_filename(entry.filename.clone().into());
        data.set_verify_mark_text(entry.mark_text.clone().into());
        data.set_verify_mark_kind(entry.mark_kind.clone().into());
        data.set_verify_passed(true);
        data.set_verify_badge_label(entry.trust_label.clone().into());
        data.set_verify_sha256(entry.sha256.into());
        data.set_verify_signature(entry.signature_note.into());
        data.set_verify_source(entry.source_note.into());
        data.set_verify_eligibility(
            if elig {
                "Eligible"
            } else {
                "Blocked / unknown"
            }
            .into(),
        );
        data.set_verify_note(entry.trust_label.into());

        data.set_handoff_name(entry.name.into());
        data.set_handoff_version(entry.version.into());
        data.set_handoff_mark_text(entry.mark_text.into());
        data.set_handoff_mark_kind(entry.mark_kind.into());
        data.set_handoff_menu_file(entry.filename.into());
        data.set_handoff_eligible(elig);
        data.set_handoff_block_reason(reason.into());
    } else if let Some(job) = &s.job {
        let passed = matches!(job.state, DemoJobState::Ready);
        let (elig, reason) = handoff_eligible(effective_boot, job.is_supported);
        data.set_verify_name(job.name.clone().into());
        data.set_verify_version(job.version.clone().into());
        data.set_verify_filename(job.filename.clone().into());
        data.set_verify_mark_text(job.mark_text.clone().into());
        data.set_verify_mark_kind(job.mark_kind.clone().into());
        data.set_verify_passed(passed);
        data.set_verify_badge_label(
            if passed {
                trust_tier_label(job.trust_tier)
            } else {
                "Verification failed"
            }
            .into(),
        );
        data.set_verify_sha256(job.sha256_note.clone().into());
        data.set_verify_signature(job.signature_note.clone().into());
        data.set_verify_source(job.source_note.clone().into());
        data.set_verify_eligibility(
            if elig {
                "Eligible"
            } else {
                "Blocked / unknown"
            }
            .into(),
        );
        data.set_verify_note(
            "Verification checks SHA-256 digests and OpenPGP signatures independently.".into(),
        );

        data.set_handoff_name(if passed {
            job.name.clone().into()
        } else {
            "".into()
        });
        data.set_handoff_version(job.version.clone().into());
        data.set_handoff_mark_text(job.mark_text.clone().into());
        data.set_handoff_mark_kind(job.mark_kind.clone().into());
        data.set_handoff_menu_file(job.filename.clone().into());
        data.set_handoff_eligible(passed && elig);
        data.set_handoff_block_reason(reason.into());
    } else {
        data.set_verify_name("".into());
        data.set_handoff_name("".into());
    }

    // Recovery storage figures
    data.set_recovery_available_label(
        free_gb
            .map(|g| format!("{g:.1} GB"))
            .unwrap_or_else(|| "0.0 GB".to_string())
            .into(),
    );
    if let Some((r, _)) = find_release(&s.snapshot.catalogue, &s.selected_id) {
        data.set_recovery_required_label(format!("{:.1} GB", size_gib(r.image.size_bytes)).into());
    }

    // Diagnostics live redacted info
    let st = &s.snapshot.doctor.status;
    data.set_diag_arch(format!("{:?}", st.architecture).into());
    data.set_diag_firmware(
        match st.firmware {
            FirmwareMode::Uefi => "UEFI",
            FirmwareMode::Bios => "Legacy BIOS",
        }
        .into(),
    );
    data.set_diag_ram(format!("{:.1} GiB", (st.memory.total_kib as f64) / 1_048_576.0).into());
    data.set_diag_boot_mode(
        match st.boot_mode {
            BootMode::Normal => "Normal",
            BootMode::ToRam => "To-RAM (toram)",
            BootMode::Unknown => "Unknown",
        }
        .into(),
    );
    data.set_diag_usb_fs(
        st.verified_usb
            .as_ref()
            .map(|u| u.fstype.clone())
            .unwrap_or_else(|| "Not mounted / unverified".to_string())
            .into(),
    );
    data.set_diag_internal_mounts(
        if st.preflight.unexpected_mounts.is_empty() {
            "None (safe)"
        } else {
            "Unexpected mount detected"
        }
        .into(),
    );
    data.set_diag_internal_swap(
        if st.preflight.active_swaps == 0 {
            "Inactive"
        } else {
            "Active swap detected"
        }
        .into(),
    );
    data.set_diag_raid_arrays(
        if st.preflight.active_md_arrays == 0 {
            "Inactive"
        } else {
            "Active RAID detected"
        }
        .into(),
    );
    data.set_diag_boot_source(
        st.verified_usb
            .as_ref()
            .map(|u| format!("Identified ({})", u.disk_kname))
            .unwrap_or_else(|| "Not verified on host".to_string())
            .into(),
    );
}
