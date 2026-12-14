use std::cell::RefCell;
use std::process::Command;
use std::rc::Rc;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use slint::{ComponentHandle, ModelRc, Timer, TimerMode, VecModel, Weak};
use url::Url;
use velru_core::catalogue::{
    CatalogueFreshness, CompatibilityAssessment, CompatibilitySupport, ReleaseEntry,
};
use velru_core::download::{JobRecord, JobState};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::model::{
    BootMode, FirmwareMode, NetworkConnectionKind, SecureBootState, WifiAccessPoint,
};
use velru_core::policy::{validate_url, UrlPolicy};
use velru_core::verification::{is_valid_sha256_hex, ImageReceipt, TrustTier};

use crate::backend::{SystemSnapshot, VelruBackend};
use crate::reports::{live, Activity, TelemetryDispatcher};
use crate::{AppData, AppLogic, AppWindow, LibraryItem, OsCardItem, SavedJobItem, WifiItem};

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
    catalogue_release: Option<String>,
    label: String,
    result: Result<(JobRecord, ImageReceipt), VelruError>,
}

enum SessionTask {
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
    Status(Result<velru_core::model::NetworkStatusSummary, VelruError>),
    Power(Result<(), VelruError>),
    Scan(Result<velru_core::model::NetworkStatusSummary, VelruError>),
    ConnectWifi {
        ssid: String,
        result: Result<velru_core::model::NetworkStatusSummary, VelruError>,
    },
    SetOffline(Result<(), VelruError>),
}

struct ControllerState {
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
    transfer_rx: Option<mpsc::Receiver<LiveTransferOutcome>>,
    transfer_started: Option<Instant>,
    transfer_expected_bytes: Option<u64>,
    progress_poll_ticks: u8,
    poll_timer: Timer,
    operation: &'static str,
    network_rx: Option<mpsc::Receiver<SessionOutcome>>,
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
        let snapshot = backend.snapshot()?;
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
            transfer_rx: None,
            transfer_started: None,
            transfer_expected_bytes: None,
            progress_poll_ticks: 0,
            poll_timer: Timer::default(),
            operation: "",
            network_rx: None,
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
            let mut last = Instant::now();
            state.borrow().telemetry_timer.start(
                TimerMode::Repeated,
                Duration::from_millis(150),
                move || {
                    let Some(st) = weak_state.upgrade() else {
                        return;
                    };
                    let mut s = st.borrow_mut();
                    let settings = s.page == "settings" && live(&s.snapshot);
                    if s.telemetry.poll(settings) {
                        if let Some(ui) = weak_ui.upgrade() {
                            sync_window(&ui, &s);
                        }
                    }
                    if last.elapsed() >= Duration::from_secs(30)
                        && s.transfer_rx.is_none()
                        && s.network_rx.is_none()
                    {
                        last = Instant::now();
                        s.telemetry.tick_flush();
                    }
                },
            );
        }
        controller.sync_ui();
        Ok(controller)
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
        let completed = {
            let mut s = self.state.borrow_mut();
            let done = poll_live_transfer(&mut s);
            if done {
                s.poll_timer.stop();
            }
            done
        };
        if completed {
            self.sync_ui();
        }
        completed
    }

    pub fn poll_network(&self) -> bool {
        let completed = {
            let mut s = self.state.borrow_mut();
            let done = poll_live_network(&mut s);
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
                if s.network_rx.is_some() || s.transfer_rx.is_some() {
                    return;
                }
                if is_live_helper_session(&s) && net == "Offline" {
                    spawn_session_task(&st, &weak, &mut s, SessionTask::SetOffline);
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
                        start_live_selected_download(&st, &weak, &mut s);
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
                    if s.job
                        .as_ref()
                        .is_some_and(|j| j.id == "custom-url" && !j.is_demo)
                        && !s.import_url.trim().is_empty()
                    {
                        start_live_custom_import(&st, &weak, &mut s);
                    } else {
                        start_live_selected_download(&st, &weak, &mut s);
                    }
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
            logic.on_retry_saved_job(move |_job_id, release_id, is_custom| {
                let mut s = st.borrow_mut();
                if is_live_helper_session(&s) {
                    if s.transfer_rx.is_some() {
                        s.toast = "A download is already running in velrud.".to_string();
                    } else if is_custom {
                        s.page = "import".to_string();
                        s.toast = "Re-enter the verified custom ISO URL and SHA-256 to retry."
                            .to_string();
                    } else {
                        s.selected_id = release_id.to_string();
                        start_live_selected_download(&st, &weak, &mut s);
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
                let msg = if s.snapshot.helper_connected && s.preview_boot_override.is_none() {
                    "Velru will validate the USB identity, boot plan digest, and Ventoy config before restarting into the USB boot menu."
                } else {
                    "Host preview mode: no verified USB reboot or internal disk modification will occur. Confirm to test the post-boot return recovery flow."
                };
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    data.set_active_modal("restart".into());
                    data.set_modal_title("Restart into Velru USB?".into());
                    data.set_modal_body(msg.into());
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_confirm_restart(move || {
                let mut s = st.borrow_mut();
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
                    if s.transfer_rx.is_some() || s.network_rx.is_some() {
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
                let transfer_done = poll_live_transfer(&mut s);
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
                let (body, prefill) = if live {
                    let list = s.backend.list_local_isos().unwrap_or_default();
                    let first = list.first().cloned().unwrap_or_else(|| "imports/".into());
                    let hint = if list.is_empty() {
                        "Place a `.iso` file under `/imports/` or `/downloads/` on the verified USB and confirm its path. Publisher is not independently verified."
                            .to_string()
                    } else {
                        format!(
                            "Detected staged ISO(s): {}. Publisher is not independently verified.",
                            list.join(", ")
                        )
                    };
                    (hint, first)
                } else {
                    (
                        "Publisher is not independently verified. Acknowledging this does not override Secure Boot or integrity failures."
                            .to_string(),
                        String::new(),
                    )
                };
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    data.set_active_modal("local-import".into());
                    data.set_modal_title(if live {
                        "Import USB ISO".into()
                    } else {
                        "Sample local image".into()
                    });
                    data.set_modal_body(body.into());
                    data.set_modal_input(prefill.into());
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_confirm_local_import(move || {
                let mut s = st.borrow_mut();
                let modal_path = weak
                    .upgrade()
                    .map(|ui| {
                        let data = ui.global::<AppData>();
                        let val = data.get_modal_input().to_string();
                        data.set_modal_input("".into());
                        data.set_active_modal("none".into());
                        val
                    })
                    .unwrap_or_default();
                if is_live_helper_session(&s) {
                    s.import_ack = true;
                    start_live_local_import(&st, &weak, &mut s, &modal_path);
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

fn find_release<'a>(
    catalogue: &'a [(ReleaseEntry, CompatibilityAssessment)],
    id: &str,
) -> Option<&'a (ReleaseEntry, CompatibilityAssessment)> {
    catalogue
        .iter()
        .find(|(r, _)| r.release_id == id)
        .or_else(|| catalogue.first())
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
    if s.network_rx.is_some() {
        s.toast = "Network operation already in progress.".to_string();
        return;
    }
    if s.transfer_rx.is_some() {
        s.toast = "Pause the active transfer first.".into();
        return;
    }
    s.operation = match &task {
        SessionTask::Power { reboot, .. } => {
            if *reboot {
                "Restarting"
            } else {
                "Powering off"
            }
        }
        SessionTask::ConnectWifi { .. } => "Connecting",
        SessionTask::Status => "Checking network",
        SessionTask::Scan => "Scanning",
        SessionTask::SetOffline => "Going offline",
    };
    s.toast = format!("{}…", s.operation);
    let (tx, rx) = mpsc::channel::<SessionOutcome>();
    s.network_rx = Some(rx);
    let backend = Arc::clone(&s.backend);
    std::thread::spawn(move || {
        let outcome = match task {
            SessionTask::Power { reboot, target } => SessionOutcome::Power(match target {
                Some(id) => backend
                    .prepare_boot_plan(&id, false)
                    .and_then(|plan| backend.confirm_reboot(&plan.plan_id, false))
                    .map(|_| ()),
                None => backend.system_power(reboot, true),
            }),
            SessionTask::Status => SessionOutcome::Status(backend.link_status()),
            SessionTask::Scan => SessionOutcome::Scan(backend.network_status()),
            SessionTask::ConnectWifi { ssid, passphrase } => {
                let res = backend
                    .connect_wifi(&ssid, passphrase)
                    .and_then(|_| backend.link_status());
                SessionOutcome::ConnectWifi { ssid, result: res }
            }
            SessionTask::SetOffline => {
                SessionOutcome::SetOffline(backend.disconnect_wifi_or_offline())
            }
        };
        let _ = tx.send(outcome);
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
    let outcome = match rx.try_recv() {
        Ok(outcome) => outcome,
        Err(mpsc::TryRecvError::Empty) => return false,
        Err(mpsc::TryRecvError::Disconnected) => {
            s.operation = "";
            s.network_rx = None;
            s.toast = "Network worker disconnected unexpectedly.".to_string();
            return true;
        }
    };
    s.network_rx = None;
    s.operation = "";
    match outcome {
        SessionOutcome::Power(result) => {
            s.toast = match result {
                Ok(()) => "Power request accepted. Leave the USB connected.".into(),
                Err(e) => {
                    s.telemetry.record(Activity::Error {
                        stage: "power",
                        code: e.code,
                        release: None,
                        elapsed: None,
                    });
                    format!(
                        "Power request failed: {}. Check system status before retrying.",
                        e.message
                    )
                }
            };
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
    if s.mode == "Smart"
        && matches!(
            s.snapshot.catalogue_freshness,
            CatalogueFreshness::Expired { .. }
        )
    {
        s.toast = "Smart downloads require fresh signed catalogue metadata.".to_string();
        return;
    }
    let Some(pair) = find_release(&s.snapshot.catalogue, &s.selected_id).cloned() else {
        s.toast = "Select a release from the catalogue first.".to_string();
        return;
    };
    let resumable = find_resumable_job_for_release(&s.snapshot.jobs, &pair.0.release_id).cloned();
    let initial_percent = resumable
        .as_ref()
        .and_then(|j| {
            j.expected_size
                .filter(|&sz| sz > 0 && j.durable_offset <= sz)
                .map(|sz| ((u128::from(j.durable_offset) * 100) / u128::from(sz)) as i32)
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
    s.active_job_id = resume_job_id.clone();
    s.transfer_expected_bytes = pair.0.image.size_bytes;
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
) {
    let clean = rel_path.trim().to_string();
    let hash_trimmed = s.import_hash.trim().to_ascii_lowercase();
    let expected_sha256 = if !hash_trimmed.is_empty() && is_valid_sha256_hex(&hash_trimmed) {
        Some(hash_trimmed)
    } else {
        None
    };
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
    s.transfer_started = Some(Instant::now());
    s.progress_poll_ticks = 0;
    s.job = Some(job);
    s.selected_verify_id = None;
    s.page = "library".to_string();
    s.toast.clear();

    let backend = Arc::clone(&s.backend);
    std::thread::spawn(move || {
        let catalogue_release = match &task {
            LiveTransferTask::Embedded { release_id, .. } => Some(release_id.clone()),
            _ => None,
        };
        let result = match task {
            LiveTransferTask::Embedded {
                release_id,
                resume_job_id,
            } => backend.transfer_embedded_release(&release_id, resume_job_id.as_deref()),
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
        let _ = tx.send(LiveTransferOutcome {
            catalogue_release,
            label,
            result,
        });
    });

    let st_poll = Rc::clone(st);
    let weak_poll = weak.clone();
    s.poll_timer
        .start(TimerMode::Repeated, Duration::from_millis(100), move || {
            let mut st_mut = st_poll.borrow_mut();
            let done = poll_live_transfer(&mut st_mut);
            if done {
                st_mut.poll_timer.stop();
            }
            if done || st_mut.progress_poll_ticks == 0 {
                if let Some(ui) = weak_poll.upgrade() {
                    sync_window(&ui, &st_mut);
                }
            }
        });
}

fn poll_live_transfer(s: &mut ControllerState) -> bool {
    let Some(rx) = s.transfer_rx.as_ref() else {
        return false;
    };
    let outcome = match rx.try_recv() {
        Ok(outcome) => outcome,
        Err(mpsc::TryRecvError::Empty) => {
            s.progress_poll_ticks = s.progress_poll_ticks.wrapping_add(1) % 4;
            if s.progress_poll_ticks == 0 {
                if let Ok(written) = s.backend.transfer_progress() {
                    if let (Some(job), Some(total)) =
                        (s.job.as_mut(), s.transfer_expected_bytes.filter(|&t| t > 0))
                    {
                        job.percent =
                            ((u128::from(written) * 100) / u128::from(total)).min(99) as i32;
                    }
                }
            }
            return false;
        }
        Err(mpsc::TryRecvError::Disconnected) => {
            s.transfer_rx = None;
            s.transfer_expected_bytes = None;
            if let Some(job) = s.job.as_mut() {
                job.state = DemoJobState::Failed;
            }
            s.toast = "Helper transfer worker disconnected unexpectedly.".to_string();
            return true;
        }
    };
    s.transfer_rx = None;
    let elapsed_ms = s
        .transfer_started
        .take()
        .map(|t| t.elapsed().as_millis() as u64)
        .unwrap_or(0);
    let total_expected = s.transfer_expected_bytes.take();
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
            match s.backend.snapshot() {
                Ok(snap) => {
                    s.snapshot = snap;
                }
                Err(err) => {
                    s.toast = format!(
                        "Transfer completed; snapshot refresh failed: {}",
                        err.message
                    );
                }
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
            let trust_label = trust_tier_label(receipt.trust_tier);
            s.selected_verify_id = Some(receipt.image_id);
            s.job = None;
            s.page = "verification".to_string();
            s.toast = format!("{} saved to USB library. {trust_label}.", outcome.label);
        }
        Err(err) => {
            s.telemetry.record(Activity::Error {
                stage: "transfer",
                code: err.code,
                release: outcome.catalogue_release,
                elapsed: Some(elapsed_ms),
            });
            if let Ok(snap) = s.backend.snapshot() {
                if let Some(saved) = find_resumable_job_for_release(&snap.jobs, &s.selected_id) {
                    s.active_job_id = Some(saved.job_id.clone());
                    if let (Some(job), Some(exp)) =
                        (s.job.as_mut(), total_expected.filter(|&t| t > 0))
                    {
                        job.percent = ((u128::from(saved.durable_offset) * 100) / u128::from(exp))
                            .min(99) as i32;
                    }
                }
                s.snapshot = snap;
            }
            let paused = err.code == ErrorCode::CommitInterrupted;
            if let Some(job) = s.job.as_mut() {
                job.state = if paused {
                    DemoJobState::Paused
                } else {
                    DemoJobState::Failed
                };
                job.sha256_note = err.message.clone();
            }
            s.toast = if paused {
                "Transfer paused cleanly at durable USB checkpoint.".to_string()
            } else {
                format!("Transfer failed: {}", err.message)
            };
        }
    }
    true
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
        TrustTier::PublisherVerified => "good",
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
        publisher_label: "Verified metadata".into(),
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
fn saved_jobs(snapshot: &SystemSnapshot) -> Vec<SavedJobItem> {
    if !snapshot.helper_connected || snapshot.doctor.status.verified_usb.is_none() {
        return Vec::new();
    }
    let mut jobs = snapshot
        .jobs
        .iter()
        .filter(|j| j.state != JobState::Ready && j.schema_version == 1)
        .collect::<Vec<_>>();
    jobs.sort_by_key(|j| std::cmp::Reverse(j.updated_at_unix));
    jobs.into_iter()
        .take(8)
        .map(|j| {
            let release = find_release(&snapshot.catalogue, &j.release_id);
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
                    "{}% saved",
                    u128::from(j.durable_offset) * 100 / u128::from(size)
                ),
                None => format!("{} bytes saved", j.durable_offset),
                _ => "invalid checkpoint".into(),
            };
            let tone = if has_error || invalid_offset {
                "bad"
            } else {
                "warn"
            };
            let detail = if let Some(code) = j.error_code {
                format!("{}: {}", code.label(), code.user_summary())
            } else if matches!(j.state, JobState::Publishing | JobState::Recovering) {
                "Interrupted while publishing ISO to Ventoy; retry or discard to free space."
                    .to_string()
            } else if invalid_offset {
                "Checkpoint metadata is inconsistent; discard to clean staging storage.".to_string()
            } else {
                String::new()
            };
            let is_custom = j.release_id == "custom" || release.is_none();
            let can_retry = !is_custom && !invalid_offset && !matches!(j.state, JobState::Rejected);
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
    data.set_saved_jobs(ModelRc::new(VecModel::from(saved_jobs(&s.snapshot))));
    let available = live(&s.snapshot);
    s.telemetry
        .online(available && s.network != "Offline" && s.network_rx.is_none());
    data.set_report_preview(if available && s.page == "settings" {
        s.telemetry.body().into()
    } else {
        "".into()
    });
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
    data.set_toast_error(s.toast.contains("failed:") || s.toast.contains("warning:"));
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
        CatalogueFreshness::EmbeddedBaseline => (
            "Embedded signed fixture catalogue · Host compatibility is evaluated live per hardware."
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
        data.set_job_version_size(format!("{} · {:.1} GB", job.version, job.size_gib).into());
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
        data.set_job_transferred_label(
            if !job.is_demo && matches!(job.state, DemoJobState::Downloading) {
                if job.percent > 0 {
                    format!(
                        "Resuming from {}% · {:.2} GB target",
                        job.percent, job.size_gib
                    )
                } else {
                    format!("Streaming to verified USB · {:.2} GB", job.size_gib)
                }
            } else {
                format!(
                    "{:.2} / {:.2} GB",
                    job.size_gib * (job.percent as f64) / 100.0,
                    job.size_gib
                )
            }
            .into(),
        );
        data.set_job_rate_label(
            match job.state {
                DemoJobState::Downloading => {
                    if job.is_demo {
                        "Streaming HTTPS (RFC 9110)"
                    } else {
                        "Streaming HTTPS & SHA-256 verification via velrud"
                    }
                }
                DemoJobState::Paused => "Paused",
                DemoJobState::Verify => "Checking SHA-256 and OpenPGP signature",
                DemoJobState::Failed => "Interrupted / failed",
                DemoJobState::Ready => "Verified",
            }
            .into(),
        );
    } else {
        data.set_has_job(false);
        data.set_job_state("none".into());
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
            TrustTier::PublisherVerified => "good",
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
        data.set_verify_badge_label("Checks completed".into());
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
                "Checks completed"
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
