use std::cell::RefCell;
use std::process::Command;
use std::rc::Rc;

use slint::{ComponentHandle, ModelRc, VecModel, Weak};
use url::Url;
use velru_core::catalogue::{
    CatalogueFreshness, CompatibilityAssessment, CompatibilitySupport, ReleaseEntry,
};
use velru_core::download::JobState;
use velru_core::error::VelruError;
use velru_core::model::{BootMode, FirmwareMode, SecureBootState};
use velru_core::policy::{validate_url, UrlPolicy};
use velru_core::verification::{is_valid_sha256_hex, ImageReceipt, TrustTier};

use crate::backend::{SystemSnapshot, VelruBackend};
use crate::reports::Reports;
use crate::{AppData, AppLogic, AppWindow, LibraryItem, OsCardItem};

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

struct ControllerState {
    reports: Reports,
    backend: Rc<dyn VelruBackend>,
    snapshot: SystemSnapshot,
    page: String,
    setup_step: i32,
    mode: String,
    network: String,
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
    pub fn attach(window: &AppWindow, backend: Rc<dyn VelruBackend>) -> Result<Self, VelruError> {
        let snapshot = backend.snapshot()?;
        let default_selected = pick_default_selected(&snapshot.catalogue, "Smart");

        let state = Rc::new(RefCell::new(ControllerState {
            reports: Reports::new(),
            backend,
            snapshot,
            page: "setup".to_string(),
            setup_step: 0,
            mode: "Smart".to_string(),
            network: "Ethernet".to_string(),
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
        controller.sync_ui();
        Ok(controller)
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
            logic.on_preview_report(move |download| {
                let mut s = st.borrow_mut();
                if s.page == "settings" && Reports::live(&s.snapshot) {
                    s.reports.preview(download);
                    s.toast = if s.reports.body().is_empty() {
                        "No new report is available. Nothing sent.".into()
                    } else {
                        String::new()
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
            logic.on_withdraw_report(move || {
                let mut s = st.borrow_mut();
                s.reports.withdraw();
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
                let sent = s.page == "settings"
                    && s.network != "Offline"
                    && Reports::live(&s.snapshot)
                    && s.reports.send_once();
                s.reports.withdraw();
                s.toast = if sent {
                    "One report requested. Delivery is best effort. Sharing is off.".into()
                } else {
                    "Report skipped. Sharing is off.".into()
                };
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
                s.reports.withdraw();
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
            logic.on_select_language(move |lang| {
                st.borrow_mut().language = lang.to_string();
            });
        }

        {
            let st = Rc::clone(&self.state);
            logic.on_select_keyboard(move |kb| {
                st.borrow_mut().keyboard = kb.to_string();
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
                s.network = net.to_string();
                s.toast.clear();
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
                start_selected_download(&mut s);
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
                if let Some(job) = s.job.as_mut() {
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
                if let Some(job) = s.job.as_mut() {
                    if matches!(job.state, DemoJobState::Downloading) {
                        job.percent = (job.percent + 41).min(100);
                        if job.percent >= 100 {
                            job.state = DemoJobState::Verify;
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
                if let Some(job) = s.job.as_mut() {
                    job.state = DemoJobState::Paused;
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
                s.job = None;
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
                if let Some(job) = s.job.as_mut() {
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
            logic.on_reconcile_usb(move || {
                let mut s = st.borrow_mut();
                match s.backend.reconcile_usb() {
                    Ok(outcome) => {
                        if let Ok(snap) = s.backend.snapshot() {
                            s.reports.refresh(&snap);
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
                        "Removes the selected entry from the staged library view without altering internal disks."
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
                    s.demo_library.retain(|e| e.id != id);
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
                        match s.backend.prepare_boot_plan(&target_id, false) {
                            Ok(plan) => match s.backend.confirm_reboot(&plan.plan_id, false) {
                                Ok(_) => {
                                    s.toast = format!("Boot plan {} executed.", plan.plan_id);
                                }
                                Err(err) => s.toast = err.message,
                            },
                            Err(err) => s.toast = err.message,
                        }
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
            let weak = self.ui.clone();
            logic.on_open_wifi_modal(move || {
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    data.set_active_modal("wifi".into());
                    data.set_modal_title("Connect to Wi-Fi (preview)".into());
                    data.set_modal_body(
                        "Test keyboard input only. Do not enter a real network passphrase; desktop preview does not configure system Wi-Fi."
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
                s.network = "Wi-Fi".to_string();
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    data.set_active_modal("none".into());
                    data.set_modal_input("".into());
                    sync_window(&ui, &s);
                }
            });
        }

        {
            let weak = self.ui.clone();
            logic.on_close_modal(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.global::<AppData>().set_active_modal("none".into());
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
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_refresh_diagnostics(move || {
                let mut s = st.borrow_mut();
                match s.backend.snapshot() {
                    Ok(snap) => {
                        s.reports.refresh(&snap);
                        s.snapshot = snap;
                        s.toast = "Diagnostics refreshed from live host probes.".to_string();
                    }
                    Err(err) => {
                        s.toast = format!("Refresh failed: {}", err.message);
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
                let status = spawn_unprivileged_terminal();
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
                let hash_present = !s.import_hash.trim().is_empty();
                let custom = ActiveJob {
                    id: "custom-url".to_string(),
                    name: "Custom ISO".to_string(),
                    edition: String::new(),
                    version: "User-provided image".to_string(),
                    size_gib: 4.0,
                    mark_text: "ISO".to_string(),
                    mark_kind: "custom".to_string(),
                    filename: "custom-image.iso".to_string(),
                    percent: 18,
                    state: DemoJobState::Downloading,
                    trust_tier: if hash_present {
                        TrustTier::IntegrityChecked
                    } else {
                        TrustTier::Unverified
                    },
                    sha256_note: if hash_present {
                        "Supplied digest matched (demo)".to_string()
                    } else {
                        "Not supplied".to_string()
                    },
                    signature_note: "Not independently established".to_string(),
                    source_note: "User-supplied HTTPS URL".to_string(),
                    is_supported: false,
                    is_demo: true,
                };
                start_job(&mut s, custom);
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
                st.borrow_mut().import_ack = false;
                if let Some(ui) = weak.upgrade() {
                    let data = ui.global::<AppData>();
                    data.set_active_modal("local-import".into());
                    data.set_modal_title("Sample local image".into());
                    data.set_modal_body(
                        "Publisher is not independently verified. Acknowledging this does not override Secure Boot or integrity failures."
                            .into(),
                    );
                }
            });
        }

        {
            let st = Rc::clone(&self.state);
            let weak = self.ui.clone();
            logic.on_confirm_local_import(move || {
                let mut s = st.borrow_mut();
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
                if let Some(ui) = weak.upgrade() {
                    ui.global::<AppData>().set_active_modal("none".into());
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

fn saved_from_receipt(r: &ImageReceipt) -> SavedLibraryEntry {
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
    SavedLibraryEntry {
        id: r.image_id.clone(),
        name: r.generated_name.clone(),
        version: r.release_id.clone(),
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
        is_supported: r.trust_tier == TrustTier::PublisherVerified,
    }
}

fn receipt_to_library_item(r: &ImageReceipt) -> LibraryItem {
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
    LibraryItem {
        id: r.image_id.clone().into(),
        name: r.generated_name.clone().into(),
        version: r.release_id.clone().into(),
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

fn spawn_unprivileged_terminal() -> String {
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
fn saved_jobs(snapshot: &SystemSnapshot) -> Vec<slint::SharedString> {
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
            let label = find_release(&snapshot.catalogue, &j.release_id)
                .map_or("Other image", |(r, _)| r.display_name.as_str());
            let stage = match j.state {
                JobState::Paused => "paused",
                JobState::Failed => "failed",
                JobState::Rejected => "rejected",
                JobState::Publishing | JobState::Recovering => "recovery needed",
                _ => "unfinished",
            };
            let amount = match j.expected_size {
                Some(size) if size > 0 && j.durable_offset <= size => format!(
                    "{}% saved",
                    u128::from(j.durable_offset) * 100 / u128::from(size)
                ),
                None => format!("{} bytes saved", j.durable_offset),
                _ => "invalid checkpoint".into(),
            };
            format!("USB checkpoint · {label} · {stage} · {amount}").into()
        })
        .collect()
}

fn sync_window(ui: &AppWindow, s: &ControllerState) {
    ui.set_dark_mode(s.dark_mode);
    let data = ui.global::<AppData>();

    data.set_live_helper(s.snapshot.helper_connected);
    data.set_saved_jobs(ModelRc::new(VecModel::from(saved_jobs(&s.snapshot))));
    data.set_report_preview(s.reports.body().into());
    data.set_reporting_available(Reports::live(&s.snapshot));
    data.set_page(s.page.clone().into());
    data.set_setup_step(s.setup_step);
    data.set_mode(s.mode.clone().into());
    data.set_network_state(s.network.clone().into());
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
            format!(
                "{:.2} / {:.2} GB",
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
    } else {
        data.set_has_job(false);
        data.set_job_state("none".into());
    }

    // Library list: live helper receipts + any preview receipts
    let mut lib_items: Vec<LibraryItem> = s
        .snapshot
        .library
        .iter()
        .map(receipt_to_library_item)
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
                    .map(saved_from_receipt)
            })
    });
    if let Some(entry) = verify_target {
        let (elig, reason) = handoff_eligible(effective_boot, entry.is_supported);
        data.set_verify_name(entry.name.clone().into());
        data.set_verify_version(entry.version.clone().into());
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
        data.set_verify_note("Verified receipt stored outside temporary staging.".into());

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
