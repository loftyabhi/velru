//! The worker owns USB state, probes and HTTP. The UI only handles commands and previews.
use crate::backend::{SystemSnapshot, VelruBackend};
use std::fs;
use std::path::Path;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc,
};
use std::time::{SystemTime, UNIX_EPOCH};
use velru_core::error::ErrorCode;
use velru_core::model::BootMode;
use velru_core::telemetry::{
    generate_event_id, milestone_id, sanitize_hardware_summary, validate_telemetry_event_v2,
    TelemetryDurations, TelemetryErrorDetail, TelemetryEventV2, TelemetryQueue,
};

pub(crate) fn live(s: &SystemSnapshot) -> bool {
    s.helper_connected
        && s.doctor.status.verified_usb.is_some()
        && s.doctor.status.preflight.safe_to_operate
}

#[derive(Clone)]
pub(crate) enum Activity {
    Session,
    Download {
        release: String,
        mirror: Option<String>,
        elapsed: u64,
        key: String,
    },
    BootConfirmed {
        release: String,
    },
    Error {
        stage: &'static str,
        code: ErrorCode,
        release: Option<String>,
        elapsed: Option<u64>,
    },
}

enum Command {
    Set(bool),
    Preview,
    Send(Vec<TelemetryEventV2>),
    Record(Activity),
    Flush,
}
enum Update {
    Mode(Option<bool>, &'static str),
    Preview(Vec<TelemetryEventV2>),
    Sent(&'static str),
    Flushed,
}

#[derive(Default)]
pub(crate) struct TelemetryDispatcher {
    tx: Option<mpsc::Sender<Command>>,
    rx: Option<mpsc::Receiver<Update>>,
    online: Arc<AtomicBool>,
    automatic: Arc<AtomicBool>,
    pub enabled: Option<bool>,
    pub busy: bool,
    flushing: bool,
    preview: Vec<TelemetryEventV2>,
    awaiting_preview: bool,
    pub status: &'static str,
}

impl TelemetryDispatcher {
    pub fn init(backend: Arc<dyn VelruBackend>, snapshot: &SystemSnapshot) -> Self {
        if !live(snapshot) {
            return Self::default();
        }
        let (tx, commands) = mpsc::channel();
        let (updates, rx) = mpsc::channel();
        let ui = Self {
            tx: Some(tx),
            rx: Some(rx),
            busy: true,
            status: "Checking USB preference…",
            ..Self::default()
        };
        let mode = match snapshot.doctor.status.boot_mode {
            BootMode::Normal => "normal",
            BootMode::ToRam => "toram",
            BootMode::Unknown => "unknown",
        };
        let online = ui.online.clone();
        let automatic = ui.automatic.clone();
        std::thread::spawn(move || {
            let mut worker = Worker::new(backend, mode, online, automatic);
            let _ = updates.send(worker.load());
            while let Ok(cmd) = commands.recv() {
                let update = match cmd {
                    Command::Set(on) => worker.set(on),
                    Command::Record(activity) => {
                        worker.record(activity);
                        continue;
                    }
                    Command::Preview => Update::Preview(worker.preview()),
                    Command::Send(events) => Update::Sent(worker.send_once(events)),
                    Command::Flush => {
                        worker.flush();
                        Update::Flushed
                    }
                };
                if updates.send(update).is_err() {
                    break;
                }
            }
        });
        ui
    }
    fn submit(&mut self, cmd: Command, status: &'static str) {
        if self.busy {
            return;
        }
        if self.tx.as_ref().is_some_and(|tx| tx.send(cmd).is_ok()) {
            self.busy = true;
            self.status = status;
        }
    }
    pub fn set(&mut self, on: bool) {
        if self.busy || self.enabled == Some(on) {
            return;
        }
        self.withdraw();
        if !on {
            self.automatic.store(false, Ordering::Release);
        }
        self.submit(Command::Set(on), "Saving USB preference…");
    }
    pub fn preview(&mut self) {
        if self.busy {
            return;
        }
        self.withdraw();
        self.awaiting_preview = true;
        self.submit(Command::Preview, "Preparing report…");
    }
    pub fn body(&self) -> String {
        if self.preview.is_empty() {
            return String::new();
        }
        serde_json::to_string_pretty(&self.preview).unwrap_or_default()
    }
    pub fn withdraw(&mut self) {
        self.preview.clear();
        self.awaiting_preview = false;
    }
    pub fn send_once(&mut self) {
        if self.busy || self.preview.is_empty() || !self.online.load(Ordering::Acquire) {
            return;
        }
        let events = std::mem::take(&mut self.preview);
        self.submit(Command::Send(events), "Sending report…");
    }
    pub fn record(&self, activity: Activity) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(Command::Record(activity));
        }
    }
    pub fn online(&self, on: bool) {
        self.online.store(on, Ordering::Release);
    }
    pub fn tick_flush(&mut self) {
        if self.enabled == Some(true)
            && !self.flushing
            && !self.busy
            && self.online.load(Ordering::Acquire)
        {
            self.flushing = self
                .tx
                .as_ref()
                .is_some_and(|tx| tx.send(Command::Flush).is_ok());
        }
    }
    pub fn poll(&mut self, in_settings: bool) -> bool {
        let Some(rx) = &self.rx else { return false };
        let update = match rx.try_recv() {
            Ok(v) => v,
            Err(mpsc::TryRecvError::Empty) => return false,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.rx = None;
                self.tx = None;
                self.busy = false;
                self.enabled = None;
                self.status = "Reporting unavailable. Restart the launcher.";
                return true;
            }
        };
        match update {
            Update::Mode(mode, status) => {
                self.enabled = mode;
                self.status = status;
            }
            Update::Preview(events) => {
                self.status = "";
                if in_settings && self.awaiting_preview {
                    self.preview = events;
                    if self.preview.is_empty() {
                        self.status = "Unable to prepare a safe report.";
                    }
                }
                self.awaiting_preview = false;
            }
            Update::Sent(message) => self.status = message,
            Update::Flushed => {
                self.flushing = false;
                return false;
            }
        }
        self.busy = false;
        true
    }
}

struct Worker {
    backend: Arc<dyn VelruBackend>,
    boot: String,
    mode: &'static str,
    uptime: Option<u64>,
    online: Arc<AtomicBool>,
    automatic: Arc<AtomicBool>,
    queue: TelemetryQueue,
    // Keep only current-session, typed operation results for an explicit preview.
    // No raw error strings, device identifiers, paths or custom URLs.
    download: Option<Activity>,
    failure: Option<Activity>,
}
impl Worker {
    fn new(
        backend: Arc<dyn VelruBackend>,
        mode: &'static str,
        online: Arc<AtomicBool>,
        automatic: Arc<AtomicBool>,
    ) -> Self {
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(generate_event_id);
        let failure = Path::new("/tmp/velru-xorg-failed")
            .exists()
            .then_some(Activity::Error {
                stage: "xorg_boot",
                code: ErrorCode::CommandFailed,
                release: None,
                elapsed: None,
            });
        Self {
            backend,
            boot,
            mode,
            online,
            automatic,
            uptime: read_boot_uptime_ms(),
            queue: TelemetryQueue::default(),
            download: None,
            failure,
        }
    }
    fn load(&mut self) -> Update {
        let Ok(state) = self.backend.telemetry_state() else {
            return Update::Mode(
                None,
                "Could not read the USB preference. Automatic reporting paused.",
            );
        };
        self.queue = state.queue;
        self.automatic.store(state.enabled, Ordering::Release);
        if state.enabled {
            self.enqueue(&Activity::Session);
            if let Some(e) = self.failure.clone() {
                self.enqueue(&e);
            }
        }
        Update::Mode(Some(state.enabled), "")
    }
    fn set(&mut self, on: bool) -> Update {
        self.automatic.store(false, Ordering::Release);
        self.queue = TelemetryQueue::default();
        if self.backend.set_telemetry(on).is_err() {
            return Update::Mode(None,"Could not confirm the USB setting. Automatic reporting paused. Retry before rebooting.");
        }
        self.automatic.store(on, Ordering::Release);
        if on {
            self.enqueue(&Activity::Session);
        }
        Update::Mode(
            Some(on),
            if on {
                "Automatic reporting enabled for this USB."
            } else {
                "Automatic reporting off. Pending reports cleared."
            },
        )
    }
    fn event(&self, a: &Activity) -> TelemetryEventV2 {
        let mut ev = TelemetryEventV2 {
            v: 2,
            event_id: String::new(),
            kind: "session".into(),
            source: "launcher".into(),
            app_version: env!("CARGO_PKG_VERSION").into(),
            boot_mode: Some(self.mode.into()),
            release_id: None,
            mirror_host: None,
            cache_hit: None,
            durations_ms: None,
            error: None,
            hw: sanitize_hardware_summary(self.backend.hardware_summary()),
        };
        let milestone = match a {
            Activity::Session => {
                ev.durations_ms = self.uptime.map(|ms| TelemetryDurations {
                    boot_to_ui_ms: Some(ms),
                    ..Default::default()
                });
                "session".into()
            }
            Activity::Download {
                release,
                mirror,
                elapsed,
                key,
            } => {
                ev.kind = "download".into();
                ev.release_id = Some(release.clone());
                ev.mirror_host = mirror.clone();
                ev.durations_ms = Some(TelemetryDurations {
                    total_ms: Some(*elapsed),
                    download_ms: Some(*elapsed),
                    ..Default::default()
                });
                format!("download:{key}")
            }
            Activity::BootConfirmed { release } => {
                ev.kind = "boot".into();
                ev.release_id = Some(release.clone());
                format!("boot:{release}")
            }
            Activity::Error {
                stage,
                code,
                release,
                elapsed,
            } => {
                ev.kind = "error".into();
                ev.release_id = release.clone();
                ev.durations_ms = elapsed.map(|ms| TelemetryDurations {
                    total_ms: Some(ms),
                    ..Default::default()
                });
                ev.error = Some(TelemetryErrorDetail {
                    stage: stage.to_string(),
                    code: code.label().into(),
                    subcode: None,
                    signature: code.user_summary().into(),
                });
                format!(
                    "error:{stage}:{}:{}",
                    code.label(),
                    release.as_deref().unwrap_or_default()
                )
            }
        };
        ev.event_id = milestone_id(&self.boot, &milestone);
        ev
    }
    fn preview(&self) -> Vec<TelemetryEventV2> {
        let mut events = vec![self.event(&Activity::Session)];
        for a in self.download.iter().chain(self.failure.iter()) {
            events.push(self.event(a));
        }
        if events
            .iter()
            .any(|ev| validate_telemetry_event_v2(ev).is_err())
        {
            return vec![];
        }
        events
    }
    fn record(&mut self, a: Activity) {
        if self.automatic.load(Ordering::Acquire) {
            self.enqueue(&a);
        }
        match a {
            Activity::Download { .. } => self.download = Some(a),
            Activity::Error { .. } => self.failure = Some(a),
            Activity::Session | Activity::BootConfirmed { .. } => {}
        }
    }
    fn enqueue(&mut self, a: &Activity) {
        let ev = self.event(a);
        if self
            .queue
            .enqueue(format!("{}:{}", ev.kind, ev.event_id), ev, now())
        {
            let _ = self.backend.telemetry_commit(self.queue.clone());
        }
    }
    fn send_once(&self, events: Vec<TelemetryEventV2>) -> &'static str {
        let mut sent = 0;
        for event in events {
            if !self.online.load(Ordering::Acquire) {
                return "Sending stopped. Check your connection and preview again.";
            }
            match self.backend.send_telemetry(&event) {
                Delivery::Accepted => sent += 1,
                Delivery::Duplicate => {}
                _ => return "Could not deliver the entire report. Preview again to retry.",
            }
        }
        if sent == 0 {
            "Already received. No duplicates counted."
        } else {
            "Report received. Your reporting preference is unchanged."
        }
    }
    fn flush(&mut self) {
        if self.queue.pending.is_empty() || !self.automatic.load(Ordering::Acquire) {
            return;
        }
        if !matches!(self.backend.telemetry_state(),Ok(state) if state.enabled) {
            return;
        }
        if self.backend.telemetry_commit(self.queue.clone()).is_err() {
            return;
        }
        for item in self.queue.pending.clone().into_iter().take(4) {
            if !self.online.load(Ordering::Acquire) || !self.automatic.load(Ordering::Acquire) {
                break;
            }
            let id = &item.event.event_id;
            match self.backend.send_telemetry(&item.event) {
                Delivery::Retry => self.queue.record_retry_failure(id),
                _ => self.queue.mark_acked(id),
            }
        }
        if self.automatic.load(Ordering::Acquire) {
            let _ = self.backend.telemetry_commit(self.queue.clone());
        }
    }
}

use crate::backend::Delivery;
fn read_boot_uptime_ms() -> Option<u64> {
    let raw = fs::read_to_string("/proc/uptime").ok()?;
    let secs: f64 = raw.split_whitespace().next()?.parse().ok()?;
    if secs.is_finite() && (0.0..86_400.0).contains(&secs) {
        Some((secs * 1000.0) as u64)
    } else {
        None
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use velru_core::download::JobRecord;
    use velru_core::error::VelruError;
    struct MockTelBackend {
        usb_state: std::sync::Mutex<velru_core::telemetry::TelemetryUsbState>,
        sent: std::sync::Mutex<Vec<TelemetryEventV2>>,
        commits: std::sync::Mutex<usize>,
    }

    impl VelruBackend for MockTelBackend {
        fn snapshot(&self) -> Result<SystemSnapshot, VelruError> {
            unreachable!()
        }
        fn reconcile_usb(&self) -> Result<velru_core::library::ReconcileOutcome, VelruError> {
            unreachable!()
        }
        fn verify_image(
            &self,
            _: &str,
        ) -> Result<velru_core::verification::ImageReceipt, VelruError> {
            unreachable!()
        }
        fn prepare_boot_plan(
            &self,
            _: &str,
            _: bool,
        ) -> Result<velru_core::handoff::BootPlan, VelruError> {
            unreachable!()
        }
        fn confirm_reboot(
            &self,
            _: &str,
            _: bool,
        ) -> Result<velru_core::handoff::BootPlan, VelruError> {
            unreachable!()
        }
        fn transfer_embedded_release(
            &self,
            _: &str,
            _: Option<&str>,
        ) -> Result<(JobRecord, velru_core::verification::ImageReceipt), VelruError> {
            unreachable!()
        }
        fn import_custom_url(
            &self,
            _: &str,
            _: Option<&str>,
            _: bool,
        ) -> Result<(JobRecord, velru_core::verification::ImageReceipt), VelruError> {
            unreachable!()
        }
        fn list_local_isos(&self) -> Result<Vec<String>, VelruError> {
            unreachable!()
        }
        fn import_local_iso(
            &self,
            _: &str,
            _: Option<&str>,
            _: bool,
        ) -> Result<(JobRecord, velru_core::verification::ImageReceipt), VelruError> {
            unreachable!()
        }
        fn cancel_job(&self, _: &str) -> Result<JobRecord, VelruError> {
            unreachable!()
        }
        fn transfer_progress(&self) -> Result<u64, VelruError> {
            unreachable!()
        }
        fn pause_active_transfer(&self) -> Result<(), VelruError> {
            unreachable!()
        }
        fn network_status(&self) -> Result<velru_core::model::NetworkStatusSummary, VelruError> {
            unreachable!()
        }
        fn connect_wifi(&self, _: &str, _: String) -> Result<(), VelruError> {
            unreachable!()
        }
        fn disconnect_wifi_or_offline(&self) -> Result<(), VelruError> {
            unreachable!()
        }
        fn apply_keyboard_layout(&self, _: &str) -> Result<String, VelruError> {
            unreachable!()
        }
        fn send_telemetry(&self, ev: &TelemetryEventV2) -> Delivery {
            self.sent.lock().unwrap().push(ev.clone());
            Delivery::Accepted
        }
        fn set_telemetry(&self, enabled: bool) -> Result<(), VelruError> {
            *self.usb_state.lock().unwrap() = velru_core::telemetry::TelemetryUsbState {
                enabled,
                queue: Default::default(),
            };
            Ok(())
        }
        fn telemetry_state(&self) -> Result<velru_core::telemetry::TelemetryUsbState, VelruError> {
            Ok(self.usb_state.lock().unwrap().clone())
        }
        fn telemetry_commit(&self, queue: TelemetryQueue) -> Result<(), VelruError> {
            self.usb_state.lock().unwrap().queue = queue;
            *self.commits.lock().unwrap() += 1;
            Ok(())
        }
    }

    #[test]
    fn full_preview_is_one_shot_and_auto_respects_preference_and_boot() {
        let mock = Arc::new(MockTelBackend {
            usb_state: Default::default(),
            sent: Default::default(),
            commits: Default::default(),
        });
        let make = || {
            Worker::new(
                mock.clone(),
                "toram",
                Arc::new(AtomicBool::new(true)),
                Arc::new(AtomicBool::new(false)),
            )
        };
        let mut worker = make();
        worker.load();
        worker.record(Activity::Download {
            release: "debian".into(),
            mirror: Some("example.org".into()),
            key: "private-job-id".into(),
            elapsed: 3200,
        });
        worker.record(Activity::Error {
            stage: "wifi",
            code: ErrorCode::NetworkOffline,
            release: None,
            elapsed: None,
        });
        let preview = worker.preview();
        assert_eq!(preview.len(), 3);
        assert!(preview[0].durations_ms.is_some());
        assert_eq!(
            preview[1].durations_ms.as_ref().unwrap().download_ms,
            Some(3200)
        );
        assert!(!serde_json::to_string(&preview)
            .unwrap()
            .contains("private-job-id"));
        assert_eq!(preview[2].error.as_ref().unwrap().stage, "wifi");
        assert_eq!(*mock.commits.lock().unwrap(), 0);
        assert!(mock.sent.lock().unwrap().is_empty());
        worker.send_once(preview.clone());
        assert_eq!(*mock.sent.lock().unwrap(), preview);
        assert!(!mock.telemetry_state().unwrap().enabled);
        assert_eq!(*mock.commits.lock().unwrap(), 0);
        worker.set(true);
        let mut next = make();
        next.load();
        assert_eq!(next.queue.pending.len(), 1);
        assert_eq!(next.queue.pending[0].event.event_id, preview[0].event_id);
        next.boot = "different-boot".into();
        next.load();
        assert_eq!(next.queue.pending.len(), 2);
        next.online.store(false, Ordering::Release);
        next.flush();
        assert_eq!(mock.sent.lock().unwrap().len(), 3);
        next.set(false);
        assert!(mock.telemetry_state().unwrap().queue.pending.is_empty());
        assert!(!mock.telemetry_state().unwrap().enabled);
    }
}
