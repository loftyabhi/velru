#![deny(unsafe_code)]

use std::env;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use velru_core::download::TransferStage;
use velru_core::ipc::{HelperPayload, HelperRequest};
use velru_linux::health::{HealthSample, KernelCategory};
use velru_linux::{LinuxHelperClient, DEFAULT_HELPER_SOCKET};

use velru_core::error::ErrorCode;
use velru_core::telemetry::TelemetryV3Queue;
use velru_linux::health::{
    alert_to_telemetry_v3, parse_health_ipc_request, sample_proc_health, HealthConfig,
    HealthIpcRequest, HealthIpcResponse, HealthStatus, HealthSupervisor, DEFAULT_HEALTH_SOCKET,
};
use velru_linux::peer_cred::{current_effective_uid, peer_credentials};

struct DaemonState {
    supervisor: HealthSupervisor,
    last_status: HealthStatus,
    v3_queue: TelemetryV3Queue,
    last_gui: Option<Instant>,
}

fn handle_client(stream: UnixStream, state: &Arc<Mutex<DaemonState>>) {
    let expected_uid = current_effective_uid();
    match peer_credentials(&stream) {
        Ok(creds) if creds.uid == expected_uid || creds.uid == 0 => {}
        Ok(_) | Err(_) => return,
    }
    let mut stream = velru_linux::ipc::control_io(&stream, Duration::from_secs(2));
    let req = match parse_health_ipc_request(&mut stream) {
        Ok(r) => r,
        Err(err) => {
            let resp = HealthIpcResponse::Error {
                code: err.code,
                message: err.message,
            };
            if let Ok(bytes) = serde_json::to_vec(&resp) {
                let _ = stream.write_all(&bytes);
            }
            return;
        }
    };

    let mut guard = match state.lock() {
        Ok(g) => g,
        Err(_) => {
            let resp = HealthIpcResponse::Error {
                code: ErrorCode::Io,
                message: "Supervisor state lock poisoned".to_string(),
            };
            if let Ok(bytes) = serde_json::to_vec(&resp) {
                let _ = stream.write_all(&bytes);
            }
            return;
        }
    };

    guard.last_gui = Some(Instant::now());
    match req {
        HealthIpcRequest::Delivered { ref event_id } => {
            guard.v3_queue.pending.retain(|e| e.event_id != *event_id)
        }
        HealthIpcRequest::Status => {}
        HealthIpcRequest::AckAlerts => guard.supervisor.acknowledge_alerts(),
        HealthIpcRequest::SetOfflineMode { offline } => guard.v3_queue.set_offline(offline),
        HealthIpcRequest::SetTelemetryConsent { enabled } => guard.v3_queue.set_consent(enabled),
        HealthIpcRequest::PreviewTelemetryV3 => {}
    }

    let preview_v3 = if matches!(req, HealthIpcRequest::PreviewTelemetryV3) {
        guard.v3_queue.preview_json().unwrap_or_default()
    } else {
        Vec::new()
    };

    let resp = HealthIpcResponse::Ok {
        health_status: guard.last_status,
        alerts: guard.supervisor.active_alerts().to_vec(),
        offline_mode: guard.v3_queue.offline_mode,
        telemetry_consent: guard.v3_queue.consent_enabled,
        queued_v3: guard.v3_queue.pending.len(),
        preview_v3,
    };
    drop(guard);
    if let Ok(bytes) = serde_json::to_vec(&resp) {
        let _ = stream.write_all(&bytes);
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let once = args.iter().any(|a| a == "--once");
    let mut socket_path = PathBuf::from(DEFAULT_HEALTH_SOCKET);
    let mut usb_mount: Option<PathBuf> = None;
    let mut boot_mode = if std::fs::read_to_string("/proc/cmdline")
        .unwrap_or_default()
        .split_whitespace()
        .any(|a| a == "toram")
    {
        "toram"
    } else {
        "normal"
    }
    .to_string();
    let mut consent = false;
    let mut offline = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" if i + 1 < args.len() => {
                socket_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--usb-mount" if i + 1 < args.len() => {
                usb_mount = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--boot-mode" if i + 1 < args.len() => {
                boot_mode = args[i + 1].clone();
                i += 2;
            }
            "--telemetry-consent" => {
                consent = true;
                i += 1;
            }
            "--offline" => {
                offline = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let mut v3_queue = TelemetryV3Queue::default();
    v3_queue.set_consent(consent);
    v3_queue.set_offline(offline);

    let state = Arc::new(Mutex::new(DaemonState {
        supervisor: HealthSupervisor::new(HealthConfig::default()),
        last_status: HealthStatus::Unknown,
        v3_queue,
        last_gui: None,
    }));

    if once {
        let sample = sample_proc_health(usb_mount.as_deref());
        let mut guard = state.lock().unwrap();
        let decision = guard.supervisor.evaluate(&sample, Instant::now());
        guard.last_status = decision.status;
        println!("{}", serde_json::to_string_pretty(&decision).unwrap());
        return;
    }

    // RuntimeDirectory is removed by systemd on stop. Never unlink an arbitrary CLI path.
    let listener = UnixListener::bind(socket_path).expect("Cannot bind private health socket");
    let ipc_state = Arc::clone(&state);
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            handle_client(conn, &ipc_state);
        }
    });
    let helper = LinuxHelperClient::new(DEFAULT_HELPER_SOCKET);
    let mut progress = Progress::default();
    let mut previous = Vec::new();
    loop {
        let mut sample = sample_proc_health(usb_mount.as_deref());
        let now = Instant::now();
        let phase = progress.observe(&helper, &mut sample, now);
        let decision = {
            let mut guard = state.lock().unwrap();
            sample.gui_alive = guard
                .last_gui
                .map(|last| last.elapsed() < Duration::from_secs(15));
            if sample.gui_alive == Some(false) {
                guard.v3_queue.set_consent(false);
                guard.v3_queue.set_offline(true);
            }
            let decision = guard.supervisor.evaluate(&sample, now);
            guard.last_status = decision.status;
            decision
        };
        let hold = decision.pause_new_work || decision.throttle_background;
        let mut pause = decision.cooperative_cancel_job_id;
        if decision.stop_usb_writes
            && sample.in_safe_checkpoint
            && !sample.commit_or_power_unresolved
        {
            pause = sample.active_job_id;
        }
        let attempted = hold || pause.is_some();
        let delivered = attempted && pulse(&helper, hold, pause).is_some();
        {
            let mut guard = state.lock().unwrap();
            for alert in &decision.alerts {
                if previous.contains(&alert.incident_type) {
                    continue;
                }
                let mut ev = alert_to_telemetry_v3(
                    alert,
                    env!("CARGO_PKG_VERSION"),
                    &boot_mode,
                    phase,
                    sample.kernel_category,
                    decision.recommended_sample_interval_ms,
                );
                // An acknowledgement is not proof a blocked writer finished syncing.
                ev.outcome = if attempted && !delivered {
                    "unknown"
                } else {
                    "observed"
                }
                .into();
                let _ = guard.v3_queue.enqueue(ev);
            }
            // A pre-consent or offline incident must not be backfilled later.
            previous = decision
                .alerts
                .iter()
                .map(|a| a.incident_type.clone())
                .collect();
        }
        thread::sleep(Duration::from_millis(
            decision.recommended_sample_interval_ms,
        ));
    }
}

fn pulse(
    helper: &LinuxHelperClient,
    hold: bool,
    pause_job_id: Option<String>,
) -> Option<HelperPayload> {
    helper
        .call_with_timeout(
            HelperRequest::HealthPulse { hold, pause_job_id },
            Duration::from_millis(500),
        )
        .ok()
}

#[derive(Default)]
struct Progress {
    last_heartbeat: Option<Instant>,
    last: Option<(Option<String>, u64, u64, u64)>,
    changed: Option<Instant>,
    mounted: bool,
}

impl Progress {
    fn heartbeat_age(&self, now: Instant) -> Option<u64> {
        self.last_heartbeat
            .map(|last| now.saturating_duration_since(last).as_millis() as u64)
    }

    fn observe(
        &mut self,
        helper: &LinuxHelperClient,
        s: &mut HealthSample,
        now: Instant,
    ) -> &'static str {
        let Some(HelperPayload::Health {
            snapshot,
            received,
            written,
            durable,
            http_pct,
            ipc_pct,
            power_pending,
            kernel,
            free_mib,
            ..
        }) = pulse(helper, false, None)
        else {
            s.helper_heartbeat_age_ms = self.heartbeat_age(Instant::now());
            return "idle";
        };
        self.last_heartbeat = Some(Instant::now());
        s.helper_heartbeat_age_ms = Some(0);
        s.ipc_occupancy_pct = Some(ipc_pct);
        s.http_worker_occupancy_pct = Some(http_pct);
        s.kernel_category = match kernel.as_deref() {
            Some("c2h") => KernelCategory::C2h,
            Some("gpu_reset") => KernelCategory::GpuReset,
            Some("usb_io") => KernelCategory::UsbIo,
            Some("oom") => KernelCategory::Oom,
            _ => KernelCategory::None,
        };
        s.in_commit_boundary = matches!(
            snapshot.stage,
            TransferStage::Verifying | TransferStage::Publishing
        );
        s.commit_or_power_unresolved = power_pending || s.in_commit_boundary;
        s.in_safe_checkpoint = snapshot.stage == TransferStage::Downloading && !power_pending;
        if s.in_safe_checkpoint {
            s.active_job_id = snapshot.job_id.clone();
        }
        let point = (s.active_job_id.clone(), received, written, durable);
        if self.last.as_ref() != Some(&point) || !s.in_safe_checkpoint {
            self.changed = Some(now);
        }
        self.last = Some(point);
        if self
            .changed
            .is_some_and(|t| now.duration_since(t) > Duration::from_secs(15))
        {
            s.http_stalled = received == written && written == durable;
            s.usb_progress_stalled = received > written
                || (written > durable && s.psi_io.is_some_and(|p| p.some_avg10 > 40.));
        }
        // Never stat a slow mount from the sampler. Correlate the helper's
        // last verified capacity with the kernel mount and device lifetime.
        let mut raw = String::new();
        if std::fs::File::open("/proc/self/mountinfo")
            .and_then(|f| f.take(131072).read_to_string(&mut raw))
            .is_ok()
            && raw.len() < 131072
        {
            let mount = raw
                .lines()
                .find(|l| l.split_whitespace().nth(4) == Some("/run/velru/data"));
            if let Some(line) = mount {
                let mut fields = line.split_whitespace();
                if let Some(dev) = fields.nth(2) {
                    self.mounted = true;
                    s.usb_present = Some(std::path::Path::new("/sys/dev/block").join(dev).exists());
                    s.usb_writable = fields.nth(2).map(|opts| opts.split(',').any(|o| o == "rw"));
                    s.usb_free_mib = free_mib;
                }
            } else if self.mounted && s.in_safe_checkpoint {
                s.usb_present = Some(false);
            }
        }
        match snapshot.stage {
            TransferStage::Verifying => "verifying",
            TransferStage::Publishing => "publishing",
            TransferStage::Downloading => "downloading",
            TransferStage::Connecting | TransferStage::Preflight => "preflight",
            _ => "idle",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use velru_core::telemetry::TelemetryEventV3;

    #[test]
    fn missed_pulses_age_from_last_success() {
        let now = Instant::now();
        let mut progress = Progress::default();
        assert_eq!(progress.heartbeat_age(now), None);
        progress.last_heartbeat = Some(now);
        assert_eq!(
            progress.heartbeat_age(now + Duration::from_secs(9)),
            Some(9000)
        );
    }

    fn round_trip(state: &Arc<Mutex<DaemonState>>, request: HealthIpcRequest) -> HealthIpcResponse {
        let (mut client, server) = UnixStream::pair().unwrap();
        client
            .write_all(&serde_json::to_vec(&request).unwrap())
            .unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        handle_client(server, state);
        serde_json::from_reader(client).unwrap()
    }

    #[test]
    fn incident_preview_and_acknowledgement_over_local_socket() {
        let state = Arc::new(Mutex::new(DaemonState {
            supervisor: HealthSupervisor::new(HealthConfig::default()),
            last_status: HealthStatus::Unknown,
            v3_queue: TelemetryV3Queue::default(),
            last_gui: None,
        }));
        let mut sample = sample_proc_health(None);
        sample.usb_present = Some(false);
        let decision = state
            .lock()
            .unwrap()
            .supervisor
            .evaluate(&sample, Instant::now());
        let alert = decision
            .alerts
            .iter()
            .find(|a| a.incident_type == "usb_disconnect")
            .unwrap();
        let event = alert_to_telemetry_v3(
            alert,
            env!("CARGO_PKG_VERSION"),
            "normal",
            "idle",
            KernelCategory::None,
            100,
        );
        assert!(!state
            .lock()
            .unwrap()
            .v3_queue
            .enqueue(event.clone())
            .unwrap());
        round_trip(
            &state,
            HealthIpcRequest::SetTelemetryConsent { enabled: true },
        );
        round_trip(&state, HealthIpcRequest::SetOfflineMode { offline: true });
        assert!(!state
            .lock()
            .unwrap()
            .v3_queue
            .enqueue(event.clone())
            .unwrap());
        round_trip(&state, HealthIpcRequest::SetOfflineMode { offline: false });
        assert!(state
            .lock()
            .unwrap()
            .v3_queue
            .enqueue(event.clone())
            .unwrap());
        let HealthIpcResponse::Ok { preview_v3, .. } =
            round_trip(&state, HealthIpcRequest::PreviewTelemetryV3)
        else {
            panic!()
        };
        assert_eq!(
            serde_json::from_str::<TelemetryEventV3>(&preview_v3[0]).unwrap(),
            event
        );
        assert!(matches!(
            round_trip(
                &state,
                HealthIpcRequest::Delivered {
                    event_id: event.event_id
                }
            ),
            HealthIpcResponse::Ok { queued_v3: 0, .. }
        ));
    }
}
