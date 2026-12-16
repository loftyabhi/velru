#![deny(unsafe_code)]

use std::env;
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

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
}

fn handle_client(mut stream: UnixStream, state: &Arc<Mutex<DaemonState>>) {
    let expected_uid = current_effective_uid();
    match peer_credentials(&stream) {
        Ok(creds) if creds.uid == expected_uid || creds.uid == 0 => {}
        Ok(_) | Err(_) => return,
    }
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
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

    match req {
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
    if let Ok(bytes) = serde_json::to_vec(&resp) {
        let _ = stream.write_all(&bytes);
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let once = args.iter().any(|a| a == "--once");
    let mut socket_path = PathBuf::from(DEFAULT_HEALTH_SOCKET);
    let mut usb_mount: Option<PathBuf> = None;
    let mut boot_mode = "normal".to_string();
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
    }));

    if once {
        let sample = sample_proc_health(usb_mount.as_deref());
        let mut guard = state.lock().unwrap();
        let decision = guard.supervisor.evaluate(&sample, Instant::now());
        guard.last_status = decision.status;
        println!("{}", serde_json::to_string_pretty(&decision).unwrap());
        return;
    }

    let _ = std::fs::remove_file(&socket_path);
    if let Ok(listener) = UnixListener::bind(&socket_path) {
        let ipc_state = Arc::clone(&state);
        thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                handle_client(conn, &ipc_state);
            }
        });
    }

    let app_version = env!("CARGO_PKG_VERSION");
    loop {
        let sample = sample_proc_health(usb_mount.as_deref());
        let sleep_ms = {
            let mut guard = state.lock().unwrap();
            let decision = guard.supervisor.evaluate(&sample, Instant::now());
            guard.last_status = decision.status;
            let kcat = sample.kernel_category;
            let alerts = decision.alerts.clone();
            for alert in &alerts {
                let ev = alert_to_telemetry_v3(
                    alert,
                    app_version,
                    &boot_mode,
                    "idle",
                    kcat,
                    decision.recommended_sample_interval_ms,
                );
                let _ = guard.v3_queue.enqueue(ev);
            }
            decision.recommended_sample_interval_ms
        };
        thread::sleep(Duration::from_millis(sleep_ms));
    }
}
