//! Session-only incident reporting. The monitor itself has no network access.
use std::{
    io::{Read, Write},
    net::Shutdown,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};
use velru_core::telemetry::{validate_telemetry_event_v3, TelemetryEventV3, TELEMETRY_V3_URL};
use velru_linux::{
    current_effective_uid,
    health::{HealthIpcRequest as Request, HealthIpcResponse as Response, DEFAULT_HEALTH_SOCKET},
    peer_credentials,
};

fn exchange(request: Request) -> Option<Response> {
    let socket = velru_linux::ipc::connect_local(Path::new(DEFAULT_HEALTH_SOCKET)).ok()?;
    if peer_credentials(&socket).ok()?.uid != current_effective_uid() {
        return None;
    }
    let mut io = velru_linux::ipc::control_io(&socket, Duration::from_secs(1));
    io.write_all(&serde_json::to_vec(&request).ok()?).ok()?;
    socket.shutdown(Shutdown::Write).ok()?;
    let mut result = Vec::new();
    io.take(65536).read_to_end(&mut result).ok()?;
    match serde_json::from_slice(&result).ok()? {
        ok @ Response::Ok { .. } => Some(ok),
        _ => None,
    }
}

fn reviewed(body: &str) -> Option<TelemetryEventV3> {
    let event: TelemetryEventV3 = serde_json::from_str(body).ok()?;
    validate_telemetry_event_v3(&event).ok()?;
    (serde_json::to_string_pretty(&event).ok()? == body).then_some(event)
}

fn deliver(body: &str, gate: &AtomicBool) -> Option<&'static str> {
    let event = reviewed(body)?;
    let post = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(5))
        .build()
        .post(TELEMETRY_V3_URL)
        .set("Content-Type", "application/json")
        .set("User-Agent", "Velru");
    if !gate.load(Ordering::SeqCst) {
        return None;
    }
    match post.send_bytes(body.as_bytes()) {
        Ok(r) if matches!(r.status(), 200 | 204) => (),
        Err(ureq::Error::Status(409, _)) => (),
        Err(ureq::Error::Status(429, _)) => return Some("Rate limited. Try again later."),
        _ => return Some("Delivery failed. Check your connection."),
    }
    exchange(Request::Delivered {
        event_id: event.event_id,
    })?;
    Some("Incident received.")
}
type PollResult = Option<(String, String, Option<&'static str>)>;
#[derive(Default)]
pub struct Panel {
    pub enabled: bool,
    pub preview: String,
    pub alert: String,
    pub status: String,
    gate: Arc<AtomicBool>,
    next: Option<Instant>,
    rx: Option<mpsc::Receiver<PollResult>>,
    online: bool,
    send: bool,
}
impl Panel {
    pub fn set(&mut self, enabled: bool) {
        self.gate.store(false, Ordering::SeqCst);
        self.gate = Arc::new(AtomicBool::new(enabled && self.online));
        self.enabled = enabled;
        self.send = false;
        self.preview.clear();
        self.next = None;
        self.status.clear();
    }
    pub fn offline(&mut self) {
        self.online = false;
        self.set(self.enabled)
    }
    pub fn send(&mut self) {
        if self.enabled && self.online && !self.preview.is_empty() {
            self.send = true;
            self.next = None;
        }
    }
    pub fn poll(&mut self, online: bool) -> bool {
        if self.online != online {
            self.online = online;
            self.set(self.enabled)
        }
        if let Some(rx) = &self.rx {
            let result = match rx.try_recv() {
                Err(mpsc::TryRecvError::Empty) => return false,
                r => r.ok().flatten(),
            };
            self.rx = None;
            if self.next.is_some() {
                if let Some((alert, preview, message)) = result {
                    self.alert = alert;
                    self.preview = preview;
                    if let Some(msg) = message {
                        self.status = msg.into()
                    } else if self.status == "Monitor unavailable" {
                        self.status.clear()
                    }
                } else {
                    self.preview.clear();
                    self.alert.clear();
                    self.status = "Monitor unavailable".into()
                }
                return true;
            }
        }
        if self.next.is_some_and(|t| Instant::now() < t) {
            return false;
        }
        let enabled = self.enabled;
        let gate = self.gate.clone();
        let payload = std::mem::take(&mut self.send).then(|| self.preview.clone());
        let (tx, rx) = mpsc::channel();
        self.next = Some(Instant::now() + Duration::from_secs(3));
        self.rx = Some(rx);
        let _ = std::thread::Builder::new()
            .name("health-panel".into())
            .spawn(move || {
                let result = (|| {
                    exchange(Request::SetOfflineMode { offline: !online })?;
                    exchange(Request::SetTelemetryConsent { enabled })?;
                    let mut message = None;
                    loop {
                        let Response::Ok {
                            alerts,
                            preview_v3,
                            offline_mode,
                            telemetry_consent,
                            ..
                        } = exchange(Request::PreviewTelemetryV3)?
                        else {
                            return None;
                        };
                        let preview = preview_v3
                            .into_iter()
                            .next()
                            .filter(|p| {
                                enabled
                                    && online
                                    && telemetry_consent
                                    && !offline_mode
                                    && reviewed(p).is_some()
                            })
                            .unwrap_or_default();
                        if message.is_none()
                            && !preview.is_empty()
                            && payload.as_ref() == Some(&preview)
                        {
                            message = Some(deliver(&preview, &gate)?);
                            continue;
                        }
                        let alert = alerts
                            .last()
                            .map(|a| format!("{} · {}", a.incident_type, a.recommended_action))
                            .unwrap_or_default();
                        return Some((alert, preview, message));
                    }
                })();
                let _ = tx.send(result);
            });
        false
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offline_and_withdraw_revoke_pending_send() {
        let mut panel = Panel {
            online: true,
            ..Default::default()
        };
        panel.set(true);
        for withdraw in [false, true] {
            panel.online = true;
            panel.set(true);
            let gate = panel.gate.clone();
            panel.preview = "payload".into();
            panel.send();
            assert!(panel.send);
            if withdraw {
                panel.set(false)
            } else {
                panel.offline()
            }
            assert!(!gate.load(Ordering::SeqCst) && !panel.send && panel.preview.is_empty());
        }
        assert!(reviewed(r#"{"private":"data"}"#).is_none());
    }
}
