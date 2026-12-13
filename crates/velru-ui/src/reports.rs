//! Optional one-shot reports. No background discovery, retries or persistent queue.
use crate::backend::SystemSnapshot;
use std::fs::File;
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use velru_core::download::JobState;
use velru_core::verification::{is_valid_sha256_hex, TrustTier};

const URL: &str = "https://velru-telemetry.pdfworker.workers.dev/v1/events";
const SESSION_MARK: &str = "/tmp/velru-session-reported";
const MAX_REPORTS: u8 = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Session,
    Download,
}

impl Kind {
    fn body(self, bytes: [u8; 16]) -> String {
        let kind = match self {
            Self::Session => "session",
            Self::Download => "download",
        };
        let id = u128::from_be_bytes(bytes);
        format!(r#"{{"v":1,"kind":"{kind}","id":"{id:032x}"}}"#)
    }
}

pub(crate) struct Reports {
    started: u64,
    pending: Option<(Kind, String)>,
    session_used: bool,
    available_download: bool,
    last_receipt: u64,
    sent: u8,
    sender: Option<std::thread::JoinHandle<()>>,
}

impl Reports {
    pub fn new() -> Self {
        let started = now();
        Self {
            started,
            pending: None,
            session_used: false,
            available_download: false,
            last_receipt: started,
            sent: 0,
            sender: None,
        }
    }

    pub fn live(s: &SystemSnapshot) -> bool {
        s.helper_connected
            && s.doctor.status.verified_usb.is_some()
            && s.doctor.status.preflight.safe_to_operate
    }

    // Only a new, completed job with its matching receipt qualifies. No
    // historical imports, simulated progress or filenames enter the report.
    pub fn refresh(&mut self, s: &SystemSnapshot) {
        if !Self::live(s) {
            self.withdraw();
            self.available_download = false;
            return;
        }
        for r in &s.library {
            if r.verified_at_unix > self.last_receipt
                && r.verified_at_unix <= now()
                && r.trust_tier == TrustTier::PublisherVerified
                && is_valid_sha256_hex(&r.actual_sha256)
                && s.jobs.iter().any(|j| {
                    j.created_at_unix >= self.started
                        && j.created_at_unix <= r.verified_at_unix
                        && j.state == JobState::Ready
                        && j.release_id == r.release_id
                        && j.generated_image_name.as_ref() == Some(&r.generated_name)
                        && j.expected_sha256.as_ref() == Some(&r.actual_sha256)
                        && j.durable_offset == r.size_bytes
                        && r.size_bytes > 0
                })
            {
                self.last_receipt = r.verified_at_unix;
                self.available_download = true;
            }
        }
    }

    pub fn preview(&mut self, download: bool) {
        self.withdraw();
        if self.sent >= MAX_REPORTS || self.sender.as_ref().is_some_and(|t| !t.is_finished()) {
            return;
        }
        let kind = match download {
            true if self.available_download => Kind::Download,
            false if !self.session_used && !std::path::Path::new(SESSION_MARK).exists() => {
                Kind::Session
            }
            _ => return,
        };
        let mut random = [0; 16];
        if File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut random))
            .is_ok()
        {
            self.pending = Some((kind, kind.body(random)));
        }
    }

    pub fn body(&self) -> &str {
        self.pending.as_ref().map_or("", |(_, body)| body)
    }

    pub fn withdraw(&mut self) {
        self.pending = None;
    }

    pub fn send_once(&mut self) -> bool {
        let Some((kind, body)) = self.pending.take() else {
            return false;
        };
        match kind {
            Kind::Session => {
                // Atomic empty flag on the live environment's volatile filesystem.
                // A pre-existing file only suppresses reporting.
                if File::options()
                    .write(true)
                    .create_new(true)
                    .open(SESSION_MARK)
                    .is_err()
                {
                    return false;
                }
                self.session_used = true;
            }
            Kind::Download => self.available_download = false,
        }
        self.sent += 1;
        self.sender = std::thread::Builder::new()
            .spawn(move || {
                let _ = ureq::AgentBuilder::new()
                    .redirects(0)
                    .timeout(Duration::from_secs(5))
                    .build()
                    .post(URL)
                    .set("Content-Type", "application/json")
                    .set("User-Agent", "Velru")
                    .send_bytes(body.as_bytes());
            })
            .ok();
        self.sender.is_some()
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
    #[test]
    fn canonical_payload_and_no_implicit_send() {
        assert_eq!(
            Kind::Session.body([0; 16]),
            r#"{"v":1,"kind":"session","id":"00000000000000000000000000000000"}"#
        );
        let mut reports = Reports::new();
        assert!(!reports.send_once());
        reports.preview(true);
        assert!(reports.body().is_empty());
        reports.available_download = true;
        reports.preview(true);
        let payload: serde_json::Value = serde_json::from_str(reports.body()).unwrap();
        assert_eq!(payload.as_object().unwrap().len(), 3);
        assert_eq!(payload["kind"], "download");
        assert_eq!(payload["id"].as_str().unwrap().len(), 32);
        reports.withdraw();
        assert!(!reports.send_once());
        assert!(reports.sender.is_none());
        reports.sent = MAX_REPORTS;
        reports.preview(true);
        assert!(reports.body().is_empty());
    }
}
