//! Shared privacy-safe telemetry schema, PII scrubbing, consent preferences, and bounded dedup queue (`P17`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{ErrorCode, VelruError};

/// Managed relative paths on verified Velru USB storage (`ALLOWED_TOP_DIRS` includes `state/`).
pub const TELEMETRY_PREF_REL: &str = "state/telemetry.json";
pub const TELEMETRY_QUEUE_REL: &str = "state/telemetry-queue.json";
pub const TELEMETRY_V3_QUEUE_REL: &str = "state/telemetry-v3-queue.json";
/// Public Cloudflare Worker v2 ingestion endpoint.
pub const TELEMETRY_V2_URL: &str = "https://velru-telemetry.pdfworker.workers.dev/v2/events";
/// Public Cloudflare Worker v3 health-supervisor ingestion endpoint.
pub const TELEMETRY_V3_URL: &str = "https://velru-telemetry.pdfworker.workers.dev/v3/events";

pub const MAX_TELEMETRY_EVENT_BYTES: usize = 4096;
pub const MAX_TELEMETRY_V3_BYTES: usize = 2048;
pub const MAX_QUEUE_EVENTS: usize = 24;
pub const MAX_V3_RAM_QUEUE: usize = 16;
pub const MAX_SENT_MILESTONES: usize = 64;
pub const MAX_TELEMETRY_ATTEMPTS: u8 = 5;

/// User telemetry preference written once on USB creation by `velru-flasher`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryPreference {
    pub schema_version: u32,
    pub enabled: bool,
    pub updated_at_unix: u64,
}

/// Coarse, strictly PII-free hardware and host summary shared cleanly across Flasher and Launcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryHardwareSummary {
    pub os_family: String,
    pub os_label: String,
    pub arch: String,
    pub cpu_vendor: String,
    pub cpu_model: String,
    pub cpu_cores: u16,
    pub gpu_pci_id: Option<String>,
    pub gpu_driver: String,
    pub display_backend: String,
    pub board_vendor: String,
    pub board_model: String,
    pub ram_gib: u16,
    pub storage_classes: Vec<String>,
    pub wifi_chipset: Option<String>,
    pub firmware: String,
    pub secure_boot: String,
    pub usb_bus_speed: String,
    pub usb_size_bucket: String,
}

impl Default for TelemetryHardwareSummary {
    fn default() -> Self {
        Self {
            os_family: "unknown".to_string(),
            os_label: "unknown".to_string(),
            arch: std::env::consts::ARCH.to_string(),
            cpu_vendor: "unknown".to_string(),
            cpu_model: "unknown".to_string(),
            cpu_cores: 0,
            gpu_pci_id: None,
            gpu_driver: "unknown".to_string(),
            display_backend: "unknown".to_string(),
            board_vendor: "unknown".to_string(),
            board_model: "unknown".to_string(),
            ram_gib: 0,
            storage_classes: Vec::new(),
            wifi_chipset: None,
            firmware: "unknown".to_string(),
            secure_boot: "unknown".to_string(),
            usb_bus_speed: "unknown".to_string(),
            usb_size_bucket: "unknown".to_string(),
        }
    }
}

/// Bounded timing benchmarks in milliseconds across Flasher and Launcher workflows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryDurations {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provision_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_to_ui_ms: Option<u64>,
}

/// Sanitized structured error report without IP, MAC, user paths, or raw logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryErrorDetail {
    pub stage: String,
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subcode: Option<String>,
    pub signature: String,
}

/// Versioned PII-free telemetry & error event payload sent to `POST /v2/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryEventV2 {
    pub v: u32,
    pub event_id: String,
    pub kind: String,
    pub source: String,
    pub app_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mirror_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_hit: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub durations_ms: Option<TelemetryDurations>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<TelemetryErrorDetail>,
    pub hw: TelemetryHardwareSummary,
}

/// Pending queue entry pairing a stable idempotent `event_id` with a client dedup `milestone_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueuedTelemetryEvent {
    pub milestone_key: String,
    pub event: TelemetryEventV2,
    pub attempts: u8,
    pub queued_at_unix: u64,
}

/// Persistent client-side deduplication queue (`state/telemetry-queue.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryQueue {
    pub schema_version: u32,
    pub pending: Vec<QueuedTelemetryEvent>,
    pub sent_milestones: Vec<String>,
}

impl Default for TelemetryQueue {
    fn default() -> Self {
        Self {
            schema_version: 1,
            pending: Vec::new(),
            sent_milestones: Vec::new(),
        }
    }
}

impl TelemetryQueue {
    /// Add an event once per `milestone_key` / `event_id`; returns true if newly queued.
    pub fn enqueue(
        &mut self,
        milestone_key: impl Into<String>,
        event: TelemetryEventV2,
        now_unix: u64,
    ) -> bool {
        let key = sanitize_telemetry_text(&milestone_key.into(), 80);
        if key.is_empty() || validate_telemetry_event_v2(&event).is_err() {
            return false;
        }
        if self.sent_milestones.iter().any(|k| k == &key)
            || self
                .pending
                .iter()
                .any(|q| q.milestone_key == key || q.event.event_id == event.event_id)
        {
            return false;
        }
        if self.pending.len() >= MAX_QUEUE_EVENTS {
            self.pending.remove(0);
        }
        self.pending.push(QueuedTelemetryEvent {
            milestone_key: key,
            event,
            attempts: 0,
            queued_at_unix: now_unix,
        });
        true
    }

    /// Mark an event delivered (or permanently rejected/duplicate) and remember its milestone key.
    pub fn mark_acked(&mut self, event_id: &str) {
        if let Some(pos) = self
            .pending
            .iter()
            .position(|q| q.event.event_id == event_id)
        {
            let removed = self.pending.remove(pos);
            if !self
                .sent_milestones
                .iter()
                .any(|k| k == &removed.milestone_key)
            {
                if self.sent_milestones.len() >= MAX_SENT_MILESTONES {
                    self.sent_milestones.remove(0);
                }
                self.sent_milestones.push(removed.milestone_key);
            }
        }
    }

    /// Increment attempt counter on transient send failure; drop once `MAX_TELEMETRY_ATTEMPTS` is reached.
    pub fn record_retry_failure(&mut self, event_id: &str) {
        if let Some(pos) = self
            .pending
            .iter()
            .position(|q| q.event.event_id == event_id)
        {
            self.pending[pos].attempts = self.pending[pos].attempts.saturating_add(1);
            if self.pending[pos].attempts >= MAX_TELEMETRY_ATTEMPTS {
                self.pending.remove(pos);
            }
        }
    }
}

/// Snapshot of the verified USB's telemetry opt-in/out flag and pending queue.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryUsbState {
    pub enabled: bool,
    pub queue: TelemetryQueue,
}

/// Validate 32 lowercase hex `event_id`.
pub fn is_valid_event_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate `xxxx:xxxx` lowercase PCI vendor:device hex pair.
pub fn is_valid_pci_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    bytes.len() == 9
        && bytes[4] == b':'
        && bytes[..4]
            .iter()
            .chain(&bytes[5..])
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// Normalize a PCI hex value (`"0x1002"` + `"0x731f"` -> `"1002:731f"`).
pub fn normalize_pci_id(vendor_hex: &str, device_hex: &str) -> Option<String> {
    let v = vendor_hex
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase();
    let d = device_hex
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase();
    let pair = format!("{v}:{d}");
    is_valid_pci_id(&pair).then_some(pair)
}

/// Round RAM KiB into stable GiB buckets to prevent exact-byte fingerprinting.
pub fn round_ram_gib(total_kib: u64) -> u16 {
    let gib = total_kib / (1024 * 1024);
    if gib == 0 {
        return 1;
    }
    match gib {
        1..=2 => 2,
        3..=4 => 4,
        5..=8 => 8,
        9..=16 => 16,
        17..=32 => 32,
        33..=64 => 64,
        _ => 128,
    }
}

/// Bucket USB disk capacity cleanly without exposing exact partition geometry.
pub fn usb_size_bucket(size_bytes: Option<u64>) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    match size_bytes {
        None | Some(0) => "unknown".to_string(),
        Some(b) if b < 8 * GIB => "4g".to_string(),
        Some(b) if b < 16 * GIB => "8g".to_string(),
        Some(b) if b < 32 * GIB => "16g".to_string(),
        Some(b) if b < 64 * GIB => "32g".to_string(),
        Some(_) => "64g+".to_string(),
    }
}

fn looks_like_ipv4(tok: &str) -> bool {
    let clean = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.');
    let mut parts = clean.split('.');
    let Some(a) = parts.next() else {
        return false;
    };
    let Some(b) = parts.next() else {
        return false;
    };
    let Some(c) = parts.next() else {
        return false;
    };
    let Some(d) = parts.next() else {
        return false;
    };
    parts.next().is_none() && [a, b, c, d].into_iter().all(|p| p.parse::<u8>().is_ok())
}

fn looks_like_mac(tok: &str) -> bool {
    let clean = tok.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != ':' && c != '-');
    let sep = if clean.contains(':') {
        ':'
    } else if clean.contains('-') {
        '-'
    } else {
        return false;
    };
    let parts: Vec<&str> = clean.split(sep).collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn scrub_token(tok: &str) -> String {
    let lower = tok.to_ascii_lowercase();
    if ["ssid", "serial", "wwn", "uuid", "token=", "password=", "@"]
        .iter()
        .any(|key| lower.contains(key))
        || tok.parse::<std::net::IpAddr>().is_ok()
    {
        return "[redacted]".into();
    }
    if lower.contains("http://") || lower.contains("https://") {
        return "[url]".to_string();
    }
    if looks_like_ipv4(tok) {
        return "[ip]".to_string();
    }
    if looks_like_mac(tok) {
        return "[mac]".to_string();
    }
    if let Some(idx) = lower.find("/home/") {
        let prefix = &tok[..idx];
        let rest = &tok[idx + "/home/".len()..];
        let after_user = rest.find('/').map(|i| &rest[i..]).unwrap_or("");
        return format!("{prefix}/home/[user]{after_user}");
    }
    if let Some(idx) = lower.find("\\users\\") {
        let prefix = &tok[..idx];
        let rest = &tok[idx + "\\users\\".len()..];
        let after_user = rest.find('\\').map(|i| &rest[i..]).unwrap_or("");
        return format!("{prefix}\\Users\\[user]{after_user}");
    }
    if tok.len() >= 32
        && tok
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || matches!(b, b'-' | b'_'))
    {
        return "[id]".to_string();
    }
    tok.to_string()
}

/// Strip IPs, MACs, URLs, home directories, long hex/UUID tokens, and control characters cleanly.
pub fn sanitize_telemetry_text(raw: &str, max_len: usize) -> String {
    let ascii: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii() && !c.is_ascii_control() {
                c
            } else {
                ' '
            }
        })
        .collect();
    let mut out = String::new();
    for tok in ascii.split_whitespace() {
        let clean = scrub_token(tok);
        if !out.is_empty() {
            if out.len() + 1 >= max_len {
                break;
            }
            out.push(' ');
        }
        let remain = max_len.saturating_sub(out.len());
        if clean.len() > remain {
            out.push_str(&clean[..remain]);
            break;
        }
        out.push_str(&clean);
    }
    out
}

/// Sanitize a hostname only (strip scheme, credentials, query, and port), returning None if private/invalid.
pub fn sanitize_mirror_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 120 {
        return None;
    }
    let host = if trimmed.contains("://") {
        url::Url::parse(trimmed).ok()?.host_str()?.to_string()
    } else {
        trimmed.to_string()
    };
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() > 80
        || looks_like_ipv4(&clean)
        || !clean
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(clean)
}

/// Normalize hardware fields in-place before validation/serialization so PII can never slip through.
pub fn sanitize_hardware_summary(mut hw: TelemetryHardwareSummary) -> TelemetryHardwareSummary {
    hw.os_family = sanitize_telemetry_text(&hw.os_family, 16).to_ascii_lowercase();
    if !matches!(hw.os_family.as_str(), "linux" | "windows" | "unknown") {
        hw.os_family = "other".to_string();
    }
    hw.os_label = sanitize_telemetry_text(&hw.os_label, 48);
    hw.arch = sanitize_telemetry_text(&hw.arch, 16);
    hw.cpu_vendor = sanitize_telemetry_text(&hw.cpu_vendor, 16).to_ascii_lowercase();
    hw.cpu_model = sanitize_telemetry_text(&hw.cpu_model, 64);
    hw.gpu_pci_id = hw
        .gpu_pci_id
        .and_then(|id| is_valid_pci_id(&id).then_some(id));
    hw.gpu_driver = sanitize_telemetry_text(&hw.gpu_driver, 24).to_ascii_lowercase();
    hw.display_backend = sanitize_telemetry_text(&hw.display_backend, 16).to_ascii_lowercase();
    hw.board_vendor = sanitize_telemetry_text(&hw.board_vendor, 32);
    hw.board_model = sanitize_telemetry_text(&hw.board_model, 48);
    hw.storage_classes.truncate(8);
    for s in &mut hw.storage_classes {
        *s = sanitize_telemetry_text(s, 16).to_ascii_lowercase();
    }
    hw.storage_classes.retain(|s| {
        matches!(
            s.as_str(),
            "nvme" | "sata_ssd" | "sata_hdd" | "emmc" | "usb"
        )
    });
    hw.storage_classes.sort();
    hw.storage_classes.dedup();
    hw.wifi_chipset = hw
        .wifi_chipset
        .map(|w| sanitize_telemetry_text(&w, 32).to_ascii_lowercase())
        .filter(|w| !w.is_empty());
    hw.firmware = sanitize_telemetry_text(&hw.firmware, 16).to_ascii_lowercase();
    hw.secure_boot = sanitize_telemetry_text(&hw.secure_boot, 16).to_ascii_lowercase();
    hw.usb_bus_speed = sanitize_telemetry_text(&hw.usb_bus_speed, 16).to_ascii_lowercase();
    hw.usb_size_bucket = sanitize_telemetry_text(&hw.usb_size_bucket, 16).to_ascii_lowercase();
    hw
}

/// Strictly validate an outgoing or helper-received [`TelemetryEventV2`].
pub fn validate_telemetry_event_v2(ev: &TelemetryEventV2) -> Result<(), VelruError> {
    if ev.v != 2 {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Telemetry event version must be 2",
        ));
    }
    if !is_valid_event_id(&ev.event_id) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Telemetry event_id must be 32 lowercase hex chars",
        ));
    }
    if !matches!(
        ev.kind.as_str(),
        "session" | "download" | "flash" | "error" | "boot"
    ) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Unsupported telemetry kind",
        ));
    }
    if ev.kind == "boot"
        && (ev.source != "launcher"
            || ev
                .release_id
                .as_deref()
                .is_none_or(|id| id.is_empty() || id.len() > 80))
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Boot telemetry requires launcher source and release_id",
        ));
    }
    if !matches!(ev.source.as_str(), "flasher" | "launcher") {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Unsupported telemetry source",
        ));
    }
    if ev.app_version.split('.').count() != 3
        || ev
            .app_version
            .split('.')
            .any(|p| p.is_empty() || p.len() > 4 || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Invalid telemetry app_version",
        ));
    }
    if ev.kind == "error" && ev.error.is_none() {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Error telemetry requires structured error detail",
        ));
    }
    if let Some(detail) = &ev.error {
        let code =
            serde_json::from_value::<ErrorCode>(serde_json::Value::String(detail.code.clone()))
                .ok();
        if ev.kind != "error"
            || code.map(ErrorCode::user_summary) != Some(detail.signature.as_str())
            || !matches!(
                detail.stage.as_str(),
                "transfer" | "xorg_boot" | "launcher_download" | "usb_provision" | "wifi" | "power"
            )
            || detail.subcode.is_some()
        {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Invalid structured diagnostic",
            ));
        }
    }
    if sanitize_hardware_summary(ev.hw.clone()) != ev.hw {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Unnormalized hardware fields",
        ));
    }
    let bytes = serde_json::to_vec(ev)
        .map_err(|_| VelruError::new(ErrorCode::PolicyRejected, "Telemetry encoding failed"))?;
    if bytes.len() > MAX_TELEMETRY_EVENT_BYTES {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Telemetry event exceeds 4 KiB cap",
        ));
    }
    Ok(())
}

/// One opaque identifier per event and boot. Never send the boot UUID itself.
pub fn milestone_id(boot: &str, milestone: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"velru/v2/");
    hash.update(boot.as_bytes());
    hash.update([0]);
    hash.update(milestone.as_bytes());
    format!("{:x}", hash.finalize())[..32].to_string()
}

/// Build an idempotent random 128-bit lowercase hex `event_id` safely from OS entropy & timing mix.
pub fn fresh_event_id(entropy_bytes: [u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(entropy_bytes))
}

static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generate a fresh 32 lowercase hex `event_id` without unsafe code on any OS.
pub fn generate_event_id() -> String {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut buf = [0u8; 16];
        if std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut buf))
            .is_ok()
        {
            return fresh_event_id(buf);
        }
    }
    let mut h = Sha256::new();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let marker: u8 = 0;
    let addr = (&marker as *const u8) as usize;
    h.update(nanos.to_le_bytes());
    h.update(seq.to_le_bytes());
    h.update(pid.to_le_bytes());
    h.update(addr.to_le_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    fresh_event_id(out)
}

/// Allowlisted Telemetry v3 health-supervisor incident payload (`POST /v3/events`, #40).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryEventV3 {
    pub v: u32,
    pub event_id: String,
    pub source: String,
    pub app_version: String,
    pub incident_type: String,
    pub severity: String,
    pub component: String,
    pub kernel_category: String,
    pub boot_mode: String,
    pub phase: String,
    pub metric_bucket: String,
    pub duration_ms: u64,
    pub attempted_action: String,
    pub outcome: String,
}

fn is_valid_metric_bucket(s: &str) -> bool {
    ["count_", "psi_gt_", "b_"].iter().any(|prefix| {
        s.strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.len() <= 3 && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Strict client-side validation for [`TelemetryEventV3`] matching Worker `/v3/events`.
pub fn validate_telemetry_event_v3(ev: &TelemetryEventV3) -> Result<(), VelruError> {
    if ev.v != 3 {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Telemetry v3 requires v=3",
        ));
    }
    if ev.event_id.len() != 32
        || !ev
            .event_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Invalid v3 event_id",
        ));
    }
    if !matches!(ev.source.as_str(), "flasher" | "launcher" | "healthd") {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Unsupported v3 telemetry source",
        ));
    }
    if ev.app_version.split('.').count() != 3
        || ev
            .app_version
            .split('.')
            .any(|p| p.is_empty() || p.len() > 4 || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Invalid v3 app_version",
        ));
    }
    if !matches!(
        ev.incident_type.as_str(),
        "memory_pressure"
            | "io_pressure"
            | "cpu_pressure"
            | "usb_stall"
            | "usb_disconnect"
            | "disk_full"
            | "http_stall"
            | "ipc_saturated"
            | "heartbeat_missing"
            | "kernel_c2h"
            | "kernel_gpu_reset"
            | "kernel_usb_io"
            | "kernel_oom"
            | "healthy_summary"
    ) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Unsupported v3 incident_type",
        ));
    }
    if !matches!(ev.severity.as_str(), "info" | "warn" | "critical") {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Unsupported v3 severity",
        ));
    }
    if !matches!(
        ev.component.as_str(),
        "healthd" | "http" | "usb_store" | "ipc" | "gui" | "network" | "kernel"
    ) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Unsupported v3 component",
        ));
    }
    if !matches!(
        ev.kernel_category.as_str(),
        "none" | "c2h" | "gpu_reset" | "usb_io" | "oom" | "other"
    ) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Unsupported v3 kernel_category",
        ));
    }
    if !matches!(ev.boot_mode.as_str(), "normal" | "toram" | "host") {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Unsupported v3 boot_mode",
        ));
    }
    if !matches!(
        ev.phase.as_str(),
        "idle"
            | "preflight"
            | "downloading"
            | "verifying"
            | "publishing"
            | "booting"
            | "recovering"
    ) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Unsupported v3 phase",
        ));
    }
    if !is_valid_metric_bucket(&ev.metric_bucket)
        || sanitize_telemetry_text(&ev.metric_bucket, 32) != ev.metric_bucket
    {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Invalid or PII-bearing v3 metric_bucket",
        ));
    }
    if ev.duration_ms > 86_400_000 {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Invalid v3 duration_ms",
        ));
    }
    if !matches!(
        ev.attempted_action.as_str(),
        "none"
            | "notify"
            | "throttle"
            | "pause_new_work"
            | "cooperative_cancel"
            | "stop_usb_writes"
            | "mark_unknown"
    ) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Unsupported v3 attempted_action",
        ));
    }
    if !matches!(
        ev.outcome.as_str(),
        "observed" | "mitigated" | "paused" | "cancelled_safely" | "degraded" | "unknown"
    ) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Unsupported v3 outcome",
        ));
    }
    let bytes = serde_json::to_vec(ev)
        .map_err(|_| VelruError::new(ErrorCode::PolicyRejected, "Telemetry v3 encoding failed"))?;
    if bytes.len() > MAX_TELEMETRY_V3_BYTES {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Telemetry v3 event exceeds 2 KiB cap",
        ));
    }
    Ok(())
}

/// Bounded in-memory queue for Telemetry v3 events (#40).
/// Consent opt-out or offline mode clears the queue and blocks new enqueues.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryV3Queue {
    pub consent_enabled: bool,
    pub offline_mode: bool,
    pub pending: Vec<TelemetryEventV3>,
}

impl TelemetryV3Queue {
    pub fn set_consent(&mut self, enabled: bool) {
        self.consent_enabled = enabled;
        if !enabled {
            self.pending.clear();
        }
    }

    pub fn set_offline(&mut self, offline: bool) {
        self.offline_mode = offline;
    }

    /// Enqueue a validated v3 event when consent is enabled and not in offline mode.
    /// Drops oldest when bounded cap (`MAX_V3_RAM_QUEUE`) is reached.
    pub fn enqueue(&mut self, ev: TelemetryEventV3) -> Result<bool, VelruError> {
        validate_telemetry_event_v3(&ev)?;
        if !self.consent_enabled || self.offline_mode {
            return Ok(false);
        }
        if self
            .pending
            .iter()
            .any(|existing| existing.event_id == ev.event_id)
        {
            return Ok(false);
        }
        if self.pending.len() >= MAX_V3_RAM_QUEUE {
            self.pending.remove(0);
        }
        self.pending.push(ev);
        Ok(true)
    }

    /// Preview exact JSON payloads that would be sent, without modifying queue state.
    pub fn preview_json(&self) -> Result<Vec<String>, VelruError> {
        self.pending
            .iter()
            .map(|ev| {
                serde_json::to_string_pretty(ev).map_err(|_| {
                    VelruError::new(ErrorCode::PolicyRejected, "Preview encode failed")
                })
            })
            .collect()
    }
}
