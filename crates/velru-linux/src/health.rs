//! Lightweight read-only health supervisor (`velru-healthd`) and safe containment policy (`#40`).
//!
//! Samples bounded `/proc` and `/sys` metrics (including PSI where supported) without shell execution,
//! distinguishes normal busy work from sustained backpressure/stalls via hysteresis and cooldowns,
//! treats missing metrics as `Unknown` (never `Healthy`), and never force-kills active writers,
//! force-unmounts, resets devices, unloads drivers, auto-reboots, or writes to internal disks.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use velru_core::error::{ErrorCode, VelruError};
use velru_core::telemetry::{generate_event_id, TelemetryEventV3};

/// Adaptive sampling bounds (2s active/pressured, 5s idle).
pub const MIN_SAMPLE_INTERVAL: Duration = Duration::from_secs(2);
pub const MAX_SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
/// Maximum lines scanned per tick from bounded kernel ring/kmsg buffer.
pub const MAX_KERNEL_LINES_PER_TICK: usize = 64;
/// Maximum coalesced alerts retained in memory.
pub const MAX_COALESCED_ALERTS: usize = 32;
/// Maximum IPC frame size for `velru-healthd` control socket.
pub const MAX_HEALTH_IPC_BYTES: usize = 32 * 1024;
/// Default runtime socket path for `velru-healthd`.
pub const DEFAULT_HEALTH_SOCKET: &str = "/run/velru-health/health.sock";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Healthy,
    Elevated,
    Degraded,
    Critical,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthComponent {
    Healthd,
    Http,
    UsbStore,
    Ipc,
    Gui,
    Network,
    Kernel,
}

impl HealthComponent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthd => "healthd",
            Self::Http => "http",
            Self::UsbStore => "usb_store",
            Self::Ipc => "ipc",
            Self::Gui => "gui",
            Self::Network => "network",
            Self::Kernel => "kernel",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelCategory {
    None,
    C2h,
    GpuReset,
    UsbIo,
    Oom,
    Other,
}

impl KernelCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::C2h => "c2h",
            Self::GpuReset => "gpu_reset",
            Self::UsbIo => "usb_io",
            Self::Oom => "oom",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentAction {
    None,
    Notify,
    Throttle,
    PauseNewWork,
    CooperativeCancel,
    StopUsbWrites,
    MarkUnknown,
}

impl ContainmentAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Notify => "notify",
            Self::Throttle => "throttle",
            Self::PauseNewWork => "pause_new_work",
            Self::CooperativeCancel => "cooperative_cancel",
            Self::StopUsbWrites => "stop_usb_writes",
            Self::MarkUnknown => "mark_unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PsiMetrics {
    pub some_avg10: f32,
    pub some_avg60: f32,
}

/// Bounded read-only host + Velru runtime sample.
/// Missing metrics are `None` and treated as `Unknown`, never `Healthy`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthSample {
    pub mem_available_kib: Option<u64>,
    pub psi_cpu: Option<PsiMetrics>,
    pub psi_memory: Option<PsiMetrics>,
    pub psi_io: Option<PsiMetrics>,
    pub usb_present: Option<bool>,
    pub usb_writable: Option<bool>,
    pub usb_free_mib: Option<u64>,
    pub usb_progress_stalled: bool,
    pub helper_heartbeat_age_ms: Option<u64>,
    pub gui_alive: Option<bool>,
    pub ipc_occupancy_pct: Option<u8>,
    pub http_worker_occupancy_pct: Option<u8>,
    pub http_stalled: bool,
    pub kernel_category: KernelCategory,
    /// Cooperative checkpoint safety context from `velrud`.
    pub active_job_id: Option<String>,
    pub in_safe_checkpoint: bool,
    pub in_commit_boundary: bool,
    pub commit_or_power_unresolved: bool,
}

impl Default for HealthSample {
    fn default() -> Self {
        Self {
            mem_available_kib: None,
            psi_cpu: None,
            psi_memory: None,
            psi_io: None,
            usb_present: None,
            usb_writable: None,
            usb_free_mib: None,
            usb_progress_stalled: false,
            helper_heartbeat_age_ms: None,
            gui_alive: None,
            ipc_occupancy_pct: None,
            http_worker_occupancy_pct: None,
            http_stalled: false,
            kernel_category: KernelCategory::None,
            active_job_id: None,
            in_safe_checkpoint: false,
            in_commit_boundary: false,
            commit_or_power_unresolved: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthConfig {
    pub low_mem_kib: u64,
    pub critical_mem_kib: u64,
    pub min_usb_free_mib: u64,
    pub psi_warn_avg10: f32,
    pub psi_crit_avg10: f32,
    pub heartbeat_timeout_ms: u64,
    pub ipc_saturated_pct: u8,
    pub sustained_window: u8,
    pub recovery_window: u8,
    pub alert_cooldown_secs: u64,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            low_mem_kib: 256 * 1024,
            critical_mem_kib: 128 * 1024,
            min_usb_free_mib: 64,
            psi_warn_avg10: 40.0,
            psi_crit_avg10: 75.0,
            heartbeat_timeout_ms: 15_000,
            ipc_saturated_pct: 85,
            sustained_window: 3,
            recovery_window: 2,
            alert_cooldown_secs: 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthAlert {
    pub incident_type: String,
    pub component: HealthComponent,
    pub severity: String,
    pub evidence: String,
    pub recommended_action: String,
    pub action: ContainmentAction,
    pub outcome: String,
    pub coalesced_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisorDecision {
    pub status: HealthStatus,
    pub action: ContainmentAction,
    pub recommended_sample_interval_ms: u64,
    pub pause_new_work: bool,
    pub throttle_background: bool,
    pub stop_usb_writes: bool,
    pub cooperative_cancel_job_id: Option<String>,
    pub allow_helper_restart: bool,
    pub alerts: Vec<HealthAlert>,
}

/// Stateful supervisor with hysteresis, sustained-window counters, and alert coalescing.
#[derive(Debug)]
pub struct HealthSupervisor {
    config: HealthConfig,
    incident_streaks: HashMap<&'static str, u8>,
    healthy_streak: u8,
    last_alert_at: HashMap<&'static str, Instant>,
    active_alerts: Vec<HealthAlert>,
}

impl HealthSupervisor {
    pub fn new(config: HealthConfig) -> Self {
        Self {
            config,
            incident_streaks: HashMap::new(),
            healthy_streak: 0,
            last_alert_at: HashMap::new(),
            active_alerts: Vec::new(),
        }
    }

    pub fn active_alerts(&self) -> &[HealthAlert] {
        &self.active_alerts
    }

    pub fn acknowledge_alerts(&mut self) {
        self.active_alerts.clear();
    }

    fn bump_streak(&mut self, key: &'static str, active: bool) -> u8 {
        if active {
            let entry = self.incident_streaks.entry(key).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        } else {
            self.incident_streaks.insert(key, 0);
            0
        }
    }

    fn emit_coalesced(&mut self, key: &'static str, now: Instant, mut alert: HealthAlert) {
        if let Some(existing) = self
            .active_alerts
            .iter_mut()
            .find(|a| a.incident_type == alert.incident_type && a.component == alert.component)
        {
            existing.coalesced_count = existing.coalesced_count.saturating_add(1);
            existing.severity = alert.severity;
            existing.evidence = alert.evidence;
            existing.action = alert.action;
            existing.outcome = alert.outcome;
            return;
        }
        if let Some(prev) = self.last_alert_at.get(key) {
            if now.duration_since(*prev) < Duration::from_secs(self.config.alert_cooldown_secs) {
                return;
            }
        }
        self.last_alert_at.insert(key, now);
        if self.active_alerts.len() >= MAX_COALESCED_ALERTS {
            self.active_alerts.remove(0);
        }
        alert.coalesced_count = 1;
        self.active_alerts.push(alert);
    }

    /// Evaluate one sample and return a safe containment decision.
    pub fn evaluate(&mut self, sample: &HealthSample, now: Instant) -> SupervisorDecision {
        let mut status = HealthStatus::Healthy;
        let mut action = ContainmentAction::None;
        let mut pause_new_work = false;
        let mut throttle_background = false;
        let mut stop_usb_writes = false;
        let mut cooperative_cancel_job_id = None;
        let mut any_issue = false;

        // 1. Missing core metrics or missing helper heartbeat -> Unknown (never Healthy).
        let heartbeat_missing = match sample.helper_heartbeat_age_ms {
            None => true,
            Some(age) => age > self.config.heartbeat_timeout_ms,
        };
        if sample.mem_available_kib.is_none() || heartbeat_missing {
            any_issue = true;
            let streak = self.bump_streak("heartbeat_missing", heartbeat_missing);
            if heartbeat_missing && streak >= self.config.sustained_window {
                status = HealthStatus::Unknown;
                action = ContainmentAction::MarkUnknown;
                self.emit_coalesced(
                    "heartbeat_missing",
                    now,
                    HealthAlert {
                        incident_type: "heartbeat_missing".into(),
                        component: HealthComponent::Healthd,
                        severity: "warn".into(),
                        evidence: "Helper heartbeat missing or timed out".into(),
                        recommended_action: "Wait for active operation or inspect system status"
                            .into(),
                        action: ContainmentAction::MarkUnknown,
                        outcome: "unknown".into(),
                        coalesced_count: 1,
                    },
                );
            } else {
                status = HealthStatus::Unknown;
                action = ContainmentAction::MarkUnknown;
            }
        } else {
            self.bump_streak("heartbeat_missing", false);
        }

        // 2. USB disconnect / write failure -> stop new writes immediately, preserve durable checkpoint.
        let usb_failed = sample.usb_present == Some(false) || sample.usb_writable == Some(false);
        if usb_failed {
            any_issue = true;
            status = HealthStatus::Critical;
            stop_usb_writes = true;
            pause_new_work = true;
            action = ContainmentAction::StopUsbWrites;
            let kind = if sample.usb_present == Some(false) {
                "usb_disconnect"
            } else {
                "usb_stall"
            };
            self.emit_coalesced(
                "usb_failure",
                now,
                HealthAlert {
                    incident_type: kind.into(),
                    component: HealthComponent::UsbStore,
                    severity: "critical".into(),
                    evidence: "USB target unavailable or read-only".into(),
                    recommended_action: "Reconnect USB drive; last durable checkpoint preserved"
                        .into(),
                    action: ContainmentAction::StopUsbWrites,
                    outcome: "paused".into(),
                    coalesced_count: 1,
                },
            );
        }

        // 3. Disk full check.
        let disk_full = sample
            .usb_free_mib
            .is_some_and(|free| free < self.config.min_usb_free_mib);
        if disk_full {
            any_issue = true;
            status = HealthStatus::Critical;
            stop_usb_writes = true;
            pause_new_work = true;
            action = ContainmentAction::StopUsbWrites;
            self.emit_coalesced(
                "disk_full",
                now,
                HealthAlert {
                    incident_type: "disk_full".into(),
                    component: HealthComponent::UsbStore,
                    severity: "critical".into(),
                    evidence: "USB free space below safe reserve".into(),
                    recommended_action: "Remove an unused ISO from library before new downloads"
                        .into(),
                    action: ContainmentAction::StopUsbWrites,
                    outcome: "paused".into(),
                    coalesced_count: 1,
                },
            );
        }

        // 4. Memory pressure (sustained window + hysteresis).
        let mem_crit = sample
            .mem_available_kib
            .is_some_and(|m| m < self.config.critical_mem_kib)
            || sample
                .psi_memory
                .is_some_and(|p| p.some_avg10 >= self.config.psi_crit_avg10);
        let mem_low = sample
            .mem_available_kib
            .is_some_and(|m| m < self.config.low_mem_kib)
            || sample
                .psi_memory
                .is_some_and(|p| p.some_avg10 >= self.config.psi_warn_avg10);
        let mem_streak = self.bump_streak("memory_pressure", mem_low || mem_crit);
        if (mem_low || mem_crit) && mem_streak >= self.config.sustained_window {
            any_issue = true;
            pause_new_work = true;
            throttle_background = true;
            if mem_crit {
                status = HealthStatus::Critical;
                if sample.in_safe_checkpoint
                    && !sample.in_commit_boundary
                    && !sample.commit_or_power_unresolved
                {
                    if let Some(job_id) = &sample.active_job_id {
                        cooperative_cancel_job_id = Some(job_id.clone());
                        action = ContainmentAction::CooperativeCancel;
                    }
                }
                if action == ContainmentAction::None {
                    action = ContainmentAction::PauseNewWork;
                }
            } else {
                if status == HealthStatus::Healthy {
                    status = HealthStatus::Degraded;
                }
                if action == ContainmentAction::None {
                    action = ContainmentAction::PauseNewWork;
                }
            }
            self.emit_coalesced(
                "memory_pressure",
                now,
                HealthAlert {
                    incident_type: "memory_pressure".into(),
                    component: HealthComponent::Healthd,
                    severity: if mem_crit { "critical" } else { "warn" }.into(),
                    evidence: "Sustained low available RAM or memory PSI pressure".into(),
                    recommended_action: "Pause queued downloads until memory recovers".into(),
                    action,
                    outcome: if cooperative_cancel_job_id.is_some() {
                        "cancelled_safely"
                    } else {
                        "paused"
                    }
                    .into(),
                    coalesced_count: 1,
                },
            );
        }

        // 5. I/O & CPU pressure (sustained window distinguishes normal burst from stall).
        let io_high = sample.usb_progress_stalled
            || sample
                .psi_io
                .is_some_and(|p| p.some_avg10 >= self.config.psi_warn_avg10);
        let cpu_high = sample
            .psi_cpu
            .is_some_and(|p| p.some_avg10 >= self.config.psi_crit_avg10);
        if self.bump_streak("cpu_pressure", cpu_high) >= self.config.sustained_window {
            any_issue = true;
            throttle_background = true;
            if status == HealthStatus::Healthy {
                status = HealthStatus::Elevated;
            }
            self.emit_coalesced(
                "cpu_pressure",
                now,
                HealthAlert {
                    incident_type: "cpu_pressure".into(),
                    component: HealthComponent::Healthd,
                    severity: "warn".into(),
                    evidence: "Sustained CPU contention".into(),
                    recommended_action: "Wait for current work to finish".into(),
                    action: ContainmentAction::Throttle,
                    outcome: "observed".into(),
                    coalesced_count: 1,
                },
            );
        }
        let io_streak = self.bump_streak("io_pressure", io_high);
        if io_high && io_streak >= self.config.sustained_window {
            pause_new_work |= sample.usb_progress_stalled
                || sample
                    .psi_io
                    .is_some_and(|p| p.some_avg10 >= self.config.psi_crit_avg10);
            any_issue = true;
            throttle_background = true;
            if status == HealthStatus::Healthy {
                status = HealthStatus::Degraded;
            }
            if action == ContainmentAction::None {
                action = ContainmentAction::Throttle;
            }
            self.emit_coalesced(
                "io_pressure",
                now,
                HealthAlert {
                    incident_type: "io_pressure".into(),
                    component: HealthComponent::UsbStore,
                    severity: "warn".into(),
                    evidence: "Sustained USB I/O pressure or write stall".into(),
                    recommended_action: "Background transfers throttled to preserve responsiveness"
                        .into(),
                    action: ContainmentAction::Throttle,
                    outcome: "mitigated".into(),
                    coalesced_count: 1,
                },
            );
        }

        // 6. HTTP stall / IPC saturation.
        let http_streak = self.bump_streak("http_stall", sample.http_stalled);
        if sample.http_stalled && http_streak >= self.config.sustained_window {
            any_issue = true;
            if status == HealthStatus::Healthy {
                status = HealthStatus::Degraded;
            }
            if action == ContainmentAction::None {
                action = ContainmentAction::Notify;
            }
            self.emit_coalesced(
                "http_stall",
                now,
                HealthAlert {
                    incident_type: "http_stall".into(),
                    component: HealthComponent::Http,
                    severity: "warn".into(),
                    evidence: "HTTP download stream stalled".into(),
                    recommended_action: "Check Ethernet/mirror connectivity".into(),
                    action: ContainmentAction::Notify,
                    outcome: "observed".into(),
                    coalesced_count: 1,
                },
            );
        }

        let ipc_sat = sample
            .ipc_occupancy_pct
            .is_some_and(|p| p >= self.config.ipc_saturated_pct);
        let ipc_sat = ipc_sat
            || sample
                .http_worker_occupancy_pct
                .is_some_and(|v| v >= self.config.ipc_saturated_pct);
        let ipc_streak = self.bump_streak("ipc_saturated", ipc_sat);
        if ipc_sat && ipc_streak >= self.config.sustained_window {
            self.emit_coalesced(
                "ipc_saturated",
                now,
                HealthAlert {
                    incident_type: "ipc_saturated".into(),
                    component: HealthComponent::Ipc,
                    severity: "warn".into(),
                    evidence: "Helper or HTTP worker capacity nearly exhausted".into(),
                    recommended_action: "Wait before retrying".into(),
                    action: ContainmentAction::Throttle,
                    outcome: "observed".into(),
                    coalesced_count: 1,
                },
            );
            any_issue = true;
            throttle_background = true;
            if status == HealthStatus::Healthy {
                status = HealthStatus::Degraded;
            }
            if action == ContainmentAction::None {
                action = ContainmentAction::Throttle;
            }
        }

        // 7. Allowlisted kernel category (never claims all kernel crashes are preventable).
        if sample.kernel_category != KernelCategory::None {
            any_issue = true;
            if status == HealthStatus::Healthy {
                status = HealthStatus::Elevated;
            }
            let inc = match sample.kernel_category {
                KernelCategory::C2h => "kernel_c2h",
                KernelCategory::GpuReset => "kernel_gpu_reset",
                KernelCategory::UsbIo => "kernel_usb_io",
                KernelCategory::Oom => "kernel_oom",
                KernelCategory::Other | KernelCategory::None => "io_pressure",
            };
            self.emit_coalesced(
                "kernel_event",
                now,
                HealthAlert {
                    incident_type: inc.into(),
                    component: HealthComponent::Kernel,
                    severity: if sample.kernel_category == KernelCategory::Oom {
                        "critical"
                    } else {
                        "warn"
                    }
                    .into(),
                    evidence: format!("Kernel category: {}", sample.kernel_category.as_str()),
                    recommended_action: "Save work and verify hardware/USB connection".into(),
                    action: ContainmentAction::Notify,
                    outcome: "observed".into(),
                    coalesced_count: 1,
                },
            );
        }

        if sample.gui_alive == Some(false) {
            any_issue = true;
            if status == HealthStatus::Healthy {
                status = HealthStatus::Unknown;
            }
            self.emit_coalesced(
                "gui",
                now,
                HealthAlert {
                    incident_type: "heartbeat_missing".into(),
                    component: HealthComponent::Gui,
                    severity: "warn".into(),
                    evidence: "GUI updates missing".into(),
                    recommended_action: "Check the display and helper status".into(),
                    action: ContainmentAction::Notify,
                    outcome: "unknown".into(),
                    coalesced_count: 1,
                },
            );
        }
        if status == HealthStatus::Healthy
            && (sample.gui_alive.is_none()
                || sample.psi_memory.is_none()
                || sample.psi_cpu.is_none()
                || sample.psi_io.is_none()
                || sample.ipc_occupancy_pct.is_none()
                || sample.http_worker_occupancy_pct.is_none())
        {
            status = HealthStatus::Unknown;
        }
        // Hysteresis recovery: clear alerts only after sustained healthy samples.
        if !any_issue {
            self.healthy_streak = self.healthy_streak.saturating_add(1);
            if self.healthy_streak >= self.config.recovery_window {
                self.active_alerts.clear();
            }
        } else {
            self.healthy_streak = 0;
        }

        let recommended_sample_interval_ms = if any_issue || sample.active_job_id.is_some() {
            MIN_SAMPLE_INTERVAL.as_millis() as u64
        } else {
            MAX_SAMPLE_INTERVAL.as_millis() as u64
        };

        SupervisorDecision {
            status,
            action,
            recommended_sample_interval_ms,
            pause_new_work,
            throttle_background,
            stop_usb_writes,
            cooperative_cancel_job_id,
            // Never restart helper while commit/power state is unresolved.
            allow_helper_restart: !sample.commit_or_power_unresolved,
            alerts: self.active_alerts.clone(),
        }
    }
}

/// Parse `MemAvailable:` in KiB from `/proc/meminfo`.
pub fn parse_meminfo_available_kib(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let num = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(num);
        }
    }
    None
}

/// Parse `/proc/pressure/{cpu,memory,io}` `some avg10=... avg60=...` line.
pub fn parse_psi_pressure(raw: &str) -> Option<PsiMetrics> {
    for line in raw.lines() {
        if line.starts_with("some ") {
            let mut avg10 = None;
            let mut avg60 = None;
            for part in line.split_whitespace().skip(1) {
                if let Some(v) = part.strip_prefix("avg10=") {
                    avg10 = v.parse::<f32>().ok();
                } else if let Some(v) = part.strip_prefix("avg60=") {
                    avg60 = v.parse::<f32>().ok();
                }
            }
            if let (Some(a10), Some(a60)) = (avg10, avg60) {
                return Some(PsiMetrics {
                    some_avg10: a10,
                    some_avg60: a60,
                });
            }
        }
    }
    None
}

/// Classify a single kernel log line into a coarse allowlisted category without storing raw text.
pub fn classify_kernel_line(line: &str) -> Option<KernelCategory> {
    let lower = line.to_ascii_lowercase();
    if lower.contains("c2h content:")
        || lower.contains("c2h")
            && (lower.contains("rtw") || lower.contains("rtl") || lower.contains("timed out"))
    {
        Some(KernelCategory::C2h)
    } else if lower.contains("gpu")
        && (lower.contains("reset") || lower.contains("hang") || lower.contains("ring"))
    {
        Some(KernelCategory::GpuReset)
    } else if lower.contains("usb")
        && (lower.contains("i/o error") || lower.contains("disconnect") || lower.contains("reset"))
    {
        Some(KernelCategory::UsbIo)
    } else if lower.contains("out of memory") || lower.contains("oom-killer") {
        Some(KernelCategory::Oom)
    } else {
        None
    }
}

/// Scan at most `MAX_KERNEL_LINES_PER_TICK` lines into a single coarse category.
pub fn classify_kernel_lines<'a>(lines: impl IntoIterator<Item = &'a str>) -> KernelCategory {
    for line in lines.into_iter().take(MAX_KERNEL_LINES_PER_TICK) {
        if let Some(cat) = classify_kernel_line(line) {
            return cat;
        }
    }
    KernelCategory::None
}

/// Read-only `/proc` and `/sys` sample without shell execution or internal disk writes.
pub fn sample_proc_health(usb_mount: Option<&Path>) -> HealthSample {
    let mem_available_kib = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| parse_meminfo_available_kib(&s));
    let psi_cpu = fs::read_to_string("/proc/pressure/cpu")
        .ok()
        .and_then(|s| parse_psi_pressure(&s));
    let psi_memory = fs::read_to_string("/proc/pressure/memory")
        .ok()
        .and_then(|s| parse_psi_pressure(&s));
    let psi_io = fs::read_to_string("/proc/pressure/io")
        .ok()
        .and_then(|s| parse_psi_pressure(&s));

    let (usb_present, usb_free_mib) = match usb_mount {
        Some(p) if p.exists() => {
            let free = crate::fs_stat::statvfs_available_bytes(p)
                .ok()
                .map(|b| b / (1024 * 1024));
            (Some(true), free)
        }
        Some(_) => (Some(false), None),
        None => (None, None),
    };

    HealthSample {
        mem_available_kib,
        psi_cpu,
        psi_memory,
        psi_io,
        usb_present,
        usb_writable: usb_present,
        usb_free_mib,
        ..HealthSample::default()
    }
}

/// Convert a coalesced [`HealthAlert`] into a strict allowlisted [`TelemetryEventV3`].
pub fn alert_to_telemetry_v3(
    alert: &HealthAlert,
    app_version: &str,
    boot_mode: &str,
    phase: &str,
    kernel_category: KernelCategory,
    duration_ms: u64,
) -> TelemetryEventV3 {
    TelemetryEventV3 {
        v: 3,
        event_id: generate_event_id(),
        source: "healthd".to_string(),
        app_version: app_version.to_string(),
        incident_type: alert.incident_type.clone(),
        severity: alert.severity.clone(),
        component: alert.component.as_str().to_string(),
        kernel_category: kernel_category.as_str().to_string(),
        boot_mode: boot_mode.to_string(),
        phase: phase.to_string(),
        metric_bucket: format!("count_{}", alert.coalesced_count.min(999)),
        duration_ms: duration_ms.min(86_400_000),
        attempted_action: alert.action.as_str().to_string(),
        outcome: alert.outcome.clone(),
    }
}

/// Narrowly scoped IPC requests accepted by `velru-healthd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum HealthIpcRequest {
    Status,
    AckAlerts,
    SetOfflineMode { offline: bool },
    SetTelemetryConsent { enabled: bool },
    Delivered { event_id: String },
    PreviewTelemetryV3,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HealthIpcResponse {
    Ok {
        health_status: HealthStatus,
        alerts: Vec<HealthAlert>,
        offline_mode: bool,
        telemetry_consent: bool,
        queued_v3: usize,
        preview_v3: Vec<String>,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

/// Parse a bounded JSON IPC frame from an authenticated local peer.
pub fn parse_health_ipc_request(reader: &mut impl Read) -> Result<HealthIpcRequest, VelruError> {
    let mut limited = reader.take((MAX_HEALTH_IPC_BYTES + 1) as u64);
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Health IPC read failed: {e}")))?;
    if buf.len() > MAX_HEALTH_IPC_BYTES {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Health IPC request exceeds 32 KiB limit",
        ));
    }
    let val: serde_json::Value = serde_json::from_slice(&buf).map_err(|e| {
        VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Invalid health IPC: {e}"),
        )
    })?;
    let Some(obj) = val.as_object() else {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Health IPC must be a JSON object",
        ));
    };
    let expected_keys = match obj.get("op").and_then(|v| v.as_str()) {
        Some("status" | "ack_alerts" | "preview_telemetry_v3") => 1,
        Some("set_offline_mode" | "set_telemetry_consent" | "delivered") => 2,
        _ => {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                "Unsupported health IPC op",
            ));
        }
    };
    if obj.len() != expected_keys {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Unexpected fields in health IPC request",
        ));
    }
    serde_json::from_value(val).map_err(|e| {
        VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Invalid health IPC: {e}"),
        )
    })
}

// Only the existing privileged helper opens kmsg. No raw bytes cross IPC.
pub(crate) fn kernel_reader() -> Option<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/kmsg")
        .ok()
}
pub(crate) fn read_kernel(reader: Option<&mut fs::File>) -> Option<String> {
    let reader = reader?;
    let mut buf = [0; 8192];
    for _ in 0..MAX_KERNEL_LINES_PER_TICK {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(cat) = classify_kernel_line(&String::from_utf8_lossy(&buf[..n])) {
                    return Some(cat.as_str().to_owned());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(_) => return None,
        }
    }
    Some("none".into())
}
