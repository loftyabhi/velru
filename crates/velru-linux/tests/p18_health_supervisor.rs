use std::time::{Duration, Instant};

use velru_core::telemetry::{
    generate_event_id, validate_telemetry_event_v3, TelemetryEventV3, TelemetryV3Queue,
    MAX_V3_RAM_QUEUE,
};
use velru_linux::health::{
    alert_to_telemetry_v3, classify_kernel_lines, parse_health_ipc_request,
    parse_meminfo_available_kib, parse_psi_pressure, ContainmentAction, HealthConfig,
    HealthIpcRequest, HealthSample, HealthStatus, HealthSupervisor, KernelCategory, PsiMetrics,
    MAX_HEALTH_IPC_BYTES,
};

fn healthy_sample() -> HealthSample {
    HealthSample {
        mem_available_kib: Some(2 * 1024 * 1024),
        psi_cpu: Some(PsiMetrics {
            some_avg10: 5.0,
            some_avg60: 4.0,
        }),
        psi_memory: Some(PsiMetrics {
            some_avg10: 1.0,
            some_avg60: 1.0,
        }),
        psi_io: Some(PsiMetrics {
            some_avg10: 5.0,
            some_avg60: 3.0,
        }),
        usb_present: Some(true),
        usb_writable: Some(true),
        usb_free_mib: Some(4096),
        usb_progress_stalled: false,
        helper_heartbeat_age_ms: Some(1000),
        gui_alive: Some(true),
        ipc_occupancy_pct: Some(10),
        http_worker_occupancy_pct: Some(25),
        http_stalled: false,
        kernel_category: KernelCategory::None,
        active_job_id: Some("job-1".into()),
        in_safe_checkpoint: false,
        in_commit_boundary: false,
        commit_or_power_unresolved: false,
    }
}

#[test]
fn missing_metrics_and_heartbeat_are_unknown_never_healthy() {
    let mut sup = HealthSupervisor::new(HealthConfig {
        sustained_window: 2,
        ..HealthConfig::default()
    });
    let t0 = Instant::now();
    let mut s = healthy_sample();
    s.mem_available_kib = None;
    s.helper_heartbeat_age_ms = None;

    let d1 = sup.evaluate(&s, t0);
    assert_eq!(d1.status, HealthStatus::Unknown);
    assert_eq!(d1.action, ContainmentAction::MarkUnknown);

    let d2 = sup.evaluate(&s, t0 + Duration::from_secs(2));
    assert_eq!(d2.status, HealthStatus::Unknown);
    assert!(!d2.alerts.is_empty());
}

#[test]
fn hysteresis_avoids_false_positive_on_transient_spike_and_recovers() {
    let mut sup = HealthSupervisor::new(HealthConfig {
        sustained_window: 3,
        recovery_window: 2,
        ..HealthConfig::default()
    });
    let t0 = Instant::now();

    // Single transient I/O spike (e.g. normal flush) must NOT trigger degraded alert.
    let mut spike = healthy_sample();
    spike.psi_io = Some(PsiMetrics {
        some_avg10: 55.0,
        some_avg60: 10.0,
    });
    let d1 = sup.evaluate(&spike, t0);
    assert_eq!(d1.status, HealthStatus::Healthy);
    assert!(d1.alerts.is_empty());

    // Recover immediately on next sample.
    let d2 = sup.evaluate(&healthy_sample(), t0 + Duration::from_secs(2));
    assert_eq!(d2.status, HealthStatus::Healthy);

    // Sustained 3 samples -> triggers Degraded + Throttle.
    for i in 0..3 {
        let d = sup.evaluate(&spike, t0 + Duration::from_secs(10 + i * 2));
        if i < 2 {
            assert_eq!(d.status, HealthStatus::Healthy);
        } else {
            assert_eq!(d.status, HealthStatus::Degraded);
            assert!(d.throttle_background);
            assert_eq!(d.alerts.len(), 1);
        }
    }

    // Needs 2 healthy samples to clear coalesced alerts.
    let r1 = sup.evaluate(&healthy_sample(), t0 + Duration::from_secs(20));
    assert_eq!(r1.alerts.len(), 1);
    let r2 = sup.evaluate(&healthy_sample(), t0 + Duration::from_secs(22));
    assert!(r2.alerts.is_empty());
}

#[test]
fn usb_disconnect_and_disk_full_stop_writes_without_unsafe_actions() {
    let mut sup = HealthSupervisor::new(HealthConfig::default());
    let t0 = Instant::now();

    let mut usb_gone = healthy_sample();
    usb_gone.usb_present = Some(false);
    let d = sup.evaluate(&usb_gone, t0);
    assert_eq!(d.status, HealthStatus::Critical);
    assert!(d.stop_usb_writes);
    assert!(d.pause_new_work);
    assert_eq!(d.action, ContainmentAction::StopUsbWrites);

    let mut full = healthy_sample();
    full.usb_free_mib = Some(16);
    let d_full = sup.evaluate(&full, t0 + Duration::from_secs(5));
    assert_eq!(d_full.status, HealthStatus::Critical);
    assert!(d_full.stop_usb_writes);
}

#[test]
fn cooperative_cancel_respects_commit_boundary_and_unresolved_power_state() {
    let mut sup = HealthSupervisor::new(HealthConfig {
        sustained_window: 1,
        ..HealthConfig::default()
    });
    let t0 = Instant::now();

    // Critical memory pressure DURING commit boundary -> pause_new_work, NO cooperative cancel, NO helper restart.
    let mut unsafe_crit = healthy_sample();
    unsafe_crit.mem_available_kib = Some(64 * 1024);
    unsafe_crit.in_safe_checkpoint = true;
    unsafe_crit.in_commit_boundary = true;
    unsafe_crit.commit_or_power_unresolved = true;
    let d1 = sup.evaluate(&unsafe_crit, t0);
    assert_eq!(d1.status, HealthStatus::Critical);
    assert!(d1.pause_new_work);
    assert_eq!(d1.cooperative_cancel_job_id, None);
    assert!(!d1.allow_helper_restart);

    // At safe checkpoint and NOT in commit boundary -> cooperative cancel permitted.
    let mut safe_crit = unsafe_crit;
    safe_crit.in_commit_boundary = false;
    safe_crit.commit_or_power_unresolved = false;
    let d2 = sup.evaluate(&safe_crit, t0 + Duration::from_secs(2));
    assert_eq!(d2.cooperative_cancel_job_id.as_deref(), Some("job-1"));
    assert_eq!(d2.action, ContainmentAction::CooperativeCancel);
    assert!(d2.allow_helper_restart);
}

#[test]
fn proc_parsers_and_kernel_log_classifier_are_bounded_and_safe() {
    assert_eq!(
        parse_meminfo_available_kib("MemTotal: 16000000 kB\nMemAvailable: 512000 kB\n"),
        Some(512000)
    );
    assert_eq!(parse_meminfo_available_kib("invalid"), None);

    let psi = parse_psi_pressure("some avg10=12.50 avg60=8.25 avg300=3.10 total=12345\n").unwrap();
    assert!((psi.some_avg10 - 12.5).abs() < 0.01);

    assert_eq!(
        classify_kernel_lines(["rtw_8821ce: firmware c2h timed out"]),
        KernelCategory::C2h
    );
    assert_eq!(
        classify_kernel_lines(["amdgpu: GPU reset begin"]),
        KernelCategory::GpuReset
    );
    assert_eq!(
        classify_kernel_lines(["blk_update_request: USB I/O error, dev sdb"]),
        KernelCategory::UsbIo
    );
    assert_eq!(
        classify_kernel_lines(["Out of memory: Killed process 1234"]),
        KernelCategory::Oom
    );
}

#[test]
fn telemetry_v3_consent_offline_preview_and_bounded_queue() {
    let mut q = TelemetryV3Queue::default();
    let sample_ev = |bucket: &str| TelemetryEventV3 {
        v: 3,
        event_id: generate_event_id(),
        source: "healthd".into(),
        app_version: "0.2.1".into(),
        incident_type: "io_pressure".into(),
        severity: "warn".into(),
        component: "usb_store".into(),
        kernel_category: "usb_io".into(),
        boot_mode: "normal".into(),
        phase: "downloading".into(),
        metric_bucket: bucket.into(),
        duration_ms: 2500,
        attempted_action: "throttle".into(),
        outcome: "mitigated".into(),
    };

    // Default consent is false -> enqueue returns Ok(false).
    assert!(!q.enqueue(sample_ev("psi_gt_40")).unwrap());
    assert!(q.pending.is_empty());

    // Offline mode blocks enqueue even with consent.
    q.set_consent(true);
    q.set_offline(true);
    assert!(!q.enqueue(sample_ev("psi_gt_40")).unwrap());

    // Online + consent -> bounded queue caps at MAX_V3_RAM_QUEUE.
    q.set_offline(false);
    for i in 0..(MAX_V3_RAM_QUEUE + 5) {
        assert!(q.enqueue(sample_ev(&format!("b_{i}"))).unwrap());
    }
    assert_eq!(q.pending.len(), MAX_V3_RAM_QUEUE);
    assert_eq!(q.preview_json().unwrap().len(), MAX_V3_RAM_QUEUE);

    // Opt-out clears queue immediately.
    q.set_consent(false);
    assert!(q.pending.is_empty());

    // Invalid/PII metric_bucket rejected.
    let bad = sample_ev("192.168.1.1");
    assert!(validate_telemetry_event_v3(&bad).is_err());

    // Alert conversion produces valid v3 event.
    let mut sup = HealthSupervisor::new(HealthConfig {
        sustained_window: 1,
        ..HealthConfig::default()
    });
    let mut s = healthy_sample();
    s.usb_present = Some(false);
    let dec = sup.evaluate(&s, Instant::now());
    let ev = alert_to_telemetry_v3(
        &dec.alerts[0],
        "0.2.1",
        "normal",
        "downloading",
        KernelCategory::UsbIo,
        2000,
    );
    validate_telemetry_event_v3(&ev).unwrap();
}

#[test]
fn health_ipc_rejects_oversized_and_unknown_fields() {
    let valid = br#"{"op":"status"}"#;
    assert_eq!(
        parse_health_ipc_request(&mut &valid[..]).unwrap(),
        HealthIpcRequest::Status
    );

    let unknown = br#"{"op":"status","shell":"whoami"}"#;
    assert!(parse_health_ipc_request(&mut &unknown[..]).is_err());

    let huge = vec![b'a'; MAX_HEALTH_IPC_BYTES + 10];
    assert!(parse_health_ipc_request(&mut &huge[..]).is_err());
}
