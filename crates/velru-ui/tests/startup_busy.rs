//! A dedicated process is required for the Slint testing event loop.
use slint::{ComponentHandle, Timer, TimerMode};
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::time::{Duration, Instant};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::ipc::{
    decode_helper_request, read_framed_bytes, write_framed_json, HelperRequest,
    HelperResponseEnvelope, HELPER_IPC_SCHEMA_VERSION,
};
use velru_ui::{AppController, AppWindow, LiveBackend};

#[test]
fn busy_startup_keeps_window_alive_and_retries_only_on_click() {
    i_slint_backend_testing::init_integration_test_with_system_time();
    let path = std::env::temp_dir().join(format!("velru-startup-{}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        for message in ["Helper busy", "Still busy"] {
            let (mut socket, _) = listener.accept().unwrap();
            let raw = read_framed_bytes(&mut socket).unwrap();
            assert!(matches!(
                decode_helper_request(&raw).unwrap().request,
                HelperRequest::Doctor
            ));
            write_framed_json(
                &mut socket,
                &HelperResponseEnvelope::Err {
                    schema_version: HELPER_IPC_SCHEMA_VERSION,
                    error: VelruError::new(ErrorCode::HelperBusy, message),
                },
            )
            .unwrap();
        }
    });
    let window = AppWindow::new().unwrap();
    AppController::start(&window, Arc::new(LiveBackend::new(&path)));
    let timer = Timer::default();
    let started = Instant::now();
    let weak = window.as_weak();
    timer.start(TimerMode::Repeated, Duration::from_millis(20), move || {
        let ui = weak.unwrap();
        if ui.get_startup_retry() && ui.get_startup_message() == "Helper busy" {
            ui.invoke_retry_startup();
            assert!(!ui.get_startup_retry());
        }
        if ui.get_startup_message() == "Still busy" || started.elapsed() > Duration::from_secs(5) {
            slint::quit_event_loop().unwrap();
        }
    });
    window.run().unwrap();
    assert_eq!(window.get_startup_message(), "Still busy");
    server.join().unwrap();
    std::fs::remove_file(path).unwrap();
}
