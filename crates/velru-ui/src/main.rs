//! Native Slint GUI entry point (`velru-ui`).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use slint::ComponentHandle;
use velru_linux::DEFAULT_HELPER_SOCKET;
use velru_ui::backend::LiveBackend;
use velru_ui::controller::AppController;
use velru_ui::AppWindow;

fn parse_helper_socket_arg() -> PathBuf {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--helper-socket" {
            if let Some(path) = args.next() {
                return PathBuf::from(path);
            }
        }
    }
    PathBuf::from(DEFAULT_HELPER_SOCKET)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let socket = parse_helper_socket_arg();
    let backend = Arc::new(LiveBackend::new(socket));
    let window = AppWindow::new()?;
    let controller = AppController::attach(&window, backend)?;
    controller.probe_network();
    window.run()?;
    Ok(())
}
