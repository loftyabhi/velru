//! Privileged helper daemon for Velru (`P6-01`, §12).
//!
//! Listens on a restricted local Unix domain socket, verifies peer UIDs via kernel
//! `SO_PEERCRED`, deserializes strictly typed requests (`deny_unknown_fields`),
//! and independently re-enforces all hardware/safety/path/hash invariants before acting.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use velru_linux::{
    current_effective_uid, HelperServerConfig, LinuxDeviceProbe, LinuxDurableStore,
    LinuxHelperServer, LinuxMountAdapter, LinuxRebootAdapter, LinuxRecoveryScanner,
    TransferRuntimeControls, DEFAULT_HELPER_SOCKET,
};

#[derive(Debug, Parser)]
#[command(
    name = "velrud",
    version,
    about = "Velru privileged helper daemon (Unix socket IPC)"
)]
struct HelperArgs {
    /// Local Unix socket path to bind
    #[arg(long, default_value = DEFAULT_HELPER_SOCKET)]
    socket: PathBuf,
    /// Authorized peer UID(s) in addition to UID 0 (repeatable)
    #[arg(long = "allow-uid")]
    allow_uids: Vec<u32>,
    /// Socket permissions mode in octal (e.g. 600 or 660)
    #[arg(long, default_value = "600")]
    mode: String,
    /// Optional group ID applied to the bound socket (e.g. 1000 for live user access with mode 660)
    #[arg(long)]
    socket_gid: Option<u32>,
    /// Optional bounded request count before clean exit (useful for deterministic tests)
    #[arg(long)]
    max_requests: Option<u64>,
}

fn parse_octal_mode(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim().trim_start_matches("0o");
    u32::from_str_radix(trimmed, 8).map_err(|e| format!("Invalid octal mode {raw:?}: {e}"))
}

fn main() -> ExitCode {
    let args = HelperArgs::parse();
    let mode = match parse_octal_mode(&args.mode) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("velrud error: {msg}");
            return ExitCode::from(2);
        }
    };
    let mut allowed_uids = args.allow_uids;
    let cur_uid = current_effective_uid();
    if !allowed_uids.contains(&cur_uid) {
        allowed_uids.push(cur_uid);
    }

    let cfg = HelperServerConfig {
        socket_path: args.socket,
        allowed_uids,
        socket_gid: args.socket_gid,
        socket_mode: mode,
        io_timeout: Duration::from_secs(30),
        max_requests: args.max_requests,
    };

    let listener = match LinuxHelperServer::bind_listener(&cfg) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("velrud startup failed [{:?}]: {}", err.code, err.message);
            return ExitCode::from(1);
        }
    };

    let probe = LinuxDeviceProbe;
    let mounter = LinuxMountAdapter;
    let scanner = LinuxRecoveryScanner;
    let controls = TransferRuntimeControls::default();
    let store = LinuxDurableStore::with_controls(
        controls.cancel_flag.clone(),
        controls.progress_bytes.clone(),
    );
    let rebooter = LinuxRebootAdapter;

    if let Err(err) = LinuxHelperServer::serve_listener_with_controls(
        listener, &cfg, &probe, &mounter, &scanner, &store, &rebooter, &controls,
    ) {
        eprintln!("velrud exited with error [{:?}]: {}", err.code, err.message);
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
