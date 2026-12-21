//! Entry point for `velru-flasher` GUI and `--cli` automation mode.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::path::PathBuf;
use std::process::ExitCode;
use std::rc::Rc;
use std::time::Instant;

use clap::{Parser, Subcommand};
use slint::{ComponentHandle, ModelRc, VecModel};
use velru_core::telemetry::TelemetryDurations;
#[cfg(not(target_os = "windows"))]
use velru_flasher::engine::VENTOY_LINUX_URL;
#[cfg(target_os = "windows")]
use velru_flasher::engine::VENTOY_WINDOWS_URL;
use velru_flasher::engine::{
    build_flasher_telemetry_event, check_for_updates, checked_release_trust_bundle,
    download_and_verify_https, fetch_and_verify_signed_release_manifest,
    fetch_latest_signed_release, is_safe_usb_target, parse_and_verify_signed_release_manifest,
    record_and_flush_flasher_telemetry, user_private_cache_dir, validate_artifact_url_and_sha,
    validate_release_manifest, verify_file_sha256, versioned_manifest_sig_url,
    versioned_manifest_url, FlashUiState, FlasherUpdateStatus, GpgvVerifier, ReleaseManifest,
    EXPECTED_VENTOY_ARCHIVE_SHA256, MAX_ARTIFACT_BYTES, VELRU_VERSION,
};
use velru_flasher::platform::{
    apply_verified_flasher_update, collect_flasher_hardware_summary, discover_usb_drives,
    execute_usb_provision_with_telemetry,
};
use velru_flasher::{FlashData, FlashLogic, FlashWindow, UsbDriveItem};

#[derive(Debug, Parser)]
#[command(name = "velru-flasher", version, about = "Velru one-click USB creator")]
struct Args {
    #[command(subcommand)]
    command: Option<FlashCommand>,
}

#[derive(Debug, Subcommand)]
enum FlashCommand {
    /// Check bundled verifier and the embedded signing root without network or disk provisioning
    CheckTrust,
    /// List detected safe removable USB target drives as JSON
    ListUsb,
    /// Fetch and verify the launcher without accessing any USB device
    DownloadIso,
    /// Verify a downloaded launcher ISO against its SHA-256 digest
    VerifyIso {
        path: PathBuf,
        #[arg(long)]
        sha256: String,
    },
    /// Validate provisioning target and artifact metadata without modifying disk
    DryRunPlan {
        #[arg(long)]
        device: String,
        #[arg(long)]
        iso: PathBuf,
        #[arg(long)]
        sha256: String,
    },
    /// Cryptographically verify a versioned, detached-OpenPGP-signed release manifest JSON file
    VerifyManifest {
        manifest: PathBuf,
        #[arg(long, default_value = VELRU_VERSION)]
        version: String,
        /// Detached OpenPGP signature file (e.g. velru-release-manifest.json.sig)
        #[arg(long)]
        sig: Option<PathBuf>,
        /// Public binary OpenPGP keyring file verifying the manifest signature
        #[arg(long)]
        keyring: Option<PathBuf>,
        /// Pinned 40-char uppercase hex OpenPGP key fingerprint (repeatable)
        #[arg(long = "fingerprint")]
        fingerprints: Vec<String>,
        /// Explicit opt-in to validate JSON schema only when no signature exists yet (e.g., unsigned CI candidate build)
        #[arg(long)]
        unsafe_allow_unsigned_schema_only: bool,
    },
}

fn main() -> ExitCode {
    let args = Args::parse();
    if let Some(cmd) = args.command {
        return run_cli(cmd);
    }
    match run_gui() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("velru-flasher GUI error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli(cmd: FlashCommand) -> ExitCode {
    match cmd {
        FlashCommand::CheckTrust => match checked_release_trust_bundle() {
            Ok(Some(_)) => ExitCode::SUCCESS,
            Ok(None) => {
                eprintln!("Release signing root missing");
                ExitCode::FAILURE
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        FlashCommand::DownloadIso => match fetch_launcher(|_, _| {}) {
            Ok((path, sha)) => {
                println!("{sha}  {}", path.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        FlashCommand::ListUsb => match discover_usb_drives() {
            Ok(drives) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&drives).unwrap_or_else(|_| "[]".to_string())
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{}", e);
                ExitCode::FAILURE
            }
        },
        FlashCommand::VerifyIso { path, sha256 } => match verify_file_sha256(&path, &sha256) {
            Ok(actual) => {
                println!("SHA-256 verified: {actual}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{}", e);
                ExitCode::FAILURE
            }
        },
        FlashCommand::DryRunPlan {
            device,
            iso,
            sha256,
        } => {
            let drives = match discover_usb_drives() {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            let Some(target) = drives.into_iter().find(|d| d.device_path == device) else {
                eprintln!("Target {device} is not an eligible removable USB drive >= 4 GiB");
                return ExitCode::FAILURE;
            };
            if let Err(e) = is_safe_usb_target(&target) {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
            if let Err(e) = verify_file_sha256(&iso, &sha256) {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
            println!(
                "Dry-run plan valid: target={} model={} size={} bytes",
                target.device_path, target.model, target.size_bytes
            );
            ExitCode::SUCCESS
        }
        FlashCommand::VerifyManifest {
            manifest,
            version,
            sig,
            keyring,
            fingerprints,
            unsafe_allow_unsigned_schema_only,
        } => {
            let bytes = match std::fs::read(&manifest) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("Failed reading manifest {}: {e}", manifest.display());
                    return ExitCode::FAILURE;
                }
            };
            if unsafe_allow_unsigned_schema_only {
                let parsed: ReleaseManifest = match serde_json::from_slice(&bytes) {
                    Ok(m) => m,
                    Err(e) => {
                        eprintln!("Invalid release manifest JSON: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                return match validate_release_manifest(&parsed, &version) {
                    Ok(spec) => {
                        println!(
                            "Release manifest schema valid (UNSIGNED): version={} artifact={} sha256={}",
                            spec.version, spec.artifact_name, spec.iso_sha256
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        ExitCode::FAILURE
                    }
                };
            }

            let Some(sig_path) = sig else {
                eprintln!(
                    "Refusing unverified manifest {}: pass --sig <manifest.sig> --keyring <ring.gpg> --fingerprint <FPR>",
                    manifest.display()
                );
                return ExitCode::FAILURE;
            };
            let sig_bytes = match std::fs::read(&sig_path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!(
                        "Failed reading manifest signature {}: {e}",
                        sig_path.display()
                    );
                    return ExitCode::FAILURE;
                }
            };
            let (keyring_bytes, pin_strings): (Vec<u8>, Vec<String>) = match (
                keyring,
                fingerprints.is_empty(),
            ) {
                (Some(ring_path), false) => {
                    let ring = match std::fs::read(&ring_path) {
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!(
                                "Failed reading OpenPGP keyring {}: {e}",
                                ring_path.display()
                            );
                            return ExitCode::FAILURE;
                        }
                    };
                    (ring, fingerprints)
                }
                (None, true) => match checked_release_trust_bundle() {
                    Ok(Some(bundle)) => (bundle.keyring_bytes.to_vec(), bundle.pinned_fingerprints),
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::FAILURE;
                    }
                    Ok(None) => {
                        eprintln!(
                                "No embedded release trust root is provisioned; supply --keyring and --fingerprint"
                            );
                        return ExitCode::FAILURE;
                    }
                },
                _ => {
                    eprintln!(
                        "Both --keyring and at least one --fingerprint must be provided together"
                    );
                    return ExitCode::FAILURE;
                }
            };
            let pin_refs: Vec<&str> = pin_strings.iter().map(String::as_str).collect();
            let verifier = GpgvVerifier;
            match parse_and_verify_signed_release_manifest(
                &bytes,
                &sig_bytes,
                &keyring_bytes,
                &pin_refs,
                &version,
                &verifier,
            ) {
                Ok(spec) => {
                    println!(
                        "Signed release manifest verified: version={} artifact={} sha256={}",
                        spec.version, spec.artifact_name, spec.iso_sha256
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn sync_flash_ui(ui: &FlashWindow, s: &FlashUiState) {
    ui.set_dark_mode(s.dark_mode);
    let data = ui.global::<FlashData>();
    let items: Vec<UsbDriveItem> = s
        .drives
        .iter()
        .map(|d| UsbDriveItem {
            device_path: d.device_path.clone().into(),
            title: format!("{} {}", d.vendor, d.model).trim().into(),
            detail: format!("{} · Removable USB", d.device_path).into(),
            size_label: format!("{:.1} GiB", (d.size_bytes as f64) / 1_073_741_824.0).into(),
            selected: d.device_path == s.selected_device,
        })
        .collect();
    data.set_drives(ModelRc::new(VecModel::from(items)));
    data.set_selected_device(s.selected_device.clone().into());
    data.set_iso_path(s.iso_path.clone().into());
    data.set_iso_sha256(s.iso_sha256.clone().into());
    data.set_confirm_erase(s.confirm_erase);
    data.set_telemetry_opt_in(s.telemetry_opt_in);
    data.set_busy(s.busy);
    data.set_progress_percent(s.progress);
    data.set_status_title(s.status_title.clone().into());
    data.set_status_detail(s.status_detail.clone().into());
    data.set_status_tone(s.status_tone.clone().into());
    data.set_version_label(format!("v{VELRU_VERSION}").into());
    data.set_update_available(s.update_available);
    data.set_update_banner(s.update_banner.clone().into());

    let source_ready = !s.iso_path.trim().is_empty()
        && velru_core::verification::is_valid_sha256_hex(s.iso_sha256.trim());
    let can_start = !s.selected_device.is_empty() && s.confirm_erase && source_ready && !s.busy;
    data.set_can_start(can_start);
}

fn run_gui() -> Result<(), Box<dyn std::error::Error>> {
    let window = FlashWindow::new()?;
    let drives = discover_usb_drives().unwrap_or_default();
    let state = Rc::new(RefCell::new(FlashUiState::new(drives)));

    sync_flash_ui(&window, &state.borrow());

    let logic = window.global::<FlashLogic>();
    {
        let st = Rc::clone(&state);
        let weak = window.as_weak();
        logic.on_toggle_theme(move || {
            let mut s = st.borrow_mut();
            if s.busy {
                return;
            }
            s.dark_mode = !s.dark_mode;
            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
        });
    }
    {
        let st = Rc::clone(&state);
        let weak = window.as_weak();
        logic.on_refresh_drives(move || {
            let mut s = st.borrow_mut();
            if s.busy {
                return;
            }
            match discover_usb_drives() {
                Ok(d) => {
                    s.apply_refreshed_drives(d);
                    s.status_title = "Drives refreshed".to_string();
                    s.status_detail = format!("{} removable USB drive(s) found.", s.drives.len());
                    s.status_tone = "info".to_string();
                }
                Err(e) => {
                    s.apply_refreshed_drives(Vec::new());
                    s.status_title = "Scan failed".to_string();
                    s.status_detail = e.message;
                    s.status_tone = "bad".to_string();
                }
            }
            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
        });
    }
    {
        let st = Rc::clone(&state);
        let weak = window.as_weak();
        logic.on_select_drive(move |dev| {
            let mut s = st.borrow_mut();
            if s.busy {
                return;
            }
            s.select_drive(&dev);
            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
        });
    }
    {
        let st = Rc::clone(&state);
        let weak = window.as_weak();
        logic.on_browse_iso(move || {
            if st.borrow().busy {
                return;
            }
            let mut s = st.borrow_mut();
            match browse_iso() {
                Ok(Some(path)) => s.select_local_iso(path),
                Ok(None) => return,
                Err(_) => {
                    s.status_title = "File picker unavailable".into();
                    s.status_detail = "Paste the full ISO path in the launcher field.".into();
                    s.status_tone = "warn".into();
                }
            }
            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
        });
    }
    // Both operations share one timer, so starting either replaces the previous receiver.
    let worker_timer = Rc::new(slint::Timer::default());
    let update_timer = Rc::new(slint::Timer::default());

    let run_update_check = {
        let st = Rc::clone(&state);
        let weak = window.as_weak();
        let utimer = Rc::clone(&update_timer);
        move |manual: bool| {
            if manual {
                let mut s = st.borrow_mut();
                if s.busy {
                    return;
                }
                s.status_title = "Checking for updates".into();
                s.status_detail = "Checking latest signed GitHub release…".into();
                s.status_tone = "info".into();
                if let Some(ui) = weak.upgrade() {
                    sync_flash_ui(&ui, &s);
                }
            }
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let res = user_private_cache_dir()
                    .and_then(|cache| check_for_updates(&cache, &GpgvVerifier));
                let _ = tx.send(res);
            });
            let st2 = Rc::clone(&st);
            let weak2 = weak.clone();
            let ut2 = Rc::downgrade(&utimer);
            utimer.start(
                slint::TimerMode::Repeated,
                std::time::Duration::from_millis(150),
                move || {
                    let Ok(res) = rx.try_recv() else { return };
                    if let Some(t) = ut2.upgrade() {
                        t.stop();
                    }
                    let mut s = st2.borrow_mut();
                    match res {
                        Ok(info) => {
                            let has_upd =
                                info.flasher_update_available || info.iso_update_available;
                            s.update_available = has_upd;
                            s.update_banner =
                                match (info.flasher_update_available, info.iso_update_available) {
                                    (true, true) => format!(
                                        "Update available: Flasher v{} and newer Launcher ISO v{}.",
                                        info.latest_version, info.latest_version
                                    ),
                                    (true, false) => format!(
                                        "Flasher update available: v{} (installed v{}).",
                                        info.latest_version, info.current_version
                                    ),
                                    (false, true) => format!(
                                        "Newer verified Launcher ISO available (v{}).",
                                        info.latest_version
                                    ),
                                    (false, false) => String::new(),
                                };
                            if manual {
                                s.status_title = if has_upd {
                                    "Updates available".into()
                                } else {
                                    "Up to date".into()
                                };
                                s.status_detail = if has_upd {
                                    s.update_banner.clone()
                                } else {
                                    format!(
                                        "Flasher v{} and cached ISO are up to date.",
                                        info.current_version
                                    )
                                };
                                s.status_tone = if has_upd { "good" } else { "info" }.into();
                            }
                            s.cached_update = Some(info);
                        }
                        Err(e) if manual => {
                            s.status_title = "Update check failed".into();
                            s.status_detail = e.message;
                            s.status_tone = "warn".into();
                        }
                        Err(_) => {}
                    }
                    if let Some(ui) = weak2.upgrade() {
                        sync_flash_ui(&ui, &s);
                    }
                },
            );
        }
    };
    run_update_check(false);
    {
        let check = run_update_check.clone();
        logic.on_check_updates(move || check(true));
    }
    {
        let poll = worker_timer.clone();
        let st = state.clone();
        let weak = window.as_weak();
        logic.on_update_now(move || {
            let mut s = st.borrow_mut();
            if s.busy {
                return;
            }
            s.busy = true;
            s.confirm_erase = false;
            s.progress = 5;
            s.status_title = "Updating Flasher & ISO".into();
            s.status_detail = "Verifying latest signed release…".into();
            s.status_tone = "info".into();
            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
            let cached = s.cached_update.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let res = perform_one_click_update(cached, |n, msg| {
                    let _ = tx.send(Ok((n, msg)));
                });
                let _ = tx.send(Err(res));
            });
            let st2 = st.clone();
            let weak2 = weak.clone();
            let timer = Rc::downgrade(&poll);
            poll.start(
                slint::TimerMode::Repeated,
                std::time::Duration::from_millis(100),
                move || {
                    let mut s = st2.borrow_mut();
                    let mut relaunched = false;
                    loop {
                        let ev = match rx.try_recv() {
                            Ok(v) => v,
                            Err(std::sync::mpsc::TryRecvError::Empty) => break,
                            Err(_) => Err(Err(velru_core::error::VelruError::new(
                                velru_core::error::ErrorCode::Io,
                                "Update worker interrupted.",
                            ))),
                        };
                        match ev {
                            Ok((n, msg)) => {
                                s.progress = n;
                                s.status_detail = msg;
                            }
                            Err(result) => {
                                if let Some(t) = timer.upgrade() {
                                    t.stop();
                                }
                                match result {
                                    Ok((iso_path, iso_sha, did_relaunch, latest_ver)) => {
                                        s.busy = false;
                                        s.iso_path = iso_path.to_string_lossy().into_owned();
                                        s.iso_sha256 = iso_sha;
                                        s.progress = 100;
                                        s.update_available = false;
                                        s.update_banner.clear();
                                        s.cached_update = None;
                                        s.status_title = format!("Updated to v{latest_ver}");
                                        s.status_detail = if did_relaunch {
                                            "Launching updated Velru USB Creator…".into()
                                        } else {
                                            "Verified new launcher ISO is selected.".into()
                                        };
                                        s.status_tone = "good".into();
                                        relaunched = did_relaunch;
                                    }
                                    Err(err) => {
                                        s.busy = false;
                                        s.progress = 0;
                                        s.status_title = "Update failed".into();
                                        s.status_detail = err.message;
                                        s.status_tone = "bad".into();
                                    }
                                }
                                break;
                            }
                        }
                    }
                    if let Some(ui) = weak2.upgrade() {
                        sync_flash_ui(&ui, &s);
                        if relaunched {
                            let _ = ui.hide();
                            let _ = slint::quit_event_loop();
                        }
                    }
                },
            );
        });
    }
    {
        let poll = worker_timer.clone();
        let st = state.clone();
        let weak = window.as_weak();
        logic.on_download_iso(move || {
            let mut s = st.borrow_mut();
            if s.busy {
                return;
            }
            s.busy = true;
            s.confirm_erase = false;
            s.progress = 0;
            s.status_title = "Getting Velru launcher".into();
            s.status_detail = "Checking cached ISO…".into();
            s.status_tone = "info".into();
            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
            let telemetry_enabled = s.telemetry_opt_in;
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let t0 = Instant::now();
                let mut cache_hit = false;
                let mut dl_ms = None;
                let result = fetch_launcher_with_metrics(|n, message| {
                    let _ = tx.send(Ok((n, message)));
                })
                .map(|(p, sha, d_ms, hit)| {
                    cache_hit = hit;
                    dl_ms = Some(d_ms);
                    (p, sha)
                });
                if let Err(ref err) = result {
                    if telemetry_enabled {
                        let hw = collect_flasher_hardware_summary(None);
                        let (mkey, ev) = build_flasher_telemetry_event(
                            hw,
                            cache_hit,
                            TelemetryDurations {
                                total_ms: Some(t0.elapsed().as_millis() as u64),
                                download_ms: dl_ms,
                                ..TelemetryDurations::default()
                            },
                            Some(("launcher_download".to_string(), err)),
                        );
                        record_and_flush_flasher_telemetry(true, &mkey, ev);
                    }
                }
                let _ = tx.send(Err(result));
            });
            let st = st.clone();
            let weak = weak.clone();
            let timer = Rc::downgrade(&poll);
            poll.start(
                slint::TimerMode::Repeated,
                std::time::Duration::from_millis(100),
                move || {
                    let mut s = st.borrow_mut();
                    loop {
                        let event = match rx.try_recv() {
                            Ok(event) => event,
                            Err(std::sync::mpsc::TryRecvError::Empty) => break,
                            Err(_) => Err(Err(velru_core::error::VelruError::new(
                                velru_core::error::ErrorCode::Io,
                                "Download stopped unexpectedly.",
                            ))),
                        };
                        match event {
                            Ok((n, message)) => {
                                s.progress = n;
                                s.status_detail = message;
                            }
                            Err(result) => {
                                if let Some(timer) = timer.upgrade() {
                                    timer.stop();
                                }
                                s.finish_download(result);
                                break;
                            }
                        }
                    }
                    if let Some(ui) = weak.upgrade() {
                        sync_flash_ui(&ui, &s);
                    }
                },
            );
        });
    }
    {
        let st = Rc::clone(&state);
        let weak = window.as_weak();
        logic.on_update_iso_path(move |p| {
            let mut s = st.borrow_mut();
            if s.busy {
                return;
            }
            s.select_local_iso(p.to_string());
            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
        });
    }
    {
        let st = Rc::clone(&state);
        let weak = window.as_weak();
        logic.on_update_iso_sha256(move |h| {
            let mut s = st.borrow_mut();
            if s.busy {
                return;
            }
            s.confirm_erase = false;
            s.iso_sha256 = h.to_string();
            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
        });
    }
    {
        let st = Rc::clone(&state);
        let weak = window.as_weak();
        logic.on_toggle_confirm(move |c| {
            let mut s = st.borrow_mut();
            if s.busy {
                return;
            }
            s.confirm_erase = c;
            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
        });
    }
    {
        let st = Rc::clone(&state);
        let weak = window.as_weak();
        logic.on_toggle_telemetry(move |enabled| {
            let mut s = st.borrow_mut();
            if s.busy {
                return;
            }
            s.telemetry_opt_in = enabled;
            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
        });
    }
    {
        let st = Rc::clone(&state);
        let weak = window.as_weak();
        let poll = worker_timer;
        let closing = state.clone();
        window.window().on_close_requested(move || {
            if closing.borrow().busy {
                slint::CloseRequestResponse::KeepWindowShown
            } else {
                slint::CloseRequestResponse::HideWindow
            }
        });
        logic.on_start_provision(move || {
            let mut s = st.borrow_mut();
            if s.busy || !s.confirm_erase {
                return;
            }
            let Some(drive) = s
                .drives
                .iter()
                .find(|d| d.device_path == s.selected_device)
                .cloned()
            else {
                return;
            };
            let source = (
                PathBuf::from(s.iso_path.trim()),
                s.iso_sha256.trim().to_string(),
            );
            s.busy = true;
            s.confirm_erase = false;
            s.progress = 0;
            s.status_title = "Preparing USB".into();
            s.status_detail = "Checking source and target…".into();
            s.status_tone = "info".into();
            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
            let telemetry_enabled = s.telemetry_opt_in;
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let t0 = Instant::now();
                let hw = telemetry_enabled.then(|| collect_flasher_hardware_summary(Some(&drive)));
                let result = provision(drive, source, telemetry_enabled, |n, message| {
                    let _ = tx.send((n, message));
                });
                let total_ms = t0.elapsed().as_millis() as u64;
                match &result {
                    Ok((timings, dl_ms, verify_ms, cache_hit)) => {
                        if let Some(hw) = hw {
                            let (mkey, ev) = build_flasher_telemetry_event(
                                hw,
                                *cache_hit,
                                TelemetryDurations {
                                    total_ms: Some(total_ms),
                                    download_ms: Some(*dl_ms),
                                    verify_ms: Some(*verify_ms),
                                    provision_ms: Some(timings.ventoy_provision_ms),
                                    write_ms: Some(timings.write_ms),
                                    boot_to_ui_ms: None,
                                },
                                None,
                            );
                            record_and_flush_flasher_telemetry(true, &mkey, ev);
                        }
                    }
                    Err(err) => {
                        if let Some(hw) = hw {
                            let (mkey, ev) = build_flasher_telemetry_event(
                                hw,
                                false,
                                TelemetryDurations {
                                    total_ms: Some(total_ms),
                                    ..TelemetryDurations::default()
                                },
                                Some(("usb_provision".to_string(), err)),
                            );
                            record_and_flush_flasher_telemetry(true, &mkey, ev);
                        }
                    }
                }
                let _ = tx.send(match result {
                    Ok(_) => (100, "USB written and launcher checksum verified.".into()),
                    Err(err) => (-1, err.message),
                });
            });
            let st = st.clone();
            let weak = weak.clone();
            poll.start(
                slint::TimerMode::Repeated,
                std::time::Duration::from_millis(100),
                move || {
                    let mut s = st.borrow_mut();
                    if !s.busy {
                        return;
                    }
                    let mut update = None;
                    loop {
                        match rx.try_recv() {
                            Ok(event) => update = Some(event),
                            Err(std::sync::mpsc::TryRecvError::Disconnected)
                                if update.is_none() =>
                            {
                                update =
                                    Some((-1, "Provisioning worker exited unexpectedly.".into()));
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    if let Some((n, message)) = update {
                        s.status_detail = message;
                        s.progress = n.max(0);
                        if n < 0 || n == 100 {
                            s.busy = false;
                            s.status_title = if n < 0 {
                                "Provisioning stopped"
                            } else {
                                "Velru USB ready"
                            }
                            .into();
                            s.status_tone = if n < 0 { "bad" } else { "good" }.into();
                        }
                        if let Some(ui) = weak.upgrade() {
                            sync_flash_ui(&ui, &s);
                        }
                    }
                },
            );
        });
    }
    window.run()?;
    Ok(())
}

fn browse_iso() -> std::io::Result<Option<String>> {
    use std::process::Command;
    #[cfg(windows)]
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-STA",
            "-Command",
            r#"
        $ErrorActionPreference = 'Stop'
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        Add-Type -AssemblyName System.Windows.Forms
        $d = New-Object System.Windows.Forms.OpenFileDialog
        $d.Filter = 'Velru ISO (*.iso)|*.iso'
        if ($d.ShowDialog() -eq 'OK') { [Console]::Write($d.FileName) }
    "#,
        ])
        .output()?;
    #[cfg(not(windows))]
    let output = Command::new("zenity")
        .args([
            "--file-selection",
            "--title=Select Velru launcher",
            "--file-filter=ISO | *.iso *.ISO",
        ])
        .output()
        .or_else(|_| {
            Command::new("kdialog")
                .args(["--getopenfilename", ".", "*.iso *.ISO"])
                .output()
        })?;
    if !output.status.success() {
        if !cfg!(windows) && output.status.code() == Some(1) {
            return Ok(None);
        }
        return Err(std::io::Error::other("File picker failed"));
    }
    let path = String::from_utf8(output.stdout).map_err(std::io::Error::other)?;
    let path = path.trim_end_matches(['\r', '\n']);
    Ok((!path.is_empty()).then(|| path.to_string()))
}

fn perform_one_click_update(
    cached: Option<FlasherUpdateStatus>,
    progress: impl Fn(i32, String),
) -> Result<(PathBuf, String, bool, String), velru_core::error::VelruError> {
    let cache = user_private_cache_dir()?;
    let info = match cached {
        Some(c) => c,
        None => check_for_updates(&cache, &GpgvVerifier)?,
    };
    let iso_path = cache.join(format!("velru-launcher-{}.iso", info.iso_sha256));
    if verify_file_sha256(&iso_path, &info.iso_sha256).is_err() {
        download_and_verify_https(
            &info.iso_url,
            &info.iso_sha256,
            &iso_path,
            MAX_ARTIFACT_BYTES,
            |done, total| {
                progress(
                    (5 + 65 * done / total.max(1)).min(70) as i32,
                    format!("Updating Launcher ISO · {} MiB", done / 1048576),
                );
            },
        )?;
    }
    let mut relaunched = false;
    if info.flasher_update_available {
        if let (Some(name), Some(url), Some(sha)) =
            (info.package_name, info.package_url, info.package_sha256)
        {
            progress(75, format!("Downloading {name}…"));
            let pkg_path = cache.join("updates").join(&name);
            if verify_file_sha256(&pkg_path, &sha).is_err() {
                download_and_verify_https(
                    &url,
                    &sha,
                    &pkg_path,
                    MAX_ARTIFACT_BYTES,
                    |done, total| {
                        progress(
                            (75 + 20 * done / total.max(1)).min(95) as i32,
                            format!("Downloading Flasher update · {} MiB", done / 1048576),
                        );
                    },
                )?;
            }
            progress(98, "Applying verified Flasher update…".into());
            relaunched = apply_verified_flasher_update(&pkg_path, &name, &info.latest_version)?;
        }
    }
    Ok((iso_path, info.iso_sha256, relaunched, info.latest_version))
}

fn fetch_launcher(
    progress: impl Fn(i32, String),
) -> Result<(PathBuf, String), velru_core::error::VelruError> {
    fetch_launcher_with_metrics(progress).map(|(p, s, _, _)| (p, s))
}

fn fetch_launcher_with_metrics(
    progress: impl Fn(i32, String),
) -> Result<(PathBuf, String, u64, bool), velru_core::error::VelruError> {
    use velru_core::error::{ErrorCode, VelruError};
    let t_start = Instant::now();
    let cache = user_private_cache_dir()?;
    let (url, sha) = if let Some(trust) = checked_release_trust_bundle()? {
        progress(2, "Checking latest signed release…".into());
        if let Ok(bundle) = fetch_latest_signed_release(&GpgvVerifier) {
            (bundle.manifest.iso_url, bundle.manifest.iso_sha256)
        } else {
            progress(4, "Verifying release signature…".into());
            let pins: Vec<_> = trust
                .pinned_fingerprints
                .iter()
                .map(String::as_str)
                .collect();
            let spec = fetch_and_verify_signed_release_manifest(
                &versioned_manifest_url(VELRU_VERSION),
                &versioned_manifest_sig_url(VELRU_VERSION),
                trust.keyring_bytes,
                &pins,
                VELRU_VERSION,
                &GpgvVerifier,
            )?;
            (spec.iso_url, spec.iso_sha256)
        }
    } else if let (Some(commit), Some(pin)) = (
        option_env!("VELRU_PREVIEW_COMMIT"),
        option_env!("VELRU_PREVIEW_SHA256"),
    ) {
        (format!("https://loftyabhi.github.io/velru/downloads/{commit}/velru-launcher-{VELRU_VERSION}-amd64.iso"), pin.to_string())
    } else {
        return Err(VelruError::new(
            ErrorCode::SignatureInvalid,
            "Release trust unavailable. Check gpgv and the embedded signing keys, or use a verified local ISO.",
        ));
    };
    validate_artifact_url_and_sha(&url, &sha)?;
    let path = cache.join(format!("velru-launcher-{sha}.iso"));
    let cache_hit = verify_file_sha256(&path, &sha).is_ok();
    if !cache_hit {
        download_and_verify_https(&url, &sha, &path, MAX_ARTIFACT_BYTES, |done, total| {
            progress(
                (99 * done / total.max(1)).min(99) as i32,
                format!("Downloading launcher · {} MiB", done / 1048576),
            );
        })?;
    }
    Ok((path, sha, t_start.elapsed().as_millis() as u64, cache_hit))
}

fn provision(
    drive: velru_flasher::engine::UsbDrive,
    local: (PathBuf, String),
    telemetry_enabled: bool,
    progress: impl Fn(i32, String),
) -> Result<
    (velru_flasher::platform::ProvisionTimings, u64, u64, bool),
    velru_core::error::VelruError,
> {
    is_safe_usb_target(&drive)?;
    let cache = user_private_cache_dir()?;
    #[cfg(target_os = "windows")]
    let (url, archive) = (VENTOY_WINDOWS_URL, cache.join("ventoy-1.1.19-windows.zip"));
    #[cfg(not(target_os = "windows"))]
    let (url, archive) = (VENTOY_LINUX_URL, cache.join("ventoy-1.1.19-linux.tar.gz"));
    let (iso, sha) = local;
    let t_verify = Instant::now();
    verify_file_sha256(&iso, &sha)?;
    let verify_ms = t_verify.elapsed().as_millis() as u64;
    progress(45, "Checking Ventoy archive…".into());
    let t_dl = Instant::now();
    let cache_hit = verify_file_sha256(&archive, EXPECTED_VENTOY_ARCHIVE_SHA256).is_ok();
    if !cache_hit {
        download_and_verify_https(
            url,
            EXPECTED_VENTOY_ARCHIVE_SHA256,
            &archive,
            MAX_ARTIFACT_BYTES,
            |done, total| {
                progress(
                    45 + (15 * done / total.max(1)).min(15) as i32,
                    format!("Downloading Ventoy · {} MiB", done / 1048576),
                );
            },
        )?;
    }
    let dl_ms = t_dl.elapsed().as_millis() as u64;
    progress(
        60,
        "Rechecking target and installing Ventoy. Keep the USB connected.".into(),
    );
    let timings = execute_usb_provision_with_telemetry(
        &drive,
        &archive,
        EXPECTED_VENTOY_ARCHIVE_SHA256,
        &iso,
        &sha,
        telemetry_enabled,
        &progress,
    )?;
    Ok((timings, dl_ms, verify_ms, cache_hit))
}
