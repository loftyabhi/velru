//! Entry point for `velru-flasher` GUI and `--cli` automation mode.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::path::PathBuf;
use std::process::ExitCode;
use std::rc::Rc;

use clap::{Parser, Subcommand};
use slint::{ComponentHandle, ModelRc, VecModel};
#[cfg(not(target_os = "windows"))]
use velru_flasher::engine::VENTOY_LINUX_URL;
#[cfg(target_os = "windows")]
use velru_flasher::engine::VENTOY_WINDOWS_URL;
use velru_flasher::engine::{
    embedded_release_trust_bundle, fetch_and_verify_signed_release_manifest, is_safe_usb_target,
    parse_and_verify_signed_release_manifest, user_private_cache_dir,
    validate_artifact_url_and_sha, validate_release_manifest, verify_file_sha256,
    versioned_manifest_sig_url, versioned_manifest_url, FlashUiState, GpgvVerifier,
    ReleaseManifest, EXPECTED_VENTOY_ARCHIVE_SHA256, VELRU_VERSION,
};
use velru_flasher::platform::{discover_usb_drives, execute_usb_provision};
use velru_flasher::{FlashData, FlashLogic, FlashWindow, UsbDriveItem};

#[derive(Debug, Parser)]
#[command(name = "velru-flasher", version, about = "Velru one-click USB creator")]
struct Args {
    #[command(subcommand)]
    command: Option<FlashCommand>,
}

#[derive(Debug, Subcommand)]
enum FlashCommand {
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
                (None, true) => match embedded_release_trust_bundle() {
                    Some(bundle) => (bundle.keyring_bytes.to_vec(), bundle.pinned_fingerprints),
                    None => {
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
    data.set_busy(s.busy);
    data.set_progress_percent(s.progress);
    data.set_status_title(s.status_title.clone().into());
    data.set_status_detail(s.status_detail.clone().into());
    data.set_status_tone(s.status_tone.clone().into());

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
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let result = fetch_launcher(|n, message| {
                    let _ = tx.send(Ok((n, message)));
                });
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
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let result = provision(drive, source, |n, message| {
                    let _ = tx.send((n, message));
                });
                let _ = tx.send(match result {
                    Ok(()) => (100, "USB written and launcher checksum verified.".into()),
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

fn fetch_launcher(
    progress: impl Fn(i32, String),
) -> Result<(PathBuf, String), velru_core::error::VelruError> {
    use velru_core::error::{ErrorCode, VelruError};
    use velru_flasher::engine::{download_and_verify_https, MAX_ARTIFACT_BYTES};
    let cache = user_private_cache_dir()?;
    let (url, sha) = if let (Some(commit), Some(pin)) = (
        option_env!("VELRU_PREVIEW_COMMIT"),
        option_env!("VELRU_PREVIEW_SHA256"),
    ) {
        (format!("https://loftyabhi.github.io/velru/downloads/{commit}/velru-launcher-{VELRU_VERSION}-amd64.iso"),pin.to_string())
    } else {
        progress(2, "Verifying release signature…".into());
        let trust=embedded_release_trust_bundle().ok_or_else(||VelruError::new(ErrorCode::SignatureInvalid,"Release trust unavailable. Check gpgv and the embedded signing keys, or use a verified local ISO."))?;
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
    };
    validate_artifact_url_and_sha(&url, &sha)?;
    let path = cache.join(format!("velru-launcher-{sha}.iso"));
    if verify_file_sha256(&path, &sha).is_err() {
        download_and_verify_https(&url, &sha, &path, MAX_ARTIFACT_BYTES, |done, total| {
            progress(
                (99 * done / total.max(1)).min(99) as i32,
                format!("Downloading launcher · {} MiB", done / 1048576),
            );
        })?;
    }
    Ok((path, sha))
}

fn provision(
    drive: velru_flasher::engine::UsbDrive,
    local: (PathBuf, String),
    progress: impl Fn(i32, String),
) -> Result<(), velru_core::error::VelruError> {
    use velru_flasher::engine::{download_and_verify_https, MAX_ARTIFACT_BYTES};
    is_safe_usb_target(&drive)?;
    let cache = user_private_cache_dir()?;
    #[cfg(target_os = "windows")]
    let (url, archive) = (VENTOY_WINDOWS_URL, cache.join("ventoy-1.1.19-windows.zip"));
    #[cfg(not(target_os = "windows"))]
    let (url, archive) = (VENTOY_LINUX_URL, cache.join("ventoy-1.1.19-linux.tar.gz"));
    let (iso, sha) = local;
    verify_file_sha256(&iso, &sha)?;
    progress(45, "Checking Ventoy archive…".into());
    if verify_file_sha256(&archive, EXPECTED_VENTOY_ARCHIVE_SHA256).is_err() {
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
    progress(
        60,
        "Rechecking target and installing Ventoy. Keep the USB connected.".into(),
    );
    execute_usb_provision(
        &drive,
        &archive,
        EXPECTED_VENTOY_ARCHIVE_SHA256,
        &iso,
        &sha,
        &progress,
    )
}
