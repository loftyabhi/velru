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
    fetch_versioned_release_manifest, is_safe_usb_target, user_private_cache_dir,
    validate_artifact_url_and_sha, validate_release_manifest, verify_file_sha256,
    versioned_manifest_url, ReleaseManifest, UsbDrive, EXPECTED_VENTOY_ARCHIVE_SHA256,
    VELRU_VERSION,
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
    /// Validate a versioned release manifest JSON file
    VerifyManifest {
        manifest: PathBuf,
        #[arg(long, default_value = VELRU_VERSION)]
        version: String,
    },
}

struct UiState {
    drives: Vec<UsbDrive>,
    selected_device: String,
    use_local_iso: bool,
    iso_path: String,
    iso_sha256: String,
    confirm_erase: bool,
    busy: bool,
    dark_mode: bool,
    status_title: String,
    status_detail: String,
    status_tone: String,
    progress: i32,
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
        FlashCommand::VerifyManifest { manifest, version } => {
            let bytes = match std::fs::read(&manifest) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("Failed reading manifest {}: {e}", manifest.display());
                    return ExitCode::FAILURE;
                }
            };
            let parsed: ReleaseManifest = match serde_json::from_slice(&bytes) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("Invalid release manifest JSON: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match validate_release_manifest(&parsed, &version) {
                Ok(spec) => {
                    println!(
                        "Release manifest valid: version={} artifact={} sha256={}",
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

fn sync_flash_ui(ui: &FlashWindow, s: &UiState) {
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
    data.set_use_local_iso(s.use_local_iso);
    data.set_iso_path(s.iso_path.clone().into());
    data.set_iso_sha256(s.iso_sha256.clone().into());
    data.set_confirm_erase(s.confirm_erase);
    data.set_busy(s.busy);
    data.set_progress_percent(s.progress);
    data.set_status_title(s.status_title.clone().into());
    data.set_status_detail(s.status_detail.clone().into());
    data.set_status_tone(s.status_tone.clone().into());

    let source_ready = if s.use_local_iso {
        !s.iso_path.trim().is_empty() && s.iso_sha256.trim().len() == 64
    } else {
        true
    };
    let can_start = !s.selected_device.is_empty() && s.confirm_erase && source_ready && !s.busy;
    data.set_can_start(can_start);
}

fn run_gui() -> Result<(), Box<dyn std::error::Error>> {
    let window = FlashWindow::new()?;
    let drives = discover_usb_drives().unwrap_or_default();
    let selected_device = drives
        .first()
        .map(|d| d.device_path.clone())
        .unwrap_or_default();

    let state = Rc::new(RefCell::new(UiState {
        drives,
        selected_device,
        use_local_iso: true,
        iso_path: String::new(),
        iso_sha256: String::new(),
        confirm_erase: false,
        busy: false,
        dark_mode: false,
        status_title: "Ready to provision".to_string(),
        status_detail: "Select a removable USB drive and verify launcher ISO checksum.".to_string(),
        status_tone: "info".to_string(),
        progress: 0,
    }));

    sync_flash_ui(&window, &state.borrow());

    let logic = window.global::<FlashLogic>();
    {
        let st = Rc::clone(&state);
        let weak = window.as_weak();
        logic.on_toggle_theme(move || {
            let mut s = st.borrow_mut();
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
            match discover_usb_drives() {
                Ok(d) => {
                    s.drives = d;
                    if !s.drives.iter().any(|x| x.device_path == s.selected_device) {
                        s.selected_device = s
                            .drives
                            .first()
                            .map(|x| x.device_path.clone())
                            .unwrap_or_default();
                    }
                    s.status_title = "Drives refreshed".to_string();
                    s.status_detail = format!("{} removable USB drive(s) found.", s.drives.len());
                    s.status_tone = "info".to_string();
                }
                Err(e) => {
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
            s.selected_device = dev.to_string();
            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
        });
    }
    {
        let st = Rc::clone(&state);
        let weak = window.as_weak();
        logic.on_set_source_mode(move |local| {
            let mut s = st.borrow_mut();
            s.use_local_iso = local;
            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
        });
    }
    {
        let st = Rc::clone(&state);
        let weak = window.as_weak();
        logic.on_update_iso_path(move |p| {
            let mut s = st.borrow_mut();
            s.iso_path = p.to_string();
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
            s.confirm_erase = c;
            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
        });
    }
    {
        let st = Rc::clone(&state);
        let weak = window.as_weak();
        logic.on_start_provision(move || {
            let mut s = st.borrow_mut();
            let Some(drive) = s
                .drives
                .iter()
                .find(|d| d.device_path == s.selected_device)
                .cloned()
            else {
                s.status_title = "No valid USB drive".to_string();
                s.status_detail = "Select an eligible removable USB drive first.".to_string();
                s.status_tone = "bad".to_string();
                if let Some(ui) = weak.upgrade() {
                    sync_flash_ui(&ui, &s);
                }
                return;
            };

            let cache_dir = match user_private_cache_dir() {
                Ok(d) => d,
                Err(e) => {
                    s.status_title = "Cache directory error".to_string();
                    s.status_detail = e.message;
                    s.status_tone = "bad".to_string();
                    if let Some(ui) = weak.upgrade() {
                        sync_flash_ui(&ui, &s);
                    }
                    return;
                }
            };
            #[cfg(target_os = "windows")]
            let (default_ventoy_url, ventoy_archive) = (
                VENTOY_WINDOWS_URL,
                cache_dir.join("ventoy-1.1.19-windows.zip"),
            );
            #[cfg(not(target_os = "windows"))]
            let (default_ventoy_url, ventoy_archive) = (
                VENTOY_LINUX_URL,
                cache_dir.join("ventoy-1.1.19-linux.tar.gz"),
            );

            let (ventoy_url, ventoy_sha, iso_url_opt, iso_sha, iso_path) = if s.use_local_iso {
                (
                    default_ventoy_url.to_string(),
                    EXPECTED_VENTOY_ARCHIVE_SHA256.to_string(),
                    None,
                    s.iso_sha256.clone(),
                    PathBuf::from(s.iso_path.trim()),
                )
            } else {
                let manifest_url = versioned_manifest_url(VELRU_VERSION);
                match fetch_versioned_release_manifest(&manifest_url, VELRU_VERSION) {
                    Ok(spec) => {
                        let dest = cache_dir.join(&spec.artifact_name);
                        (
                            spec.ventoy_url,
                            spec.ventoy_sha256,
                            Some(spec.iso_url),
                            spec.iso_sha256,
                            dest,
                        )
                    }
                    Err(e) => {
                        s.status_title = "Release manifest unavailable".to_string();
                        s.status_detail = format!(
                            "{} (Use local verified ISO path + SHA-256 while release manifest v{} is unpublished.)",
                            e.message, VELRU_VERSION
                        );
                        s.status_tone = "bad".to_string();
                        if let Some(ui) = weak.upgrade() {
                            sync_flash_ui(&ui, &s);
                        }
                        return;
                    }
                }
            };

            if let Err(e) = validate_artifact_url_and_sha(&ventoy_url, &ventoy_sha) {
                s.status_title = "Manifest check failed".to_string();
                s.status_detail = e.message;
                s.status_tone = "bad".to_string();
                if let Some(ui) = weak.upgrade() {
                    sync_flash_ui(&ui, &s);
                }
                return;
            }

            if !ventoy_archive.exists() {
                if let Err(e) = velru_flasher::engine::download_and_verify_https(
                    &ventoy_url,
                    &ventoy_sha,
                    &ventoy_archive,
                    velru_flasher::engine::MAX_ARTIFACT_BYTES,
                ) {
                    s.status_title = "Ventoy download failed".to_string();
                    s.status_detail = e.message;
                    s.status_tone = "bad".to_string();
                    if let Some(ui) = weak.upgrade() {
                        sync_flash_ui(&ui, &s);
                    }
                    return;
                }
            }

            if let Some(iso_url) = iso_url_opt {
                if !iso_path.exists() {
                    if let Err(e) = velru_flasher::engine::download_and_verify_https(
                        &iso_url,
                        &iso_sha,
                        &iso_path,
                        velru_flasher::engine::MAX_ARTIFACT_BYTES,
                    ) {
                        s.status_title = "Launcher ISO download failed".to_string();
                        s.status_detail = e.message;
                        s.status_tone = "bad".to_string();
                        if let Some(ui) = weak.upgrade() {
                            sync_flash_ui(&ui, &s);
                        }
                        return;
                    }
                }
            }

            s.progress = 60;
            match execute_usb_provision(&drive, &ventoy_archive, &ventoy_sha, &iso_path, &iso_sha) {
                Ok(()) => {
                    s.progress = 100;
                    s.status_title = "Velru USB ready".to_string();
                    s.status_detail =
                        "Ventoy + verified launcher ISO installed and read-back checked."
                            .to_string();
                    s.status_tone = "good".to_string();
                }
                Err(e) => {
                    s.progress = 0;
                    s.status_title = "Provisioning stopped".to_string();
                    s.status_detail = e.message;
                    s.status_tone = "bad".to_string();
                }
            }

            if let Some(ui) = weak.upgrade() {
                sync_flash_ui(&ui, &s);
            }
        });
    }

    window.run()?;
    Ok(())
}
