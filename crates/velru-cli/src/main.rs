//! CLI frontend for Velru (`P2` + `P3`).
//!
//! Consumes `velru-core` orchestration and `velru-linux` platform adapters without shell
//! command strings or raw device/force bypass flags (`S-04`, `S-09`, §10.1).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use velru_core::app::{
    cancel_job, download_curated_release, execute_reboot_plan, import_custom_url, inspect_doctor,
    inspect_recovery, inspect_status, inspect_ventoy_status, list_jobs, list_library,
    prepare_boot_plan, reconcile_usb_state, refresh_signed_catalogue, restore_ventoy_backup_cmd,
    resume_job, runtime_catalogue, sync_ventoy_config_cmd, verify_published_image,
};
use velru_core::catalogue::{
    validate_catalogue_manifest_schema, CatalogueTrustRoot, DEFAULT_CATALOGUE_SIG_URL,
    DEFAULT_CATALOGUE_URL, MAX_CATALOGUE_MANIFEST_BYTES,
};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::handoff::{BootPlanMode, VentoySyncReport};
use velru_core::ipc::{HelperPayload, HelperRequest};
use velru_linux::{
    current_effective_uid, is_helper_socket_ready, LinuxDeviceProbe, LinuxDurableStore,
    LinuxGpgvVerifier, LinuxHelperClient, LinuxHttpAdapter, LinuxMountAdapter, LinuxRebootAdapter,
    LinuxRecoveryScanner, DEFAULT_HELPER_SOCKET,
};

#[derive(Debug, Parser)]
#[command(name = "velru", version, about = "Velru live launcher CLI")]
struct Cli {
    /// Route privileged operations through local velrud Unix socket
    #[arg(long, global = true, value_name = "PATH")]
    helper_socket: Option<PathBuf>,
    #[command(subcommand)]
    command: TopCommand,
}

#[derive(Debug, Subcommand)]
enum TopCommand {
    /// Inspect firmware, safety preflight, and verified boot USB identity
    Status(OutputFlags),
    /// Stage a newer signed launcher alongside the existing rollback ISO
    StageLauncher { version: String },
    /// Print read-only redacted hardware/mount diagnostics (exits 0 when readable)
    Doctor(OutputFlags),
    /// Inspect or reconcile USB recovery state without running automatic filesystem repair
    Recovery(RecoveryArgs),
    /// List curated OS catalogue entries and host compatibility verdicts
    Catalogue(CatalogueArgs),
    /// Download, cryptographically verify, and durably publish a curated release
    Download {
        /// Exact curated release_id (e.g. linuxmint-22.3-cinnamon-x86_64)
        release_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Inspect, resume, or cancel persisted download jobs
    Jobs(JobsArgs),
    /// List or re-verify published ISO images on the verified USB
    Library(LibraryArgs),
    /// Advanced: import a public HTTPS image URL with explicit trust acknowledgement
    ImportUrl {
        /// Public HTTPS URL (loopback, private IPs, file://, and embedded credentials rejected)
        url: String,
        /// Optional expected 64-hex SHA-256 checksum
        #[arg(long)]
        sha256: Option<String>,
        /// Explicit confirmation that unverified/custom images carry no publisher signature trust
        #[arg(long)]
        acknowledge_unverified: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect or synchronize /ventoy/ventoy.json cleanly with backup and security policy enforcement
    Ventoy(VentoyArgs),
    /// Re-verify USB, image digest, and Secure Boot policy and create a guided boot plan
    Prepare {
        image_id: String,
        /// Opt into experimental persistent Ventoy default ISO selection (P4-05; curated releases only)
        #[arg(long)]
        experimental_default: bool,
        #[arg(long)]
        json: bool,
    },
    /// Revalidate USB identity, transactions, SHA-256, and Ventoy config and perform OS reboot
    Reboot {
        plan_id: String,
        /// Required explicit confirmation before unmounting USB and triggering reboot
        #[arg(long)]
        confirm: bool,
        /// Perform all pre-reboot verification checks without unmounting or rebooting
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct VentoyArgs {
    #[command(subcommand)]
    action: VentoySubcommand,
}

#[derive(Debug, Subcommand)]
enum VentoySubcommand {
    /// Validate and display /ventoy/ventoy.json on the verified USB
    Status(OutputFlags),
    /// Enforce baseline search root + Secure Boot security policy and create last-good backup
    Sync {
        #[arg(long)]
        json: bool,
    },
    /// Restore /ventoy/ventoy.json from validated /state/recovery/ventoy.last-good.json backup
    Restore {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct OutputFlags {
    /// Emit versioned machine-readable JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RecoveryArgs {
    #[command(subcommand)]
    action: RecoverySubcommand,
}

#[derive(Debug, Subcommand)]
enum RecoverySubcommand {
    /// Inspect baseline launcher ISO, .part downloads, quarantine, and pending transactions
    Status {
        #[arg(long)]
        mount: bool,
        #[arg(long, requires = "mount")]
        read_write: bool,
        #[arg(long)]
        json: bool,
    },
    /// Reconcile incomplete commit transaction intents on a verified USB
    Reconcile {
        #[arg(long)]
        mount: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct CatalogueArgs {
    #[command(subcommand)]
    action: CatalogueSubcommand,
}

#[derive(Debug, Subcommand)]
enum CatalogueSubcommand {
    /// List active cached/embedded curated releases and live compatibility status
    List(OutputFlags),
    /// Show freshness/expiry status of the USB catalogue cache
    Status(OutputFlags),
    /// Refresh the signed USB catalogue using the built-in trust root and official endpoints
    Sync(OutputFlags),
    /// Validate a static signed catalogue JSON manifest offline (PR CI schema check)
    Validate {
        path: PathBuf,
        #[arg(long, default_value_t = 1)]
        min_version: u64,
        #[arg(long)]
        check_expiry: bool,
        #[arg(long)]
        json: bool,
    },
    /// Fetch, OpenPGP-verify, check rollback/expiry/rotation, and atomically cache signed catalogue metadata
    Refresh {
        /// Public binary OpenPGP keyring path verifying catalogue.json.sig
        #[arg(long)]
        keyring: PathBuf,
        /// Pinned 40-char uppercase hex OpenPGP key fingerprint for catalogue signing
        #[arg(long)]
        fingerprint: String,
        /// Optional root OpenPGP keyring path for trust-root rotation
        #[arg(long)]
        root_keyring: Option<PathBuf>,
        /// Optional pinned root key fingerprint for trust-root rotation
        #[arg(long)]
        root_fingerprint: Option<String>,
        #[arg(long, default_value = DEFAULT_CATALOGUE_URL)]
        catalogue_url: String,
        #[arg(long, default_value = DEFAULT_CATALOGUE_SIG_URL)]
        catalogue_sig_url: String,
        #[arg(long)]
        root_url: Option<String>,
        #[arg(long)]
        root_sig_url: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct JobsArgs {
    #[command(subcommand)]
    action: JobsSubcommand,
}

#[derive(Debug, Subcommand)]
enum JobsSubcommand {
    /// List persisted jobs under /state/jobs
    List(OutputFlags),
    /// Resume a paused/interrupted download job using RFC 9110 Range/If-Range
    Resume {
        job_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Cancel a queued/paused job and delete its .part staging file
    Cancel {
        job_id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct LibraryArgs {
    #[command(subcommand)]
    action: LibrarySubcommand,
}

#[derive(Debug, Subcommand)]
enum LibrarySubcommand {
    /// List verified publication receipts
    List(OutputFlags),
    /// Stream-rehash a published image on USB and quarantine if corrupt
    Verify {
        image_id: String,
        #[arg(long)]
        json: bool,
    },
}

fn print_error(err: &VelruError, json: bool) -> ExitCode {
    if json {
        match serde_json::to_string_pretty(err) {
            Ok(s) => eprintln!("{s}"),
            Err(_) => eprintln!("{{\"code\":\"{:?}\"}}", err.code),
        }
    } else {
        eprintln!("error [{:?}]: {}", err.code, err.message);
        if let Some(hint) = &err.hint {
            eprintln!("hint: {hint}");
        }
    }
    let code = u8::try_from(err.exit_code()).unwrap_or(1);
    ExitCode::from(code)
}

fn print_ventoy_report_result(
    op: &str,
    res: Result<VentoySyncReport, VelruError>,
    json: bool,
) -> ExitCode {
    match res {
        Ok(report) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("serialize ventoy report")
                );
            } else {
                println!(
                    "ventoy {op} complete: default={} search_root={} backup_written={}",
                    report.default_image, report.search_root, report.backup_written
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => print_error(&err, json),
    }
}

fn resolve_helper_client(explicit: Option<&Path>) -> Option<LinuxHelperClient> {
    if let Some(p) = explicit {
        return Some(LinuxHelperClient::new(p));
    }
    if current_effective_uid() != 0 && is_helper_socket_ready(Path::new(DEFAULT_HELPER_SOCKET)) {
        return Some(LinuxHelperClient::new(DEFAULT_HELPER_SOCKET));
    }
    None
}

fn unexpected_ipc_payload() -> VelruError {
    VelruError::new(
        ErrorCode::Io,
        "Unexpected IPC payload type returned by velrud helper",
    )
}

fn dispatch_helper<T>(
    helper: &Option<LinuxHelperClient>,
    req: HelperRequest,
    extract: impl FnOnce(HelperPayload) -> Option<T>,
    local: impl FnOnce() -> Result<T, VelruError>,
) -> Result<T, VelruError> {
    if let Some(client) = helper {
        let payload = client.call(req)?;
        extract(payload).ok_or_else(unexpected_ipc_payload)
    } else {
        local()
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let helper = resolve_helper_client(cli.helper_socket.as_deref());
    let probe = LinuxDeviceProbe;
    let mounter = LinuxMountAdapter;
    let scanner = LinuxRecoveryScanner;
    let http = LinuxHttpAdapter::default();
    let verifier = LinuxGpgvVerifier;
    let store = LinuxDurableStore::default();
    let rebooter = LinuxRebootAdapter;

    let catalogue = || {
        dispatch_helper(
            &helper,
            HelperRequest::CatalogueList,
            |p| match p {
                HelperPayload::CatalogueList(f, items) => Some((f, items)),
                _ => None,
            },
            || runtime_catalogue(&probe, &mounter, &store, &verifier),
        )
    };
    match cli.command {
        TopCommand::StageLauncher { version } => {
            let result = if let Some(client) = helper {
                client
                    .call_with_timeout(
                        HelperRequest::StageLauncher { version },
                        std::time::Duration::from_secs(3600),
                    )
                    .and_then(|p| match p {
                        HelperPayload::StagedLauncher(path) => Ok(path),
                        _ => Err(unexpected_ipc_payload()),
                    })
            } else {
                velru_core::release::stage_launcher(
                    &probe, &mounter, &store, &http, &verifier, &version,
                )
            };
            match result {
                Ok(path) => {
                    println!("Select /{path} in Ventoy on the next boot. Select /bootable/velru-launcher.iso to roll back.");
                    ExitCode::SUCCESS
                }
                Err(err) => print_error(&err, false),
            }
        }
        TopCommand::Status(flags) => {
            let res = dispatch_helper(
                &helper,
                HelperRequest::Status,
                |p| match p {
                    HelperPayload::Status(r) => Some(*r),
                    _ => None,
                },
                || inspect_status(&probe).map(|(r, _)| r),
            );
            match res {
                Ok(report) => {
                    if flags.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).expect("serialize status")
                        );
                    } else {
                        println!(
                            "velru status: arch={:?} firmware={:?} sb={:?} mode={:?}",
                            report.architecture,
                            report.firmware,
                            report.secure_boot,
                            report.boot_mode
                        );
                        println!(
                            "ram: total={} KiB available={} KiB",
                            report.memory.total_kib, report.memory.available_kib
                        );
                        println!(
                            "safety: safe={} swaps={} md={} unexpected_mounts={}",
                            report.preflight.safe_to_operate,
                            report.preflight.active_swaps,
                            report.preflight.active_md_arrays,
                            report.preflight.unexpected_mounts.len()
                        );
                        if let Some(usb) = &report.verified_usb {
                            println!(
                                "usb: disk={} data={} efi={} fstype={} mount={}",
                                usb.disk_kname,
                                usb.data_part_kname,
                                usb.efi_part_kname,
                                usb.fstype,
                                report.usb_mountpoint.as_deref().unwrap_or("unmounted")
                            );
                        } else if let Some(err) = &report.usb_error {
                            println!("usb: unverified ({err})");
                        }
                    }
                    if !report.preflight.safe_to_operate {
                        ExitCode::from(2)
                    } else if report.verified_usb.is_none() {
                        ExitCode::from(3)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(err) => print_error(&err, flags.json),
            }
        }
        TopCommand::Doctor(flags) => {
            let res = dispatch_helper(
                &helper,
                HelperRequest::Doctor,
                |p| match p {
                    HelperPayload::Doctor(d) => Some(*d),
                    _ => None,
                },
                || inspect_doctor(&probe),
            );
            match res {
                Ok(doc) => {
                    if flags.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&doc).expect("serialize doctor")
                        );
                    } else {
                        println!("velru doctor (schema v{})", doc.schema_version);
                        println!("kernel: {}", doc.kernel_release);
                        println!("cmdline: {}", doc.redacted_cmdline);
                        println!(
                            "safety: safe={} findings={}",
                            doc.status.preflight.safe_to_operate,
                            doc.status.preflight.findings.len()
                        );
                        for f in &doc.status.preflight.findings {
                            println!("  - [{:?}] {}: {}", f.code, f.summary, f.detail);
                        }
                        println!("blocks ({}):", doc.block_summaries.len());
                        for b in &doc.block_summaries {
                            println!(
                                "  - {} ({}) {} bytes transport={} fs={} label={}",
                                b.kname,
                                b.devno,
                                b.size_bytes,
                                b.transport,
                                b.fstype.as_deref().unwrap_or("-"),
                                b.label.as_deref().unwrap_or("-")
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => print_error(&err, flags.json),
            }
        }
        TopCommand::Recovery(args) => match args.action {
            RecoverySubcommand::Status {
                mount,
                read_write,
                json,
            } => {
                let res = dispatch_helper(
                    &helper,
                    HelperRequest::RecoveryStatus { mount, read_write },
                    |p| match p {
                        HelperPayload::RecoveryStatus(r) => Some(*r),
                        _ => None,
                    },
                    || {
                        inspect_recovery(&probe, &mounter, &scanner, mount, read_write)
                            .map(|(r, _, _)| r)
                    },
                );
                match res {
                    Ok(rep) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&rep).expect("serialize recovery")
                            );
                        } else {
                            println!(
                                "velru recovery: usb={} part={} mount={}",
                                rep.usb_disk, rep.data_partition, rep.mountpoint
                            );
                            println!(
                                "launcher_iso: present={} bytes={:?} baseline_backup={} needs_attention={}",
                                rep.launcher_iso_present,
                                rep.launcher_iso_bytes,
                                rep.baseline_backup_present,
                                rep.needs_attention
                            );
                            for entry in &rep.entries {
                                println!(
                                    "  - [{:?}] {} ({} B): {}",
                                    entry.kind, entry.relative_path, entry.size_bytes, entry.note
                                );
                            }
                        }
                        ExitCode::SUCCESS
                    }
                    Err(err) => print_error(&err, json),
                }
            }
            RecoverySubcommand::Reconcile { mount, json } => {
                let res = dispatch_helper(
                    &helper,
                    HelperRequest::RecoveryReconcile { mount },
                    |p| match p {
                        HelperPayload::RecoveryReconcile(o) => Some(*o),
                        _ => None,
                    },
                    || reconcile_usb_state(&probe, &mounter, &store, mount),
                );
                match res {
                    Ok(out) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&out).expect("serialize reconcile")
                            );
                        } else {
                            println!(
                                "reconcile: completed={} quarantined={} pending_resumable={}",
                                out.completed.len(),
                                out.quarantined.len(),
                                out.pending_resumable.len()
                            );
                        }
                        ExitCode::SUCCESS
                    }
                    Err(err) => print_error(&err, json),
                }
            }
        },
        TopCommand::Catalogue(c) => match c.action {
            CatalogueSubcommand::List(flags) => match catalogue() {
                Ok((freshness, items)) => {
                    if flags.json {
                        let view: Vec<_> = items
                            .iter()
                            .map(|(r, a)| serde_json::json!({"release": r, "compatibility": a}))
                            .collect();
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&view).expect("serialize catalogue")
                        );
                    } else {
                        println!("catalogue freshness: {freshness:?}");
                        for (r, a) in &items {
                            println!(
                                "{} | {} | {} | {:?} | sha256={}",
                                r.release_id,
                                r.display_name,
                                r.image.size_bytes.unwrap_or(0),
                                a.verdict,
                                r.image.sha256.as_deref().unwrap_or("-")
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => print_error(&err, flags.json),
            },
            CatalogueSubcommand::Sync(flags) => match dispatch_helper(
                &helper,
                HelperRequest::CatalogueSync,
                |p| match p {
                    HelperPayload::CatalogueSynced(report) => Some(report),
                    _ => None,
                },
                || velru_core::app::sync_catalogue(&probe, &mounter, &http, &verifier, &store),
            ) {
                Ok(report) => {
                    if flags.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).expect("serialize refresh")
                        );
                    } else {
                        println!(
                            "Catalogue v{} verified, {} releases",
                            report.catalogue_version, report.release_count
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => print_error(&err, flags.json),
            },
            CatalogueSubcommand::Status(flags) => match catalogue() {
                Ok((freshness, items)) => {
                    if flags.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "freshness": freshness,
                                "release_count": items.len(),
                            }))
                            .expect("serialize catalogue status")
                        );
                    } else {
                        println!("catalogue status: {freshness:?} (releases={})", items.len());
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => print_error(&err, flags.json),
            },
            CatalogueSubcommand::Validate {
                path,
                min_version,
                check_expiry,
                json,
            } => {
                let res = (|| -> Result<_, VelruError> {
                    let meta = std::fs::metadata(&path).map_err(|e| {
                        VelruError::new(
                            ErrorCode::Io,
                            format!("Cannot stat {}: {e}", path.display()),
                        )
                    })?;
                    if meta.len() > MAX_CATALOGUE_MANIFEST_BYTES as u64 {
                        return Err(VelruError::new(
                            ErrorCode::PolicyRejected,
                            "Manifest exceeds 512 KiB schema cap",
                        ));
                    }
                    let raw = std::fs::read(&path).map_err(|e| {
                        VelruError::new(
                            ErrorCode::Io,
                            format!("Cannot read {}: {e}", path.display()),
                        )
                    })?;
                    let now_opt = if check_expiry {
                        Some(
                            std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0),
                        )
                    } else {
                        None
                    };
                    validate_catalogue_manifest_schema(&raw, min_version, now_opt)
                })();
                match res {
                    Ok(m) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "valid": true,
                                    "catalogue_version": m.catalogue_version,
                                    "releases": m.releases.len(),
                                    "expires_at_unix": m.expires_at_unix,
                                }))
                                .expect("serialize validate")
                            );
                        } else {
                            println!(
                                "manifest valid: v{} releases={} expires={}",
                                m.catalogue_version,
                                m.releases.len(),
                                m.expires_at_unix
                            );
                        }
                        ExitCode::SUCCESS
                    }
                    Err(err) => print_error(&err, json),
                }
            }
            CatalogueSubcommand::Refresh {
                keyring,
                fingerprint,
                root_keyring,
                root_fingerprint,
                catalogue_url,
                catalogue_sig_url,
                root_url,
                root_sig_url,
                json,
            } => {
                let res = (|| -> Result<_, VelruError> {
                    let cat_ring = std::fs::read(&keyring).map_err(|e| {
                        VelruError::new(
                            ErrorCode::Io,
                            format!("Cannot read keyring {}: {e}", keyring.display()),
                        )
                    })?;
                    let r_ring = match &root_keyring {
                        Some(p) => std::fs::read(p).map_err(|e| {
                            VelruError::new(
                                ErrorCode::Io,
                                format!("Cannot read root keyring {}: {e}", p.display()),
                            )
                        })?,
                        None => cat_ring.clone(),
                    };
                    let r_fp = root_fingerprint.unwrap_or_else(|| fingerprint.clone());
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let bootstrap_root = CatalogueTrustRoot {
                        schema_version: 1,
                        root_version: 1,
                        published_at_unix: now.saturating_sub(60),
                        expires_at_unix: now.saturating_add(86_400 * 365),
                        root_key_fingerprints: vec![r_fp],
                        catalogue_key_fingerprints: vec![fingerprint],
                        retired_key_fingerprints: vec![],
                    };
                    let rot = match (root_url.as_deref(), root_sig_url.as_deref()) {
                        (Some(u), Some(s)) => Some((u, s)),
                        (None, None) => None,
                        _ => {
                            return Err(VelruError::new(
                                ErrorCode::PolicyRejected,
                                "Both --root-url and --root-sig-url must be provided together",
                            ));
                        }
                    };
                    refresh_signed_catalogue(
                        &probe,
                        &mounter,
                        &http,
                        &verifier,
                        &store,
                        &bootstrap_root,
                        &r_ring,
                        &cat_ring,
                        &catalogue_url,
                        &catalogue_sig_url,
                        rot,
                        None,
                        None,
                    )
                })();
                match res {
                    Ok(rep) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&rep).expect("serialize refresh")
                            );
                        } else {
                            println!(
                                "catalogue refreshed: v{} root=v{} releases={} rotated={} signer={}",
                                rep.catalogue_version,
                                rep.root_version,
                                rep.release_count,
                                rep.rotated_trust_root,
                                rep.signer_fingerprint
                            );
                        }
                        ExitCode::SUCCESS
                    }
                    Err(err) => print_error(&err, json),
                }
            }
        },
        TopCommand::Download { release_id, json } => {
            match download_curated_release(
                &probe,
                &mounter,
                &http,
                &verifier,
                &store,
                &release_id,
                None,
                None,
                None,
            ) {
                Ok((job, receipt)) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(
                                &serde_json::json!({"job": job, "receipt": receipt})
                            )
                            .expect("serialize download")
                        );
                    } else {
                        println!(
                            "downloaded & verified {}: bootable/images/{} ({} B, {:?})",
                            receipt.release_id,
                            receipt.generated_name,
                            receipt.size_bytes,
                            receipt.trust_tier
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => print_error(&err, json),
            }
        }
        TopCommand::Jobs(j) => match j.action {
            JobsSubcommand::List(flags) => {
                let res = dispatch_helper(
                    &helper,
                    HelperRequest::JobsList,
                    |p| match p {
                        HelperPayload::JobsList(v) => Some(v),
                        _ => None,
                    },
                    || list_jobs(&probe, &mounter, &store),
                );
                match res {
                    Ok(jobs) => {
                        if flags.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&jobs).expect("serialize jobs")
                            );
                        } else {
                            for job in &jobs {
                                println!(
                                    "{} | {} | {:?} | offset={}/{:?}",
                                    job.job_id,
                                    job.release_id,
                                    job.state,
                                    job.durable_offset,
                                    job.expected_size
                                );
                            }
                        }
                        ExitCode::SUCCESS
                    }
                    Err(err) => print_error(&err, flags.json),
                }
            }
            JobsSubcommand::Resume { job_id, json } => {
                match resume_job(&probe, &mounter, &http, &verifier, &store, &job_id, None) {
                    Ok((job, receipt)) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(
                                    &serde_json::json!({"job": job, "receipt": receipt})
                                )
                                .expect("serialize resume")
                            );
                        } else {
                            println!(
                                "resumed & verified {}: {}",
                                job.job_id, receipt.generated_name
                            );
                        }
                        ExitCode::SUCCESS
                    }
                    Err(err) => print_error(&err, json),
                }
            }
            JobsSubcommand::Cancel { job_id, json } => {
                match cancel_job(&probe, &mounter, &store, &job_id) {
                    Ok(job) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&job).expect("serialize cancel")
                            );
                        } else {
                            println!("cancelled job {}", job.job_id);
                        }
                        ExitCode::SUCCESS
                    }
                    Err(err) => print_error(&err, json),
                }
            }
        },
        TopCommand::Library(l) => match l.action {
            LibrarySubcommand::List(flags) => {
                let res = dispatch_helper(
                    &helper,
                    HelperRequest::LibraryList,
                    |p| match p {
                        HelperPayload::LibraryList(v) => Some(v),
                        _ => None,
                    },
                    || list_library(&probe, &mounter, &store),
                );
                match res {
                    Ok(receipts) => {
                        if flags.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&receipts).expect("serialize library")
                            );
                        } else {
                            for r in &receipts {
                                println!(
                                    "{} | {} | {:?} | {} B | sha256={}",
                                    r.image_id,
                                    r.release_id,
                                    r.trust_tier,
                                    r.size_bytes,
                                    r.actual_sha256
                                );
                            }
                        }
                        ExitCode::SUCCESS
                    }
                    Err(err) => print_error(&err, flags.json),
                }
            }
            LibrarySubcommand::Verify { image_id, json } => {
                let res = dispatch_helper(
                    &helper,
                    HelperRequest::LibraryVerify {
                        image_id: image_id.clone(),
                    },
                    |p| match p {
                        HelperPayload::LibraryVerify(r) => Some(*r),
                        _ => None,
                    },
                    || verify_published_image(&probe, &mounter, &store, &image_id),
                );
                match res {
                    Ok(r) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&r).expect("serialize verify")
                            );
                        } else {
                            println!(
                                "verified library image {} ({} B, sha256={})",
                                r.generated_name, r.size_bytes, r.actual_sha256
                            );
                        }
                        ExitCode::SUCCESS
                    }
                    Err(err) => print_error(&err, json),
                }
            }
        },
        TopCommand::ImportUrl {
            url,
            sha256,
            acknowledge_unverified,
            json,
        } => {
            match import_custom_url(
                &probe,
                &mounter,
                &http,
                &store,
                &url,
                sha256.as_deref(),
                acknowledge_unverified,
                None,
            ) {
                Ok((job, receipt)) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(
                                &serde_json::json!({"job": job, "receipt": receipt})
                            )
                            .expect("serialize import")
                        );
                    } else {
                        println!(
                            "imported {}: bootable/images/{} ({:?}, ack={})",
                            job.source_url_redacted,
                            receipt.generated_name,
                            receipt.trust_tier,
                            receipt.explicit_acknowledgement
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => print_error(&err, json),
            }
        }
        TopCommand::Ventoy(args) => match args.action {
            VentoySubcommand::Status(flags) => {
                let res = dispatch_helper(
                    &helper,
                    HelperRequest::VentoyStatus,
                    |p| match p {
                        HelperPayload::VentoyStatus(m) => Some(m),
                        _ => None,
                    },
                    || inspect_ventoy_status(&probe, &mounter, &store),
                );
                match res {
                    Ok(cfg) => {
                        if flags.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&cfg).expect("serialize ventoy cfg")
                            );
                        } else {
                            println!(
                                "ventoy.json valid (keys={})",
                                cfg.keys().cloned().collect::<Vec<_>>().join(", ")
                            );
                        }
                        ExitCode::SUCCESS
                    }
                    Err(err) => print_error(&err, flags.json),
                }
            }
            VentoySubcommand::Sync { json } => {
                let res = dispatch_helper(
                    &helper,
                    HelperRequest::VentoySync,
                    |p| match p {
                        HelperPayload::VentoyReport(r) => Some(r),
                        _ => None,
                    },
                    || {
                        sync_ventoy_config_cmd(
                            &probe,
                            &mounter,
                            &store,
                            BootPlanMode::ManualGuided,
                            None,
                        )
                    },
                );
                print_ventoy_report_result("sync", res, json)
            }
            VentoySubcommand::Restore { json } => {
                let res = dispatch_helper(
                    &helper,
                    HelperRequest::VentoyRestore,
                    |p| match p {
                        HelperPayload::VentoyReport(r) => Some(r),
                        _ => None,
                    },
                    || restore_ventoy_backup_cmd(&probe, &mounter, &store),
                );
                print_ventoy_report_result("restore", res, json)
            }
        },
        TopCommand::Prepare {
            image_id,
            experimental_default,
            json,
        } => {
            let mode = if experimental_default {
                BootPlanMode::ExperimentalPersistentDefault
            } else {
                BootPlanMode::ManualGuided
            };
            let res = dispatch_helper(
                &helper,
                HelperRequest::PrepareBootPlan {
                    image_id: image_id.clone(),
                    experimental_default,
                },
                |p| match p {
                    HelperPayload::BootPlan(plan) => Some(*plan),
                    _ => None,
                },
                || prepare_boot_plan(&probe, &mounter, &store, &image_id, mode),
            );
            match res {
                Ok(plan) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&plan).expect("serialize boot plan")
                        );
                    } else {
                        println!(
                            "boot plan {} ready for {} (mode={:?}, next: `velru reboot {} --confirm`)",
                            plan.plan_id, plan.generated_name, plan.mode, plan.plan_id
                        );
                        for line in &plan.instructions {
                            println!("  {line}");
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => print_error(&err, json),
            }
        }
        TopCommand::Reboot {
            plan_id,
            confirm,
            dry_run,
            json,
        } => {
            let res = dispatch_helper(
                &helper,
                HelperRequest::ConfirmReboot {
                    plan_id: plan_id.clone(),
                    confirm,
                    dry_run,
                },
                |p| match p {
                    HelperPayload::BootPlan(plan) => Some(*plan),
                    _ => None,
                },
                || {
                    execute_reboot_plan(
                        &probe, &mounter, &store, &rebooter, &plan_id, confirm, dry_run,
                    )
                },
            );
            match res {
                Ok(plan) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&plan).expect("serialize reboot plan")
                        );
                    } else if dry_run {
                        println!(
                            "dry-run passed for {} (usb={}, image={})",
                            plan.plan_id, plan.usb_disk_kname, plan.generated_name
                        );
                    } else {
                        println!("reboot initiated for {}", plan.plan_id);
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => print_error(&err, json),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_rejects_unsafe_bypass_flags_and_parses_supported_commands() {
        assert!(Cli::try_parse_from(["velru", "status", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["velru", "doctor"]).is_ok());
        assert!(Cli::try_parse_from(["velru", "recovery", "status", "--mount", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["velru", "recovery", "reconcile", "--mount"]).is_ok());
        assert!(Cli::try_parse_from(["velru", "catalogue", "list", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["velru", "catalogue", "status", "--json"]).is_ok());
        assert!(Cli::try_parse_from([
            "velru",
            "catalogue",
            "validate",
            "catalogue/catalogue.json",
            "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "velru",
            "catalogue",
            "refresh",
            "--keyring",
            "catalogue/keys/key.gpg",
            "--fingerprint",
            "27DEB15644C6B3CF3BD7D291300F846BA25BAE09"
        ])
        .is_ok());
        assert!(
            Cli::try_parse_from(["velru", "download", "linuxmint-22.3-cinnamon-x86_64"]).is_ok()
        );
        assert!(Cli::try_parse_from(["velru", "jobs", "list"]).is_ok());
        assert!(Cli::try_parse_from(["velru", "library", "list"]).is_ok());
        assert!(Cli::try_parse_from([
            "velru",
            "import-url",
            "https://example.org/custom.iso",
            "--acknowledge-unverified"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["velru", "ventoy", "status", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["velru", "ventoy", "sync", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["velru", "ventoy", "restore", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["velru", "prepare", "debian-13", "--json"]).is_ok());
        assert!(
            Cli::try_parse_from(["velru", "prepare", "debian-13", "--experimental-default"])
                .is_ok()
        );
        assert!(Cli::try_parse_from([
            "velru",
            "reboot",
            "plan-1",
            "--confirm",
            "--dry-run",
            "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "velru",
            "--helper-socket",
            "/run/velru/helper.sock",
            "ventoy",
            "restore",
            "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["velru", "status", "--force"]).is_err());
        assert!(Cli::try_parse_from(["velru", "status", "--device", "/dev/sdb"]).is_err());
        assert!(Cli::try_parse_from(["velru", "reboot", "plan-1", "--force"]).is_err());
    }
}
