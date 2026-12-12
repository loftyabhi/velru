//! CLI frontend for Velru (`P2` + `P3`).
//!
//! Consumes `velru-core` orchestration and `velru-linux` platform adapters without shell
//! command strings or raw device/force bypass flags (`S-04`, `S-09`, §10.1).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use velru_core::app::{
    cancel_job, download_curated_release, import_custom_url, inspect_doctor, inspect_recovery,
    inspect_status, list_catalogue, list_jobs, list_library, reconcile_usb_state, resume_job,
    verify_published_image,
};
use velru_core::error::VelruError;
use velru_linux::{
    LinuxDeviceProbe, LinuxDurableStore, LinuxGpgvVerifier, LinuxHttpAdapter, LinuxMountAdapter,
    LinuxRecoveryScanner,
};

#[derive(Debug, Parser)]
#[command(name = "velru", version, about = "Velru live launcher CLI")]
struct Cli {
    #[command(subcommand)]
    command: TopCommand,
}

#[derive(Debug, Subcommand)]
enum TopCommand {
    /// Inspect firmware, safety preflight, and verified boot USB identity
    Status(OutputFlags),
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
    /// List embedded curated releases and live compatibility status
    List(OutputFlags),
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let probe = LinuxDeviceProbe;
    let mounter = LinuxMountAdapter;
    let scanner = LinuxRecoveryScanner;
    let http = LinuxHttpAdapter::default();
    let verifier = LinuxGpgvVerifier;
    let store = LinuxDurableStore::default();

    match cli.command {
        TopCommand::Status(flags) => match inspect_status(&probe) {
            Ok((report, _session)) => {
                if flags.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).expect("serialize status")
                    );
                } else {
                    println!(
                        "velru status: arch={:?} firmware={:?} sb={:?} mode={:?}",
                        report.architecture, report.firmware, report.secure_boot, report.boot_mode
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
        },
        TopCommand::Doctor(flags) => match inspect_doctor(&probe) {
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
        },
        TopCommand::Recovery(args) => match args.action {
            RecoverySubcommand::Status {
                mount,
                read_write,
                json,
            } => match inspect_recovery(&probe, &mounter, &scanner, mount, read_write) {
                Ok((rep, _session, _mount)) => {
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
            },
            RecoverySubcommand::Reconcile { mount, json } => {
                match reconcile_usb_state(&probe, &mounter, &store, mount) {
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
            CatalogueSubcommand::List(flags) => match list_catalogue(&probe) {
                Ok(items) => {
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
            JobsSubcommand::List(flags) => match list_jobs(&probe, &mounter, &store) {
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
            },
            JobsSubcommand::Resume { job_id, json } => {
                match resume_job(&probe, &mounter, &http, &store, &job_id, None) {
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
            LibrarySubcommand::List(flags) => match list_library(&probe, &mounter, &store) {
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
            },
            LibrarySubcommand::Verify { image_id, json } => {
                match verify_published_image(&probe, &mounter, &store, &image_id) {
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
        assert!(Cli::try_parse_from(["velru", "status", "--force"]).is_err());
        assert!(Cli::try_parse_from(["velru", "status", "--device", "/dev/sdb"]).is_err());
    }
}
