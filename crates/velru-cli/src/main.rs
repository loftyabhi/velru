//! CLI frontend for Velru (`P2-01` through `P2-05`).
//!
//! Consumes `velru-core` orchestration and `velru-linux` platform adapters without shell
//! command strings or raw device/force bypass flags (`S-04`, `S-09`, §10.1).

#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use velru_core::app::{inspect_doctor, inspect_recovery, inspect_status};
use velru_core::error::VelruError;
use velru_linux::{LinuxDeviceProbe, LinuxMountAdapter, LinuxRecoveryScanner};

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
    /// Inspect USB recovery state without running automatic filesystem repair
    Recovery(RecoveryArgs),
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
        /// Establish a single verified mount at /run/velru/data if unmounted
        #[arg(long)]
        mount: bool,
        /// Mount read-write instead of read-only when --mount is set
        #[arg(long, requires = "mount")]
        read_write: bool,
        /// Emit versioned machine-readable JSON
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
        },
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
        assert!(Cli::try_parse_from(["velru", "status", "--force"]).is_err());
        assert!(Cli::try_parse_from(["velru", "status", "--device", "/dev/sdb"]).is_err());
    }
}
