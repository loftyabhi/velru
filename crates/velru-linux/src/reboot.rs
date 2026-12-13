//! Normal OS/firmware reboot and poweroff adapter (`P4-02`, §9.2).
//!
//! Invokes `systemctl reboot|poweroff` (with fallback `/sbin/reboot` or `/sbin/poweroff`)
//! directly via `Command` with zero shell interpolation and never writes firmware `BootOrder` variables.

use std::process::Command;

use velru_core::error::{ErrorCode, VelruError};
use velru_core::ports::RebootPort;

/// Production Linux reboot and poweroff adapter.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxRebootAdapter;

fn run_power_command(
    systemctl_arg: &str,
    fallback_bin: &str,
    action_label: &str,
) -> Result<(), VelruError> {
    let systemctl = Command::new("systemctl").arg(systemctl_arg).status();
    match systemctl {
        Ok(st) if st.success() => return Ok(()),
        Ok(st) => {
            let fallback = Command::new(fallback_bin).status();
            match fallback {
                Ok(fst) if fst.success() => return Ok(()),
                Ok(fst) => {
                    return Err(VelruError::new(
                        ErrorCode::CommandFailed,
                        format!(
                            "{action_label} command failed (systemctl={st}, {fallback_bin}={fst})"
                        ),
                    ));
                }
                Err(e) => {
                    return Err(VelruError::new(
                        ErrorCode::CommandFailed,
                        format!("systemctl {systemctl_arg} exited with {st} and {fallback_bin} failed: {e}"),
                    ));
                }
            }
        }
        Err(_) => {}
    }

    let fallback = Command::new(fallback_bin).status().map_err(|e| {
        VelruError::new(
            ErrorCode::CommandFailed,
            format!("Failed invoking systemctl or {fallback_bin}: {e}"),
        )
    })?;
    if fallback.success() {
        Ok(())
    } else {
        Err(VelruError::new(
            ErrorCode::CommandFailed,
            format!("{fallback_bin} exited with {fallback}"),
        ))
    }
}

impl RebootPort for LinuxRebootAdapter {
    fn trigger_reboot(&self) -> Result<(), VelruError> {
        run_power_command("reboot", "/sbin/reboot", "Reboot")
    }

    fn trigger_poweroff(&self) -> Result<(), VelruError> {
        run_power_command("poweroff", "/sbin/poweroff", "Power off")
    }
}
