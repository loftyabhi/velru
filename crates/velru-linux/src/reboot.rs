//! Request normal shutdown via systemd. Never force a reboot, retry an
//! ambiguous request or change firmware settings.

use std::process::Command;
use velru_core::error::{ErrorCode, VelruError};
use velru_core::ports::RebootPort;

#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxRebootAdapter;

fn run_power_command(action: &str) -> Result<(), VelruError> {
    let status = Command::new("/usr/bin/timeout")
        .args([
            "--kill-after=2s",
            "12s",
            "/usr/bin/systemctl",
            "--no-block",
            "--no-ask-password",
            action,
        ])
        .status()
        .map_err(|e| {
            VelruError::new(
                ErrorCode::CommandFailed,
                format!("Cannot request {action}: {e}"),
            )
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(VelruError::new(
            ErrorCode::CommandFailed,
            format!("systemd did not acknowledge {action} ({status})"),
        ))
    }
}

impl RebootPort for LinuxRebootAdapter {
    fn trigger_reboot(&self) -> Result<(), VelruError> {
        run_power_command("reboot")
    }

    fn trigger_poweroff(&self) -> Result<(), VelruError> {
        run_power_command("poweroff")
    }
}
