//! NetworkManager (`nmcli`) integration for P9-03.
//!
//! Performs discovery and connect/disconnect via fixed arguments and volatile
//! `0600` password files cleaned immediately in `Drop` without logging secrets.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use velru_core::error::{ErrorCode, VelruError};
use velru_core::model::{NetworkConnectionKind, NetworkStatusSummary, WifiAccessPoint};
use velru_core::policy::validate_wifi_ssid;
use zeroize::Zeroize;

const EPHEMERAL_WIFI_CON: &str = "velru-live-wifi";

/// Unprivileged host NetworkManager adapter (`P9-03`).
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxNetworkAdapter;

struct EphemeralPasswdFile {
    path: PathBuf,
}

impl EphemeralPasswdFile {
    fn create(passphrase: &str) -> Result<Self, VelruError> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let path = dir.join(format!("velru-nm-{}-{nonce}.pw", std::process::id()));
        let mut payload = format!("802-11-wireless-security.psk:{passphrase}\n");
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| {
                payload.zeroize();
                VelruError::new(
                    ErrorCode::Io,
                    format!("Failed creating Wi-Fi secret temp file: {e}"),
                )
            })?;
        let res = f.write_all(payload.as_bytes()).and_then(|_| f.flush());
        payload.zeroize();
        res.map_err(|e| {
            let _ = fs::remove_file(&path);
            VelruError::new(
                ErrorCode::Io,
                format!("Failed writing temporary Wi-Fi secret: {e}"),
            )
        })?;
        Ok(Self { path })
    }
}

impl Drop for EphemeralPasswdFile {
    fn drop(&mut self) {
        if let Ok(len) = fs::metadata(&self.path).map(|m| m.len() as usize) {
            if len > 0 {
                let zeros = vec![0u8; len.min(4096)];
                let _ = fs::write(&self.path, zeros);
            }
        }
        let _ = fs::remove_file(&self.path);
    }
}

impl LinuxNetworkAdapter {
    pub fn is_available(&self) -> bool {
        Command::new("nmcli")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    pub fn status_and_scan(&self) -> Result<NetworkStatusSummary, VelruError> {
        if !self.is_available() {
            return Ok(NetworkStatusSummary {
                nm_available: false,
                kind: NetworkConnectionKind::Offline,
                active_wifi_ssid: None,
                wifi_networks: Vec::new(),
            });
        }
        let dev_out = Command::new("nmcli")
            .args(["-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device"])
            .output()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("nmcli device query failed: {e}"),
                )
            })?;
        if !dev_out.status.success() {
            return Err(VelruError::new(
                ErrorCode::CommandFailed,
                "nmcli device status returned error",
            ));
        }
        let (kind, active_wifi_ssid) =
            parse_nmcli_device_status(&String::from_utf8_lossy(&dev_out.stdout));

        let wifi_out = Command::new("nmcli")
            .args([
                "-t",
                "-f",
                "IN-USE,SSID,SIGNAL,SECURITY",
                "device",
                "wifi",
                "list",
            ])
            .output();
        let wifi_networks = match wifi_out {
            Ok(out) if out.status.success() => {
                parse_nmcli_wifi_list(&String::from_utf8_lossy(&out.stdout))
            }
            _ => Vec::new(),
        };

        Ok(NetworkStatusSummary {
            nm_available: true,
            kind,
            active_wifi_ssid,
            wifi_networks,
        })
    }

    /// Explicitly ensure Wi-Fi radio is enabled, request an active scan, and surface
    /// missing adapters or disabled hardware switches as clear errors.
    pub fn scan_wifi(&self) -> Result<NetworkStatusSummary, VelruError> {
        if !self.is_available() {
            return Err(VelruError::new(
                ErrorCode::NetworkOffline,
                "NetworkManager (nmcli) is unavailable in this session",
            ));
        }
        let dev_out = Command::new("nmcli")
            .args(["-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device"])
            .output()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("nmcli device query failed: {e}"),
                )
            })?;
        if !dev_out.status.success() {
            return Err(VelruError::new(
                ErrorCode::CommandFailed,
                "nmcli device status returned error",
            ));
        }
        let dev_stdout = String::from_utf8_lossy(&dev_out.stdout);
        if !parse_nmcli_has_wifi_device(&dev_stdout) {
            return Err(VelruError::new(
                ErrorCode::NetworkOffline,
                "No Wi-Fi adapter detected on this PC (check hardware switch or USB Wi-Fi firmware)",
            ));
        }

        let _ = Command::new("nmcli").args(["networking", "on"]).output();
        let _ = Command::new("nmcli").args(["radio", "wifi", "on"]).output();
        if let Ok(radio_out) = Command::new("nmcli").args(["radio", "wifi"]).output() {
            if String::from_utf8_lossy(&radio_out.stdout).trim() == "disabled" {
                return Err(VelruError::new(
                    ErrorCode::NetworkOffline,
                    "Wi-Fi radio is disabled by hardware switch or airplane mode (rfkill)",
                ));
            }
        }

        // Trigger fresh AP scan; ignore errors if NM already has a scan in progress.
        let _ = Command::new("nmcli")
            .args(["device", "wifi", "rescan"])
            .output();

        let (kind, active_wifi_ssid) = parse_nmcli_device_status(&dev_stdout);
        let wifi_out = Command::new("nmcli")
            .args([
                "-t",
                "-f",
                "IN-USE,SSID,SIGNAL,SECURITY",
                "device",
                "wifi",
                "list",
            ])
            .output()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::CommandFailed,
                    format!("nmcli Wi-Fi scan query failed: {e}"),
                )
            })?;
        if !wifi_out.status.success() {
            return Err(VelruError::new(
                ErrorCode::CommandFailed,
                "NetworkManager Wi-Fi scan failed",
            ));
        }
        let wifi_networks = parse_nmcli_wifi_list(&String::from_utf8_lossy(&wifi_out.stdout));

        Ok(NetworkStatusSummary {
            nm_available: true,
            kind,
            active_wifi_ssid,
            wifi_networks,
        })
    }

    pub fn connect_wifi(&self, ssid: &str, mut passphrase: String) -> Result<(), VelruError> {
        let valid_ssid = validate_wifi_ssid(ssid);
        let res = match valid_ssid {
            Ok(clean_ssid) => {
                if !self.is_available() {
                    Err(VelruError::new(
                        ErrorCode::NetworkOffline,
                        "NetworkManager (nmcli) unavailable",
                    ))
                } else if passphrase.is_empty() {
                    let _ = Command::new("nmcli").args(["networking", "on"]).output();
                    let _ = Command::new("nmcli").args(["radio", "wifi", "on"]).output();
                    let out = Command::new("nmcli")
                        .args(["--wait", "20", "device", "wifi", "connect", &clean_ssid])
                        .output()
                        .map_err(|e| {
                            VelruError::new(
                                ErrorCode::CommandFailed,
                                format!("nmcli connect failed: {e}"),
                            )
                        })?;
                    if out.status.success() {
                        Ok(())
                    } else {
                        Err(VelruError::new(
                            ErrorCode::NetworkOffline,
                            "NetworkManager refused open Wi-Fi connection",
                        ))
                    }
                } else {
                    let _ = Command::new("nmcli").args(["networking", "on"]).output();
                    let _ = Command::new("nmcli").args(["radio", "wifi", "on"]).output();
                    let _ = Command::new("nmcli")
                        .args(["connection", "delete", EPHEMERAL_WIFI_CON])
                        .output();

                    let add = Command::new("nmcli")
                        .args([
                            "connection",
                            "add",
                            "type",
                            "wifi",
                            "ifname",
                            "*",
                            "con-name",
                            EPHEMERAL_WIFI_CON,
                            "ssid",
                            &clean_ssid,
                            "autoconnect",
                            "no",
                            "wifi-sec.key-mgmt",
                            "wpa-psk",
                            "wifi-sec.psk-flags",
                            "2",
                        ])
                        .output()
                        .map_err(|e| {
                            VelruError::new(
                                ErrorCode::CommandFailed,
                                format!("nmcli connection add failed: {e}"),
                            )
                        })?;
                    if !add.status.success() {
                        Err(VelruError::new(
                            ErrorCode::CommandFailed,
                            "Failed staging ephemeral non-persistent Wi-Fi profile",
                        ))
                    } else {
                        let pw_file = EphemeralPasswdFile::create(&passphrase)?;
                        let pw_path = pw_file.path.to_string_lossy().to_string();
                        let up = Command::new("nmcli")
                            .args([
                                "--wait",
                                "20",
                                "connection",
                                "up",
                                EPHEMERAL_WIFI_CON,
                                "passwd-file",
                                &pw_path,
                            ])
                            .output()
                            .map_err(|e| {
                                VelruError::new(
                                    ErrorCode::CommandFailed,
                                    format!("nmcli connection up failed: {e}"),
                                )
                            })?;
                        if up.status.success() {
                            Ok(())
                        } else {
                            let _ = Command::new("nmcli")
                                .args(["connection", "delete", EPHEMERAL_WIFI_CON])
                                .output();
                            Err(VelruError::new(
                                ErrorCode::NetworkOffline,
                                "Wi-Fi authentication or association failed",
                            ))
                        }
                    }
                }
            }
            Err(err) => Err(err),
        };
        passphrase.zeroize();
        res
    }

    pub fn disconnect_wifi_or_offline(&self) -> Result<(), VelruError> {
        if !self.is_available() {
            return Ok(());
        }
        let _ = Command::new("nmcli")
            .args(["connection", "delete", EPHEMERAL_WIFI_CON])
            .output();
        Ok(())
    }
}

fn split_nmcli_terse_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                cur.push(next);
            }
        } else if c == ':' {
            fields.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    fields.push(cur);
    fields
}

/// Return true if NetworkManager reports at least one Wi-Fi device.
pub fn parse_nmcli_has_wifi_device(output: &str) -> bool {
    output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .any(|raw| {
            let cols = split_nmcli_terse_fields(raw);
            cols.len() >= 2 && cols[1] == "wifi"
        })
}

/// Parse `nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device` output cleanly.
pub fn parse_nmcli_device_status(output: &str) -> (NetworkConnectionKind, Option<String>) {
    let mut has_wifi = None;
    for raw in output.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let cols = split_nmcli_terse_fields(raw);
        if cols.len() < 4 {
            continue;
        }
        let dev_type = cols[1].as_str();
        let state = cols[2].as_str();
        let conn = cols[3].as_str();
        if state == "connected" || state.starts_with("connected ") {
            if dev_type == "ethernet" {
                return (NetworkConnectionKind::Ethernet, None);
            }
            if dev_type == "wifi" {
                let ssid = (!conn.is_empty() && conn != "--").then(|| conn.to_string());
                has_wifi = Some(ssid);
            }
        }
    }
    match has_wifi {
        Some(ssid) => (NetworkConnectionKind::Wifi, ssid),
        None => (NetworkConnectionKind::Offline, None),
    }
}

/// Parse `nmcli -t -f IN-USE,SSID,SIGNAL,SECURITY device wifi list` output cleanly.
pub fn parse_nmcli_wifi_list(output: &str) -> Vec<WifiAccessPoint> {
    let mut aps = Vec::new();
    for raw in output.lines().filter(|l| !l.trim().is_empty()) {
        let cols = split_nmcli_terse_fields(raw);
        if cols.len() < 4 {
            continue;
        }
        let active = cols[0].trim() == "*";
        let ssid = cols[1].trim().to_string();
        if ssid.is_empty() || aps.iter().any(|ap: &WifiAccessPoint| ap.ssid == ssid) {
            continue;
        }
        let signal = cols[2].trim().parse::<u8>().unwrap_or(0).min(100);
        let security = cols[3].trim().to_string();
        aps.push(WifiAccessPoint {
            ssid,
            signal,
            security,
            active,
        });
    }
    aps.sort_by(|a, b| b.active.cmp(&a.active).then(b.signal.cmp(&a.signal)));
    aps.truncate(12);
    aps
}
