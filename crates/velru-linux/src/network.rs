//! NetworkManager (`nmcli`) integration for P9-03.
//!
//! Performs discovery and connect/disconnect via fixed arguments and volatile
//! `0600` password files cleaned immediately in `Drop` without logging secrets.

use nix::fcntl::{fcntl, FcntlArg, OFlag};
use nix::sys::signal::{killpg, Signal};
use nix::unistd::Pid;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use velru_core::error::{ErrorCode, VelruError};
use velru_core::model::{NetworkConnectionKind, NetworkStatusSummary, WifiAccessPoint};
use velru_core::policy::validate_wifi_ssid;
use zeroize::Zeroize;

const EPHEMERAL_WIFI_CON: &str = "velru-live-wifi";

// Temporary launcher policy (#38). Ordinary host installations are not affected.
fn launcher_wifi_disabled() -> bool {
    std::path::Path::new("/etc/velru-wifi-disabled").exists()
}

fn wifi_disabled_error() -> VelruError {
    VelruError::new(
        ErrorCode::PolicyRejected,
        "Wi-Fi is temporarily disabled in Velru. Use Ethernet or continue offline.",
    )
}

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
        let runtime = PathBuf::from(format!("/run/user/{}", crate::current_effective_uid()));
        let dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|dir| dir == &runtime)
            .ok_or_else(|| {
                VelruError::new(ErrorCode::Io, "No private live session runtime directory")
            })?;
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
        // Unlink the tmpfs entry without reopening a potentially replaced path.
        let _ = fs::remove_file(&self.path);
    }
}

// Track UUIDs allocated by this process only. The display name isn't unique.
static OWNED_PROFILES: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn drain(reader: &mut impl Read, out: &mut Vec<u8>) -> Result<(), VelruError> {
    let mut buf = [0; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) if out.len() + n <= 1024 * 1024 => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            _ => {
                return Err(VelruError::new(
                    ErrorCode::CommandFailed,
                    "Invalid or excessive NetworkManager output",
                ))
            }
        }
    }
}

fn remove_profile(uuid: &str) -> Result<(), VelruError> {
    // A successful client kill does not withdraw an already accepted D-Bus request.
    // Check both saved and active state after removal. Retry once if still visible.
    for _ in 0..2 {
        let _ = nm(
            "Remove temporary Wi-Fi profile",
            3,
            &["connection", "delete", "uuid", uuid],
        );
        let profiles = nm("Check profiles", 3, &["-g", "UUID", "connection", "show"])?;
        let active = nm(
            "Check active profiles",
            3,
            &["-g", "UUID", "connection", "show", "--active"],
        )?;
        if !profiles
            .lines()
            .chain(active.lines())
            .any(|id| id.trim() == uuid)
        {
            OWNED_PROFILES.lock().unwrap().retain(|id| id != uuid);
            return Ok(());
        }
    }
    Err(VelruError::new(
        ErrorCode::NetworkOffline,
        "Temporary Wi-Fi profile cleanup could not be verified",
    ))
}

/// nmcli's --wait only covers selected operations. Bound D-Bus startup and
/// queries too, never start a password prompt and never return untrusted stderr.
fn nm(stage: &str, seconds: u32, args: &[&str]) -> Result<String, VelruError> {
    let never_cancel = AtomicBool::new(false);
    nm_cancellable(stage, seconds, args, &never_cancel)
}

fn nm_cancellable(
    stage: &str,
    seconds: u32,
    args: &[&str],
    cancel: &AtomicBool,
) -> Result<String, VelruError> {
    if cancel.load(Ordering::SeqCst) {
        return Err(VelruError::new(
            ErrorCode::CommitInterrupted,
            format!("{stage}: cancelled"),
        ));
    }
    // Own the actual client and its process group. A timeout wrapper may
    // otherwise exit while its child continues changing NetworkManager.
    let mut child = Command::new("nmcli")
        .process_group(0)
        .args(["--wait", &seconds.to_string()])
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| {
            VelruError::new(
                ErrorCode::CommandFailed,
                "Cannot start the NetworkManager client",
            )
        })?;
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let mut output = Vec::new();
    let mut errors = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(u64::from(seconds) + 2);
    let failed = || {
        VelruError::new(
            ErrorCode::CommandFailed,
            "Cannot monitor NetworkManager client",
        )
    };
    let status = (|| {
        for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
            fcntl(fd, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).map_err(|_| failed())?;
        }
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err(VelruError::new(
                    ErrorCode::CommitInterrupted,
                    format!("{stage}: cancelled"),
                ));
            }
            if std::time::Instant::now() >= deadline {
                return Err(VelruError::new(
                    ErrorCode::NetworkTimeout,
                    format!("{stage}: NetworkManager timed out"),
                ));
            }
            drain(&mut stdout, &mut output)?;
            drain(&mut stderr, &mut errors)?;
            if let Some(status) = child.try_wait().map_err(|_| failed())? {
                return Ok(status);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    let status = match status {
        Err(e) => {
            // The group leader is still unreaped, so its PID cannot be reused.
            let _ = killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL);
            let _ = child.kill();
            child.wait().map_err(|_| failed())?;
            return Err(e);
        }
        Ok(s) => s,
    };
    drain(&mut stdout, &mut output)?;
    drain(&mut stderr, &mut errors)?;
    if status.success() {
        return Ok(String::from_utf8_lossy(&output).into_owned());
    }
    let code = status.code().unwrap_or(-1);
    let detail = String::from_utf8_lossy(&errors).to_ascii_lowercase();
    let reason = if matches!(code, 3 | 124 | 137) {
        "NetworkManager timed out. Check the adapter and rescan."
    } else if detail.contains("authoriz")
        || detail.contains("permission")
        || detail.contains("not allowed")
    {
        "Session permission denied. Check nmcli general permissions."
    } else if code == 8 || detail.contains("dbus") || detail.contains("d-bus") {
        "NetworkManager or the system bus is unavailable."
    } else if detail.contains("secret") || detail.contains("password") {
        "Authentication failed. Check the password and keyboard layout."
    } else if detail.contains("device") || code == 10 {
        "Check the Wi-Fi adapter, radio and driver, then scan again."
    } else if code == 4 {
        "Association or address assignment failed. Check the access point and retry."
    } else {
        "Check NetworkManager status and retry."
    };
    Err(VelruError::new(
        ErrorCode::NetworkOffline,
        format!("{stage} (nmcli {code}): {reason}"),
    ))
}

fn devices(cancel: &AtomicBool) -> Result<String, VelruError> {
    nm_cancellable(
        "Device status",
        4,
        &[
            "-t",
            "-f",
            "DEVICE,TYPE,STATE,CONNECTION",
            "device",
            "status",
        ],
        cancel,
    )
}

fn access_points(rescan: bool, cancel: &AtomicBool) -> Result<Vec<WifiAccessPoint>, VelruError> {
    let out = nm_cancellable(
        "Wi-Fi scan",
        if rescan { 12 } else { 4 },
        &[
            "-t",
            "-f",
            "IN-USE,SSID,SIGNAL,SECURITY",
            "device",
            "wifi",
            "list",
            "--rescan",
            if rescan { "yes" } else { "no" },
        ],
        cancel,
    )?;
    Ok(parse_nmcli_wifi_list(&out))
}

fn ensure_radio(cancel: &AtomicBool) -> Result<(), VelruError> {
    if nm_cancellable("Radio status", 4, &["radio", "wifi"], cancel)?.trim() == "disabled" {
        nm_cancellable("Enable Wi-Fi", 4, &["radio", "wifi", "on"], cancel)?;
    }
    if nm_cancellable(
        "Hardware radio",
        4,
        &["-t", "-f", "WIFI-HW", "radio"],
        cancel,
    )?
    .trim()
        == "disabled"
    {
        return Err(VelruError::new(
            ErrorCode::NetworkOffline,
            "Wi-Fi blocked by hardware. Check rfkill or the wireless switch.",
        ));
    }
    Ok(())
}

fn summary(raw: &str, wifi_networks: Vec<WifiAccessPoint>) -> NetworkStatusSummary {
    let (kind, _) = parse_nmcli_device_status(raw);
    let active_wifi_ssid = wifi_networks
        .iter()
        .find(|ap| ap.active)
        .map(|ap| ap.ssid.clone());
    NetworkStatusSummary {
        nm_available: true,
        kind,
        active_wifi_ssid,
        wifi_networks,
    }
}

fn wifi_security(security: &str, pass: &str) -> Result<Option<&'static str>, VelruError> {
    let invalid = |msg| VelruError::new(ErrorCode::NetworkOffline, msg);
    if security.is_empty() || security == "--" {
        return if pass.is_empty() {
            Ok(None)
        } else {
            Err(invalid(
                "This is an open network. Clear the password or rescan.",
            ))
        };
    }
    if security.contains("802.1X") || security.contains("WEP") || !security.contains("WPA") {
        return Err(invalid(
            "Unsupported Wi-Fi security. Use a personal WPA2 or WPA3 network.",
        ));
    }
    let sae = security.contains("WPA3") && !security.contains("WPA2");
    if pass.is_empty()
        || pass.contains(['\r', '\n', '\0'])
        || !(if sae { 1..=63 } else { 8..=63 }).contains(&pass.len())
            && (sae || pass.len() != 64 || !pass.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(invalid(
            "Enter a valid Wi-Fi password. WPA2 needs 8–63 bytes or 64 hex digits.",
        ));
    }
    Ok(Some(if sae { "sae" } else { "wpa-psk" }))
}

impl LinuxNetworkAdapter {
    pub fn is_available(&self) -> bool {
        nm("NetworkManager", 3, &["--version"]).is_ok()
    }

    pub fn status_and_scan(&self) -> Result<NetworkStatusSummary, VelruError> {
        let never = AtomicBool::new(false);
        self.status_and_scan_cancellable(&never)
    }

    pub fn status_and_scan_cancellable(
        &self,
        cancel: &AtomicBool,
    ) -> Result<NetworkStatusSummary, VelruError> {
        let raw = nm_cancellable(
            "Device status",
            4,
            &[
                "-t",
                "-f",
                "DEVICE,TYPE,STATE,CONNECTION",
                "device",
                "status",
            ],
            cancel,
        )?;
        if launcher_wifi_disabled() {
            let ethernet = raw
                .lines()
                .filter(|line| {
                    split_nmcli_terse_fields(line)
                        .get(1)
                        .is_some_and(|kind| kind == "ethernet")
                })
                .collect::<Vec<_>>()
                .join("\n");
            return Ok(summary(&ethernet, vec![]));
        }
        let aps = if parse_nmcli_has_wifi_device(&raw) {
            access_points(false, cancel)?
        } else {
            vec![]
        };
        Ok(summary(&raw, aps))
    }

    pub fn scan_wifi(&self) -> Result<NetworkStatusSummary, VelruError> {
        let never = AtomicBool::new(false);
        self.scan_wifi_cancellable(&never)
    }

    pub fn scan_wifi_cancellable(
        &self,
        cancel: &AtomicBool,
    ) -> Result<NetworkStatusSummary, VelruError> {
        if launcher_wifi_disabled() {
            return Err(wifi_disabled_error());
        }
        let raw = nm_cancellable(
            "Device status",
            4,
            &[
                "-t",
                "-f",
                "DEVICE,TYPE,STATE,CONNECTION",
                "device",
                "status",
            ],
            cancel,
        )?;
        if !parse_nmcli_has_wifi_device(&raw) {
            return Err(VelruError::new(
                ErrorCode::NetworkOffline,
                "NetworkManager reports no Wi-Fi interface. Check USB attachment, driver and firmware.",
            ));
        }
        ensure_radio(cancel)?;
        if cancel.load(Ordering::SeqCst) {
            return Err(VelruError::new(
                ErrorCode::CommitInterrupted,
                "Wi-Fi scan cancelled",
            ));
        }
        let refreshed = devices(cancel)?;
        if let Some(issue) = parse_nmcli_wifi_device_issue(&refreshed) {
            return Err(VelruError::new(ErrorCode::NetworkOffline, issue));
        }
        let out = nm_cancellable(
            "Wi-Fi scan",
            12,
            &[
                "-t",
                "-f",
                "IN-USE,SSID,SIGNAL,SECURITY",
                "device",
                "wifi",
                "list",
                "--rescan",
                "yes",
            ],
            cancel,
        )?;
        let aps = parse_nmcli_wifi_list(&out);
        Ok(summary(&devices(cancel)?, aps))
    }

    pub fn connect_wifi(&self, ssid: &str, passphrase: String) -> Result<(), VelruError> {
        let never = AtomicBool::new(false);
        self.connect_wifi_cancellable(ssid, passphrase, &never)
    }

    pub fn connect_wifi_cancellable(
        &self,
        ssid: &str,
        passphrase: String,
        cancel: &AtomicBool,
    ) -> Result<(), VelruError> {
        let pass = zeroize::Zeroizing::new(passphrase);
        if launcher_wifi_disabled() {
            return Err(wifi_disabled_error());
        }
        if cancel.load(Ordering::SeqCst) {
            return Err(VelruError::new(
                ErrorCode::CommitInterrupted,
                "Wi-Fi connection cancelled before start",
            ));
        }
        let ssid = validate_wifi_ssid(ssid)?;
        ensure_radio(cancel)?;
        if cancel.load(Ordering::SeqCst) {
            return Err(VelruError::new(
                ErrorCode::CommitInterrupted,
                "Wi-Fi connection cancelled",
            ));
        }
        let aps = access_points(false, cancel)?;
        let ap = aps.iter().find(|ap| ap.ssid == ssid);
        let security = match ap {
            Some(ap) => wifi_security(&ap.security, &pass)?,
            None if !pass.is_empty() => wifi_security("WPA2", &pass)?,
            None => {
                return Err(VelruError::new(
                    ErrorCode::NetworkOffline,
                    "Network no longer visible. Rescan before connecting.",
                ))
            }
        };
        let secret = security
            .map(|_| EphemeralPasswdFile::create(&pass))
            .transpose()?;
        let user = std::env::var("USER")
            .ok()
            .or_else(|| std::env::var("LOGNAME").ok())
            .filter(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
            .ok_or_else(|| {
                VelruError::new(ErrorCode::PolicyRejected, "No active login user for Wi-Fi")
            })?;
        let permissions = format!("user:{user}");
        let uuid = fs::read_to_string("/proc/sys/kernel/random/uuid")
            .map_err(|_| VelruError::new(ErrorCode::Io, "Cannot allocate Wi-Fi profile ID"))?;
        let uuid = uuid.trim();
        let mut add = vec![
            "connection",
            "add",
            "save",
            "no",
            "type",
            "wifi",
            "ifname",
            "*",
            "con-name",
            EPHEMERAL_WIFI_CON,
            "ssid",
            &ssid,
            "autoconnect",
            "no",
            "connection.uuid",
            uuid,
            "connection.permissions",
            &permissions,
        ];
        if ap.is_none() {
            add.extend(["wifi.hidden", "yes"]);
        }
        if let Some(mode) = security {
            add.extend(["wifi-sec.key-mgmt", mode, "wifi-sec.psk-flags", "2"]);
        }
        let mut up = vec!["connection", "up", "uuid", uuid];
        if let Some(ref file) = secret {
            up.extend([
                "passwd-file",
                file.path
                    .to_str()
                    .ok_or_else(|| VelruError::new(ErrorCode::Io, "Invalid runtime path"))?,
            ]);
        }
        if cancel.load(Ordering::SeqCst) {
            return Err(VelruError::new(
                ErrorCode::CommitInterrupted,
                "Wi-Fi connection cancelled before creating profile",
            ));
        }
        OWNED_PROFILES.lock().unwrap().push(uuid.to_string());
        let result =
            nm_cancellable("Create temporary Wi-Fi profile", 5, &add, cancel).and_then(|_| {
                if cancel.load(Ordering::SeqCst) {
                    Err(VelruError::new(
                        ErrorCode::CommitInterrupted,
                        "Wi-Fi connection cancelled before profile activation",
                    ))
                } else {
                    nm_cancellable("Activate Wi-Fi", 20, &up, cancel)
                }
            });
        drop(secret);
        if let Err(mut err) = result.and_then(|_| {
            if cancel.load(Ordering::SeqCst) {
                Err(VelruError::new(
                    ErrorCode::CommitInterrupted,
                    "Wi-Fi activation cancelled",
                ))
            } else {
                Ok(())
            }
        }) {
            if remove_profile(uuid).is_err() {
                err.message
                    .push_str(" Temporary profile cleanup could not be verified.");
            }
            if err.code != ErrorCode::CommitInterrupted {
                err.message.push_str(match devices(cancel) {
                    Ok(raw) if parse_nmcli_has_wifi_device(&raw) => " Wi-Fi interface present.",
                    Ok(_) => " Wi-Fi interface no longer listed.",
                    Err(_) => " Device status unavailable.",
                });
            }
            return Err(err);
        }
        Ok(())
    }

    pub fn disconnect_wifi_or_offline(&self) -> Result<(), VelruError> {
        // Offline is a Velru preference. Clean up only Velru's own temporary profile if present,
        // and never disable the wireless radio, user profiles, or Ethernet links.
        let ids = OWNED_PROFILES.lock().unwrap().clone();
        let mut result = Ok(());
        for uuid in ids {
            if let Err(e) = remove_profile(&uuid) {
                result = Err(e);
            }
        }
        result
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

/// Return a human-readable diagnostic when a listed Wi-Fi device cannot scan yet.
pub fn parse_nmcli_wifi_device_issue(output: &str) -> Option<&'static str> {
    let mut saw_wifi = false;
    let mut usable = false;
    let mut saw_unmanaged = false;
    let mut saw_unavailable = false;
    for raw in output.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let cols = split_nmcli_terse_fields(raw);
        if cols.len() >= 3 && cols[1] == "wifi" {
            saw_wifi = true;
            match cols[2].as_str() {
                "unmanaged" => saw_unmanaged = true,
                "unavailable" => saw_unavailable = true,
                _ => usable = true,
            }
        }
    }
    if !saw_wifi {
        Some(
            "NetworkManager reports no Wi-Fi interface. Check USB attachment, driver and firmware.",
        )
    } else if usable {
        None
    } else if saw_unmanaged {
        Some("Wi-Fi interface is unmanaged by NetworkManager. Check interface configuration.")
    } else if saw_unavailable {
        Some("Wi-Fi interface is unavailable (radio disabled, firmware missing, or driver error).")
    } else {
        None
    }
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
    let mut aps: Vec<WifiAccessPoint> = Vec::new();
    for raw in output.lines().filter(|l| !l.trim().is_empty()) {
        let cols = split_nmcli_terse_fields(raw);
        if cols.len() < 4 {
            continue;
        }
        let active = cols[0].trim() == "*";
        let ssid = cols[1].trim().to_string();
        if ssid.is_empty() {
            continue;
        }
        let signal = cols[2].trim().parse::<u8>().unwrap_or(0).min(100);
        let security = cols[3].trim().to_string();
        if let Some(old) = aps.iter_mut().find(|ap| ap.ssid == ssid) {
            if !active && (old.active || old.signal >= signal) {
                continue;
            }
            *old = WifiAccessPoint {
                ssid,
                signal,
                security,
                active,
            };
            continue;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_networks_never_fall_back_to_open() {
        assert_eq!(wifi_security("--", "").unwrap(), None);
        assert_eq!(wifi_security("", "").unwrap(), None);
        assert!(wifi_security("WPA2", "").is_err());
        assert!(wifi_security("WPA2", "abc\n12345").is_err());
        assert!(wifi_security("WPA2 802.1X", "test-only").is_err());
        assert_eq!(
            wifi_security("WPA2 WPA3", "test-only").unwrap(),
            Some("wpa-psk")
        );
        assert_eq!(wifi_security("WPA3", "test-only").unwrap(), Some("sae"));
    }

    #[test]
    fn active_wifi_survives_ethernet_and_duplicate_bssids() {
        let aps = parse_nmcli_wifi_list(":Lab:95:WPA2\n*:Lab:78:WPA2\n");
        let net = summary(
            "eth0:ethernet:connected:Wired\nwlan0:wifi:connected:velru-live-wifi",
            aps,
        );
        assert_eq!(net.active_wifi_ssid.as_deref(), Some("Lab"));
        assert_eq!(net.kind, NetworkConnectionKind::Ethernet);
        assert_eq!(net.wifi_networks.len(), 1);
    }
}
