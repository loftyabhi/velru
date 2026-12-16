#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use velru_linux::LinuxNetworkAdapter;

#[test]
fn wifi_session_handles_open_network_denial_and_timeout() {
    // Isolate PATH in a subprocess so other tests never see our fake client.
    if std::env::var_os("VELRU_FIXTURE_CHILD").is_some() {
        let adapter = LinuxNetworkAdapter;
        assert_eq!(adapter.scan_wifi().unwrap().wifi_networks.len(), 3);
        adapter.connect_wifi("Public", String::new()).unwrap();
        let denied = adapter.connect_wifi("Denied", String::new()).unwrap_err();
        assert!(denied.message.contains("permission denied"));
        assert!(!denied.message.contains("sensitive"));
        let timeout = adapter.connect_wifi("Slow", String::new()).unwrap_err();
        assert!(timeout.message.contains("timed out"));
        return;
    }
    let dir = std::env::temp_dir().join(format!("velru-network-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let client = dir.join("nmcli");
    fs::write(
        &client,
        r#"#!/bin/sh
set -eu
test "$1" = --wait
shift 2
case "$*" in
  *"device status") echo "wlan0:wifi:disconnected:" ;;
  *"wifi list"*) printf ':Public:90:--\n:Denied:70:--\n:Slow:60:--\n' ;;
  *radio*) echo enabled ;;
  "connection add save no "*"autoconnect no connection.uuid "*"connection.permissions user:tester")
    echo "$*" > profile
    case "$*" in
      *Denied*) echo 'permission denied: sensitive' >&2; exit 1 ;;
    esac ;;
  "connection up uuid "*)
    grep -q "connection.uuid $4 " profile
    if grep -q Slow profile; then sleep 0.05; exit 124; fi ;;
  "-g UUID connection show"*) echo unrelated-uuid ;;
  "connection delete uuid "*)
    grep -q "connection.uuid $4 " profile
    echo deleted >> cleanup ;;
  *) exit 2 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&client, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink("/usr/bin/timeout", dir.join("timeout")).unwrap();
    std::os::unix::fs::symlink("/usr/bin/grep", dir.join("grep")).unwrap();
    std::os::unix::fs::symlink("/usr/bin/sleep", dir.join("sleep")).unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .current_dir(&dir)
        .env("VELRU_FIXTURE_CHILD", "1")
        .env("USER", "tester")
        .env("PATH", &dir)
        .status()
        .unwrap();
    let cleanup = fs::read_to_string(dir.join("cleanup")).unwrap_or_default();
    fs::remove_dir_all(dir).unwrap();
    assert!(result.success());
    assert_eq!(cleanup, "deleted\ndeleted\n");
}

#[test]
fn wifi_device_diagnostics_distinguish_missing_unmanaged_unavailable_and_ready() {
    use velru_linux::network::parse_nmcli_wifi_device_issue;
    assert!(
        parse_nmcli_wifi_device_issue("eth0:ethernet:connected:Wired\n")
            .unwrap()
            .contains("no Wi-Fi interface")
    );
    assert!(parse_nmcli_wifi_device_issue("wlan0:wifi:unmanaged:--\n")
        .unwrap()
        .contains("unmanaged"));
    assert!(parse_nmcli_wifi_device_issue("wlan0:wifi:unavailable:--\n")
        .unwrap()
        .contains("unavailable"));
    assert_eq!(
        parse_nmcli_wifi_device_issue("wlan0:wifi:disconnected:--\n"),
        None
    );
}
