use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use velru_core::model::{BootMode, DevNo, LiveMediaBacking, NetworkConnectionKind};
use velru_linux::fs_stat::statvfs_available_bytes;
use velru_linux::locale::{locale_for_language_label, xkb_layout_for_label};
use velru_linux::network::{
    parse_nmcli_device_status, parse_nmcli_has_wifi_device, parse_nmcli_wifi_list,
};
use velru_linux::sysfs::{
    detect_boot_mode, parse_mdstat, parse_meminfo, parse_mountinfo, parse_swaps, parse_udev_data,
    read_bounded_marker,
};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("velru-linux-test-{label}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn parses_debian_13_meminfo_swaps_and_mdstat() {
    let mem = parse_meminfo(
        "MemTotal:        3977440 kB\nMemFree:         3450000 kB\nMemAvailable:    3672404 kB\n",
    )
    .unwrap();
    assert_eq!(mem.total_kib, 3_977_440);
    assert_eq!(mem.available_kib, 3_672_404);

    assert!(parse_swaps("Filename\tType\tSize\tUsed\tPriority\n").is_empty());
    let swaps = parse_swaps("Filename Type Size Used Priority\n/dev/sda2 partition 2097148 0 -2\n");
    assert_eq!(swaps.len(), 1);
    assert_eq!(swaps[0].filename, "/dev/sda2");

    assert!(parse_mdstat("Personalities :\nunused devices: <none>\n").is_empty());
    let mds = parse_mdstat("md0 : active raid1 nvme0n1p1[0]\n      1048576 blocks\n");
    assert_eq!(mds.len(), 1);
    assert_eq!(mds[0].name, "md0");
}

#[test]
fn parses_mountinfo_with_escaped_spaces_and_detects_boot_mode() {
    let raw = "\
28 1 0:25 / / rw,relatime shared:1 - overlay overlay rw,lowerdir=/a\n\
31 28 253:1 / /run/velru/data rw,nosuid,nodev shared:4 - exfat /dev/mapper/VentoyPart rw\n\
32 28 8:1 / /media/USB\\040Stick ro - exfat /dev/sda1 ro\n";
    let mounts = parse_mountinfo(raw).unwrap();
    assert_eq!(mounts.len(), 3);
    assert_eq!(
        mounts[1].devno,
        DevNo {
            major: 253,
            minor: 1
        }
    );
    assert!(mounts[1].is_read_write());
    assert_eq!(mounts[2].mountpoint, PathBuf::from("/media/USB Stick"));
    assert!(!mounts[2].is_read_write());

    let toram_backing = LiveMediaBacking {
        mountpoint: PathBuf::from("/usr/lib/live/mount/medium"),
        source: "tmpfs".into(),
        fstype: "tmpfs".into(),
        devno: DevNo {
            major: 0,
            minor: 30,
        },
    };
    assert_eq!(
        detect_boot_mode(
            "BOOT_IMAGE=/live/vmlinuz boot=live toram",
            Some(&toram_backing)
        ),
        BootMode::ToRam
    );
    assert_eq!(
        detect_boot_mode("BOOT_IMAGE=/live/vmlinuz boot=live nopersistence", None),
        BootMode::Normal
    );
}

#[test]
fn parses_udev_hex_escapes_and_enforces_bounded_marker_reads() {
    let udev = parse_udev_data(
        "P: /devices/...\nE:ID_FS_TYPE=exfat\nE:ID_FS_LABEL_ENC=Velru\\x20Data\nE:ID_BUS=usb\n",
    );
    assert_eq!(
        udev.get("ID_FS_LABEL_ENC").map(String::as_str),
        Some("Velru Data")
    );

    let dir = unique_temp_dir("marker");
    let valid = dir.join("usb-identity.json");
    fs::write(
        &valid,
        r#"{"schema_version":1,"marker_id":"usb-01","expected_part_uuid":"abc-123"}"#,
    )
    .unwrap();
    let parsed = read_bounded_marker(&valid).expect("valid marker must parse");
    assert_eq!(parsed.marker_id, "usb-01");

    let link = dir.join("symlink-marker.json");
    symlink(&valid, &link).unwrap();
    assert!(
        read_bounded_marker(&link).is_none(),
        "symlinks must be rejected"
    );

    let oversized = dir.join("huge.json");
    fs::write(&oversized, vec![b' '; 70 * 1024]).unwrap();
    assert!(
        read_bounded_marker(&oversized).is_none(),
        "markers >64KiB must be rejected"
    );

    assert!(statvfs_available_bytes(&dir).unwrap() > 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parses_nmcli_devices_wifi_and_validates_locale_allowlists() {
    let dev_out = "eth0:ethernet:disconnected:--\nwlan0:wifi:connected:Office\\:5G\n";
    assert!(parse_nmcli_has_wifi_device(dev_out));
    assert!(!parse_nmcli_has_wifi_device(
        "eth0:ethernet:connected:Wired\n"
    ));
    let (kind, active) = parse_nmcli_device_status(dev_out);
    assert_eq!(kind, NetworkConnectionKind::Wifi);
    assert_eq!(active.as_deref(), Some("Office:5G"));

    let wifi_out = ":Guest:40:\n*:Office\\:5G:88:WPA2\n:Duplicate:20:WPA2\n";
    let aps = parse_nmcli_wifi_list(wifi_out);
    assert_eq!(aps[0].ssid, "Office:5G");
    assert!(aps[0].active);
    assert_eq!(aps[0].signal, 88);
    assert_eq!(aps[1].ssid, "Guest");
    assert_eq!(aps[1].security, "");

    assert_eq!(xkb_layout_for_label("German").unwrap(), "de");
    assert!(xkb_layout_for_label("us; rm -rf /").is_err());
    assert_eq!(locale_for_language_label("English").unwrap(), "en_US.UTF-8");
    assert!(locale_for_language_label("bad").is_err());
}
