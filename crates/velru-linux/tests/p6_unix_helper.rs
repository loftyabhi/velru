use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use velru_core::error::{ErrorCode, VelruError};
use velru_core::ipc::{HelperPayload, HelperRequest, MAX_IPC_FRAME_BYTES};
use velru_core::model::{
    Architecture, BlockDeviceSnapshot, BootMode, DevNo, FirmwareMode, Inventory, MemoryInfo,
    RawMountObservation, SecureBootState, TransportKind, VerifiedMount, VerifiedUsbSession,
};
use velru_core::ports::{
    DeviceProbe, DownloadSink, DurableUsbStore, RebootPort, RecoveryScanSnapshot, RecoveryStore,
    UsbMountPort,
};
use velru_linux::{
    current_effective_uid, HelperServerConfig, LinuxHelperClient, LinuxHelperServer,
};

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("velru-p6-ipc-{label}-{nanos}"));
    fs::create_dir_all(&d).unwrap();
    d
}

struct StubProbe;
impl DeviceProbe for StubProbe {
    fn inventory(&self) -> Result<Inventory, VelruError> {
        Ok(Inventory {
            architecture: Architecture::X86_64,
            kernel_release: "6.12.117+deb13-amd64".into(),
            cmdline: "boot=live".into(),
            firmware: FirmwareMode::Uefi,
            secure_boot: SecureBootState::Disabled,
            boot_mode: BootMode::Normal,
            memory: MemoryInfo {
                total_kib: 4_096_000,
                available_kib: 3_500_000,
            },
            mounts: vec![],
            swaps: vec![],
            mdstat_arrays: vec![],
            blocks: vec![BlockDeviceSnapshot {
                kname: "nvme0n1".into(),
                devno: DevNo {
                    major: 259,
                    minor: 0,
                },
                dev_node_rdev: None,
                size_bytes: 100_000_000_000,
                is_partition: false,
                partition_number: None,
                parent_kname: None,
                dm_name: None,
                dm_uuid: None,
                slaves: vec![],
                holders: vec![],
                removable: false,
                read_only: false,
                transport: TransportKind::Nvme,
                fstype: None,
                label: None,
                fs_uuid: None,
                part_uuid: None,
                serial: Some("STUB-SECRET-NVME-SERIAL".into()),
                wwn: None,
            }],
            live_medium: None,
            observed_markers: vec![],
        })
    }
}

struct StubMount;
impl UsbMountPort for StubMount {
    fn mount_data_partition(
        &self,
        _: &VerifiedUsbSession,
        _: &Path,
        _: bool,
    ) -> Result<RawMountObservation, VelruError> {
        unreachable!()
    }
    fn unmount_data_partition(&self, _: &Path) -> Result<(), VelruError> {
        Ok(())
    }
    fn free_bytes(&self, _: &Path) -> Result<u64, VelruError> {
        Ok(0)
    }
}

struct StubScanner;
impl RecoveryStore for StubScanner {
    fn scan_recovery(&self, _: &VerifiedUsbSession) -> Result<RecoveryScanSnapshot, VelruError> {
        unreachable!()
    }
}

struct StubStore;
impl DurableUsbStore for StubStore {
    fn file_exists(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        _: &str,
    ) -> Result<bool, VelruError> {
        Ok(false)
    }
    fn file_len(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        _: &str,
    ) -> Result<u64, VelruError> {
        unreachable!()
    }
    fn read_bounded_file(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        _: &str,
        _: usize,
    ) -> Result<Vec<u8>, VelruError> {
        unreachable!()
    }
    fn write_atomic_fsync(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        _: &str,
        _: &[u8],
    ) -> Result<(), VelruError> {
        unreachable!()
    }
    fn rename_and_sync(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        _: &str,
        _: &str,
    ) -> Result<(), VelruError> {
        unreachable!()
    }
    fn delete_managed_file(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        _: &str,
    ) -> Result<(), VelruError> {
        unreachable!()
    }
    fn list_managed_rel_paths(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        _: &str,
    ) -> Result<Vec<String>, VelruError> {
        Ok(vec![])
    }
    fn stream_sha256(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        _: &str,
    ) -> Result<(u64, String), VelruError> {
        unreachable!()
    }
    fn open_staging_sink(
        &self,
        _: &VerifiedUsbSession,
        _: &VerifiedMount,
        _: &str,
    ) -> Result<Box<dyn DownloadSink>, VelruError> {
        unreachable!()
    }
}

struct StubReboot;
impl RebootPort for StubReboot {
    fn trigger_reboot(&self) -> Result<(), VelruError> {
        Ok(())
    }

    fn trigger_poweroff(&self) -> Result<(), VelruError> {
        Ok(())
    }
}

#[test]
fn p6_01_unix_socket_helper_serves_doctor_rejects_oversize_and_blocks_symlinks() {
    let dir = unique_dir("unix-server");
    let sock = dir.join("helper.sock");

    // 1. Refuse binding over an existing symlink.
    let fake_target = dir.join("not-a-socket");
    fs::write(&fake_target, b"x").unwrap();
    let sym_sock = dir.join("sym.sock");
    symlink(&fake_target, &sym_sock).unwrap();
    let sym_cfg = HelperServerConfig {
        socket_path: sym_sock.clone(),
        ..HelperServerConfig::default()
    };
    assert_eq!(
        LinuxHelperServer::bind_listener(&sym_cfg).unwrap_err().code,
        ErrorCode::InvalidManagedPath
    );

    // 2. Bind real restricted Unix socket (0600) and serve 3 bounded requests.
    let cfg = HelperServerConfig {
        socket_path: sock.clone(),
        allowed_uids: vec![current_effective_uid()],
        socket_gid: None,
        socket_mode: 0o600,
        io_timeout: Duration::from_secs(5),
        max_requests: Some(3),
    };
    let listener = LinuxHelperServer::bind_listener(&cfg).unwrap();
    let mode = fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let cfg_srv = cfg.clone();
    let srv = thread::spawn(move || {
        LinuxHelperServer::serve_listener(
            listener,
            &cfg_srv,
            &StubProbe,
            &StubMount,
            &StubScanner,
            &StubStore,
            &StubReboot,
        )
        .unwrap();
    });

    let client = LinuxHelperClient::new(&sock);
    // Req 1: Doctor over real Unix socket with SO_PEERCRED + redacted serial check.
    match client.call(HelperRequest::Doctor).unwrap() {
        HelperPayload::Doctor(doc) => {
            let s = serde_json::to_string(&doc).unwrap();
            assert!(!s.contains("STUB-SECRET-NVME-SERIAL"));
            assert!(doc.status.preflight.safe_to_operate);
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Req 2: Raw oversized frame header (>128 KiB) must be rejected without crashing helper.
    {
        let mut raw_stream = UnixStream::connect(&sock).unwrap();
        let bad_len = (MAX_IPC_FRAME_BYTES as u32) + 128;
        raw_stream.write_all(&bad_len.to_be_bytes()).unwrap();
    }

    // Req 3: Helper continues serving cleanly on request #3 (`confirm=false` fails closed).
    let err3 = client
        .call(HelperRequest::ConfirmReboot {
            plan_id: "plan-1".into(),
            confirm: false,
            dry_run: false,
        })
        .unwrap_err();
    assert_eq!(err3.code, ErrorCode::AcknowledgmentRequired);

    srv.join().unwrap();

    // 3. Unauthorized peer UID rejected when effective UID != 0 and not in allowlist.
    if current_effective_uid() != 0 {
        let sock2 = dir.join("unauth.sock");
        let cfg2 = HelperServerConfig {
            socket_path: sock2.clone(),
            allowed_uids: vec![u32::MAX - 2],
            socket_gid: None,
            socket_mode: 0o600,
            io_timeout: Duration::from_secs(5),
            max_requests: Some(1),
        };
        let listener2 = LinuxHelperServer::bind_listener(&cfg2).unwrap();
        let srv2 = thread::spawn(move || {
            LinuxHelperServer::serve_listener(
                listener2,
                &cfg2,
                &StubProbe,
                &StubMount,
                &StubScanner,
                &StubStore,
                &StubReboot,
            )
            .unwrap();
        });
        let client2 = LinuxHelperClient::new(&sock2);
        assert_eq!(
            client2.call(HelperRequest::Status).unwrap_err().code,
            ErrorCode::PolicyRejected
        );
        srv2.join().unwrap();
    }

    let _ = fs::remove_dir_all(&dir);
}
