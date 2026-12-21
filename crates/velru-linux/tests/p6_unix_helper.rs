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

#[test]
fn issue_24_helper_rejects_overlapping_power_without_blocking() {
    use std::sync::{Arc, Condvar, Mutex};

    struct BlockingProbe {
        entered: Arc<(Mutex<bool>, Condvar)>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }
    impl DeviceProbe for BlockingProbe {
        fn inventory(&self) -> Result<Inventory, VelruError> {
            {
                let (m, cv) = &*self.entered;
                *m.lock().unwrap() = true;
                cv.notify_all();
            }
            {
                let (m, cv) = &*self.release;
                let mut done = m.lock().unwrap();
                while !*done {
                    let (g, res) = cv.wait_timeout(done, Duration::from_secs(3)).unwrap();
                    done = g;
                    if res.timed_out() {
                        break;
                    }
                }
            }
            StubProbe.inventory()
        }
    }

    let dir = unique_dir("power-overlap");
    let sock = dir.join("helper.sock");
    let cfg = HelperServerConfig {
        socket_path: sock.clone(),
        allowed_uids: vec![current_effective_uid()],
        socket_gid: None,
        socket_mode: 0o600,
        io_timeout: Duration::from_secs(5),
        max_requests: Some(2),
    };
    let listener = LinuxHelperServer::bind_listener(&cfg).unwrap();
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let probe = Arc::new(BlockingProbe {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    });
    let probe_srv = Arc::clone(&probe);
    let cfg_srv = cfg.clone();
    let srv = thread::spawn(move || {
        LinuxHelperServer::serve_listener(
            listener,
            &cfg_srv,
            probe_srv.as_ref(),
            &StubMount,
            &StubScanner,
            &StubStore,
            &StubReboot,
        )
        .unwrap();
    });

    // Req 1 holds single_flight via Doctor while inventory() blocks.
    let sock_c1 = sock.clone();
    let t1 = thread::spawn(move || LinuxHelperClient::new(sock_c1).call(HelperRequest::Doctor));
    {
        let (m, cv) = &*entered;
        let mut started = m.lock().unwrap();
        while !*started {
            let (g, res) = cv.wait_timeout(started, Duration::from_secs(3)).unwrap();
            started = g;
            assert!(
                !res.timed_out(),
                "timed out waiting for Req 1 to enter single_flight"
            );
        }
    }

    // Req 2: SystemPower arrives concurrently and MUST fail immediately (`Helper busy`) instead of hanging!
    let start = std::time::Instant::now();
    let err = LinuxHelperClient::new(&sock)
        .call_with_timeout(
            HelperRequest::SystemPower {
                reboot: true,
                confirm: true,
            },
            Duration::from_secs(2),
        )
        .unwrap_err();
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "SystemPower must fail immediately via try_lock without hanging"
    );
    assert_eq!(err.code, ErrorCode::HelperBusy);
    assert!(err.message.contains("Helper busy"), "got: {}", err.message);

    // Unblock Req 1 cleanly.
    {
        let (m, cv) = &*release;
        *m.lock().unwrap() = true;
        cv.notify_all();
    }
    assert!(t1.join().unwrap().is_ok());
    srv.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn issue_33_helper_pause_queue_does_not_block_behind_stalled_transfer() {
    use std::collections::BTreeMap;
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use velru_core::download::{DownloadQueue, QueueItemStatus, QueuedDownloadItem, ResumePlan};
    use velru_core::policy::UrlPolicy;
    use velru_core::ports::{HttpDownloadPort, SignatureVerifierPort, StreamTransferOutcome};
    use velru_core::verification::GpgvOutcome;
    use velru_linux::{LinuxHttpAdapter, TransferRuntimeControls};

    struct LargeMount;
    impl UsbMountPort for LargeMount {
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
            Ok(25_000_000_000)
        }
    }

    struct MemSink {
        store: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        rel: String,
        pos: u64,
        fail_flush: Arc<AtomicBool>,
        cancel: Arc<AtomicBool>,
    }
    impl DownloadSink for MemSink {
        fn prepare_fresh(&mut self) -> Result<(), VelruError> {
            self.store
                .lock()
                .unwrap()
                .insert(self.rel.clone(), Vec::new());
            self.pos = 0;
            Ok(())
        }
        fn prepare_append(&mut self, offset: u64) -> Result<(), VelruError> {
            let mut g = self.store.lock().unwrap();
            let v = g.entry(self.rel.clone()).or_default();
            v.truncate(offset as usize);
            self.pos = offset;
            Ok(())
        }
        fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), VelruError> {
            self.store
                .lock()
                .unwrap()
                .entry(self.rel.clone())
                .or_default()
                .extend_from_slice(bytes);
            self.pos += bytes.len() as u64;
            Ok(())
        }
        fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
            if self.fail_flush.load(Ordering::SeqCst) {
                return Err(VelruError::new(
                    ErrorCode::Io,
                    "simulated USB flush failure",
                ));
            }
            Ok(self.pos)
        }
        fn is_cancelled(&self) -> bool {
            self.cancel.load(Ordering::Relaxed)
        }
    }

    struct MemStore {
        reject_save: AtomicBool,
        files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        fail_flush: Arc<AtomicBool>,
        cancel: Arc<AtomicBool>,
    }
    impl DurableUsbStore for MemStore {
        fn file_exists(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            rel: &str,
        ) -> Result<bool, VelruError> {
            Ok(self.files.lock().unwrap().contains_key(rel))
        }
        fn file_len(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            rel: &str,
        ) -> Result<u64, VelruError> {
            self.files
                .lock()
                .unwrap()
                .get(rel)
                .map(|b| b.len() as u64)
                .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing"))
        }
        fn read_bounded_file(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            rel: &str,
            _: usize,
        ) -> Result<Vec<u8>, VelruError> {
            self.files
                .lock()
                .unwrap()
                .get(rel)
                .cloned()
                .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing"))
        }
        fn write_atomic_fsync(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            rel: &str,
            bytes: &[u8],
        ) -> Result<(), VelruError> {
            if rel == "state/queue.json" && self.reject_save.load(Ordering::SeqCst) {
                return Err(VelruError::new(ErrorCode::Io, "queue write rejected"));
            }
            self.files
                .lock()
                .unwrap()
                .insert(rel.to_string(), bytes.to_vec());
            Ok(())
        }
        fn rename_and_sync(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            from_rel: &str,
            to_rel: &str,
        ) -> Result<(), VelruError> {
            let mut g = self.files.lock().unwrap();
            let b = g
                .remove(from_rel)
                .ok_or_else(|| VelruError::new(ErrorCode::Io, "missing"))?;
            g.insert(to_rel.to_string(), b);
            Ok(())
        }
        fn delete_managed_file(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            rel: &str,
        ) -> Result<(), VelruError> {
            self.files.lock().unwrap().remove(rel);
            Ok(())
        }
        fn list_managed_rel_paths(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            dir_rel: &str,
        ) -> Result<Vec<String>, VelruError> {
            let p = format!("{}/", dir_rel.trim_end_matches('/'));
            Ok(self
                .files
                .lock()
                .unwrap()
                .keys()
                .filter(|k| k.starts_with(&p))
                .cloned()
                .collect())
        }
        fn stream_sha256(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            rel: &str,
        ) -> Result<(u64, String), VelruError> {
            use sha2::{Digest, Sha256};
            let g = self.files.lock().unwrap();
            let b = g.get(rel).unwrap();
            Ok((b.len() as u64, format!("{:x}", Sha256::digest(b))))
        }
        fn open_staging_sink(
            &self,
            _: &VerifiedUsbSession,
            _: &VerifiedMount,
            rel: &str,
        ) -> Result<Box<dyn DownloadSink>, VelruError> {
            Ok(Box::new(MemSink {
                store: Arc::clone(&self.files),
                rel: rel.to_string(),
                pos: 0,
                fail_flush: Arc::clone(&self.fail_flush),
                cancel: Arc::clone(&self.cancel),
            }))
        }
    }

    struct StubVerifier;
    impl SignatureVerifierPort for StubVerifier {
        fn verify_detached(
            &self,
            _: &[u8],
            _: &[u8],
            _: &[u8],
            _: &[&str],
        ) -> Result<GpgvOutcome, VelruError> {
            Ok(GpgvOutcome {
                signer_fingerprint: "27DEB15644C6B3CF3BD7D291300F846BA25BAE09".into(),
            })
        }
    }

    struct StallingLoopbackHttp {
        local_url: String,
    }
    impl HttpDownloadPort for StallingLoopbackHttp {
        fn fetch_bounded_bytes(
            &self,
            url: &str,
            _: &UrlPolicy,
            _: usize,
        ) -> Result<Vec<u8>, VelruError> {
            if url.contains("sha256sum.txt") && !url.ends_with(".gpg") {
                return Ok(b"a081ab202cfda17f6924128dbd2de8b63518ac0531bcfe3f1a1b88097c459bd4  linuxmint-22.3-cinnamon-64bit.iso\n".to_vec());
            }
            Ok(b"sig".to_vec())
        }
        fn download_stream(
            &self,
            _url: &str,
            _policy: &UrlPolicy,
            plan: &ResumePlan,
            expected_size: Option<u64>,
            max_bytes: u64,
            on_disk_bytes: u64,
            sink: &mut dyn DownloadSink,
        ) -> Result<StreamTransferOutcome, VelruError> {
            LinuxHttpAdapter::with_timeout(Duration::from_secs(10)).download_stream(
                &self.local_url,
                &UrlPolicy::TestLoopbackOnly,
                plan,
                expected_size,
                max_bytes,
                on_disk_bytes,
                sink,
            )
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_addr = listener.local_addr().unwrap();
    let close_stall = Arc::new(AtomicBool::new(false));
    let close_srv = Arc::clone(&close_stall);
    let stalled_entered = Arc::new(AtomicBool::new(false));
    let stalled_flag = Arc::clone(&stalled_entered);
    let tcp_srv = thread::spawn(move || {
        let mut conns = Vec::new();
        for _ in 0..2 {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            let close_c = Arc::clone(&close_srv);
            let stalled_c = Arc::clone(&stalled_flag);
            conns.push(thread::spawn(move || {
                let mut req = [0u8; 1024];
                let _ = sock.read(&mut req);
                let hdr = "HTTP/1.1 200 OK\r\nContent-Length: 3091660800\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(hdr.as_bytes());
                let _ = sock.write_all(&vec![0x42u8; 64 * 1024]);
                let _ = sock.flush();
                stalled_c.store(true, Ordering::SeqCst);
                let max_wait = std::time::Instant::now();
                while !close_c.load(Ordering::SeqCst)
                    && max_wait.elapsed() < Duration::from_secs(6)
                {
                    thread::sleep(Duration::from_millis(20));
                }
            }));
        }
        for c in conns {
            let _ = c.join();
        }
    });

    let dir = unique_dir("stalled-queue-pause");
    let sock = dir.join("helper.sock");
    let controls = TransferRuntimeControls::default();
    let files = Arc::new(Mutex::new(BTreeMap::new()));
    // Seed a 2-item queue.
    let q = DownloadQueue {
        schema_version: 1,
        paused: false,
        stop_reason: None,
        items: vec![
            QueuedDownloadItem {
                item_id: "q-1".into(),
                release_id: "linuxmint-22.3-cinnamon-x86_64".into(),
                display_name: "Linux Mint 22.3".into(),
                expected_size: Some(4_096_000_000),
                durable_offset: 0,
                job_id: None,
                status: QueueItemStatus::Pending,
                error_message: None,
                added_at_unix: 1,
            },
            QueuedDownloadItem {
                item_id: "q-2".into(),
                release_id: "fedora-workstation-44-x86_64".into(),
                display_name: "Fedora 44".into(),
                expected_size: Some(2_800_000_000),
                durable_offset: 0,
                job_id: None,
                status: QueueItemStatus::Pending,
                error_message: None,
                added_at_unix: 2,
            },
        ],
    };
    files
        .lock()
        .unwrap()
        .insert("state/queue.json".into(), serde_json::to_vec(&q).unwrap());

    let fail_flush = Arc::new(AtomicBool::new(false));
    let store = Arc::new(MemStore {
        reject_save: AtomicBool::new(false),
        files: Arc::clone(&files),
        fail_flush: Arc::clone(&fail_flush),
        cancel: Arc::clone(&controls.cancel_flag),
    });
    let cfg = HelperServerConfig {
        socket_path: sock.clone(),
        allowed_uids: vec![current_effective_uid()],
        socket_gid: None,
        socket_mode: 0o600,
        // #42 The transfer below intentionally outlives a frame budget.
        io_timeout: Duration::from_millis(500),
        max_requests: Some(15),
    };
    let listener_sock = LinuxHelperServer::bind_listener(&cfg).unwrap();
    let http = StallingLoopbackHttp {
        local_url: format!("http://127.0.0.1:{}/iso", http_addr.port()),
    };
    let store_srv = Arc::clone(&store);
    let srv_controls = controls.clone();
    let cfg_srv = cfg.clone();
    let srv = thread::spawn(move || {
        LinuxHelperServer::serve_listener_with_ports(
            listener_sock,
            &cfg_srv,
            &UsbProbe,
            &LargeMount,
            &StubScanner,
            store_srv.as_ref(),
            &StubReboot,
            &srv_controls,
            &http,
            &StubVerifier,
        )
        .unwrap();
    });

    // Start stalled QueueRunNext in background thread.
    let sock_c1 = sock.clone();
    let t_run =
        thread::spawn(move || LinuxHelperClient::new(sock_c1).call(HelperRequest::QueueRunNext));

    let spin = std::time::Instant::now();
    while !stalled_entered.load(Ordering::SeqCst) {
        assert!(spin.elapsed() < Duration::from_secs(3));
        thread::sleep(Duration::from_millis(10));
    }

    // #38. A list or duplicate runner must not queue behind the stalled stream.
    for request in [HelperRequest::JobsList, HelperRequest::QueueRunNext] {
        let err = LinuxHelperClient::new(&sock)
            .call_with_timeout(request, Duration::from_secs(1))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::HelperBusy);
        assert!(err.message.contains("Helper busy"), "{}", err.message);
    }

    // 1. Live stall heartbeat increments via TransferProgress IPC without blocking.
    let (hb1, active_jid) = match LinuxHelperClient::new(&sock)
        .call_with_timeout(HelperRequest::TransferProgress, Duration::from_secs(1))
        .unwrap()
    {
        HelperPayload::Progress {
            heartbeat,
            snapshot,
            ..
        } => (heartbeat, snapshot.and_then(|s| s.job_id)),
        other => panic!("unexpected progress: {other:?}"),
    };
    thread::sleep(Duration::from_millis(650));
    let hb2 = match LinuxHelperClient::new(&sock)
        .call_with_timeout(HelperRequest::TransferProgress, Duration::from_secs(1))
        .unwrap()
    {
        HelperPayload::Progress { heartbeat, .. } => heartbeat,
        other => panic!("unexpected progress: {other:?}"),
    };
    assert!(
        hb2 > hb1,
        "stall heartbeat must keep advancing cleanly ({hb1} -> {hb2})"
    );
    let active_jid = active_jid.expect("claimed queue item must expose job_id immediately");

    // The caller's previous job and the idle-only command cannot pause this claim.
    let before = files.lock().unwrap()["state/queue.json"].clone();
    let pause = |expected_job_id| {
        LinuxHelperClient::new(&sock).call(HelperRequest::QueuePauseControl {
            expected_job_id,
            max_wait_ms: 1500,
        })
    };
    for expected in [Some("stale-job-A".to_string()), None] {
        assert_eq!(pause(expected).unwrap_err().code, ErrorCode::PolicyRejected);
        assert_eq!(files.lock().unwrap()["state/queue.json"], before);
        assert!(!controls.cancel_flag.load(Ordering::SeqCst));
    }
    store.reject_save.store(true, Ordering::SeqCst);
    assert_eq!(
        pause(Some(active_jid.clone())).unwrap_err().code,
        ErrorCode::Io
    );
    store.reject_save.store(false, Ordering::SeqCst);
    assert_eq!(files.lock().unwrap()["state/queue.json"], before);
    assert!(!controls.cancel_flag.load(Ordering::SeqCst));

    // 2. Bounded pause via QueuePauseControl completes immediately without waiting for TCP close!
    let t_pause = std::time::Instant::now();
    let res = LinuxHelperClient::new(&sock).call_with_timeout(
        HelperRequest::QueuePauseControl {
            expected_job_id: Some(active_jid.clone()),
            max_wait_ms: 1500,
        },
        Duration::from_secs(2),
    );
    assert!(res.is_ok(), "QueuePauseControl failed: {res:?}");
    assert!(t_pause.elapsed() < Duration::from_millis(500));

    // The transfer must stop while the TCP stream is still open.
    let run_err = t_run.join().unwrap().unwrap_err();
    assert_eq!(run_err.code, ErrorCode::CommitInterrupted);
    assert!(
        t_pause.elapsed() < Duration::from_millis(1500),
        "stalled transfer pause took too long: {:?}",
        t_pause.elapsed()
    );

    // 3. Restart persistence check: queue paused=true, q-1 Paused with durable 64 KiB, q-2 still Pending.
    let HelperPayload::Queue(persisted_q) = LinuxHelperClient::new(&sock)
        .call(HelperRequest::QueueGet)
        .unwrap()
    else {
        panic!("expected Queue payload");
    };
    assert!(persisted_q.paused);
    assert_eq!(persisted_q.items[0].status, QueueItemStatus::Paused);
    assert_eq!(
        persisted_q.items[0].job_id.as_deref(),
        Some(active_jid.as_str())
    );
    assert_eq!(persisted_q.items[0].durable_offset, 64 * 1024);
    assert_eq!(persisted_q.items[1].status, QueueItemStatus::Pending);

    // 4. Expired timed queue mutation (max_wait_ms=0) MUST be rejected and NOT mutate queue state.
    let exp_err = LinuxHelperClient::new(&sock)
        .call(HelperRequest::QueueReorderTimed {
            item_id: "q-2".into(),
            move_up: true,
            max_wait_ms: 0,
        })
        .unwrap_err();
    assert_eq!(exp_err.code, ErrorCode::NetworkTimeout);
    let HelperPayload::Queue(after_exp_q) = LinuxHelperClient::new(&sock)
        .call(HelperRequest::QueueGet)
        .unwrap()
    else {
        panic!("expected Queue payload");
    };
    assert_eq!(after_exp_q.items[0].item_id, "q-1");
    assert_eq!(after_exp_q.items[1].item_id, "q-2");

    // 5. Direct download isolation + failed flush feedback!
    stalled_entered.store(false, Ordering::SeqCst);
    let sock_c2 = sock.clone();
    let t_direct = thread::spawn(move || {
        LinuxHelperClient::new(sock_c2).call(HelperRequest::TransferEmbeddedRelease {
            release_id: "linuxmint-22.3-cinnamon-x86_64".into(),
            resume_job_id: None,
        })
    });
    let spin2 = std::time::Instant::now();
    while !stalled_entered.load(Ordering::SeqCst) {
        assert!(spin2.elapsed() < Duration::from_secs(3));
        thread::sleep(Duration::from_millis(10));
    }
    // QueuePauseControl MUST NOT pause an unrelated direct download!
    let _ = LinuxHelperClient::new(&sock)
        .call(HelperRequest::QueuePauseControl {
            expected_job_id: None,
            max_wait_ms: 1500,
        })
        .unwrap();
    assert!(
        !controls.cancel_flag.load(Ordering::SeqCst),
        "QueuePauseControl must never pause an unrelated direct download!"
    );

    // Trigger failed flush feedback during explicit direct pause.
    fail_flush.store(true, Ordering::SeqCst);
    LinuxHelperClient::new(&sock)
        .call(HelperRequest::PauseActiveTransfer)
        .unwrap();
    let direct_err = t_direct.join().unwrap().unwrap_err();
    assert_eq!(direct_err.code, ErrorCode::Io);
    assert!(
        direct_err.message.contains("simulated USB flush failure"),
        "must surface checkpoint flush error rather than false clean pause: {}",
        direct_err.message
    );

    close_stall.store(true, Ordering::SeqCst);
    srv.join().unwrap();
    tcp_srv.join().unwrap();

    // Restart the actual helper with fresh runtime state and the same durable files.
    let mut restarted = cfg.clone();
    restarted.max_requests = Some(4);
    restarted.socket_path = dir.join("restarted.sock");
    let listener = LinuxHelperServer::bind_listener(&restarted).unwrap();
    let client = LinuxHelperClient::new(restarted.socket_path.clone());
    let copy = Arc::clone(&store);
    let second = thread::spawn(move || {
        LinuxHelperServer::serve_listener(
            listener,
            &restarted,
            &UsbProbe,
            &LargeMount,
            &StubScanner,
            copy.as_ref(),
            &StubReboot,
        )
        .unwrap()
    });
    let resume = || {
        client.call(HelperRequest::QueueMutate {
            item_id: None,
            action: velru_core::download::QueueMutation::ResumeQueue,
        })
    };
    store.reject_save.store(true, Ordering::SeqCst);
    assert_eq!(resume().unwrap_err().code, ErrorCode::Io);
    store.reject_save.store(false, Ordering::SeqCst);
    let HelperPayload::QueueStep { queue, job, .. } =
        client.call(HelperRequest::QueueRunNext).unwrap()
    else {
        panic!("expected paused queue")
    };
    assert!(queue.paused && job.is_none());
    assert_eq!(
        client
            .call(HelperRequest::QueuePauseControl {
                expected_job_id: Some(active_jid.clone()),
                max_wait_ms: 1500
            })
            .unwrap_err()
            .code,
        ErrorCode::PolicyRejected
    );
    resume().unwrap();
    second.join().unwrap();
    let next =
        velru_core::app::claim_next_queued_download(&UsbProbe, &LargeMount, store.as_ref(), None)
            .unwrap()
            .unwrap();
    assert_eq!(next.job_id, active_jid);
    assert_eq!(next.item_id, "q-1");
    let _ = fs::remove_dir_all(&dir);
}

use velru_core::model::MountEntry;
use velru_core::policy::EXPECTED_DATA_MOUNTPOINT;
struct UsbProbe;
impl DeviceProbe for UsbProbe {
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
            mounts: vec![MountEntry {
                mount_id: 2,
                parent_id: 1,
                devno: DevNo {
                    major: 253,
                    minor: 1,
                },
                root: "/".into(),
                mountpoint: EXPECTED_DATA_MOUNTPOINT.into(),
                mount_options: vec!["rw".into()],
                fstype: "exfat".into(),
                source: "/dev/mapper/VentoyPart".into(),
                super_options: vec![],
            }],
            swaps: vec![],
            mdstat_arrays: vec![],
            blocks: vec![
                BlockDeviceSnapshot {
                    kname: "sda".into(),
                    devno: DevNo { major: 8, minor: 0 },
                    dev_node_rdev: None,
                    size_bytes: 32_000_000_000,
                    is_partition: false,
                    partition_number: None,
                    parent_kname: None,
                    dm_name: None,
                    dm_uuid: None,
                    slaves: vec![],
                    holders: vec![],
                    removable: true,
                    read_only: false,
                    transport: TransportKind::Usb,
                    fstype: None,
                    label: None,
                    fs_uuid: None,
                    part_uuid: None,
                    serial: Some("SERIAL".into()),
                    wwn: None,
                },
                BlockDeviceSnapshot {
                    kname: "sda1".into(),
                    devno: DevNo { major: 8, minor: 1 },
                    dev_node_rdev: None,
                    size_bytes: 31_000_000_000,
                    is_partition: true,
                    partition_number: Some(1),
                    parent_kname: Some("sda".into()),
                    dm_name: None,
                    dm_uuid: None,
                    slaves: vec![],
                    holders: vec!["dm-1".into()],
                    removable: true,
                    read_only: false,
                    transport: TransportKind::Usb,
                    fstype: Some("exfat".into()),
                    label: Some("Ventoy".into()),
                    fs_uuid: Some("1234-5678".into()),
                    part_uuid: None,
                    serial: None,
                    wwn: None,
                },
                BlockDeviceSnapshot {
                    kname: "sda2".into(),
                    devno: DevNo { major: 8, minor: 2 },
                    dev_node_rdev: None,
                    size_bytes: 33_554_432,
                    is_partition: true,
                    partition_number: Some(2),
                    parent_kname: Some("sda".into()),
                    dm_name: None,
                    dm_uuid: None,
                    slaves: vec![],
                    holders: vec![],
                    removable: true,
                    read_only: false,
                    transport: TransportKind::Usb,
                    fstype: Some("vfat".into()),
                    label: Some("VTOYEFI".into()),
                    fs_uuid: Some("EFI0-0001".into()),
                    part_uuid: None,
                    serial: None,
                    wwn: None,
                },
                BlockDeviceSnapshot {
                    kname: "dm-1".into(),
                    devno: DevNo {
                        major: 253,
                        minor: 1,
                    },
                    dev_node_rdev: None,
                    size_bytes: 31_000_000_000,
                    is_partition: false,
                    partition_number: None,
                    parent_kname: None,
                    dm_name: Some("VentoyPart".into()),
                    dm_uuid: None,
                    slaves: vec!["sda1".into()],
                    holders: vec![],
                    removable: false,
                    read_only: false,
                    transport: TransportKind::DeviceMapper,
                    fstype: Some("exfat".into()),
                    label: Some("Ventoy".into()),
                    fs_uuid: Some("1234-5678".into()),
                    part_uuid: None,
                    serial: None,
                    wwn: None,
                },
            ],
            live_medium: None,
            observed_markers: vec![],
        })
    }
}

#[test]
fn issue_24_final_power_boundary_after_unmount_and_disconnect() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    struct SlowMount(Arc<AtomicUsize>);
    impl UsbMountPort for SlowMount {
        fn mount_data_partition(
            &self,
            _: &VerifiedUsbSession,
            _: &Path,
            _: bool,
        ) -> Result<RawMountObservation, VelruError> {
            unreachable!()
        }
        fn unmount_data_partition(&self, _: &Path) -> Result<(), VelruError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(160));
            Ok(())
        }
        fn free_bytes(&self, _: &Path) -> Result<u64, VelruError> {
            Ok(25_000_000_000)
        }
    }
    struct Counter(Arc<AtomicUsize>);
    impl RebootPort for Counter {
        fn trigger_reboot(&self) -> Result<(), VelruError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn trigger_poweroff(&self) -> Result<(), VelruError> {
            self.trigger_reboot()
        }
    }
    let dir = unique_dir("power-boundary");
    let sock = dir.join("helper.sock");
    let cfg = HelperServerConfig {
        socket_path: sock.clone(),
        allowed_uids: vec![current_effective_uid()],
        socket_gid: None,
        socket_mode: 0o600,
        io_timeout: Duration::from_secs(5),
        max_requests: Some(7),
    };
    let listener = LinuxHelperServer::bind_listener(&cfg).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let unmounts = Arc::new(AtomicUsize::new(0));
    let mount = SlowMount(unmounts.clone());
    let power = Counter(calls.clone());
    let server = thread::spawn(move || {
        LinuxHelperServer::serve_listener(
            listener,
            &cfg,
            &UsbProbe,
            &mount,
            &StubScanner,
            &StubStore,
            &power,
        )
        .unwrap()
    });
    let client = LinuxHelperClient::new(sock.clone());
    let request = |reboot, max_wait_ms| HelperRequest::SystemPowerTimed {
        reboot,
        confirm: true,
        max_wait_ms,
    };
    let err = client.call(request(true, 70)).unwrap_err();
    assert_eq!(err.code, ErrorCode::NetworkTimeout);
    assert_eq!(unmounts.load(Ordering::SeqCst), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Close only this request after dispatch but before the fake unmount returns.
    let mut socket = UnixStream::connect(&sock).unwrap();
    velru_core::ipc::write_framed_json(
        &mut socket,
        &velru_core::ipc::HelperRequestEnvelope {
            schema_version: velru_core::ipc::HELPER_IPC_SCHEMA_VERSION,
            request: request(false, 2000),
        },
    )
    .unwrap();
    let start = std::time::Instant::now();
    while unmounts.load(Ordering::SeqCst) < 2 {
        assert!(start.elapsed() < Duration::from_secs(2));
        thread::sleep(Duration::from_millis(5));
    }
    drop(socket);
    thread::sleep(Duration::from_millis(250));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(matches!(
        client.call(request(false, 2000)),
        Ok(HelperPayload::Ack)
    ));
    assert!(client.call(request(true, 2000)).is_err());
    for request in [
        HelperRequest::JobsList,
        HelperRequest::QueueGet,
        HelperRequest::QueueRunNext,
    ] {
        let error = client.call(request).unwrap_err();
        assert_eq!(error.code, ErrorCode::PolicyRejected);
        assert!(error.message.contains("Power action already submitted"));
    }
    server.join().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn issue_38_incomplete_headers_cannot_grow_workers_without_limit() {
    use std::io::Read;

    let dir = unique_dir("connection-limit");
    let sock = dir.join("helper.sock");
    let cfg = HelperServerConfig {
        socket_path: sock.clone(),
        allowed_uids: vec![current_effective_uid()],
        socket_gid: None,
        socket_mode: 0o600,
        io_timeout: Duration::from_secs(5),
        max_requests: Some(22),
    };
    let listener = LinuxHelperServer::bind_listener(&cfg).unwrap();
    let server = thread::spawn(move || {
        LinuxHelperServer::serve_listener(
            listener,
            &cfg,
            &StubProbe,
            &StubMount,
            &StubScanner,
            &StubStore,
            &StubReboot,
        )
        .unwrap()
    });
    let idle: Vec<_> = (0..16)
        .map(|_| UnixStream::connect(&sock).unwrap())
        .collect();
    let client = LinuxHelperClient::new(&sock);
    let denied = client.call(HelperRequest::JobsList).unwrap_err();
    assert_eq!(denied.code, ErrorCode::HelperBusy);
    assert_eq!(denied.exit_code(), 75);
    assert!(matches!(
        client.call(HelperRequest::PauseActiveTransfer),
        Ok(HelperPayload::Ack)
    ));
    assert!(matches!(
        client.call(HelperRequest::TransferProgress),
        Ok(HelperPayload::Progress { .. })
    ));
    assert!(matches!(
        client.call(HelperRequest::Doctor),
        Ok(HelperPayload::Doctor(_))
    ));
    // Cancellation was admitted and the normal USB identity check still ran.
    let cancel = client
        .call(HelperRequest::CancelJob {
            job_id: "job-1".into(),
        })
        .unwrap_err();
    assert_eq!(cancel.code, ErrorCode::UsbIdentityMissing);
    // Finish a real request on an admitted socket and wait for its worker to exit.
    let mut admitted = idle.into_iter().next().unwrap();
    velru_core::ipc::write_framed_json(
        &mut admitted,
        &velru_core::ipc::HelperRequestEnvelope {
            schema_version: velru_core::ipc::HELPER_IPC_SCHEMA_VERSION,
            request: HelperRequest::TransferProgress,
        },
    )
    .unwrap();
    let mut response = Vec::new();
    admitted.read_to_end(&mut response).unwrap();
    assert!(!response.is_empty());
    assert!(matches!(
        LinuxHelperClient::new(sock).call(HelperRequest::TransferProgress),
        Ok(HelperPayload::Progress { .. })
    ));
    server.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn issue_38_partial_response_does_not_restart_client_deadline() {
    let dir = unique_dir("dribble");
    let sock = dir.join("helper.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let server = thread::spawn(move || {
        let (mut peer, _) = listener.accept().unwrap();
        velru_core::ipc::read_framed_bytes(&mut peer).unwrap();
        for byte in [0, 0, 0, 8, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h'] {
            if peer.write_all(&[byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(60));
        }
    });
    let start = std::time::Instant::now();
    let err = LinuxHelperClient::new(sock)
        .call_with_timeout(HelperRequest::TransferProgress, Duration::from_millis(200))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NetworkTimeout);
    assert!(start.elapsed() < Duration::from_millis(550));
    server.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn issue_42_short_reply_preserves_unknown_outcome() {
    for reply in [&[][..], &[0, 0], &[0, 0, 0, 8, b'a']] {
        let dir = unique_dir("short-response");
        let sock = dir.join("helper.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let server = thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            velru_core::ipc::read_framed_bytes(&mut peer).unwrap();
            peer.write_all(reply).unwrap();
        });
        let err = LinuxHelperClient::new(sock)
            .call(HelperRequest::QueueRunNext)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Io);
        assert!(err.message.contains("Outcome unknown") && err.message.contains("UnexpectedEof"));
        server.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
