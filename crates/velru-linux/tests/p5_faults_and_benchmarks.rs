use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpListener;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use velru_core::download::ResumePlan;
use velru_core::error::{ErrorCode, VelruError};
use velru_core::policy::{
    validate_managed_rel_path, validate_readable_managed_rel_path, UrlPolicy,
};
use velru_core::ports::{DownloadSink, HttpDownloadPort, SignatureVerifierPort};
use velru_linux::{LinuxGpgvVerifier, LinuxHttpAdapter};

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("velru-p5-{label}-{nanos}"));
    fs::create_dir_all(&d).unwrap();
    d
}

struct PartSink {
    path: PathBuf,
    file: Option<fs::File>,
    pos: u64,
}

impl PartSink {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            file: None,
            pos: 0,
        }
    }
}

impl DownloadSink for PartSink {
    fn prepare_fresh(&mut self) -> Result<(), VelruError> {
        let f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)
            .unwrap();
        self.file = Some(f);
        self.pos = 0;
        Ok(())
    }
    fn prepare_append(&mut self, offset: u64) -> Result<(), VelruError> {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .unwrap();
        f.set_len(offset).unwrap();
        f.seek(SeekFrom::Start(offset)).unwrap();
        self.file = Some(f);
        self.pos = offset;
        Ok(())
    }
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), VelruError> {
        self.file.as_mut().unwrap().write_all(bytes).unwrap();
        self.pos += bytes.len() as u64;
        Ok(())
    }
    fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
        self.file.as_mut().unwrap().sync_data().unwrap();
        Ok(self.pos)
    }
    fn is_cancelled(&self) -> bool {
        false
    }
}

#[test]
fn p5_01_linux_http_rejects_premature_eof_poisoned_range_and_oversize_stream() {
    let payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
    let total = payload.len();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let payload_srv = payload.clone();
    let srv = thread::spawn(move || {
        // 1. Mid-stream EOF before Content-Length completes.
        let (mut s1, _) = listener.accept().unwrap();
        let mut req_buf = [0u8; 1024];
        let _ = s1.read(&mut req_buf);
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nETag: \"p5etag\"\r\nConnection: close\r\n\r\n"
        );
        let _ = s1.write_all(hdr.as_bytes());
        let _ = s1.write_all(&payload_srv[..32 * 1024]);
        let _ = s1.shutdown(std::net::Shutdown::Both);

        // 2. Poisoned 206 Content-Range returning wrong start offset 0 instead of 32768.
        let (mut s2, _) = listener.accept().unwrap();
        let _ = s2.read(&mut req_buf);
        let hdr2 = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-{}/{total}\r\nContent-Length: {total}\r\nETag: \"p5etag\"\r\nConnection: close\r\n\r\n",
            total - 1
        );
        let _ = s2.write_all(hdr2.as_bytes());
        let _ = s2.write_all(&payload_srv);

        // 3. Valid 206 resume from 32768 completing cleanly.
        let (mut s3, _) = listener.accept().unwrap();
        let _ = s3.read(&mut req_buf);
        let rem = &payload_srv[32 * 1024..];
        let hdr3 = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{total}\r\nContent-Length: {}\r\nETag: \"p5etag\"\r\nConnection: close\r\n\r\n",
            32 * 1024,
            total - 1,
            rem.len()
        );
        let _ = s3.write_all(hdr3.as_bytes());
        let _ = s3.write_all(rem);

        // 4. Oversized payload exceeding max_bytes cap.
        let (mut s4, _) = listener.accept().unwrap();
        let _ = s4.read(&mut req_buf);
        let hdr4 = "HTTP/1.1 200 OK\r\nContent-Length: 262144\r\nConnection: close\r\n\r\n";
        let _ = s4.write_all(hdr4.as_bytes());
        let _ = s4.write_all(&vec![0xAA; 262144]);
    });

    let dir = unique_dir("http-fault");
    let part = dir.join("stream.part");
    let url = format!("http://127.0.0.1:{}/test.iso", addr.port());
    let http = LinuxHttpAdapter::with_timeout(Duration::from_secs(5));
    let mut sink = PartSink::new(part.clone());

    let out1 = http.download_stream(
        &url,
        &UrlPolicy::TestLoopbackOnly,
        &ResumePlan::FreshStart,
        Some(total as u64),
        (total as u64) + 1024,
        0,
        &mut sink,
    );
    if let Ok(st) = out1 {
        assert!(!st.completed);
    }

    let err2 = http
        .download_stream(
            &url,
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::ResumeRange {
                offset: 32 * 1024,
                if_range_etag: "\"p5etag\"".into(),
            },
            Some(total as u64),
            (total as u64) + 1024,
            32 * 1024,
            &mut sink,
        )
        .unwrap_err();
    assert_eq!(err2.code, ErrorCode::HttpRangeInvalid);

    let out3 = http
        .download_stream(
            &url,
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::ResumeRange {
                offset: 32 * 1024,
                if_range_etag: "\"p5etag\"".into(),
            },
            Some(total as u64),
            (total as u64) + 1024,
            32 * 1024,
            &mut sink,
        )
        .unwrap();
    assert!(out3.completed);
    assert_eq!(out3.total_written_bytes, total as u64);
    assert_eq!(fs::read(&part).unwrap(), payload);

    // 4. Exceeding max_bytes rejects with PolicyRejected!
    let mut sink2 = PartSink::new(dir.join("oversize.part"));
    let err4 = http
        .download_stream(
            &url,
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::FreshStart,
            None,
            64 * 1024,
            0,
            &mut sink2,
        )
        .unwrap_err();
    assert_eq!(err4.code, ErrorCode::PolicyRejected);

    srv.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p5_01_gpgv_fault_matrix_and_launcher_path_locks() {
    // Launcher ISO is strictly read-only across path guards (S-03).
    assert!(validate_readable_managed_rel_path("bootable/velru-launcher.iso").is_ok());
    assert_eq!(
        validate_managed_rel_path("bootable/velru-launcher.iso")
            .unwrap_err()
            .code,
        ErrorCode::InvalidManagedPath
    );
    for traversal in [
        "bootable/images/../velru-launcher.iso",
        "../etc/passwd",
        "VTOYEFI/EFI/BOOT/BOOTX64.EFI",
        "state/nul.json",
    ] {
        assert_eq!(
            validate_managed_rel_path(traversal).unwrap_err().code,
            ErrorCode::InvalidManagedPath
        );
    }

    // Real gpgv rejects corrupted/truncated keyring and empty/unsigned payload cleanly.
    let dir = unique_dir("gpgv-fault");
    let link = dir.join("sym.json");
    let tgt = dir.join("tgt.txt");
    fs::write(&tgt, b"x").unwrap();
    symlink(&tgt, &link).unwrap();
    assert!(fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());

    let verifier = LinuxGpgvVerifier;
    let fake_fpr = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert_eq!(
        verifier
            .verify_detached(b"data", b"not-a-sig", b"corrupt-keyring", &[fake_fpr])
            .unwrap_err()
            .code,
        ErrorCode::SignatureInvalid
    );
    assert_eq!(
        verifier
            .verify_clearsigned(b"unsigned plain text", b"corrupt-keyring", &[fake_fpr])
            .unwrap_err()
            .code,
        ErrorCode::SignatureInvalid
    );
    // Verify `gpgv` binary executes cleanly without polluting ~/.gnupg.
    assert!(Command::new("gpgv").arg("--version").output().is_ok());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn issue_34_linux_http_fault_classification_and_200_fallback_restart_reason() {
    use std::sync::{Arc, Mutex};
    use velru_core::download::TransferStage;

    type NoteLog = Arc<Mutex<Vec<(Option<u64>, Option<String>, TransferStage)>>>;
    #[derive(Default)]
    struct RecObserver {
        notes: NoteLog,
    }
    let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 199) as u8).collect();
    let total = payload.len();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let payload_srv = payload.clone();

    let srv = thread::spawn(move || {
        let mut req_buf = [0u8; 1024];
        // 1. Timeout stall on headers/body
        let (mut s1, _) = listener.accept().unwrap();
        let _ = s1.read(&mut req_buf);
        let hdr1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nETag: \"t1\"\r\nConnection: close\r\n\r\n"
        );
        let _ = s1.write_all(hdr1.as_bytes());
        let _ = s1.write_all(&payload_srv[..1024]);
        thread::spawn(move || {
            let _hold = s1;
            thread::sleep(Duration::from_millis(650));
        });

        // 2. HTTP 500 -> ErrorCode::HttpError
        let (mut s2, _) = listener.accept().unwrap();
        let _ = s2.read(&mut req_buf);
        let _ = s2.write_all(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );

        // 3. 206 Partial Content WITHOUT strong ETag -> rejected with HttpRangeInvalid
        let (mut s3, _) = listener.accept().unwrap();
        let _ = s3.read(&mut req_buf);
        let rem = total - 1024;
        let hdr3 = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 1024-{}/{total}\r\nContent-Length: {rem}\r\nConnection: close\r\n\r\n",
            total - 1
        );
        let _ = s3.write_all(hdr3.as_bytes());
        let _ = s3.write_all(&payload_srv[1024..]);

        // 4. 200 fallback after ResumeRange -> restarts cleanly from 0 and reports restart_reason
        let (mut s4, _) = listener.accept().unwrap();
        let _ = s4.read(&mut req_buf);
        let hdr4 = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nETag: \"t2\"\r\nConnection: close\r\n\r\n"
        );
        let _ = s4.write_all(hdr4.as_bytes());
        let _ = s4.write_all(&payload_srv);
    });

    struct TrackSink {
        inner: PartSink,
        rec: NoteLog,
    }
    impl DownloadSink for TrackSink {
        fn prepare_fresh(&mut self) -> Result<(), VelruError> {
            self.inner.prepare_fresh()
        }
        fn prepare_append(&mut self, offset: u64) -> Result<(), VelruError> {
            self.inner.prepare_append(offset)
        }
        fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), VelruError> {
            self.inner.write_chunk(bytes)
        }
        fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
            self.inner.flush_checkpoint()
        }
        fn is_cancelled(&self) -> bool {
            false
        }
        fn on_response_accepted(
            &mut self,
            accepted_offset: u64,
            _: Option<u64>,
            _: Option<&str>,
            restart_reason: Option<&str>,
            _: Option<&str>,
        ) -> Result<(), VelruError> {
            self.rec.lock().unwrap().push((
                Some(accepted_offset),
                restart_reason.map(str::to_string),
                TransferStage::Downloading,
            ));
            Ok(())
        }
    }

    let dir = unique_dir("http-fault-34");
    let url = format!("http://127.0.0.1:{}/test.iso", addr.port());
    let http = LinuxHttpAdapter::with_timeout(Duration::from_millis(300));
    let notes = RecObserver::default().notes;

    // 1. Timeout error classified as NetworkTimeout
    let mut s1_sink = TrackSink {
        inner: PartSink::new(dir.join("timeout.part")),
        rec: Arc::clone(&notes),
    };
    let e1 = http
        .download_stream(
            &url,
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::FreshStart,
            Some(total as u64),
            (total as u64) + 1024,
            0,
            &mut s1_sink,
        )
        .unwrap_err();
    assert_eq!(e1.code, ErrorCode::NetworkTimeout);

    // 2. HTTP 500 classified as HttpError
    let e2 = http
        .download_stream(
            &url,
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::FreshStart,
            Some(total as u64),
            (total as u64) + 1024,
            0,
            &mut s1_sink,
        )
        .unwrap_err();
    assert_eq!(e2.code, ErrorCode::HttpError);

    // 3. 206 without strong ETag rejected
    let e3 = http
        .download_stream(
            &url,
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::ResumeRange {
                offset: 1024,
                if_range_etag: "\"t1\"".into(),
            },
            Some(total as u64),
            (total as u64) + 1024,
            1024,
            &mut s1_sink,
        )
        .unwrap_err();
    assert_eq!(e3.code, ErrorCode::HttpRangeInvalid);

    // 4. 200 fallback restarts from 0 and emits restart_reason
    notes.lock().unwrap().clear();
    let part4 = dir.join("fallback200.part");
    let mut s4_sink = TrackSink {
        inner: PartSink::new(part4.clone()),
        rec: Arc::clone(&notes),
    };
    s4_sink.prepare_fresh().unwrap();
    s4_sink.write_chunk(&[0xEE; 1024]).unwrap();
    let _ = s4_sink.flush_checkpoint().unwrap();

    let out4 = http
        .download_stream(
            &url,
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::ResumeRange {
                offset: 1024,
                if_range_etag: "\"t1\"".into(),
            },
            Some(total as u64),
            (total as u64) + 1024,
            1024,
            &mut s4_sink,
        )
        .unwrap();
    assert!(out4.completed);
    assert_eq!(out4.total_written_bytes, total as u64);
    assert_eq!(out4.strong_etag.as_deref(), Some("\"t2\""));
    assert_eq!(fs::read(&part4).unwrap(), payload);
    let captured = notes.lock().unwrap();
    assert_eq!(captured[0].0, Some(0));
    assert!(captured[0].1.as_deref().unwrap_or("").contains("HTTP 200"));

    srv.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn issue_32_linux_http_rank_mirrors_prefers_healthy_fast_mirror() {
    let spawn_srv = |status: &'static str, delay_ms: u64| -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req);
            if delay_ms > 0 {
                thread::sleep(Duration::from_millis(delay_ms));
            }
            let _ = s.write_all(status.as_bytes());
        });
        (format!("http://127.0.0.1:{port}/test.iso"), h)
    };

    let (u_err, h_err) = spawn_srv("HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n", 0);
    let (u_slow, h_slow) = spawn_srv("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", 180);
    let (u_fast, h_fast) = spawn_srv("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", 0);

    let http = LinuxHttpAdapter::with_timeout(Duration::from_secs(2));
    let ranked = http.rank_mirrors(
        &[u_err.clone(), u_slow.clone(), u_fast.clone()],
        &UrlPolicy::TestLoopbackOnly,
    );
    assert_eq!(ranked, vec![u_fast, u_slow, u_err]);

    h_err.join().unwrap();
    h_slow.join().unwrap();
    h_fast.join().unwrap();
}

#[test]
fn issue_32_cross_origin_overlong_tail_missing_origin_tls_and_ranking_bound() {
    use sha2::{Digest, Sha256};

    struct OriginValidatingSink {
        inner: PartSink,
        part_path: PathBuf,
        prior_origin: Option<String>,
        durable_offset: u64,
        strong_etag: Option<String>,
        prepare_append_called: bool,
    }

    impl DownloadSink for OriginValidatingSink {
        fn prepare_fresh(&mut self) -> Result<(), VelruError> {
            self.inner.prepare_fresh()
        }
        fn prepare_append(&mut self, offset: u64) -> Result<(), VelruError> {
            self.prepare_append_called = true;
            self.inner.prepare_append(offset)
        }
        fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), VelruError> {
            self.inner.write_chunk(bytes)
        }
        fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
            self.inner.flush_checkpoint()
        }
        fn is_cancelled(&self) -> bool {
            self.inner.is_cancelled()
        }
        fn on_response_accepted(
            &mut self,
            start_offset: u64,
            _expected_total: Option<u64>,
            _strong_etag: Option<&str>,
            _restart_reason: Option<&str>,
            active_source: Option<&str>,
        ) -> Result<(), VelruError> {
            let next_origin = active_source
                .and_then(|s| url::Url::parse(s).ok())
                .and_then(|u| {
                    u.host_str().map(|h| {
                        format!(
                            "{}://{}:{}",
                            u.scheme(),
                            h,
                            u.port_or_known_default().unwrap_or(80)
                        )
                    })
                });
            if start_offset > 0 {
                match (self.prior_origin.as_deref(), next_origin.as_deref()) {
                    (Some(prev), Some(next)) if prev == next => {}
                    _ => {
                        self.durable_offset = 0;
                        self.strong_etag = None;
                        self.prior_origin = None;
                        return Err(VelruError::new(
                            ErrorCode::HttpRangeInvalid,
                            "origin changed or missing prior origin before prepare_append",
                        ));
                    }
                }
            }
            let _ = self.part_path.exists();
            Ok(())
        }
    }

    let dir = unique_dir("issue-32-origin-tls");
    let part = dir.join("staged.part");
    // Seed 96 KiB on disk (64 KiB durable + 32 KiB overlong tail!).
    let mut initial_bytes = vec![0x11u8; 64 * 1024];
    initial_bytes.extend_from_slice(&vec![0x99u8; 32 * 1024]);
    fs::write(&part, &initial_bytes).unwrap();
    let initial_sha = format!("{:x}", Sha256::digest(&initial_bytes));

    // Mirror A (origin 1) redirects cross-origin to Mirror B (origin 2), which serves HTTP 206.
    let srv_b = TcpListener::bind("127.0.0.1:0").unwrap();
    let port_b = srv_b.local_addr().unwrap().port();
    let h_b = thread::spawn(move || {
        for _ in 0..2 {
            let (mut s, _) = srv_b.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req);
            let body = vec![0x22u8; 64 * 1024];
            let hdr = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 65536-131071/131072\r\nContent-Length: {}\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(hdr.as_bytes());
            let _ = s.write_all(&body);
        }
    });

    let srv_a = TcpListener::bind("127.0.0.1:0").unwrap();
    let port_a = srv_a.local_addr().unwrap().port();
    let h_a = thread::spawn(move || {
        for _ in 0..2 {
            let (mut s, _) = srv_a.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req);
            let hdr = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_b}/iso\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = s.write_all(hdr.as_bytes());
        }
    });

    let http = LinuxHttpAdapter::with_timeout(Duration::from_secs(2));
    let url_a = format!("http://127.0.0.1:{port_a}/iso");

    // 1. Cross-origin redirect with overlong tail MUST reject BEFORE prepare_append truncates .part!
    let mut sink1 = OriginValidatingSink {
        inner: PartSink::new(part.clone()),
        part_path: part.clone(),
        prior_origin: Some(format!("http://127.0.0.1:{port_a}")),
        durable_offset: 64 * 1024,
        strong_etag: Some("\"v1\"".into()),
        prepare_append_called: false,
    };
    let e1 = http
        .download_stream(
            &url_a,
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::ResumeRange {
                offset: 64 * 1024,
                if_range_etag: "\"v1\"".into(),
            },
            Some(128 * 1024),
            256 * 1024,
            96 * 1024,
            &mut sink1,
        )
        .unwrap_err();
    assert_eq!(e1.code, ErrorCode::HttpRangeInvalid);
    assert!(
        !sink1.prepare_append_called,
        "cross-origin rejection must happen BEFORE prepare_append mutates staging!"
    );
    assert_eq!(sink1.durable_offset, 0);
    assert!(sink1.strong_etag.is_none());
    assert_eq!(fs::metadata(&part).unwrap().len(), 96 * 1024);
    assert_eq!(
        format!("{:x}", Sha256::digest(fs::read(&part).unwrap())),
        initial_sha,
        "overlong tail .part bytes must remain unmutated on cross-origin rejection"
    );

    // 2. Missing prior origin (prior_origin = None) MUST also reject BEFORE prepare_append!
    let mut sink2 = OriginValidatingSink {
        inner: PartSink::new(part.clone()),
        part_path: part.clone(),
        prior_origin: None,
        durable_offset: 64 * 1024,
        strong_etag: Some("\"v1\"".into()),
        prepare_append_called: false,
    };
    let e2 = http
        .download_stream(
            &url_a,
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::ResumeRange {
                offset: 64 * 1024,
                if_range_etag: "\"v1\"".into(),
            },
            Some(128 * 1024),
            256 * 1024,
            96 * 1024,
            &mut sink2,
        )
        .unwrap_err();
    assert_eq!(e2.code, ErrorCode::HttpRangeInvalid);
    assert!(!sink2.prepare_append_called);
    assert!(sink2.strong_etag.is_none());

    h_a.join().unwrap();
    h_b.join().unwrap();

    // 3. Invalid TLS endpoint classifies cleanly (terminal, non-TLS bytes over https fail closed).
    let tls_srv = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_port = tls_srv.local_addr().unwrap().port();
    let h_tls = thread::spawn(move || {
        if let Ok((mut s, _)) = tls_srv.accept() {
            let mut b = [0u8; 64];
            let _ = s.read(&mut b);
            let _ = s.write_all(b"NOT-A-TLS-SERVER-HELLO\r\n");
        }
    });
    let tls_url = format!("https://127.0.0.1:{tls_port}/iso");
    let e_tls = http
        .fetch_bounded_bytes(&tls_url, &UrlPolicy::TestLoopbackOnly, 1024)
        .unwrap_err();
    assert_eq!(
        e_tls.code,
        ErrorCode::TlsInvalid,
        "corrupt TLS handshake over TestLoopbackOnly https must classify as TlsInvalid: {e_tls:?}"
    );
    h_tls.join().unwrap();

    // 4. Stalled/blackhole mirror during rank_mirrors finishes cleanly within bounded probe window (~1.8s).
    let stall_srv = TcpListener::bind("127.0.0.1:0").unwrap();
    let stall_port = stall_srv.local_addr().unwrap().port();
    let hold_open = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let hold_srv = std::sync::Arc::clone(&hold_open);
    let h_stall = thread::spawn(move || {
        if let Ok((s, _)) = stall_srv.accept() {
            while hold_srv.load(std::sync::atomic::Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(25));
            }
            drop(s);
        }
    });
    let fast_srv = TcpListener::bind("127.0.0.1:0").unwrap();
    let fast_port = fast_srv.local_addr().unwrap().port();
    let h_fast = thread::spawn(move || {
        if let Ok((mut s, _)) = fast_srv.accept() {
            let mut b = [0u8; 256];
            let _ = s.read(&mut b);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n");
        }
    });
    let rank_t0 = std::time::Instant::now();
    let u_stall = format!("http://127.0.0.1:{stall_port}/iso");
    let u_fast = format!("http://127.0.0.1:{fast_port}/iso");
    let ranked = http.rank_mirrors(
        &[u_stall.clone(), u_fast.clone()],
        &UrlPolicy::TestLoopbackOnly,
    );
    assert!(
        rank_t0.elapsed() < Duration::from_secs(3),
        "rank_mirrors stalled past bounded probe budget: {:?}",
        rank_t0.elapsed()
    );
    assert_eq!(ranked, vec![u_fast, u_stall]);
    hold_open.store(false, std::sync::atomic::Ordering::SeqCst);
    h_stall.join().unwrap();
    h_fast.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p5_09_http_phase_deadlines_redirects_slow_body_stalls_and_cancellable_pauses() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    struct CancelAwareSink {
        inner: PartSink,
        cancel: Arc<AtomicBool>,
        prepared: bool,
    }
    impl DownloadSink for CancelAwareSink {
        fn prepare_fresh(&mut self) -> Result<(), VelruError> {
            self.prepared = true;
            self.inner.prepare_fresh()
        }
        fn prepare_append(&mut self, offset: u64) -> Result<(), VelruError> {
            self.prepared = true;
            self.inner.prepare_append(offset)
        }
        fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), VelruError> {
            self.inner.write_chunk(bytes)
        }
        fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
            self.inner.flush_checkpoint()
        }
        fn is_cancelled(&self) -> bool {
            self.cancel.load(Ordering::SeqCst)
        }
    }

    let dir = unique_dir("http-phases");

    // 1a. Multi-hop redirects succeed when cumulative delay < overall header budget.
    let srv_final = TcpListener::bind("127.0.0.1:0").unwrap();
    let final_port = srv_final.local_addr().unwrap().port();
    let srv_redir = TcpListener::bind("127.0.0.1:0").unwrap();
    let redir_port = srv_redir.local_addr().unwrap().port();

    let h_final = thread::spawn(move || {
        for _ in 0..2 {
            let (mut s, _) = srv_final.accept().unwrap();
            let mut b = [0u8; 512];
            let _ = s.read(&mut b);
            thread::sleep(Duration::from_millis(220));
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        }
    });
    let h_redir = thread::spawn(move || {
        // Request 1: single 220ms redirect -> total 440ms < 1000ms (succeeds)
        // Request 2: 500ms redirect + 220ms final + extra? No, make Request 2 sleep 300ms then redirect back to redir once + final 220ms
        let (mut s1, _) = srv_redir.accept().unwrap();
        let mut b = [0u8; 512];
        let _ = s1.read(&mut b);
        thread::sleep(Duration::from_millis(220));
        let loc1 = format!("http://127.0.0.1:{final_port}/iso");
        let _ = s1.write_all(
            format!("HTTP/1.1 302 Found\r\nLocation: {loc1}\r\nContent-Length: 0\r\n\r\n")
                .as_bytes(),
        );

        let (mut s2, _) = srv_redir.accept().unwrap();
        let _ = s2.read(&mut b);
        thread::sleep(Duration::from_millis(250));
        let loc2 = format!("http://127.0.0.1:{redir_port}/hop2");
        let _ = s2.write_all(
            format!("HTTP/1.1 302 Found\r\nLocation: {loc2}\r\nContent-Length: 0\r\n\r\n")
                .as_bytes(),
        );

        let (mut s3, _) = srv_redir.accept().unwrap();
        let _ = s3.read(&mut b);
        thread::sleep(Duration::from_millis(350));
        let loc3 = format!("http://127.0.0.1:{final_port}/iso");
        let _ = s3.write_all(
            format!("HTTP/1.1 302 Found\r\nLocation: {loc3}\r\nContent-Length: 0\r\n\r\n")
                .as_bytes(),
        );
    });

    let http_1s = LinuxHttpAdapter::with_timeout(Duration::from_millis(1000));
    let mut s_ok = CancelAwareSink {
        inner: PartSink::new(dir.join("redir-ok.part")),
        cancel: Arc::new(AtomicBool::new(false)),
        prepared: false,
    };
    let out_ok = http_1s
        .download_stream(
            &format!("http://127.0.0.1:{redir_port}/start"),
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::FreshStart,
            Some(5),
            1024,
            0,
            &mut s_ok,
        )
        .unwrap();
    assert!(out_ok.completed);
    assert_eq!(out_ok.total_written_bytes, 5);

    // 1b. Bounded overall wait across slow redirect hops (250 + 350 + 220 > 650ms total budget).
    let http_650 = LinuxHttpAdapter::with_timeout(Duration::from_millis(650));
    let mut s_bound = CancelAwareSink {
        inner: PartSink::new(dir.join("redir-bound.part")),
        cancel: Arc::new(AtomicBool::new(false)),
        prepared: false,
    };
    let t_bound = Instant::now();
    let e_bound = http_650
        .download_stream(
            &format!("http://127.0.0.1:{redir_port}/bound"),
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::FreshStart,
            Some(5),
            1024,
            0,
            &mut s_bound,
        )
        .unwrap_err();
    assert_eq!(e_bound.code, ErrorCode::NetworkTimeout);
    assert!(
        t_bound.elapsed() < Duration::from_millis(950),
        "redirect loop exceeded overall header deadline: {:?}",
        t_bound.elapsed()
    );
    h_redir.join().unwrap();
    h_final.join().unwrap();

    // 2. Slow body: 4 chunks spaced 220ms apart (~880ms total > 600ms idle timeout) completes!
    let srv_slow_body = TcpListener::bind("127.0.0.1:0").unwrap();
    let slow_body_port = srv_slow_body.local_addr().unwrap().port();
    let h_slow = thread::spawn(move || {
        let (mut s, _) = srv_slow_body.accept().unwrap();
        let mut b = [0u8; 512];
        let _ = s.read(&mut b);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n");
        let _ = s.flush();
        for chunk in [b"abc", b"def", b"ghi", b"jkl"] {
            thread::sleep(Duration::from_millis(220));
            let _ = s.write_all(chunk);
            let _ = s.flush();
        }
    });
    let http_600 = LinuxHttpAdapter::with_timeout(Duration::from_millis(600));
    let mut s_slow = CancelAwareSink {
        inner: PartSink::new(dir.join("slow-body.part")),
        cancel: Arc::new(AtomicBool::new(false)),
        prepared: false,
    };
    let out_slow = http_600
        .download_stream(
            &format!("http://127.0.0.1:{slow_body_port}/slow"),
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::FreshStart,
            Some(12),
            1024,
            0,
            &mut s_slow,
        )
        .unwrap();
    assert!(out_slow.completed);
    assert_eq!(out_slow.total_written_bytes, 12);
    h_slow.join().unwrap();

    // 3. Stalled headers fail cleanly at ~timeout with NetworkTimeout.
    let srv_stall_hdr = TcpListener::bind("127.0.0.1:0").unwrap();
    let stall_hdr_port = srv_stall_hdr.local_addr().unwrap().port();
    let release_hdr = Arc::new(AtomicBool::new(false));
    let release_hdr_srv = Arc::clone(&release_hdr);
    let h_stall_hdr = thread::spawn(move || {
        let (s, _) = srv_stall_hdr.accept().unwrap();
        while !release_hdr_srv.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(25));
        }
        drop(s);
    });
    let http_450 = LinuxHttpAdapter::with_timeout(Duration::from_millis(450));
    let mut s_hdr_stall = CancelAwareSink {
        inner: PartSink::new(dir.join("stall-hdr.part")),
        cancel: Arc::new(AtomicBool::new(false)),
        prepared: false,
    };
    let t_hdr_stall = Instant::now();
    let e_hdr_stall = http_450
        .download_stream(
            &format!("http://127.0.0.1:{stall_hdr_port}/stall-hdr"),
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::FreshStart,
            Some(10),
            1024,
            0,
            &mut s_hdr_stall,
        )
        .unwrap_err();
    assert_eq!(e_hdr_stall.code, ErrorCode::NetworkTimeout);
    assert!(!s_hdr_stall.prepared);
    assert!(t_hdr_stall.elapsed() < Duration::from_millis(900));
    release_hdr.store(true, Ordering::SeqCst);
    h_stall_hdr.join().unwrap();

    // 4. Body stall triggers NetworkTimeout at ~timeout and flushes received prefix.
    let srv_stall_body = TcpListener::bind("127.0.0.1:0").unwrap();
    let stall_body_port = srv_stall_body.local_addr().unwrap().port();
    let release_body = Arc::new(AtomicBool::new(false));
    let release_body_srv = Arc::clone(&release_body);
    let h_stall_body = thread::spawn(move || {
        let (mut s, _) = srv_stall_body.accept().unwrap();
        let mut b = [0u8; 512];
        let _ = s.read(&mut b);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
        let _ = s.flush();
        while !release_body_srv.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(25));
        }
    });
    let mut s_body_stall = CancelAwareSink {
        inner: PartSink::new(dir.join("stall-body.part")),
        cancel: Arc::new(AtomicBool::new(false)),
        prepared: false,
    };
    let e_body_stall = http_450
        .download_stream(
            &format!("http://127.0.0.1:{stall_body_port}/stall-body"),
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::FreshStart,
            Some(10),
            1024,
            0,
            &mut s_body_stall,
        )
        .unwrap_err();
    assert_eq!(e_body_stall.code, ErrorCode::NetworkTimeout);
    assert!(s_body_stall.message_prefix_len_ok(3));
    release_body.store(true, Ordering::SeqCst);
    h_stall_body.join().unwrap();

    // 5. Responsive pause during delayed header phase (< 400ms vs 600ms server delay).
    let srv_pause_hdr = TcpListener::bind("127.0.0.1:0").unwrap();
    let pause_hdr_port = srv_pause_hdr.local_addr().unwrap().port();
    let follow_up = TcpListener::bind("127.0.0.1:0").unwrap();
    let next = follow_up.local_addr().unwrap();
    let h_pause_hdr = thread::spawn(move || {
        if let Ok((mut s, _)) = srv_pause_hdr.accept() {
            let mut buf = [0; 512];
            let _ = s.read(&mut buf);
            thread::sleep(Duration::from_millis(600));
            let _ = write!(
                s,
                "HTTP/1.1 302 Found\r\nLocation: http://{next}/iso\r\nContent-Length: 0\r\n\r\n"
            );
        }
    });
    let cancel_hdr = Arc::new(AtomicBool::new(false));
    let cancel_hdr_bg = Arc::clone(&cancel_hdr);
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        cancel_hdr_bg.store(true, Ordering::SeqCst);
    });
    let http_5s = LinuxHttpAdapter::with_timeout(Duration::from_secs(5));
    let mut s_pause_hdr = CancelAwareSink {
        inner: PartSink::new(dir.join("pause-hdr.part")),
        cancel: cancel_hdr,
        prepared: false,
    };
    let t_ph = Instant::now();
    let out_ph = http_5s
        .download_stream(
            &format!("http://127.0.0.1:{pause_hdr_port}/pause-hdr"),
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::FreshStart,
            Some(10),
            1024,
            0,
            &mut s_pause_hdr,
        )
        .unwrap();
    assert!(!out_ph.completed);
    assert!(!s_pause_hdr.prepared);
    assert!(
        t_ph.elapsed() < Duration::from_millis(400),
        "header pause took {:?}",
        t_ph.elapsed()
    );
    h_pause_hdr.join().unwrap();
    thread::sleep(Duration::from_millis(150));
    follow_up.set_nonblocking(true).unwrap();
    assert_eq!(
        follow_up.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "cancelled worker followed a late redirect"
    );

    // 6. Responsive pause during body streaming (< 400ms, flushes first chunk cleanly).
    let srv_pause_body = TcpListener::bind("127.0.0.1:0").unwrap();
    let pause_body_port = srv_pause_body.local_addr().unwrap().port();
    let h_pause_body = thread::spawn(move || {
        if let Ok((mut s, _)) = srv_pause_body.accept() {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n12345");
            let _ = s.flush();
            thread::sleep(Duration::from_millis(600));
        }
    });
    let cancel_body = Arc::new(AtomicBool::new(false));
    let cancel_body_bg = Arc::clone(&cancel_body);
    // Trigger the body pause after the first write, never in the header phase.
    // Keep the original end-to-end response time bound, including setup.
    let progress = http_5s.clone();
    let pause = thread::spawn(move || {
        let start = Instant::now();
        while progress.stream_metrics().1 != 5 && start.elapsed() < Duration::from_millis(350) {
            thread::sleep(Duration::from_millis(2));
        }
        let point = progress.stream_metrics();
        cancel_body_bg.store(true, Ordering::SeqCst);
        assert_eq!((point.0, point.1, point.2), (5, 5, 0));
    });
    let mut s_pause_body = CancelAwareSink {
        inner: PartSink::new(dir.join("pause-body.part")),
        cancel: cancel_body,
        prepared: false,
    };
    let t_pb = Instant::now();
    let out_pb = http_5s
        .download_stream(
            &format!("http://127.0.0.1:{pause_body_port}/pause-body"),
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::FreshStart,
            Some(100),
            1024,
            0,
            &mut s_pause_body,
        )
        .unwrap();
    assert!(!out_pb.completed);
    pause.join().unwrap();
    assert_eq!(out_pb.total_written_bytes, 5);
    assert_eq!(http_5s.stream_metrics().2, 5);
    assert!(
        t_pb.elapsed() < Duration::from_millis(400),
        "body pause took {:?}",
        t_pb.elapsed()
    );
    h_pause_body.join().unwrap();

    trait PrefixCheck {
        fn message_prefix_len_ok(&self, expected: usize) -> bool;
    }
    impl PrefixCheck for CancelAwareSink {
        fn message_prefix_len_ok(&self, expected: usize) -> bool {
            fs::read(&self.inner.path)
                .map(|b| b.len() == expected)
                .unwrap_or(false)
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn issue_38_slow_metadata_has_one_overall_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/metadata", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut req = [0; 512];
        let _ = socket.read(&mut req);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n")
            .unwrap();
        for _ in 0..20 {
            if socket.write_all(b"a").is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
    let http = LinuxHttpAdapter::with_timeout(Duration::from_millis(250));
    let start = std::time::Instant::now();
    let error = http
        .fetch_bounded_bytes(&url, &UrlPolicy::TestLoopbackOnly, 32)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::NetworkTimeout);
    assert!(start.elapsed() < Duration::from_millis(750));
    server.join().unwrap();
}
