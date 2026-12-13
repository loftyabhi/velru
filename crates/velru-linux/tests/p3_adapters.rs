use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use velru_core::download::ResumePlan;
use velru_core::error::{ErrorCode, VelruError};
use velru_core::policy::UrlPolicy;
use velru_core::ports::{DownloadSink, HttpDownloadPort, SignatureVerifierPort};
use velru_linux::{LinuxGpgvVerifier, LinuxHttpAdapter};

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("velru-p3-adapter-{label}-{nanos}"));
    fs::create_dir_all(&d).unwrap();
    d
}

struct FileSink {
    path: PathBuf,
    file: Option<std::fs::File>,
    pos: u64,
    cancel_after_bytes: Option<u64>,
    cancelled: bool,
}

impl FileSink {
    fn new(path: PathBuf, cancel_after_bytes: Option<u64>) -> Self {
        Self {
            path,
            file: None,
            pos: 0,
            cancel_after_bytes,
            cancelled: false,
        }
    }
}

impl DownloadSink for FileSink {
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
        let f = self.file.as_mut().unwrap();
        f.write_all(bytes).unwrap();
        self.pos += bytes.len() as u64;
        if let Some(limit) = self.cancel_after_bytes {
            if self.pos >= limit {
                self.cancelled = true;
            }
        }
        Ok(())
    }

    fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
        if let Some(f) = self.file.as_mut() {
            f.sync_all().unwrap();
        }
        Ok(self.pos)
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled
    }
}

#[test]
fn linux_http_adapter_streams_resumes_206_handles_200_override_and_416() {
    // 256 KiB deterministic payload so multiple 64 KiB read chunks execute cleanly.
    let payload: Vec<u8> = (0u32..(256 * 1024))
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    let payload_srv = payload.clone();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_srv = Arc::clone(&shutdown);

    let handle = thread::spawn(move || {
        // Handle up to 6 test HTTP requests cleanly.
        for stream in listener.incoming().flatten() {
            if shutdown_srv.load(Ordering::Relaxed) {
                break;
            }
            let mut s = stream;
            let mut req_buf = [0u8; 4096];
            let n = s.read(&mut req_buf).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("/");
            let range_hdr = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()));

            if path == "/meta" {
                let body = b"ok-meta";
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(body);
            } else if path == "/redirect-loop" {
                let hdr = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/redirect-loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(hdr.as_bytes());
            } else if path == "/ignore-range" {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload_srv.len()
                );
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(&payload_srv);
            } else if path == "/iso" {
                if let Some(r) = range_hdr {
                    let start: usize = r
                        .trim_start_matches("bytes=")
                        .trim_end_matches('-')
                        .parse()
                        .unwrap_or(0);
                    if start >= payload_srv.len() {
                        let hdr = format!(
                            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            payload_srv.len()
                        );
                        let _ = s.write_all(hdr.as_bytes());
                    } else {
                        let end = payload_srv.len() - 1;
                        let slice = &payload_srv[start..];
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nETag: \"v1\"\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            start,
                            end,
                            payload_srv.len(),
                            slice.len()
                        );
                        let _ = s.write_all(hdr.as_bytes());
                        let _ = s.write_all(slice);
                    }
                } else {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload_srv.len()
                    );
                    let _ = s.write_all(hdr.as_bytes());
                    let _ = s.write_all(&payload_srv);
                }
            }
        }
    });

    let http = LinuxHttpAdapter::default();
    let policy = UrlPolicy::TestLoopbackOnly;
    let dir = unique_dir("http");

    // 1. Bounded metadata fetch & strict reject if > max_bytes.
    assert_eq!(
        http.fetch_bounded_bytes(&format!("http://127.0.0.1:{port}/meta"), &policy, 64)
            .unwrap(),
        b"ok-meta"
    );
    assert_eq!(
        http.fetch_bounded_bytes(&format!("http://127.0.0.1:{port}/meta"), &policy, 3)
            .unwrap_err()
            .code,
        ErrorCode::PolicyRejected
    );
    assert_eq!(
        http.fetch_bounded_bytes(
            &format!("http://127.0.0.1:{port}/redirect-loop"),
            &policy,
            64
        )
        .unwrap_err()
        .code,
        ErrorCode::PolicyRejected
    );

    // 2. Partial download interrupted after >= 64 KiB, then resumed cleanly via 206 Partial Content.
    let part_path = dir.join("test.part");
    let mut partial_sink = FileSink::new(part_path.clone(), Some(64 * 1024));
    let out1 = http
        .download_stream(
            &format!("http://127.0.0.1:{port}/iso"),
            &policy,
            &ResumePlan::FreshStart,
            Some(payload.len() as u64),
            10 * 1024 * 1024,
            0,
            &mut partial_sink,
        )
        .unwrap();
    assert!(!out1.completed);
    let resume_offset = out1.total_written_bytes;
    assert!(resume_offset >= 64 * 1024 && resume_offset < payload.len() as u64);

    let mut resume_sink = FileSink::new(part_path.clone(), None);
    let out2 = http
        .download_stream(
            &format!("http://127.0.0.1:{port}/iso"),
            &policy,
            &ResumePlan::ResumeRange {
                offset: resume_offset,
                if_range_etag: "\"v1\"".into(),
            },
            Some(payload.len() as u64),
            10 * 1024 * 1024,
            resume_offset,
            &mut resume_sink,
        )
        .unwrap();
    assert!(out2.completed);
    assert_eq!(out2.total_written_bytes, payload.len() as u64);
    assert_eq!(fs::read(&part_path).unwrap(), payload);

    // 3. Server ignoring Range with 200 OK must truncate `.part` cleanly (not append/double size).
    let mut ignore_sink = FileSink::new(part_path.clone(), None);
    let out3 = http
        .download_stream(
            &format!("http://127.0.0.1:{port}/ignore-range"),
            &policy,
            &ResumePlan::ResumeRange {
                offset: 64 * 1024,
                if_range_etag: "\"v1\"".into(),
            },
            Some(payload.len() as u64),
            10 * 1024 * 1024,
            64 * 1024,
            &mut ignore_sink,
        )
        .unwrap();
    assert!(out3.completed);
    assert_eq!(fs::read(&part_path).unwrap(), payload);

    // 4. 416 with matching complete length verifies cleanly without overwriting.
    let mut done_sink = FileSink::new(part_path.clone(), None);
    let out4 = http
        .download_stream(
            &format!("http://127.0.0.1:{port}/iso"),
            &policy,
            &ResumePlan::ResumeRange {
                offset: payload.len() as u64,
                if_range_etag: "\"v1\"".into(),
            },
            Some(payload.len() as u64),
            10 * 1024 * 1024,
            payload.len() as u64,
            &mut done_sink,
        )
        .unwrap();
    assert!(out4.completed);

    shutdown.store(true, Ordering::Relaxed);
    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn curated_redirect_policy_allows_public_https_cdn_and_blocks_unsafe_hops() {
    use velru_core::policy::validate_redirect_url;

    let policy = UrlPolicy::CuratedMirrors {
        allowed_hosts: vec!["cdimage.debian.org".to_string()],
    };

    // Valid CDN geo-mirror HTTPS redirect must succeed.
    assert!(validate_redirect_url(
        "https://chuangtzu.ftp.acc.umu.se/debian-cd/13.6.0-live/amd64/iso-hybrid/debian-live-13.6.0-amd64-standard.iso",
        &policy
    )
    .is_ok());

    // Downgrade to plain HTTP must fail with TlsInvalid.
    assert_eq!(
        validate_redirect_url("http://chuangtzu.ftp.acc.umu.se/debian.iso", &policy)
            .unwrap_err()
            .code,
        ErrorCode::TlsInvalid
    );

    // Redirect to private/loopback IP or forbidden hostname or /latest must fail with PolicyRejected.
    assert_eq!(
        validate_redirect_url("https://127.0.0.1/evil.iso", &policy)
            .unwrap_err()
            .code,
        ErrorCode::PolicyRejected
    );
    assert_eq!(
        validate_redirect_url("https://192.168.1.10/evil.iso", &policy)
            .unwrap_err()
            .code,
        ErrorCode::PolicyRejected
    );
    assert_eq!(
        validate_redirect_url("https://mirror.example.org/latest/debian.iso", &policy)
            .unwrap_err()
            .code,
        ErrorCode::PolicyRejected
    );
}

#[test]
fn real_gpgv_verifier_accepts_pinned_mint_fixture_and_rejects_tamper_or_wrong_key() {
    let dir = unique_dir("gpgv");
    let home1 = dir.join("home1");
    let home2 = dir.join("home2");
    fs::create_dir_all(&home1).unwrap();
    fs::create_dir_all(&home2).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&home1, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&home2, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let gen_key = |home: &std::path::Path, email: &str| -> String {
        let out = Command::new("gpg")
            .args([
                "--homedir",
                home.to_str().unwrap(),
                "--batch",
                "--passphrase",
                "",
                "--quick-generate-key",
                email,
                "default",
                "default",
                "1d",
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "gpg keygen failed: {:?}", out);
        let col = Command::new("gpg")
            .args([
                "--homedir",
                home.to_str().unwrap(),
                "--with-colons",
                "--list-keys",
            ])
            .output()
            .unwrap();
        String::from_utf8_lossy(&col.stdout)
            .lines()
            .find(|l| l.starts_with("fpr:"))
            .unwrap()
            .split(':')
            .nth(9)
            .unwrap()
            .to_string()
    };

    let fpr1 = gen_key(&home1, "Test Mint Fixture <mint@example.invalid>");
    let fpr2 = gen_key(&home2, "Rogue Signer <rogue@example.invalid>");

    let keyring1 = dir.join("keyring1.gpg");
    assert!(Command::new("gpg")
        .args([
            "--homedir",
            home1.to_str().unwrap(),
            "--batch",
            "--output",
            keyring1.to_str().unwrap(),
            "--export",
            &fpr1,
        ])
        .status()
        .unwrap()
        .success());

    let keyring2 = dir.join("keyring2.gpg");
    assert!(Command::new("gpg")
        .args([
            "--homedir",
            home2.to_str().unwrap(),
            "--batch",
            "--output",
            keyring2.to_str().unwrap(),
            "--export",
            &fpr2,
        ])
        .status()
        .unwrap()
        .success());

    let data = b"a081ab202cfda17f6924128dbd2de8b63518ac0531bcfe3f1a1b88097c459bd4 *linuxmint-22.3-cinnamon-64bit.iso\n";
    let payload_file = dir.join("sha256sum.txt");
    let sig1_file = dir.join("sha256sum.txt.gpg");
    let sig2_file = dir.join("sha256sum.txt.rogue.gpg");
    fs::write(&payload_file, data).unwrap();

    assert!(Command::new("gpg")
        .args([
            "--homedir",
            home1.to_str().unwrap(),
            "--batch",
            "--yes",
            "--detach-sign",
            "--output",
            sig1_file.to_str().unwrap(),
            payload_file.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    assert!(Command::new("gpg")
        .args([
            "--homedir",
            home2.to_str().unwrap(),
            "--batch",
            "--yes",
            "--detach-sign",
            "--output",
            sig2_file.to_str().unwrap(),
            payload_file.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());

    let verifier = LinuxGpgvVerifier;
    let kb1 = fs::read(&keyring1).unwrap();
    let kb2 = fs::read(&keyring2).unwrap();
    let sig1 = fs::read(&sig1_file).unwrap();
    let sig2 = fs::read(&sig2_file).unwrap();

    // Positive: valid signature matching pinned fingerprint succeeds.
    let res = verifier
        .verify_detached(data, &sig1, &kb1, &[fpr1.as_str()])
        .unwrap();
    assert_eq!(res.signer_fingerprint, fpr1);

    // Negative: tampered payload fails cleanly.
    let tampered = b"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff *linuxmint-22.3-cinnamon-64bit.iso\n";
    assert_eq!(
        verifier
            .verify_detached(tampered, &sig1, &kb1, &[fpr1.as_str()])
            .unwrap_err()
            .code,
        ErrorCode::SignatureInvalid
    );

    // Negative: signature from a valid key NOT pinned as fpr1 fails cleanly even when in keyring.
    assert_eq!(
        verifier
            .verify_detached(data, &sig2, &kb2, &[fpr1.as_str()])
            .unwrap_err()
            .code,
        ErrorCode::SignatureInvalid
    );

    // P4-04: Clearsigned payload (Fedora *-CHECKSUM format) verification via real gpgv.
    let clearsigned_file = dir.join("FEDORA-CHECKSUM");
    let clearsigned_input = dir.join("fedora_checksum_plain.txt");
    fs::write(
        &clearsigned_input,
        b"SHA256 (Fedora-Workstation-Live-44-1.7.x86_64.iso) = 1620295f6a00c27c3208f0c00b8ece4eab1ec69b9002152d97488bf26a426ddf\n",
    )
    .unwrap();
    assert!(Command::new("gpg")
        .args([
            "--homedir",
            home1.to_str().unwrap(),
            "--batch",
            "--yes",
            "--clearsign",
            "--output",
            clearsigned_file.to_str().unwrap(),
            clearsigned_input.to_str().unwrap(),
        ])
        .status()
        .unwrap()
        .success());
    let cs_bytes = fs::read(&clearsigned_file).unwrap();
    let cs_res = verifier
        .verify_clearsigned(&cs_bytes, &kb1, &[fpr1.as_str()])
        .unwrap();
    assert_eq!(cs_res.signer_fingerprint, fpr1);

    let mut cs_tampered = String::from_utf8(cs_bytes).unwrap();
    cs_tampered = cs_tampered.replace("1620295f6a", "0000000000");
    assert_eq!(
        verifier
            .verify_clearsigned(cs_tampered.as_bytes(), &kb1, &[fpr1.as_str()])
            .unwrap_err()
            .code,
        ErrorCode::SignatureInvalid
    );

    let _ = fs::remove_dir_all(&dir);
}
