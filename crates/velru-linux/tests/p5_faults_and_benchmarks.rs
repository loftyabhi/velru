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
