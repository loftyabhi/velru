//! Reproducible P5-03 performance baseline measurements (3 comparable release runs).
//!
//! Run with: `cargo run --release -p velru-linux --example p5_bench`

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use velru_core::download::ResumePlan;
use velru_core::error::VelruError;
use velru_core::policy::UrlPolicy;
use velru_core::ports::{DownloadSink, HttpDownloadPort, SignatureVerifierPort};
use velru_linux::{LinuxGpgvVerifier, LinuxHttpAdapter};

const PAYLOAD_BYTES: usize = 64 * 1024 * 1024; // 64 MiB sequential streaming test
const CHUNK_BYTES: usize = 64 * 1024;
const RUNS: usize = 3;

struct BenchSink {
    file: fs::File,
    pos: u64,
}

impl DownloadSink for BenchSink {
    fn prepare_fresh(&mut self) -> Result<(), VelruError> {
        self.file.set_len(0).unwrap();
        self.pos = 0;
        Ok(())
    }
    fn prepare_append(&mut self, offset: u64) -> Result<(), VelruError> {
        self.pos = offset;
        Ok(())
    }
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), VelruError> {
        self.file.write_all(bytes).unwrap();
        self.pos += bytes.len() as u64;
        Ok(())
    }
    fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
        self.file.sync_data().unwrap();
        Ok(self.pos)
    }
    fn is_cancelled(&self) -> bool {
        false
    }
}

fn read_vm_hwm_kib() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            if let Some(val) = rest.split_whitespace().next() {
                if let Ok(n) = val.parse::<u64>() {
                    return n;
                }
            }
        }
    }
    0
}

fn median(vals: &mut [f64]) -> f64 {
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap());
    vals[vals.len() / 2]
}

fn main() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir: PathBuf = std::env::temp_dir().join(format!("velru-p5-bench-{nanos}"));
    fs::create_dir_all(&dir).unwrap();

    println!(
        "velru P5-03 benchmark: payload={} MiB runs={RUNS}",
        PAYLOAD_BYTES / (1024 * 1024)
    );
    let mut stream_mibs = Vec::new();
    let mut hash_mibs = Vec::new();
    let mut gpgv_ms = Vec::new();

    // 1. Streaming HTTP loopback + disk fsync + streaming SHA-256 readback (64 MiB x 3)
    for run in 1..=RUNS {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = sock.read(&mut req);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {PAYLOAD_BYTES}\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(hdr.as_bytes()).unwrap();
            let block = vec![0x5Au8; CHUNK_BYTES];
            let mut sent = 0usize;
            while sent < PAYLOAD_BYTES {
                sock.write_all(&block).unwrap();
                sent += CHUNK_BYTES;
            }
        });

        let target = dir.join(format!("run-{run}.bin"));
        let f = OpenOptions::new()
            .create(true)
            .write(true)
            .read(true)
            .truncate(true)
            .open(&target)
            .unwrap();
        let mut sink = BenchSink { file: f, pos: 0 };
        let http = LinuxHttpAdapter::with_timeout(Duration::from_secs(30));
        let url = format!("http://127.0.0.1:{}/payload.bin", addr.port());

        let t0 = Instant::now();
        let out = http
            .download_stream(
                &url,
                &UrlPolicy::TestLoopbackOnly,
                &ResumePlan::FreshStart,
                Some(PAYLOAD_BYTES as u64),
                (PAYLOAD_BYTES as u64) + 1024,
                0,
                &mut sink,
            )
            .unwrap();
        let dt_stream = t0.elapsed().as_secs_f64();
        srv.join().unwrap();
        assert_eq!(out.total_written_bytes, PAYLOAD_BYTES as u64);

        let t1 = Instant::now();
        let mut rf = fs::File::open(&target).unwrap();
        let mut hasher = Sha256::new();
        let mut buf = [0u8; CHUNK_BYTES];
        let mut read_total = 0usize;
        loop {
            let n = rf.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            read_total += n;
        }
        let digest = hasher.finalize();
        let dt_hash = t1.elapsed().as_secs_f64();
        assert_eq!(read_total, PAYLOAD_BYTES);
        let _ = fs::remove_file(&target);

        let mib = (PAYLOAD_BYTES as f64) / (1024.0 * 1024.0);
        let sm = mib / dt_stream;
        let hm = mib / dt_hash;
        stream_mibs.push(sm);
        hash_mibs.push(hm);
        println!(
            "  run {run}: http_stream_fsync={sm:.1} MiB/s ({:.1} ms) | sha256_readback={hm:.1} MiB/s ({:.1} ms) | digest={:02x}{:02x} | VmHWM={} KiB",
            dt_stream * 1000.0,
            dt_hash * 1000.0,
            digest[0],
            digest[1],
            read_vm_hwm_kib()
        );
    }

    // 2. Clearsigned / detached gpgv subprocess baseline check (negative failure path latency, zero secret material)
    let verifier = LinuxGpgvVerifier;
    let fake_fpr = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    for run in 1..=RUNS {
        let t0 = Instant::now();
        let _ = verifier.verify_clearsigned(b"unsigned", b"bad", &[fake_fpr]);
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        gpgv_ms.push(ms);
        println!("  gpgv run {run}: {ms:.2} ms");
    }

    let _ = fs::remove_dir_all(&dir);
    let med_s = median(&mut stream_mibs.clone());
    let med_h = median(&mut hash_mibs.clone());
    let med_g = median(&mut gpgv_ms.clone());
    println!(
        "SUMMARY: http_stream_fsync_median={med_s:.1} MiB/s (range {:.1}..{:.1}) | sha256_readback_median={med_h:.1} MiB/s (range {:.1}..{:.1}) | gpgv_median={med_g:.2} ms | peak_VmHWM={} KiB",
        stream_mibs.iter().cloned().fold(f64::INFINITY, f64::min),
        stream_mibs.iter().cloned().fold(0.0, f64::max),
        hash_mibs.iter().cloned().fold(f64::INFINITY, f64::min),
        hash_mibs.iter().cloned().fold(0.0, f64::max),
        read_vm_hwm_kib()
    );
}
