//! Reproducible P5-03 performance baseline measurements (3 comparable release runs).
//!
//! Run with: `cargo run --release -p velru-linux --example p5_bench`

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use velru_core::download::ResumePlan;
use velru_core::error::VelruError;
use velru_core::policy::UrlPolicy;
use velru_core::ports::{DownloadSink, HttpDownloadPort, SignatureVerifierPort};
use velru_linux::store::{open_part_sink_for_path, stream_sha256_file, write_atomic_file_fsync};
use velru_linux::{LinuxGpgvVerifier, LinuxHttpAdapter};

const PAYLOAD_BYTES: usize = 64 * 1024 * 1024; // 64 MiB sequential streaming test
const CHUNK_BYTES: usize = 64 * 1024;
const RUNS: usize = 3;

fn read_cpu_user_sys_ticks() -> u64 {
    let stat = fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let Some(end_comm) = stat.rfind(')') else {
        return 0;
    };
    let fields: Vec<&str> = stat[end_comm + 2..].split_whitespace().collect();
    // fields[11] = utime (14th field total), fields[12] = stime (15th field total)
    let utime = fields
        .get(11)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let stime = fields
        .get(12)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    utime + stime
}

fn p95(vals: &mut [f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let idx = ((vals.len() as f64) * 0.95).ceil() as usize;
    vals[idx.saturating_sub(1).min(vals.len() - 1)]
}

fn sync_dir_path(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

fn run_matrix_cell(
    base_dir: &Path,
    chunk_bytes: usize,
    checkpoint_bytes: u64,
    use_buf_writer: bool,
) {
    let mut throughput_mibs = Vec::with_capacity(RUNS);
    let mut sync_latencies_ms = Vec::new();
    let cpu_before = read_cpu_user_sys_ticks();
    let mib_total = (PAYLOAD_BYTES as f64) / (1024.0 * 1024.0);

    for run in 1..=RUNS {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = sock.read(&mut req);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {PAYLOAD_BYTES}\r\nETag: \"bench\"\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(hdr.as_bytes()).unwrap();
            let block = vec![0x5Au8; chunk_bytes];
            let mut sent = 0usize;
            while sent < PAYLOAD_BYTES {
                let n = (PAYLOAD_BYTES - sent).min(chunk_bytes);
                sock.write_all(&block[..n]).unwrap();
                sent += n;
            }
        });

        let part_path = base_dir.join(format!("cell-{chunk_bytes}-{checkpoint_bytes}-{run}.part"));
        let meta_path = base_dir.join(format!("cell-{chunk_bytes}-{checkpoint_bytes}-{run}.json"));
        let tmp_meta = base_dir.join(format!(
            "cell-{chunk_bytes}-{checkpoint_bytes}-{run}.json.tmp"
        ));
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(30))
            .build();
        let url = format!("http://127.0.0.1:{}/payload.bin", addr.port());

        let t0 = Instant::now();
        let resp = agent.get(&url).call().unwrap();
        let mut reader = resp.into_reader();
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&part_path)
            .unwrap();
        let mut raw_or_buf: Box<dyn Write> = if use_buf_writer {
            Box::new(BufWriter::with_capacity(chunk_bytes, file))
        } else {
            Box::new(file)
        };
        let mut buf = vec![0u8; chunk_bytes];
        let mut written = 0u64;
        let mut since_cp = 0u64;

        loop {
            let n = reader.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            raw_or_buf.write_all(&buf[..n]).unwrap();
            written += n as u64;
            since_cp += n as u64;
            if since_cp >= checkpoint_bytes {
                let ts = Instant::now();
                raw_or_buf.flush().unwrap();
                let f = OpenOptions::new().write(true).open(&part_path).unwrap();
                f.sync_data().unwrap();
                // Simulate DurableCheckpointSink atomic job JSON checkpoint write
                let json = format!("{{\"durable_offset\":{written}}}\n");
                let mut mf = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&tmp_meta)
                    .unwrap();
                mf.write_all(json.as_bytes()).unwrap();
                mf.sync_all().unwrap();
                fs::rename(&tmp_meta, &meta_path).unwrap();
                sync_dir_path(base_dir);
                sync_latencies_ms.push(ts.elapsed().as_secs_f64() * 1000.0);
                since_cp = 0;
            }
        }
        let ts = Instant::now();
        raw_or_buf.flush().unwrap();
        drop(raw_or_buf);
        OpenOptions::new()
            .write(true)
            .open(&part_path)
            .unwrap()
            .sync_data()
            .unwrap();
        sync_dir_path(base_dir);
        sync_latencies_ms.push(ts.elapsed().as_secs_f64() * 1000.0);
        let dt = t0.elapsed().as_secs_f64();
        srv.join().unwrap();
        assert_eq!(written, PAYLOAD_BYTES as u64);
        throughput_mibs.push(mib_total / dt);
        let _ = fs::remove_file(&part_path);
        let _ = fs::remove_file(&meta_path);
    }

    let cpu_ticks = read_cpu_user_sys_ticks().saturating_sub(cpu_before);
    let med = median(&mut throughput_mibs.clone());
    let min_t = throughput_mibs
        .iter()
        .cloned()
        .fold(f64::INFINITY, f64::min);
    let max_t = throughput_mibs.iter().cloned().fold(0.0, f64::max);
    let p95_sync = p95(&mut sync_latencies_ms);
    println!(
        "  chunk={:>4} KiB | ckpt={:>2} MiB | buf={:<5} | med={:>6.1} MiB/s ({min_t:.1}..{max_t:.1}) | sync_p95={:>5.2} ms | cpu_ticks={:>4} | loss_max={:>2} MiB | VmHWM={} KiB",
        chunk_bytes / 1024,
        checkpoint_bytes / (1024 * 1024),
        if use_buf_writer { "yes" } else { "no" },
        med,
        p95_sync,
        cpu_ticks,
        checkpoint_bytes / (1024 * 1024),
        read_vm_hwm_kib()
    );
}

struct ProdBenchSink {
    inner: Box<dyn DownloadSink>,
    meta_path: PathBuf,
    live_bytes: u64,
    durable_bytes: u64,
    last_ckpt_at: Instant,
    sync_latencies_ms: Vec<f64>,
    worst_unsaved_bytes: u64,
    worst_unsaved_ms: f64,
}

impl ProdBenchSink {
    fn new(part_path: PathBuf, meta_path: PathBuf, buf_capacity: usize) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let prog = Arc::new(AtomicU64::new(0));
        Self {
            inner: open_part_sink_for_path(part_path, buf_capacity, cancel, prog),
            meta_path,
            live_bytes: 0,
            durable_bytes: 0,
            last_ckpt_at: Instant::now(),
            sync_latencies_ms: Vec::new(),
            worst_unsaved_bytes: 0,
            worst_unsaved_ms: 0.0,
        }
    }

    fn record_unsaved_window(&mut self) {
        let unsaved = self.live_bytes.saturating_sub(self.durable_bytes);
        if unsaved > self.worst_unsaved_bytes {
            self.worst_unsaved_bytes = unsaved;
        }
        let elapsed_ms = self.last_ckpt_at.elapsed().as_secs_f64() * 1000.0;
        if unsaved > 0 && elapsed_ms > self.worst_unsaved_ms {
            self.worst_unsaved_ms = elapsed_ms;
        }
    }
}

impl DownloadSink for ProdBenchSink {
    fn prepare_fresh(&mut self) -> Result<(), VelruError> {
        self.live_bytes = 0;
        self.durable_bytes = 0;
        self.last_ckpt_at = Instant::now();
        self.inner.prepare_fresh()
    }

    fn prepare_append(&mut self, offset: u64) -> Result<(), VelruError> {
        self.live_bytes = offset;
        self.durable_bytes = offset;
        self.last_ckpt_at = Instant::now();
        self.inner.prepare_append(offset)
    }

    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), VelruError> {
        self.inner.write_chunk(bytes)?;
        self.live_bytes = self.live_bytes.saturating_add(bytes.len() as u64);
        self.record_unsaved_window();
        Ok(())
    }

    fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
        self.record_unsaved_window();
        let ts = Instant::now();
        let flushed = self.inner.flush_checkpoint()?;
        let json = format!("{{\"durable_offset\":{flushed}}}\n");
        write_atomic_file_fsync(&self.meta_path, json.as_bytes())?;
        self.sync_latencies_ms
            .push(ts.elapsed().as_secs_f64() * 1000.0);
        self.durable_bytes = flushed;
        self.last_ckpt_at = Instant::now();
        Ok(flushed)
    }

    fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }
}

fn run_production_cell(
    base_dir: &Path,
    payload_bytes: usize,
    chunk_bytes: usize,
    checkpoint_bytes: u64,
    buf_capacity: usize,
    max_elapsed: Duration,
) {
    let mut throughput_mibs = Vec::with_capacity(RUNS);
    let mut hash_mibs = Vec::with_capacity(RUNS);
    let mut sync_latencies_ms = Vec::new();
    let mut worst_unsaved_bytes = 0u64;
    let mut worst_unsaved_ms = 0.0f64;
    let cpu_before = read_cpu_user_sys_ticks();
    let mib_total = (payload_bytes as f64) / (1024.0 * 1024.0);
    let http = LinuxHttpAdapter::with_tuning(
        Duration::from_secs(30),
        chunk_bytes,
        checkpoint_bytes,
        max_elapsed,
    );

    for run in 1..=RUNS {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = sock.read(&mut req);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {payload_bytes}\r\nETag: \"prod-bench\"\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(hdr.as_bytes()).unwrap();
            let block = vec![0x5Au8; chunk_bytes];
            let mut sent = 0usize;
            while sent < payload_bytes {
                let n = (payload_bytes - sent).min(chunk_bytes);
                sock.write_all(&block[..n]).unwrap();
                sent += n;
            }
        });

        let part_path = base_dir.join(format!("prod-{chunk_bytes}-{checkpoint_bytes}-{run}.part"));
        let meta_path = base_dir.join(format!("prod-{chunk_bytes}-{checkpoint_bytes}-{run}.json"));
        let mut sink = ProdBenchSink::new(part_path.clone(), meta_path.clone(), buf_capacity);
        let url = format!("http://127.0.0.1:{}/payload.bin", addr.port());

        let t0 = Instant::now();
        let out = http
            .download_stream(
                &url,
                &UrlPolicy::TestLoopbackOnly,
                &ResumePlan::FreshStart,
                Some(payload_bytes as u64),
                (payload_bytes as u64) + 1024,
                0,
                &mut sink,
            )
            .unwrap();
        let dt = t0.elapsed().as_secs_f64();
        srv.join().unwrap();
        assert_eq!(out.total_written_bytes, payload_bytes as u64);
        let (received, written, durable, _) = http.stream_metrics();
        assert_eq!([received, written, durable], [payload_bytes as u64; 3]);

        let th = Instant::now();
        let (hashed_len, _) = stream_sha256_file(&part_path).unwrap();
        let dt_hash = th.elapsed().as_secs_f64();
        assert_eq!(hashed_len, payload_bytes as u64);

        throughput_mibs.push(mib_total / dt);
        hash_mibs.push(mib_total / dt_hash);
        sync_latencies_ms.extend(sink.sync_latencies_ms);
        worst_unsaved_bytes = worst_unsaved_bytes.max(sink.worst_unsaved_bytes);
        if sink.worst_unsaved_ms > worst_unsaved_ms {
            worst_unsaved_ms = sink.worst_unsaved_ms;
        }
        let _ = fs::remove_file(&part_path);
        let _ = fs::remove_file(&meta_path);
    }

    let cpu_ticks = read_cpu_user_sys_ticks().saturating_sub(cpu_before);
    let med = median(&mut throughput_mibs.clone());
    let hmed = median(&mut hash_mibs.clone());
    let sync_max = sync_latencies_ms.iter().cloned().fold(0.0, f64::max);
    let p95_sync = p95(&mut sync_latencies_ms);
    let p50_sync = if sync_latencies_ms.is_empty() {
        0.0
    } else {
        median(&mut sync_latencies_ms)
    };
    println!(
        "  prod chunk={:>4} KiB | ckpt={:>2} MiB | buf={:>4} KiB | max_t={:>2}s | write={:>6.2} MiB/s | sha256={:>6.2} MiB/s | sync_p50={:>6.2}ms p95={:>6.2}ms max={:>6.2}ms | cpu={:>4} | unsaved_max={:.2} MiB ({:.0}ms) | VmHWM={} KiB",
        chunk_bytes / 1024,
        checkpoint_bytes / (1024 * 1024),
        buf_capacity / 1024,
        max_elapsed.as_secs(),
        med,
        hmed,
        p50_sync,
        p95_sync,
        sync_max,
        cpu_ticks,
        (worst_unsaved_bytes as f64) / (1024.0 * 1024.0),
        worst_unsaved_ms,
        read_vm_hwm_kib()
    );
}

fn run_production_crash_and_timebound_checks(base_dir: &Path) {
    // A. Injected mid-stream crash + HTTP 206 resume recovery on exact production sink!
    let total_bytes: usize = 12 * 1024 * 1024;
    let payload: Vec<u8> = (0..total_bytes).map(|i| ((i * 31) % 251) as u8).collect();
    let expected_sha = {
        let mut h = Sha256::new();
        h.update(&payload);
        format!("{:x}", h.finalize())
    };
    let split_at = 5 * 1024 * 1024;
    let payload_srv = payload.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        // Conn 1: drop TCP abruptly mid-stream at 5 MiB (past first 4 MiB checkpoint)
        let (mut s1, _) = listener.accept().unwrap();
        let mut req = [0u8; 1024];
        let _ = s1.read(&mut req);
        let hdr1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {total_bytes}\r\nETag: \"crash-etag\"\r\nConnection: close\r\n\r\n"
        );
        s1.write_all(hdr1.as_bytes()).unwrap();
        s1.write_all(&payload_srv[..split_at]).unwrap();
        drop(s1);

        // Conn 2: serve HTTP 206 from exact requested Range offset
        let (mut s2, _) = listener.accept().unwrap();
        let n = s2.read(&mut req).unwrap();
        let req_str = String::from_utf8_lossy(&req[..n]);
        let range_line = req_str
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("range: bytes="))
            .expect("must send Range header");
        let off: usize = range_line
            .split('=')
            .nth(1)
            .unwrap()
            .trim_end_matches('-')
            .trim()
            .parse()
            .unwrap();
        let rem = &payload_srv[off..];
        let hdr2 = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {off}-{}/{total_bytes}\r\nContent-Length: {}\r\nETag: \"crash-etag\"\r\nConnection: close\r\n\r\n",
            total_bytes - 1,
            rem.len()
        );
        s2.write_all(hdr2.as_bytes()).unwrap();
        s2.write_all(rem).unwrap();
    });

    let part_path = base_dir.join("crash-inject.part");
    let meta_path = base_dir.join("crash-inject.json");
    let http = LinuxHttpAdapter::with_tuning(
        Duration::from_secs(15),
        256 * 1024,
        4 * 1024 * 1024,
        Duration::from_secs(5),
    );
    let url = format!("http://127.0.0.1:{}/crash.iso", addr.port());

    let mut sink1 = ProdBenchSink::new(part_path.clone(), meta_path.clone(), 256 * 1024);
    let err = http
        .download_stream(
            &url,
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::FreshStart,
            Some(total_bytes as u64),
            (total_bytes as u64) + 1024,
            0,
            &mut sink1,
        )
        .unwrap_err();
    let durable_after_crash = sink1.durable_bytes;
    let disk_len_after_crash = fs::metadata(&part_path).unwrap().len();
    assert_eq!(durable_after_crash, disk_len_after_crash);
    let (received, written, durable, _) = http.stream_metrics();
    assert!(received >= written && written >= durable);
    assert_eq!(durable, durable_after_crash);
    assert!(durable_after_crash >= 4 * 1024 * 1024);

    let mut sink2 = ProdBenchSink::new(part_path.clone(), meta_path.clone(), 256 * 1024);
    let out2 = http
        .download_stream(
            &url,
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::ResumeRange {
                offset: durable_after_crash,
                if_range_etag: "\"crash-etag\"".into(),
            },
            Some(total_bytes as u64),
            (total_bytes as u64) + 1024,
            disk_len_after_crash,
            &mut sink2,
        )
        .unwrap();
    srv.join().unwrap();
    let (final_len, final_sha) = stream_sha256_file(&part_path).unwrap();
    assert_eq!(out2.total_written_bytes, total_bytes as u64);
    assert_eq!(final_len, total_bytes as u64);
    assert_eq!(final_sha, expected_sha);
    let _ = fs::remove_file(&part_path);
    let _ = fs::remove_file(&meta_path);

    // B. Low-rate stream (~1 MiB/s) verifying time bound (2s bound -> fires before 16 MiB!).
    let slow_total: usize = 3 * 1024 * 1024;
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv2 = thread::spawn(move || {
        let (mut sock, _) = listener2.accept().unwrap();
        let mut req = [0u8; 1024];
        let _ = sock.read(&mut req);
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {slow_total}\r\nETag: \"slow-etag\"\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(hdr.as_bytes()).unwrap();
        let chunk = vec![0x33u8; 256 * 1024];
        for _ in 0..12 {
            sock.write_all(&chunk).unwrap();
            let _ = sock.flush();
            thread::sleep(Duration::from_millis(250)); // ~1 MiB/s (total ~3.0s)
        }
    });
    let slow_part = base_dir.join("slow-bound.part");
    let slow_meta = base_dir.join("slow-bound.json");
    let http_slow = LinuxHttpAdapter::with_tuning(
        Duration::from_secs(15),
        256 * 1024,
        16 * 1024 * 1024,
        Duration::from_secs(2),
    );
    let mut sink_slow = ProdBenchSink::new(slow_part.clone(), slow_meta.clone(), 256 * 1024);
    http_slow
        .download_stream(
            &format!("http://127.0.0.1:{}/slow.iso", addr2.port()),
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::FreshStart,
            Some(slow_total as u64),
            (slow_total as u64) + 1024,
            0,
            &mut sink_slow,
        )
        .unwrap();
    srv2.join().unwrap();
    assert!(
        sink_slow.sync_latencies_ms.len() >= 2,
        "time bound must flush mid-stream BEFORE 16 MiB threshold, syncs={}",
        sink_slow.sync_latencies_ms.len()
    );
    let _ = fs::remove_file(&slow_part);
    let _ = fs::remove_file(&slow_meta);

    println!(
        "  crash+timebound: crash_err={:?} durable_at_crash={} MiB resumed_sha256_match=true | slow_syncs={} slow_unsaved_max_ms={:.0}ms",
        err.code,
        durable_after_crash / (1024 * 1024),
        sink_slow.sync_latencies_ms.len(),
        sink_slow.worst_unsaved_ms
    );
}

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
    let dir: PathBuf = std::env::var_os("VELRU_BENCH_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("velru-p5-bench-{nanos}"));
    fs::create_dir_all(&dir).unwrap();

    if std::env::args().any(|a| a == "--production") {
        let payload_mib = std::env::var("VELRU_BENCH_MIB")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(32);
        let payload_bytes = payload_mib * 1024 * 1024;
        println!(
            "velru #31 PRODUCTION-PATH benchmark (payload={payload_mib} MiB, runs={RUNS}, dir={})",
            dir.display()
        );
        for &(chunk_kib, ckpt_mib, buf_kib, max_s) in &[
            (64usize, 4u64, 4usize, 5u64),
            (64, 4, 256, 5),
            (256, 8, 256, 5),
            (256, 16, 256, 5),
        ] {
            run_production_cell(
                &dir,
                payload_bytes,
                chunk_kib * 1024,
                ckpt_mib * 1024 * 1024,
                buf_kib * 1024,
                Duration::from_secs(max_s),
            );
        }
        run_production_crash_and_timebound_checks(&dir);
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    if std::env::args().any(|a| a == "--matrix") {
        println!(
            "velru #31 benchmark matrix (payload={} MiB, runs={RUNS}, dir={}, realistic sync_data+atomic_meta+dirsync)",
            PAYLOAD_BYTES / (1024 * 1024),
            dir.display()
        );
        for &(chunk_kib, ckpt_mib, buf) in &[
            (64usize, 4u64, false),
            (64, 4, true),
            (64, 8, false),
            (64, 16, false),
            (64, 32, false),
            (256, 4, false),
            (256, 16, true),
            (256, 32, true),
            (1024, 16, true),
        ] {
            run_matrix_cell(&dir, chunk_kib * 1024, ckpt_mib * 1024 * 1024, buf);
        }
        let _ = fs::remove_dir_all(&dir);
        return;
    }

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
