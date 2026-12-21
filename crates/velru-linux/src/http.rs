//! Streaming HTTPS client adapter using `ureq` + `rustls` with manual redirect & DNS validation (`P3-02`, `P3-03`).

use std::error::Error as _;
use std::io::Read;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

use url::Url;

use velru_core::download::{evaluate_http_response, HttpResponseAction, ResumePlan};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::policy::{
    redact_url_for_log, validate_redirect_url, validate_resolved_ips, validate_url, UrlPolicy,
    MAX_HTTP_REDIRECTS,
};
use velru_core::ports::{DownloadSink, HttpDownloadPort, StreamTransferOutcome};

fn validate_windows_response(status: u16, mime: Option<&str>) -> Result<(), VelruError> {
    if matches!(status, 401 | 403 | 404 | 410)
        || mime.is_some_and(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("text/html")
        })
    {
        return Err(VelruError::new(ErrorCode::PolicyRejected,"Microsoft did not return an ISO. Generate a new 64-bit download link for the selected edition and language."));
    }
    Ok(())
}

#[test]
fn windows_expired_link_and_error_page_are_not_images() {
    for status in [401, 403, 404, 410] {
        assert!(validate_windows_response(status, None).is_err());
    }
    assert!(validate_windows_response(200, Some("Text/HTML; charset=utf-8")).is_err());
    assert!(validate_windows_response(200, Some("application/octet-stream")).is_ok());
    assert!(validate_windows_response(206, None).is_ok());
}

const CHUNK_BYTES: usize = 256 * 1024;
const CHECKPOINT_INTERVAL_BYTES: u64 = 16 * 1024 * 1024;
const CHECKPOINT_INTERVAL_MAX_ELAPSED: Duration = Duration::from_secs(5);
const MAX_POOL: usize = 8 * 1024 * 1024;

// Count bytes only after read/write/checkpoint succeeds. A detached reader
// owns the counters for its attempt and cannot update the next attempt.
#[derive(Debug, Default)]
struct Pipeline {
    received: AtomicU64,
    written: AtomicU64,
    durable: AtomicU64,
}

fn pool_size(available_kib: Option<u64>, pressure: Option<f32>, chunk: usize) -> (usize, usize) {
    let chunk = chunk.clamp(4096, 1024 * 1024);
    match (available_kib, pressure) {
        (Some(free), Some(psi)) if free >= 2 * 1024 * 1024 && psi < 1.0 => {
            (chunk, (MAX_POOL / chunk).min(32))
        }
        (Some(free), Some(psi)) if free >= 512 * 1024 && psi < 10.0 => {
            (chunk, ((2 * 1024 * 1024) / chunk).min(16))
        }
        _ => (chunk.min(65536), 2),
    }
}

fn memory_budget(chunk: usize) -> (usize, usize) {
    let sample = crate::health::sample_proc_health(None);
    let mut free = sample.mem_available_kib;
    // Account for a tighter cgroup v2 limit when one is configured.
    if let Ok(max) = std::fs::read_to_string("/sys/fs/cgroup/memory.max") {
        if max.trim() != "max" {
            let used = std::fs::read_to_string("/sys/fs/cgroup/memory.current")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok());
            free = free
                .zip(max.trim().parse::<u64>().ok())
                .zip(used)
                .map(|((ram, cap), used)| ram.min(cap.saturating_sub(used) / 1024));
        }
    }
    pool_size(free, sample.psi_memory.map(|p| p.some_avg10), chunk)
}

// A short final range needs neither the whole pool nor a full-sized chunk.
fn transfer_budget(chunk: usize, remaining: u64) -> (usize, usize) {
    let remaining = usize::try_from(remaining).unwrap_or(usize::MAX).max(1);
    if remaining <= 65536 {
        return (remaining, 1);
    }
    let (chunk, slots) = memory_budget(chunk);
    (chunk.min(remaining), slots.min(remaining.div_ceil(chunk)))
}

fn allocate_pool(chunk: usize, count: usize) -> Option<Vec<Vec<u8>>> {
    (0..count)
        .map(|_| {
            let mut buffer = Vec::new();
            buffer.try_reserve_exact(chunk).ok()?;
            buffer.resize(chunk, 0);
            Some(buffer)
        })
        .collect()
}
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(100);

// Cancellation drops the receiver, but DNS or a socket read may still be
// blocked. Keep the permit in the actual worker until that call returns.
const MAX_HTTP_WORKERS: usize = 8;

enum RequestKind {
    Probe,
    Metadata,
    Stream,
}

struct HttpPermit(Arc<AtomicUsize>);

impl Drop for HttpPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Production HTTPS client enforcing TLS certificate validation, bounded buffers, and strict redirect control.
#[derive(Debug, Clone)]
pub struct LinuxHttpAdapter {
    workers: Arc<AtomicUsize>,
    pipeline: Arc<Mutex<Arc<Pipeline>>>,
    timeout: Duration,
    chunk_bytes: usize,
    checkpoint_bytes: u64,
    checkpoint_max_elapsed: Duration,
}

impl Default for LinuxHttpAdapter {
    fn default() -> Self {
        Self::with_timeout(Duration::from_secs(30))
    }
}

impl LinuxHttpAdapter {
    fn spawn_worker(&self, task: impl FnOnce() + Send + 'static) -> Result<(), VelruError> {
        self.workers
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < MAX_HTTP_WORKERS).then_some(n + 1)
            })
            .map_err(|_| {
                VelruError::new(
                    ErrorCode::NetworkTimeout,
                    "Previous network operations still draining. Retry shortly.",
                )
            })?;
        let permit = HttpPermit(self.workers.clone());
        thread::Builder::new()
            .name("velru-http".into())
            .spawn(move || {
                let _permit = permit;
                task();
            })
            .map_err(|_| VelruError::new(ErrorCode::Io, "Cannot start network worker"))?;
        Ok(())
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            workers: Arc::default(),
            pipeline: Arc::default(),
            timeout,
            chunk_bytes: CHUNK_BYTES,
            checkpoint_bytes: CHECKPOINT_INTERVAL_BYTES,
            checkpoint_max_elapsed: CHECKPOINT_INTERVAL_MAX_ELAPSED,
        }
    }

    pub fn with_tuning(
        timeout: Duration,
        chunk_bytes: usize,
        checkpoint_bytes: u64,
        checkpoint_max_elapsed: Duration,
    ) -> Self {
        Self {
            workers: Arc::default(),
            pipeline: Arc::default(),
            timeout,
            chunk_bytes: chunk_bytes.max(4096),
            checkpoint_bytes: checkpoint_bytes.max(64 * 1024),
            checkpoint_max_elapsed,
        }
    }

    fn resolve_and_check(
        &self,
        url: &Url,
        policy: &UrlPolicy,
    ) -> Result<Vec<SocketAddr>, VelruError> {
        let host = url
            .host_str()
            .ok_or_else(|| VelruError::new(ErrorCode::PolicyRejected, "Missing URL host"))?;
        let port = url.port_or_known_default().unwrap_or(443);
        let addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::NetworkOffline,
                    format!("DNS resolution failed for {host}: {e}"),
                )
            })?
            .collect();
        validate_resolved_ips(
            &addrs.iter().map(SocketAddr::ip).collect::<Vec<_>>(),
            policy,
        )?;
        Ok(addrs)
    }

    fn map_transport_err(err: ureq::Transport) -> VelruError {
        let msg = err.to_string();
        let lower = msg.to_ascii_lowercase();
        let is_io_timeout = matches!(
            err.source(),
            Some(src) if src.downcast_ref::<std::io::Error>().is_some_and(|ioe| {
                matches!(
                    ioe.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                )
            })
        );
        if lower.contains("tls")
            || lower.contains("cert")
            || lower.contains("rustls")
            || lower.contains("webpki")
            || lower.contains("invalid dns name")
        {
            VelruError::new(
                ErrorCode::TlsInvalid,
                format!("TLS verification failed: {msg}"),
            )
        } else if is_io_timeout || lower.contains("timed out") || lower.contains("timeout") {
            VelruError::new(
                ErrorCode::NetworkTimeout,
                format!("Network timed out: {msg}"),
            )
        } else {
            VelruError::new(ErrorCode::NetworkOffline, format!("Network error: {msg}"))
        }
    }

    fn map_read_io_err(err: &std::io::Error) -> ErrorCode {
        let lower = err.to_string().to_ascii_lowercase();
        if matches!(
            err.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ) || lower.contains("timed out")
            || lower.contains("timeout")
        {
            ErrorCode::NetworkTimeout
        } else {
            ErrorCode::StreamInterrupted
        }
    }

    fn read_metadata(resp: ureq::Response, max_bytes: usize) -> Result<Vec<u8>, VelruError> {
        let status = resp.status();
        if status != 200 {
            return Err(VelruError::new(
                ErrorCode::NetworkOffline,
                format!("Expected HTTP 200 for metadata, got {status}"),
            ));
        }
        if let Some(len_s) = resp.header("Content-Length") {
            if let Ok(len) = len_s.trim().parse::<usize>() {
                if len > max_bytes {
                    return Err(VelruError::new(
                        ErrorCode::PolicyRejected,
                        format!("Metadata size {len} exceeds limit {max_bytes}"),
                    ));
                }
            }
        }
        let mut buf = Vec::new();
        resp.into_reader()
            .take(max_bytes.saturating_add(1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| VelruError::new(Self::map_read_io_err(&e), format!("Read error: {e}")))?;
        if buf.len() > max_bytes {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                format!("Metadata response exceeded {max_bytes} bytes"),
            ));
        }
        Ok(buf)
    }

    fn request_with_redirects(
        &self,
        kind: RequestKind,
        initial_url: &str,
        policy: &UrlPolicy,
        extra_headers: &[(&str, &str)],
        deadline: Instant,
        caller: Weak<()>,
    ) -> Result<(ureq::Response, String), VelruError> {
        let mut current = validate_url(initial_url, policy)?;
        let check_caller = || {
            if caller.strong_count() == 0 {
                return Err(VelruError::new(
                    ErrorCode::CommitInterrupted,
                    "Download paused",
                ));
            }
            Ok(())
        };
        for hop in 0..=MAX_HTTP_REDIRECTS {
            check_caller()?;
            let addresses = self.resolve_and_check(&current, policy)?;
            check_caller()?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(VelruError::new(
                    ErrorCode::NetworkTimeout,
                    "Timed out waiting for HTTP response headers",
                ));
            }

            let agent = ureq::AgentBuilder::new()
                .resolver(move |_: &str| Ok(addresses.clone()))
                .redirects(0)
                .timeout_connect(remaining)
                .timeout_read(remaining)
                .timeout_write(remaining)
                .build();
            let method = if matches!(kind, RequestKind::Probe) {
                "HEAD"
            } else {
                "GET"
            };
            let mut req = agent
                .request(method, current.as_str())
                .set("Accept-Encoding", "identity")
                .set("User-Agent", "velru/0.2");
            for (k, v) in extra_headers {
                req = req.set(k, v);
            }

            // Probes and metadata have an overall deadline, whereas ISO
            // bodies use the no-progress timeout and checkpoint protocol.
            if !matches!(kind, RequestKind::Stream) {
                req = req.timeout(remaining);
            }
            let resp = match req.call() {
                Ok(r) => r,
                Err(ureq::Error::Status(_code, r)) => r,
                Err(ureq::Error::Transport(t)) => return Err(Self::map_transport_err(t)),
            };

            let status = resp.status();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if hop == MAX_HTTP_REDIRECTS {
                    return Err(VelruError::new(
                        ErrorCode::PolicyRejected,
                        format!("Exceeded maximum HTTP redirects ({MAX_HTTP_REDIRECTS})"),
                    ));
                }
                let loc = resp.header("Location").ok_or_else(|| {
                    VelruError::new(
                        ErrorCode::NetworkOffline,
                        format!("Redirect HTTP {status} missing Location header"),
                    )
                })?;
                let next = current.join(loc).map_err(|_| {
                    VelruError::new(ErrorCode::PolicyRejected, "Invalid redirect Location URL")
                })?;
                use velru_core::policy::url_policy::microsoft_download_host;
                if microsoft_download_host(&current) && !microsoft_download_host(&next) {
                    return Err(VelruError::new(
                        ErrorCode::PolicyRejected,
                        "Microsoft ISO redirected outside approved download hosts",
                    ));
                }
                current = validate_redirect_url(next.as_str(), policy)?;
                continue;
            }
            return Ok((resp, current.into()));
        }

        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Exceeded maximum HTTP redirects",
        ))
    }

    fn connect_headers_cancellable(
        &self,
        url: &str,
        policy: &UrlPolicy,
        headers_owned: Vec<(String, String)>,
        deadline: Instant,
        sink: &dyn DownloadSink,
    ) -> Result<Option<(ureq::Response, String)>, VelruError> {
        if sink.is_cancelled() {
            return Ok(None);
        }
        let cloned = self.clone();
        let url_owned = url.to_string();
        let policy_owned = policy.clone();
        // Dropping the receiver's token stops a late redirect from opening another connection.
        let lifetime = Arc::new(());
        let caller = Arc::downgrade(&lifetime);
        let (hdr_tx, hdr_rx) = mpsc::sync_channel(1);
        self.spawn_worker(move || {
            let header_refs: Vec<(&str, &str)> = headers_owned
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let res = cloned.request_with_redirects(
                RequestKind::Stream,
                &url_owned,
                &policy_owned,
                &header_refs,
                deadline,
                caller,
            );
            let _ = hdr_tx.send(res);
        })?;

        loop {
            if sink.is_cancelled() {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(VelruError::new(
                    ErrorCode::NetworkTimeout,
                    "Timed out waiting for HTTP response headers",
                ));
            }
            match hdr_rx.recv_timeout(CANCEL_POLL_INTERVAL.min(remaining)) {
                Ok(_) if sink.is_cancelled() => return Ok(None),
                Ok(res) => return res.map(Some),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(VelruError::new(
                        ErrorCode::NetworkOffline,
                        "HTTP header worker disconnected unexpectedly",
                    ));
                }
            }
        }
    }

    fn stream_body_cancellable(
        &self,
        mut reader: Box<dyn Read + Send + Sync>,
        sink: &mut dyn DownloadSink,
        start_offset: u64,
        expected_total: Option<u64>,
        max_bytes: u64,
        active_etag: Option<String>,
    ) -> Result<StreamTransferOutcome, VelruError> {
        let remaining = expected_total
            .unwrap_or(max_bytes)
            .min(max_bytes)
            .saturating_sub(start_offset);
        let (chunk, count) = transfer_budget(self.chunk_bytes, remaining);
        let pool = allocate_pool(chunk, count)
            .or_else(|| allocate_pool(chunk.min(65536), count.min(2)))
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "Cannot allocate streaming buffers"))?;
        let mut slots = pool.len();
        let (free, available) = mpsc::sync_channel(slots);
        for buf in pool {
            free.send(buf).expect("receiver still local");
        }
        let (body_tx, body_rx) = mpsc::sync_channel(slots);
        let progress = Arc::new(Pipeline {
            received: AtomicU64::new(start_offset),
            written: AtomicU64::new(start_offset),
            durable: AtomicU64::new(start_offset),
        });
        *self.pipeline.lock().unwrap() = progress.clone();
        let ingress = progress.clone();
        let mut check = Instant::now();
        let mut target = slots;
        self.spawn_worker(move || {
            while let Ok(mut buf) = available.recv() {
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => {
                            let _ = body_tx.send(Ok(None));
                            return;
                        }
                        Ok(n) => {
                            ingress.received.fetch_add(n as u64, Ordering::Relaxed);
                            if body_tx.send(Ok(Some((buf, n)))).is_err() {
                                return;
                            }
                            break;
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                            ) =>
                        {
                            if body_tx.send(Err(e)).is_err() {
                                return;
                            }
                        }
                        Err(e) => {
                            let _ = body_tx.send(Err(e));
                            return;
                        }
                    }
                }
            }
        })?;
        let checkpoint = |sink: &mut dyn DownloadSink| -> Result<u64, VelruError> {
            let offset = sink.flush_checkpoint()?;
            progress.durable.store(offset, Ordering::Relaxed);
            Ok(offset)
        };
        let mut total_written = start_offset;
        let mut since_checkpoint = 0u64;
        let mut last_checkpoint = Instant::now();
        let mut last_data = Instant::now();
        let mut last_heartbeat = Instant::now();

        loop {
            if sink.is_cancelled() {
                drop(body_rx);
                let flushed = checkpoint(sink)?;
                return Ok(StreamTransferOutcome {
                    total_written_bytes: flushed,
                    strong_etag: active_etag,
                    completed: false,
                });
            }

            match body_rx.recv_timeout(CANCEL_POLL_INTERVAL) {
                Ok(Ok(None)) => break,
                Ok(Ok(Some((buffer, n)))) => {
                    let chunk = &buffer[..n];
                    let next_total = total_written.saturating_add(chunk.len() as u64);
                    if next_total > max_bytes {
                        drop(body_rx);
                        checkpoint(sink)?;
                        return Err(VelruError::new(
                            ErrorCode::PolicyRejected,
                            format!("Download exceeded max cap ({max_bytes} bytes)"),
                        ));
                    }
                    if let Some(exp) = expected_total {
                        if next_total > exp {
                            drop(body_rx);
                            checkpoint(sink)?;
                            return Err(VelruError::new(
                                ErrorCode::ImageHashMismatch,
                                format!(
                                    "Server sent more bytes ({next_total}) than declared ({exp})"
                                ),
                            ));
                        }
                    }
                    sink.write_chunk(chunk)?;
                    progress.written.store(next_total, Ordering::Relaxed);
                    if check.elapsed() >= Duration::from_secs(1) {
                        target = target.min(memory_budget(buffer.len()).1);
                        check = Instant::now();
                    }
                    if slots > target {
                        slots -= 1;
                    } else {
                        let _ = free.send(buffer);
                    }
                    last_data = Instant::now();
                    total_written = next_total;
                    sink.on_bytes_written(total_written);
                    last_heartbeat = Instant::now();
                    since_checkpoint = since_checkpoint.saturating_add(n as u64);
                    if since_checkpoint >= self.checkpoint_bytes
                        || (since_checkpoint > 0
                            && last_checkpoint.elapsed() >= self.checkpoint_max_elapsed)
                    {
                        let _ = checkpoint(sink)?;
                        since_checkpoint = 0;
                        last_checkpoint = Instant::now();
                        last_data = last_checkpoint;
                    }
                }
                Ok(Err(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    if last_data.elapsed() >= self.timeout {
                        drop(body_rx);
                        let flushed = checkpoint(sink)?;
                        return Err(VelruError::new(
                            ErrorCode::NetworkTimeout,
                            format!("Stream interrupted after {flushed} bytes: {e}"),
                        ));
                    }
                }
                Ok(Err(e)) => {
                    let err_code = Self::map_read_io_err(&e);
                    drop(body_rx);
                    // Propagate flush/sync error rather than fabricating durable offset.
                    let flushed = checkpoint(sink)?;
                    return Err(VelruError::new(
                        err_code,
                        format!("Stream interrupted after {flushed} bytes: {e}"),
                    ));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    drop(body_rx);
                    let flushed = checkpoint(sink)?;
                    return Err(VelruError::new(
                        ErrorCode::StreamInterrupted,
                        format!("Stream interrupted after {flushed} bytes: stream reader exited"),
                    ));
                }
            }

            if sink.is_cancelled() {
                drop(body_rx);
                let flushed = checkpoint(sink)?;
                return Ok(StreamTransferOutcome {
                    total_written_bytes: flushed,
                    strong_etag: active_etag,
                    completed: false,
                });
            }
            if since_checkpoint > 0 && last_checkpoint.elapsed() >= self.checkpoint_max_elapsed {
                let _ = checkpoint(sink)?;
                since_checkpoint = 0;
                last_checkpoint = Instant::now();
            }
            if last_heartbeat.elapsed() >= Duration::from_millis(250) {
                sink.on_bytes_written(total_written);
                last_heartbeat = Instant::now();
            }
            if last_data.elapsed() >= self.timeout {
                drop(body_rx);
                let flushed = checkpoint(sink)?;
                return Err(VelruError::new(
                    ErrorCode::NetworkTimeout,
                    format!("Stream timed out after {flushed} bytes waiting for body data"),
                ));
            }
        }

        let flushed = checkpoint(sink)?;
        if let Some(exp) = expected_total {
            if flushed != exp {
                return Err(VelruError::new(
                    ErrorCode::StreamInterrupted,
                    format!("Truncated transfer: flushed {flushed} of {exp} bytes"),
                ));
            }
        }

        Ok(StreamTransferOutcome {
            total_written_bytes: flushed,
            strong_etag: active_etag,
            completed: true,
        })
    }
}

impl HttpDownloadPort for LinuxHttpAdapter {
    fn stream_metrics(&self) -> (u64, u64, u64, u8) {
        let p = self.pipeline.lock().unwrap();
        let durable = p.durable.load(Ordering::Relaxed);
        let written = p.written.load(Ordering::Relaxed);
        (
            p.received.load(Ordering::Relaxed),
            written,
            durable,
            (self.workers.load(Ordering::Relaxed) * 100 / MAX_HTTP_WORKERS) as u8,
        )
    }

    fn rank_mirrors(&self, mirrors: &[String], policy: &UrlPolicy) -> Vec<String> {
        if mirrors.len() <= 1 {
            return mirrors.to_vec();
        }
        let probe_timeout = self.timeout.min(Duration::from_millis(1800));
        // DNS may outlive a socket timeout. Do not join a blocked resolver
        // or create a worker per catalogue entry. Leave capacity for the GET.
        let deadline = Instant::now() + probe_timeout;
        let lifetime = Arc::new(());
        let (tx, rx) = mpsc::sync_channel(MAX_HTTP_WORKERS);
        let mut scores = vec![Duration::MAX; mirrors.len()];
        for (index, url) in mirrors.iter().take(MAX_HTTP_WORKERS / 2).enumerate() {
            let http = self.clone();
            let tx = tx.clone();
            let url = url.clone();
            let policy = policy.clone();
            let caller = Arc::downgrade(&lifetime);
            let worker = self.spawn_worker(move || {
                let start = Instant::now();
                if http
                    .request_with_redirects(
                        RequestKind::Probe,
                        &url,
                        &policy,
                        &[],
                        deadline,
                        caller,
                    )
                    .is_ok_and(|(resp, _)| matches!(resp.status(), 200 | 206))
                {
                    let _ = tx.send((index, start.elapsed()));
                }
            });
            if worker.is_err() {
                break;
            }
        }
        drop(tx);
        while let Ok((index, elapsed)) =
            rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            scores[index] = elapsed;
        }
        // Stable order retains unprobed mirrors as fallbacks.
        let mut ranked: Vec<_> = mirrors.iter().enumerate().collect();
        ranked.sort_by_key(|(index, _)| scores[*index]);
        ranked.into_iter().map(|(_, url)| url.clone()).collect()
    }

    fn fetch_bounded_bytes(
        &self,
        url: &str,
        policy: &UrlPolicy,
        max_bytes: usize,
    ) -> Result<Vec<u8>, VelruError> {
        self.fetch_with_date(url, policy, max_bytes).map(|r| r.0)
    }

    fn fetch_with_date(
        &self,
        url: &str,
        policy: &UrlPolicy,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, Option<String>), VelruError> {
        let deadline = Instant::now() + self.timeout;
        let http = self.clone();
        let url = url.to_owned();
        let policy = policy.clone();
        let lifetime = Arc::new(());
        let caller = Arc::downgrade(&lifetime);
        let (tx, rx) = mpsc::sync_channel(1);
        self.spawn_worker(move || {
            let result = http
                .request_with_redirects(RequestKind::Metadata, &url, &policy, &[], deadline, caller)
                .and_then(|(resp, _)| {
                    let date = resp
                        .header("Date")
                        .filter(|d| d.len() == 29 && d.is_ascii() && d.ends_with(" GMT"))
                        .map(str::to_owned);
                    Self::read_metadata(resp, max_bytes).map(|bytes| (bytes, date))
                });
            let _ = tx.send(result);
        })?;
        rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| {
                VelruError::new(
                    ErrorCode::NetworkTimeout,
                    "Metadata request did not complete",
                )
            })?
    }

    fn download_stream(
        &self,
        url: &str,
        policy: &UrlPolicy,
        plan: &ResumePlan,
        expected_size: Option<u64>,
        max_bytes: u64,
        on_disk_bytes: u64,
        sink: &mut dyn DownloadSink,
    ) -> Result<StreamTransferOutcome, VelruError> {
        let mut headers_owned: Vec<(String, String)> = Vec::new();
        let preserved_etag = match plan {
            ResumePlan::ResumeRange {
                offset,
                if_range_etag,
            } => {
                headers_owned.push(("Range".to_string(), format!("bytes={offset}-")));
                headers_owned.push(("If-Range".to_string(), if_range_etag.clone()));
                Some(if_range_etag.clone())
            }
            _ => None,
        };

        let header_deadline = Instant::now() + self.timeout;
        let Some((resp, final_url)) =
            self.connect_headers_cancellable(url, policy, headers_owned, header_deadline, sink)?
        else {
            return Ok(StreamTransferOutcome {
                total_written_bytes: on_disk_bytes,
                strong_etag: preserved_etag,
                completed: false,
            });
        };
        let active_source = redact_url_for_log(&final_url);
        let status = resp.status();
        if url::Url::parse(url)
            .is_ok_and(|u| velru_core::policy::url_policy::microsoft_download_host(&u))
        {
            validate_windows_response(status, resp.header("Content-Type"))?;
        }
        let resp_etag = resp.header("ETag").map(str::to_string);
        let content_range = resp.header("Content-Range").map(str::to_string);
        let content_length = resp
            .header("Content-Length")
            .and_then(|s| s.trim().parse::<u64>().ok());

        let action = evaluate_http_response(
            plan,
            status,
            resp_etag.as_deref(),
            content_range.as_deref(),
            content_length,
            expected_size,
            on_disk_bytes,
        )?;

        let declared = match &action {
            HttpResponseAction::TruncateAndWriteFromZero { expected_total, .. }
            | HttpResponseAction::AppendFromOffset { expected_total, .. } => *expected_total,
            HttpResponseAction::AlreadyCompleteVerify => None,
        };
        if declared.is_some_and(|n| n > max_bytes) {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                format!("Download exceeded max cap ({max_bytes} bytes)"),
            ));
        }
        let (start_offset, expected_total, active_etag) = match action {
            HttpResponseAction::AlreadyCompleteVerify => {
                return Ok(StreamTransferOutcome {
                    total_written_bytes: on_disk_bytes,
                    strong_etag: resp_etag,
                    completed: true,
                });
            }
            HttpResponseAction::TruncateAndWriteFromZero {
                expected_total,
                strong_etag,
            } => {
                let reason = matches!(plan, ResumePlan::ResumeRange { offset, .. } if *offset > 0)
                    .then_some(
                        "Server returned full HTTP 200 instead of 206 range; restarted from 0",
                    );
                sink.prepare_fresh()?;
                sink.on_response_accepted(
                    0,
                    expected_total,
                    strong_etag.as_deref(),
                    reason,
                    Some(&active_source),
                )?;
                (0u64, expected_total, strong_etag)
            }
            HttpResponseAction::AppendFromOffset {
                offset,
                expected_total,
                strong_etag,
            } => {
                sink.on_response_accepted(
                    offset,
                    expected_total,
                    strong_etag.as_deref(),
                    None,
                    Some(&active_source),
                )?;
                sink.prepare_append(offset)?;
                (offset, expected_total, strong_etag)
            }
        };

        self.stream_body_cancellable(
            resp.into_reader(),
            sink,
            start_offset,
            expected_total,
            max_bytes,
            active_etag,
        )
    }
}

#[cfg(test)]
mod worker_tests {
    use super::*;

    #[test]
    fn memory_pressure_reduces_pool() {
        assert_eq!(transfer_budget(CHUNK_BYTES, 100), (100, 1));
        assert_eq!(transfer_budget(CHUNK_BYTES, 0), (1, 1));
        assert_eq!(pool_size(None, None, CHUNK_BYTES), (65536, 2));
        assert_eq!(pool_size(Some(5000000), Some(11.), CHUNK_BYTES), (65536, 2));
        for chunk in [4096, 65536, 262144, 1048576, usize::MAX] {
            let (bytes, count) = pool_size(Some(5000000), Some(0.), chunk);
            assert!(bytes * count <= MAX_POOL && count >= 2);
        }
    }
    #[test]
    fn detached_workers_share_budget_and_release_on_exit() {
        let http = LinuxHttpAdapter::default();
        let mut releases = Vec::new();
        for _ in 0..MAX_HTTP_WORKERS {
            let (tx, rx) = mpsc::channel::<()>();
            releases.push(tx);
            http.clone()
                .spawn_worker(move || {
                    let _ = rx.recv();
                })
                .unwrap();
        }
        assert_eq!(
            http.spawn_worker(|| {}).unwrap_err().code,
            ErrorCode::NetworkTimeout
        );
        drop(releases);
        let start = Instant::now();
        while http.workers.load(Ordering::Relaxed) != 0 {
            assert!(start.elapsed() < Duration::from_secs(2));
            thread::sleep(Duration::from_millis(5));
        }
        http.spawn_worker(|| {}).unwrap();
    }
}
