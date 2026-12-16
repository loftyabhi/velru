//! Streaming HTTPS client adapter using `ureq` + `rustls` with manual redirect & DNS validation (`P3-02`, `P3-03`).

use std::error::Error as _;
use std::io::Read;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::{mpsc, Arc, Weak};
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

const CHUNK_BYTES: usize = 256 * 1024;
const CHECKPOINT_INTERVAL_BYTES: u64 = 16 * 1024 * 1024;
const CHECKPOINT_INTERVAL_MAX_ELAPSED: Duration = Duration::from_secs(5);
const STREAM_READAHEAD_CHUNKS: usize = 8;
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Production HTTPS client enforcing TLS certificate validation, bounded buffers, and strict redirect control.
#[derive(Debug, Clone)]
pub struct LinuxHttpAdapter {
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
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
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

    fn open_with_redirects(
        &self,
        initial_url: &str,
        policy: &UrlPolicy,
        extra_headers: &[(&str, &str)],
    ) -> Result<(ureq::Response, String), VelruError> {
        let deadline = Instant::now() + self.timeout;
        self.request_with_redirects("GET", initial_url, policy, extra_headers, deadline, None)
    }

    fn request_with_redirects(
        &self,
        method: &str,
        initial_url: &str,
        policy: &UrlPolicy,
        extra_headers: &[(&str, &str)],
        deadline: Instant,
        caller: Option<Weak<()>>,
    ) -> Result<(ureq::Response, String), VelruError> {
        let mut current = validate_url(initial_url, policy)?;
        let check_caller = || {
            if caller
                .as_ref()
                .is_some_and(|token| token.strong_count() == 0)
            {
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
            let mut req = agent
                .request(method, current.as_str())
                .set("Accept-Encoding", "identity")
                .set("User-Agent", "velru/0.2");
            for (k, v) in extra_headers {
                req = req.set(k, v);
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
        thread::spawn(move || {
            let header_refs: Vec<(&str, &str)> = headers_owned
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let res = cloned.request_with_redirects(
                "GET",
                &url_owned,
                &policy_owned,
                &header_refs,
                deadline,
                Some(caller),
            );
            let _ = hdr_tx.send(res);
        });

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
        let chunk_bytes = self.chunk_bytes;
        let (body_tx, body_rx) =
            mpsc::sync_channel::<Result<Option<Vec<u8>>, std::io::Error>>(STREAM_READAHEAD_CHUNKS);
        thread::spawn(move || loop {
            let mut buf = vec![0u8; chunk_bytes];
            match reader.read(&mut buf) {
                Ok(0) => {
                    let _ = body_tx.send(Ok(None));
                    break;
                }
                Ok(n) => {
                    buf.truncate(n);
                    if body_tx.send(Ok(Some(buf))).is_err() {
                        break;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    if body_tx.send(Err(e)).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = body_tx.send(Err(e));
                    break;
                }
            }
        });

        let mut total_written = start_offset;
        let mut since_checkpoint = 0u64;
        let mut last_checkpoint = Instant::now();
        let mut last_data = Instant::now();
        let mut last_heartbeat = Instant::now();

        loop {
            if sink.is_cancelled() {
                drop(body_rx);
                let flushed = sink.flush_checkpoint()?;
                return Ok(StreamTransferOutcome {
                    total_written_bytes: flushed,
                    strong_etag: active_etag,
                    completed: false,
                });
            }

            match body_rx.recv_timeout(CANCEL_POLL_INTERVAL) {
                Ok(Ok(None)) => break,
                Ok(Ok(Some(chunk))) => {
                    last_data = Instant::now();
                    let next_total = total_written.saturating_add(chunk.len() as u64);
                    if next_total > max_bytes {
                        drop(body_rx);
                        sink.flush_checkpoint()?;
                        return Err(VelruError::new(
                            ErrorCode::PolicyRejected,
                            format!("Download exceeded max cap ({max_bytes} bytes)"),
                        ));
                    }
                    if let Some(exp) = expected_total {
                        if next_total > exp {
                            drop(body_rx);
                            sink.flush_checkpoint()?;
                            return Err(VelruError::new(
                                ErrorCode::ImageHashMismatch,
                                format!(
                                    "Server sent more bytes ({next_total}) than declared ({exp})"
                                ),
                            ));
                        }
                    }
                    sink.write_chunk(&chunk)?;
                    total_written = next_total;
                    sink.on_bytes_written(total_written);
                    last_heartbeat = Instant::now();
                    since_checkpoint = since_checkpoint.saturating_add(chunk.len() as u64);
                    if since_checkpoint >= self.checkpoint_bytes
                        || (since_checkpoint > 0
                            && last_checkpoint.elapsed() >= self.checkpoint_max_elapsed)
                    {
                        let _ = sink.flush_checkpoint()?;
                        since_checkpoint = 0;
                        last_checkpoint = Instant::now();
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
                        let flushed = sink.flush_checkpoint()?;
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
                    let flushed = sink.flush_checkpoint()?;
                    return Err(VelruError::new(
                        err_code,
                        format!("Stream interrupted after {flushed} bytes: {e}"),
                    ));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    drop(body_rx);
                    let flushed = sink.flush_checkpoint()?;
                    return Err(VelruError::new(
                        ErrorCode::StreamInterrupted,
                        format!("Stream interrupted after {flushed} bytes: stream reader exited"),
                    ));
                }
            }

            if sink.is_cancelled() {
                drop(body_rx);
                let flushed = sink.flush_checkpoint()?;
                return Ok(StreamTransferOutcome {
                    total_written_bytes: flushed,
                    strong_etag: active_etag,
                    completed: false,
                });
            }
            if since_checkpoint > 0 && last_checkpoint.elapsed() >= self.checkpoint_max_elapsed {
                let _ = sink.flush_checkpoint()?;
                since_checkpoint = 0;
                last_checkpoint = Instant::now();
            }
            if last_heartbeat.elapsed() >= Duration::from_millis(250) {
                sink.on_bytes_written(total_written);
                last_heartbeat = Instant::now();
            }
            if last_data.elapsed() >= self.timeout {
                drop(body_rx);
                let flushed = sink.flush_checkpoint()?;
                return Err(VelruError::new(
                    ErrorCode::NetworkTimeout,
                    format!("Stream timed out after {flushed} bytes waiting for body data"),
                ));
            }
        }

        let flushed = sink.flush_checkpoint()?;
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
    fn rank_mirrors(&self, mirrors: &[String], policy: &UrlPolicy) -> Vec<String> {
        if mirrors.len() <= 1 {
            return mirrors.to_vec();
        }
        let probe_timeout = self.timeout.min(Duration::from_millis(1800));
        let mut scored: Vec<(usize, u128, String)> = Vec::with_capacity(mirrors.len());
        std::thread::scope(|scope| {
            let handles: Vec<_> = mirrors
                .iter()
                .enumerate()
                .map(|(idx, mirror)| {
                    scope.spawn(move || {
                        let started = std::time::Instant::now();
                        let ok = self
                            .request_with_redirects(
                                "HEAD",
                                mirror,
                                policy,
                                &[],
                                Instant::now() + probe_timeout,
                                None,
                            )
                            .is_ok_and(|(resp, _)| matches!(resp.status(), 200 | 206));
                        let rtt = if ok {
                            started.elapsed().as_micros()
                        } else {
                            u128::MAX
                        };
                        (idx, rtt, mirror.clone())
                    })
                })
                .collect();
            for handle in handles {
                if let Ok(item) = handle.join() {
                    scored.push(item);
                }
            }
        });
        scored.sort_by_key(|(idx, rtt, _)| (*rtt, *idx));
        scored.into_iter().map(|(_, _, url)| url).collect()
    }

    fn fetch_bounded_bytes(
        &self,
        url: &str,
        policy: &UrlPolicy,
        max_bytes: usize,
    ) -> Result<Vec<u8>, VelruError> {
        let (resp, _) = self.open_with_redirects(url, policy, &[])?;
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
            .take((max_bytes + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| VelruError::new(ErrorCode::NetworkOffline, format!("Read error: {e}")))?;
        if buf.len() > max_bytes {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                format!("Metadata response exceeded {max_bytes} bytes"),
            ));
        }
        Ok(buf)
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
