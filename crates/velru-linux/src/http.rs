//! Streaming HTTPS client adapter using `ureq` + `rustls` with manual redirect & DNS validation (`P3-02`, `P3-03`).

use std::io::Read;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;

use url::Url;

use velru_core::download::{evaluate_http_response, HttpResponseAction, ResumePlan};
use velru_core::error::{ErrorCode, VelruError};
use velru_core::policy::{
    validate_redirect_url, validate_resolved_ips, validate_url, UrlPolicy, MAX_HTTP_REDIRECTS,
};
use velru_core::ports::{DownloadSink, HttpDownloadPort, StreamTransferOutcome};

const CHUNK_BYTES: usize = 64 * 1024;
const CHECKPOINT_INTERVAL_BYTES: u64 = 4 * 1024 * 1024;

/// Production HTTPS client enforcing TLS certificate validation, bounded buffers, and strict redirect control.
#[derive(Debug, Clone)]
pub struct LinuxHttpAdapter {
    timeout: Duration,
}

impl Default for LinuxHttpAdapter {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
        }
    }
}

impl LinuxHttpAdapter {
    pub fn with_timeout(timeout: Duration) -> Self {
        Self { timeout }
    }

    fn resolve_and_check(&self, url: &Url, policy: &UrlPolicy) -> Result<(), VelruError> {
        let host = url
            .host_str()
            .ok_or_else(|| VelruError::new(ErrorCode::PolicyRejected, "Missing URL host"))?;
        let port = url.port_or_known_default().unwrap_or(443);
        let addrs: Vec<IpAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::NetworkOffline,
                    format!("DNS resolution failed for {host}: {e}"),
                )
            })?
            .map(|sa| sa.ip())
            .collect();
        validate_resolved_ips(&addrs, policy)
    }

    fn map_transport_err(err: ureq::Transport) -> VelruError {
        let msg = err.to_string();
        let lower = msg.to_ascii_lowercase();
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
        } else {
            VelruError::new(ErrorCode::NetworkOffline, format!("Network error: {msg}"))
        }
    }

    fn open_with_redirects(
        &self,
        initial_url: &str,
        policy: &UrlPolicy,
        extra_headers: &[(&str, &str)],
    ) -> Result<ureq::Response, VelruError> {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(self.timeout)
            .timeout_read(self.timeout)
            .timeout_write(self.timeout)
            .build();

        let mut current = validate_url(initial_url, policy)?;
        for hop in 0..=MAX_HTTP_REDIRECTS {
            self.resolve_and_check(&current, policy)?;
            let mut req = agent
                .get(current.as_str())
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
            return Ok(resp);
        }

        Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Exceeded maximum HTTP redirects",
        ))
    }
}

impl HttpDownloadPort for LinuxHttpAdapter {
    fn fetch_bounded_bytes(
        &self,
        url: &str,
        policy: &UrlPolicy,
        max_bytes: usize,
    ) -> Result<Vec<u8>, VelruError> {
        let resp = self.open_with_redirects(url, policy, &[])?;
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
        let mut headers_owned: Vec<(&str, String)> = Vec::new();
        if let ResumePlan::ResumeRange {
            offset,
            if_range_etag,
        } = plan
        {
            headers_owned.push(("Range", format!("bytes={offset}-")));
            headers_owned.push(("If-Range", if_range_etag.clone()));
        }
        let header_refs: Vec<(&str, &str)> = headers_owned
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect();

        let resp = self.open_with_redirects(url, policy, &header_refs)?;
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
                sink.prepare_fresh()?;
                (0u64, expected_total, strong_etag)
            }
            HttpResponseAction::AppendFromOffset {
                offset,
                expected_total,
                strong_etag,
            } => {
                sink.prepare_append(offset)?;
                (offset, expected_total, strong_etag)
            }
        };

        let mut reader = resp.into_reader();
        let mut buf = [0u8; CHUNK_BYTES];
        let mut total_written = start_offset;
        let mut since_checkpoint = 0u64;

        loop {
            if sink.is_cancelled() {
                let flushed = sink.flush_checkpoint()?;
                return Ok(StreamTransferOutcome {
                    total_written_bytes: flushed,
                    strong_etag: active_etag,
                    completed: false,
                });
            }
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let next_total = total_written.saturating_add(n as u64);
                    if next_total > max_bytes {
                        let _ = sink.flush_checkpoint();
                        return Err(VelruError::new(
                            ErrorCode::PolicyRejected,
                            format!("Download exceeded max cap ({max_bytes} bytes)"),
                        ));
                    }
                    if let Some(exp) = expected_total {
                        if next_total > exp {
                            let _ = sink.flush_checkpoint();
                            return Err(VelruError::new(
                                ErrorCode::ImageHashMismatch,
                                format!(
                                    "Server sent more bytes ({next_total}) than declared ({exp})"
                                ),
                            ));
                        }
                    }
                    sink.write_chunk(&buf[..n])?;
                    total_written = next_total;
                    since_checkpoint = since_checkpoint.saturating_add(n as u64);
                    if since_checkpoint >= CHECKPOINT_INTERVAL_BYTES {
                        let _ = sink.flush_checkpoint()?;
                        since_checkpoint = 0;
                    }
                }
                Err(e) => {
                    let flushed = sink.flush_checkpoint().unwrap_or(total_written);
                    return Err(VelruError::new(
                        ErrorCode::NetworkOffline,
                        format!("Stream interrupted after {flushed} bytes: {e}"),
                    ));
                }
            }
        }

        let flushed = sink.flush_checkpoint()?;
        if let Some(exp) = expected_total {
            if flushed != exp {
                return Err(VelruError::new(
                    ErrorCode::NetworkOffline,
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
