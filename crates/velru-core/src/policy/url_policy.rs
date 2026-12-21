//! URL safety policy (`P3-02`, `P3-06`, `S-09`, `S-11`).
//!
//! Enforces HTTPS, forbids embedded credentials, blocks private/loopback/link-local targets in
//! production mode, and redacts query/fragment tokens from logs.

use std::net::{IpAddr, Ipv4Addr};

use url::Url;

use crate::error::{ErrorCode, VelruError};

/// Hard maximum download cap for unverified/custom URLs (16 GiB).
pub const MAX_CUSTOM_IMAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Reserved headroom left on the USB data partition beyond image + metadata overhead (256 MiB).
pub const DEFAULT_USB_RESERVE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum HTTP redirect hops followed per transfer.
pub const MAX_HTTP_REDIRECTS: usize = 5;

/// Policy governing allowed download endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlPolicy {
    /// Curated catalogue downloads: HTTPS only + exact host allowlist + no mutable `latest` paths.
    CuratedMirrors { allowed_hosts: Vec<String> },
    /// Advanced custom URL import: HTTPS only + no credentials + no loopback/private/link-local targets.
    StrictPublicHttps,
    /// Integration-test-only policy allowing local HTTP/HTTPS fixtures bound to `127.0.0.1` / `::1`.
    TestLoopbackOnly,
}

/// Return true if an IP address is loopback, private, link-local, unspecified, or multicast.
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_non_public_v4(mapped);
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg0 & 0xffc0) == 0xfe80 // Link-local fe80::/10
        }
    }
}

fn is_non_public_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
}

fn is_forbidden_hostname(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".home.arpa")
}

fn has_latest_path_segment(parsed: &Url) -> bool {
    parsed
        .path_segments()
        .map(|mut segs| segs.any(|s| s.eq_ignore_ascii_case("latest")))
        .unwrap_or(false)
}

/// Validate a redirect target URL derived from an already-validated endpoint.
///
/// For `CuratedMirrors`, initial requests must match the curated mirror host allowlist, while
/// HTTP 301/302/303/307/308 redirect hops (commonly used by `cdimage.debian.org`, `kernel.org`,
/// and Fedora geo-mirrors) are allowed to target any public HTTPS host without `/latest` segments.
pub fn validate_redirect_url(raw: &str, policy: &UrlPolicy) -> Result<Url, VelruError> {
    match policy {
        UrlPolicy::CuratedMirrors { .. } => {
            let parsed = validate_url(raw, &UrlPolicy::StrictPublicHttps)?;
            if has_latest_path_segment(&parsed) {
                return Err(VelruError::new(
                    ErrorCode::PolicyRejected,
                    "Mutable 'latest' URL paths are forbidden in curated catalogue",
                ));
            }
            Ok(parsed)
        }
        other => validate_url(raw, other),
    }
}

/// Parse and validate a URL against the active [`UrlPolicy`].
pub fn validate_url(raw: &str, policy: &UrlPolicy) -> Result<Url, VelruError> {
    if raw.is_empty() || raw.len() > 2048 {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Download URL length is invalid",
        ));
    }
    let parsed = Url::parse(raw).map_err(|e| {
        VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Invalid URL syntax: {e}"),
        )
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Embedded URL username/password credentials are forbidden",
        ));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| VelruError::new(ErrorCode::PolicyRejected, "URL is missing a host"))?;

    match policy {
        UrlPolicy::TestLoopbackOnly => {
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(VelruError::new(
                    ErrorCode::PolicyRejected,
                    "Test loopback URL must use http or https",
                ));
            }
            let ip: IpAddr = host.trim_matches(['[', ']']).parse().map_err(|_| {
                VelruError::new(
                    ErrorCode::PolicyRejected,
                    "TestLoopbackOnly requires numeric loopback IP",
                )
            })?;
            if !ip.is_loopback() {
                return Err(VelruError::new(
                    ErrorCode::PolicyRejected,
                    "TestLoopbackOnly rejects non-loopback addresses",
                ));
            }
            return Ok(parsed);
        }
        UrlPolicy::CuratedMirrors { allowed_hosts } => {
            if parsed.scheme() != "https" {
                return Err(VelruError::new(
                    ErrorCode::TlsInvalid,
                    format!("Refusing non-HTTPS URL scheme {:?}", parsed.scheme()),
                ));
            }
            let lower_host = host.to_ascii_lowercase();
            if !allowed_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(&lower_host))
            {
                return Err(VelruError::new(
                    ErrorCode::PolicyRejected,
                    format!("Host {lower_host:?} is not in curated mirror allowlist"),
                ));
            }
            if has_latest_path_segment(&parsed) {
                return Err(VelruError::new(
                    ErrorCode::PolicyRejected,
                    "Mutable 'latest' URL paths are forbidden in curated catalogue",
                ));
            }
        }
        UrlPolicy::StrictPublicHttps => {
            if parsed.scheme() != "https" {
                return Err(VelruError::new(
                    ErrorCode::TlsInvalid,
                    format!(
                        "Refusing non-HTTPS scheme {:?}; custom imports require HTTPS",
                        parsed.scheme()
                    ),
                ));
            }
        }
    }

    if is_forbidden_hostname(host) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            format!("Refusing internal/loopback hostname {host:?}"),
        ));
    }
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                format!("Refusing non-public IP literal {ip}"),
            ));
        }
    }

    Ok(parsed)
}

/// Validate resolved DNS IP addresses before initiating network connections (§7.2).
pub fn validate_resolved_ips(ips: &[IpAddr], policy: &UrlPolicy) -> Result<(), VelruError> {
    if matches!(policy, UrlPolicy::TestLoopbackOnly) {
        return Ok(());
    }
    if ips.is_empty() {
        return Err(VelruError::new(
            ErrorCode::NetworkOffline,
            "DNS resolution returned no addresses",
        ));
    }
    for ip in ips {
        if is_non_public_ip(*ip) {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                format!("DNS resolved to forbidden non-public IP {ip}"),
            ));
        }
    }
    Ok(())
}

/// Validate a Wi-Fi SSID before invoking NetworkManager (`P9-03`).
pub fn validate_wifi_ssid(raw: &str) -> Result<String, VelruError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(VelruError::new(
            ErrorCode::PolicyRejected,
            "Wi-Fi SSID must be 1..=32 bytes without control characters",
        ));
    }
    Ok(trimmed.to_string())
}

/// Return canonical scheme+host+port origin string for validator origin pinning (`#32`).
pub fn origin_key(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port = parsed.port_or_known_default().unwrap_or(443);
    Some(format!("{}://{host}:{port}", parsed.scheme()))
}

/// Strip credentials, query strings, and fragments before writing a URL to state or logs (`S-11`).
pub fn redact_url_for_log(raw: &str) -> String {
    let Ok(mut u) = Url::parse(raw) else {
        return "<invalid-url>".to_string();
    };
    let _ = u.set_username("");
    let _ = u.set_password(None);
    u.set_query(None);
    u.set_fragment(None);
    u.to_string()
}

/// Restrict temporary Microsoft image URLs and every redirect to official download hosts.
pub fn microsoft_download_host(u: &Url) -> bool {
    u.scheme() == "https"
        && matches!(
            u.host_str(),
            Some(
                "software.download.prss.microsoft.com"
                    | "software-download.microsoft.com"
                    | "download.microsoft.com"
            )
        )
        && u.port().is_none()
}
