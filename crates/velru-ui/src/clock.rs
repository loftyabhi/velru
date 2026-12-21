//! Display only. Never feed the remote estimate to TLS, expiry or transfer logic.
use crate::{AppData, AppWindow};
use slint::ComponentHandle;
use std::{
    process::Command,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

static SYNCED: Mutex<Option<Instant>> = Mutex::new(None);

pub(crate) fn sync_live() -> bool {
    // No arguments, paths or time values are supplied by the UI.
    std::path::Path::new("/etc/velru-build").is_file()
        && Command::new("/usr/bin/systemctl")
            .args(["--no-ask-password", "start", "velru-time.service"])
            .status()
            .is_ok_and(|s| s.success())
}

pub(crate) fn synced() {
    if let Ok(mut t) = SYNCED.lock() {
        *t = Some(Instant::now());
    }
}

static SAMPLE: Mutex<Option<(i64, Instant)>> = Mutex::new(None);
const TTL: Duration = Duration::from_secs(7 * 3600);

pub(crate) fn observe(date: Option<&str>) {
    if let Some(stamp) = date.and_then(|d| chrono::DateTime::parse_from_rfc2822(d).ok()) {
        if let Ok(mut sample) = SAMPLE.lock() {
            *sample = Some((stamp.timestamp(), Instant::now()));
        }
    }
}

fn display_time(zone: &str, twelve: bool, stamp: i64) -> Option<String> {
    let mut date = Command::new("/usr/bin/date");
    date.env("LC_ALL", "C");
    if zone != "System" {
        if !zone
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'/')
            || zone.starts_with('/')
            || !std::path::Path::new("/usr/share/zoneinfo")
                .join(zone)
                .is_file()
        {
            return None;
        }
        date.env("TZ", zone);
    }
    let out = date
        .arg(format!("--date=@{stamp}"))
        .arg(if twelve { "+%-I:%M %p %Z" } else { "+%H:%M %Z" })
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn read_clock(zone: &str, twelve: bool, offline: bool) -> (String, String) {
    let sample = SAMPLE.lock().ok().and_then(|s| *s);
    let recent = SYNCED
        .lock()
        .ok()
        .and_then(|s| *s)
        .is_some_and(|t| t.elapsed() < TTL);
    let (stamp, status) = match sample {
        _ if recent => (
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64,
            if offline {
                "Offline · System time previously synchronized"
            } else {
                "System clock synchronized via NTS"
            },
        ),
        Some((stamp, at)) if !offline && at.elapsed() < TTL => (
            stamp + at.elapsed().as_secs() as i64,
            "Estimated time from catalogue HTTPS · System clock unconfirmed",
        ),
        _ => (
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64,
            if offline {
                "Offline · System time, accuracy unknown"
            } else if sample.is_some() {
                "Sync stale · Using system time"
            } else {
                "System time · Awaiting catalogue sync"
            },
        ),
    };
    match display_time(zone, twelve, stamp) {
        Some(t) => (t, status.into()),
        None => (
            display_time("UTC", twelve, stamp).unwrap_or_else(|| "—".into()),
            "Local time unavailable · UTC fallback".into(),
        ),
    }
}

pub fn start(window: &AppWindow) -> slint::Timer {
    let timer = slint::Timer::default();
    let weak = window.as_weak();
    let (tx, rx) = std::sync::mpsc::sync_channel::<(String, bool, bool)>(1);
    let ui = weak.clone();
    std::thread::spawn(move || {
        while let Ok((zone, twelve, offline)) = rx.recv() {
            let (label, status) = read_clock(&zone, twelve, offline);
            if ui
                .upgrade_in_event_loop(move |w| {
                    let data = w.global::<AppData>();
                    data.set_clock_label(label.into());
                    data.set_clock_status(status.into());
                })
                .is_err()
            {
                break;
            }
        }
    });
    let mut last = None;
    let mut due = Instant::now();
    let mut tick = move || {
        if let Some(w) = weak.upgrade() {
            let d = w.global::<AppData>();
            let prefs = (
                d.get_clock_zone().to_string(),
                d.get_clock_12h(),
                d.get_network_state() == "Offline",
            );
            if (last.as_ref() != Some(&prefs) || Instant::now() >= due)
                && tx.try_send(prefs.clone()).is_ok()
            {
                last = Some(prefs);
                due = Instant::now() + Duration::from_secs(5);
            }
        }
    };
    tick();
    timer.start(slint::TimerMode::Repeated, Duration::from_secs(1), tick);
    timer
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timezone_dst_and_offline() {
        assert_eq!(
            display_time("Asia/Kolkata", true, 0).unwrap(),
            "5:30 AM IST"
        );
        assert_eq!(display_time("UTC", false, 0).unwrap(), "00:00 UTC");
        assert_eq!(
            display_time("America/New_York", false, 0).unwrap(),
            "19:00 EST"
        );
        assert_eq!(
            display_time("America/New_York", false, 15638400).unwrap(),
            "20:00 EDT"
        );
        assert!(display_time("../etc", false, 0).is_none());
        observe(Some("Thu, 01 Jan 1970 00:00:00 GMT"));
        assert_eq!(read_clock("UTC", false, false).0, "00:00 UTC");
        assert!(read_clock("UTC", false, true).1.starts_with("Offline"));
    }
}
