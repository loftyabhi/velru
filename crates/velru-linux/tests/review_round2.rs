#![cfg(target_os = "linux")]
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use velru_core::download::ResumePlan;
use velru_core::error::VelruError;
use velru_core::policy::UrlPolicy;
use velru_core::ports::{DownloadSink, HttpDownloadPort};
use velru_linux::LinuxHttpAdapter;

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
fn delayed_headers() {
    for ms in [100, 850] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/test.iso", l.local_addr().unwrap());
        let t = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0; 2048];
            assert!(s.read(&mut b).unwrap() > 0);
            thread::sleep(Duration::from_millis(ms));
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc");
        });
        let mut sink = PartSink::new(unique_dir("delay").join("stream.part"));
        let start = std::time::Instant::now();
        let result = LinuxHttpAdapter::default().download_stream(
            &url,
            &UrlPolicy::TestLoopbackOnly,
            &ResumePlan::FreshStart,
            Some(3),
            1024,
            0,
            &mut sink,
        );
        println!(
            "{ms}ms header delay, elapsed {:?}, result {:?}",
            start.elapsed(),
            result.as_ref().map(|r| r.completed)
        );
        t.join().unwrap();
        assert!(result.unwrap().completed);
    }
}

#[test]
fn cancel_during_activation() {
    if std::env::var_os("VELRU_REVIEW_CHILD").is_some() {
        assert_eq!(
            std::env::var_os("PATH").unwrap(),
            std::env::current_dir().unwrap().as_os_str()
        );
        assert!(fs::read_to_string("nmcli")
            .unwrap()
            .contains("echo late >> log"));
        run_activation();
        return;
    }
    let dir = unique_dir("wifi-cancel");
    fs::write(
        dir.join("nmcli"),
        r#"#!/bin/sh
shift 2
case "$*" in
 *radio*) echo enabled ;;
 *"wifi list"*) echo ':Public:90:--' ;;
 "connection add "*)
   echo add >> log
   while [ "$1" != connection.uuid ]; do shift; done
   echo "$2" > uuid
   # Both streams exceed a typical pipe capacity.
   /usr/bin/head -c 140000 /dev/zero
   /usr/bin/head -c 140000 /dev/zero >&2 ;;
 "connection up "*)
   echo up >> log
   if [ ! -f started ]; then
       echo x > started
       /bin/sleep 0.5
       echo late >> log
   fi ;;
 "connection delete uuid "*)
   read -r id < uuid
   [ "$4" = "$id" ] || exit 3
   echo delete >> log ;;
 "connection delete "*) echo wrong-profile >> log; exit 4 ;;
 "-g UUID connection show") echo unrelated-uuid ;;
 "-g UUID connection show --active")
    # A previously accepted operation is still visible once after deletion.
    if [ ! -f checked ]; then /bin/cat uuid; echo yes > checked; fi ;;
 *) exit 2 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(dir.join("nmcli"), fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink("/usr/bin/timeout", dir.join("timeout")).unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("cancel_during_activation")
        .arg("--nocapture")
        .current_dir(&dir)
        .env("PATH", &dir)
        .env("VELRU_REVIEW_CHILD", "1")
        .env("USER", "tester")
        .status()
        .unwrap();
    assert!(result.success());
}
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use velru_linux::LinuxNetworkAdapter;
fn run_activation() {
    let cancel = Arc::new(AtomicBool::new(false));
    let c = cancel.clone();
    let t = thread::spawn(move || {
        LinuxNetworkAdapter.connect_wifi_cancellable("Public", String::new(), &c)
    });
    for _ in 0..200 {
        if fs::metadata("started").is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(fs::metadata("started").is_ok());
    cancel.store(true, Ordering::SeqCst);
    let err = t.join().unwrap().unwrap_err();
    assert_eq!(err.code, velru_core::error::ErrorCode::CommitInterrupted);
    assert!(!err.message.contains("could not be verified"));
    let first_id = fs::read_to_string("uuid").unwrap();
    LinuxNetworkAdapter
        .connect_wifi("Public", String::new())
        .unwrap();
    assert_ne!(fs::read_to_string("uuid").unwrap(), first_id);
    LinuxNetworkAdapter.disconnect_wifi_or_offline().unwrap();
    LinuxNetworkAdapter.disconnect_wifi_or_offline().unwrap();
    thread::sleep(Duration::from_millis(750));
    assert_eq!(
        fs::read_to_string("log").unwrap(),
        "add\nup\ndelete\ndelete\nadd\nup\ndelete\n"
    );
}
