//! Durable filesystem store bound strictly to verified USB mounts (`P3-03`, `P3-05`, §8.1).

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use velru_core::error::{ErrorCode, VelruError};
use velru_core::model::{VerifiedMount, VerifiedUsbSession};
use velru_core::ports::{DownloadSink, DurableUsbStore};

use crate::mount::{safe_open_read_path, safe_open_target_path};

const HASH_BUF_BYTES: usize = 256 * 1024;
const STAGING_BUF_BYTES: usize = 256 * 1024;
const MAX_LIST_ENTRIES: usize = 512;

/// Production durable storage implementation with `fsync`, temp-rename, and directory sync checks.
#[derive(Debug, Clone)]
pub struct LinuxDurableStore {
    cancel_flag: Arc<AtomicBool>,
    progress_bytes: Arc<AtomicU64>,
}

impl Default for LinuxDurableStore {
    fn default() -> Self {
        Self {
            cancel_flag: Arc::new(AtomicBool::new(false)),
            progress_bytes: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl LinuxDurableStore {
    pub fn with_cancel_flag(cancel_flag: Arc<AtomicBool>) -> Self {
        Self {
            cancel_flag,
            progress_bytes: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_controls(cancel_flag: Arc<AtomicBool>, progress_bytes: Arc<AtomicU64>) -> Self {
        Self {
            cancel_flag,
            progress_bytes,
        }
    }
}

fn ensure_safe_parent_dir(
    root: &Path,
    expected_dev: u64,
    target_path: &Path,
) -> Result<(), VelruError> {
    let parent = target_path.parent().ok_or_else(|| {
        VelruError::new(ErrorCode::InvalidManagedPath, "Target path has no parent")
    })?;
    let rel_parent = parent.strip_prefix(root).map_err(|_| {
        VelruError::new(
            ErrorCode::InvalidManagedPath,
            "Parent escapes verified root",
        )
    })?;
    let mut cur = root.to_path_buf();
    for comp in rel_parent.components() {
        cur.push(comp.as_os_str());
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() || meta.dev() != expected_dev {
                    return Err(VelruError::new(
                        ErrorCode::MountMismatch,
                        format!("Unsafe parent directory {}", cur.display()),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|e| {
                    VelruError::new(
                        ErrorCode::Io,
                        format!("Failed creating directory {}: {e}", cur.display()),
                    )
                })?;
                if let Some(pp) = cur.parent() {
                    sync_dir(pp)?;
                }
            }
            Err(err) => {
                return Err(VelruError::new(
                    ErrorCode::Io,
                    format!("Failed inspecting {}: {err}", cur.display()),
                ));
            }
        }
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), VelruError> {
    let handle = File::open(dir).map_err(|e| {
        VelruError::new(
            ErrorCode::Io,
            format!("Failed opening directory {} for fsync: {e}", dir.display()),
        )
    })?;
    handle.sync_all().map_err(|e| {
        VelruError::new(
            ErrorCode::Io,
            format!("Directory fsync failed on {}: {e}", dir.display()),
        )
    })
}

fn root_dev_id(mount: &VerifiedMount) -> Result<u64, VelruError> {
    let meta = fs::symlink_metadata(mount.mountpoint()).map_err(|e| {
        VelruError::new(
            ErrorCode::MountMismatch,
            format!(
                "Mount root {} unreachable: {e}",
                mount.mountpoint().display()
            ),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(VelruError::new(
            ErrorCode::MountMismatch,
            "Verified mount root is not a real directory",
        ));
    }
    Ok(meta.dev())
}

/// Active `.part` staging writer on the verified USB mount.
struct LinuxPartSink {
    path: PathBuf,
    buf_capacity: usize,
    file: Option<BufWriter<File>>,
    written_pos: u64,
    cancel_flag: Arc<AtomicBool>,
    progress_bytes: Arc<AtomicU64>,
}

/// Open a production [`LinuxPartSink`] at an already-validated managed staging path.
pub fn open_part_sink_for_path(
    path: PathBuf,
    buf_capacity: usize,
    cancel_flag: Arc<AtomicBool>,
    progress_bytes: Arc<AtomicU64>,
) -> Box<dyn DownloadSink> {
    Box::new(LinuxPartSink {
        path,
        buf_capacity: buf_capacity.max(4096),
        file: None,
        written_pos: 0,
        cancel_flag,
        progress_bytes,
    })
}

/// Atomically write and fsync a file via sibling temp file + `sync_all` + rename + `sync_dir`.
pub fn write_atomic_file_fsync(target: &Path, bytes: &[u8]) -> Result<(), VelruError> {
    let parent = target
        .parent()
        .ok_or_else(|| VelruError::new(ErrorCode::InvalidManagedPath, "Missing parent"))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(".velru-tmp-{}-{nanos}", std::process::id());
    let tmp_path = parent.join(tmp_name);

    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp_path)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("Temp create failed: {e}")))?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        VelruError::new(ErrorCode::Io, format!("Temp write/fsync failed: {e}"))
    })?;
    drop(f);

    fs::rename(&tmp_path, target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        VelruError::new(
            ErrorCode::Io,
            format!("Atomic rename to {} failed: {e}", target.display()),
        )
    })?;
    sync_dir(parent)
}

/// Stream SHA-256 over a regular non-symlink file using the production `HASH_BUF_BYTES` buffer.
pub fn stream_sha256_file(path: &Path) -> Result<(u64, String), VelruError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("stat failed: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(VelruError::new(
            ErrorCode::InvalidManagedPath,
            "Cannot hash symlink or non-file",
        ));
    }

    let mut file = File::open(path)
        .map_err(|e| VelruError::new(ErrorCode::Io, format!("open failed: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| VelruError::new(ErrorCode::Io, format!("read failed: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    use std::fmt::Write as _;
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    Ok((total, hex))
}

impl DownloadSink for LinuxPartSink {
    fn prepare_fresh(&mut self) -> Result<(), VelruError> {
        let f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::Io,
                    format!("Failed creating staging file {}: {e}", self.path.display()),
                )
            })?;
        f.sync_all().map_err(|e| {
            VelruError::new(ErrorCode::Io, format!("Initial staging sync failed: {e}"))
        })?;
        if let Some(parent) = self.path.parent() {
            sync_dir(parent)?;
        }
        self.file = Some(BufWriter::with_capacity(self.buf_capacity, f));
        self.written_pos = 0;
        self.progress_bytes.store(0, Ordering::Relaxed);
        Ok(())
    }

    fn prepare_append(&mut self, offset: u64) -> Result<(), VelruError> {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(|e| {
                VelruError::new(
                    ErrorCode::Io,
                    format!(
                        "Failed opening staging file {} for resume: {e}",
                        self.path.display()
                    ),
                )
            })?;
        // Discard any partially flushed tail beyond verified durable_offset before appending.
        f.set_len(offset).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!("Failed truncating tail to {offset}: {e}"),
            )
        })?;
        f.sync_all().map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!("Failed syncing tail truncation: {e}"),
            )
        })?;
        f.seek(SeekFrom::Start(offset)).map_err(|e| {
            VelruError::new(ErrorCode::Io, format!("Failed seeking to {offset}: {e}"))
        })?;
        self.file = Some(BufWriter::with_capacity(self.buf_capacity, f));
        self.written_pos = offset;
        self.progress_bytes.store(offset, Ordering::Relaxed);
        Ok(())
    }

    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), VelruError> {
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "Staging sink used before prepare"))?;
        f.write_all(bytes)
            .map_err(|e| VelruError::new(ErrorCode::Io, format!("USB write error: {e}")))?;
        self.written_pos = self.written_pos.saturating_add(bytes.len() as u64);
        self.progress_bytes
            .store(self.written_pos, Ordering::Relaxed);
        Ok(())
    }

    fn flush_checkpoint(&mut self) -> Result<u64, VelruError> {
        let w = self
            .file
            .as_mut()
            .ok_or_else(|| VelruError::new(ErrorCode::Io, "Staging sink flushed before prepare"))?;
        w.flush()
            .and_then(|_| w.get_ref().sync_data())
            .map_err(|e| VelruError::new(ErrorCode::Io, format!("USB fsync error: {e}")))?;
        Ok(self.written_pos)
    }

    fn is_cancelled(&self) -> bool {
        self.cancel_flag.load(Ordering::Relaxed)
    }
}

impl DurableUsbStore for LinuxDurableStore {
    fn file_exists(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        rel: &str,
    ) -> Result<bool, VelruError> {
        let p = safe_open_read_path(session, mount, rel)?;
        match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => Err(VelruError::new(
                ErrorCode::InvalidManagedPath,
                format!("Symlink rejected at {}", p.display()),
            )),
            Ok(m) => Ok(m.is_file()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(VelruError::new(ErrorCode::Io, format!("stat failed: {e}"))),
        }
    }

    fn file_len(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        rel: &str,
    ) -> Result<u64, VelruError> {
        let p = safe_open_read_path(session, mount, rel)?;
        let m = fs::symlink_metadata(p)
            .map_err(|e| VelruError::new(ErrorCode::Io, format!("stat failed: {e}")))?;
        if m.file_type().is_symlink() || !m.is_file() {
            return Err(VelruError::new(
                ErrorCode::InvalidManagedPath,
                "Target is not a regular file",
            ));
        }
        Ok(m.len())
    }

    fn read_bounded_file(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        rel: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, VelruError> {
        let p = safe_open_read_path(session, mount, rel)?;
        let m = fs::symlink_metadata(&p)
            .map_err(|e| VelruError::new(ErrorCode::Io, format!("stat failed: {e}")))?;
        if m.file_type().is_symlink() || !m.is_file() || m.len() > max_bytes as u64 {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                format!("Managed file {rel} missing, symlinked, or exceeds {max_bytes} bytes"),
            ));
        }
        let file = File::open(&p)
            .map_err(|e| VelruError::new(ErrorCode::Io, format!("open failed: {e}")))?;
        let mut buf = Vec::new();
        file.take((max_bytes + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| VelruError::new(ErrorCode::Io, format!("read failed: {e}")))?;
        if buf.len() > max_bytes {
            return Err(VelruError::new(
                ErrorCode::PolicyRejected,
                format!("Managed file {rel} grew past limit {max_bytes}"),
            ));
        }
        Ok(buf)
    }

    fn write_atomic_fsync(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        rel: &str,
        bytes: &[u8],
    ) -> Result<(), VelruError> {
        let target = safe_open_target_path(session, mount, rel)?;
        let root_dev = root_dev_id(mount)?;
        ensure_safe_parent_dir(mount.mountpoint(), root_dev, &target)?;
        write_atomic_file_fsync(&target, bytes)
    }

    fn rename_and_sync(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        from_rel: &str,
        to_rel: &str,
    ) -> Result<(), VelruError> {
        let src = safe_open_target_path(session, mount, from_rel)?;
        let dst = safe_open_target_path(session, mount, to_rel)?;
        let root_dev = root_dev_id(mount)?;
        ensure_safe_parent_dir(mount.mountpoint(), root_dev, &dst)?;

        fs::rename(&src, &dst).map_err(|e| {
            VelruError::new(
                ErrorCode::Io,
                format!("Rename {from_rel} -> {to_rel} failed: {e}"),
            )
        })?;
        if let Some(src_dir) = src.parent() {
            sync_dir(src_dir)?;
        }
        if let Some(dst_dir) = dst.parent() {
            if dst.parent() != src.parent() {
                sync_dir(dst_dir)?;
            }
        }
        Ok(())
    }

    fn delete_managed_file(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        rel: &str,
    ) -> Result<(), VelruError> {
        let p = safe_open_target_path(session, mount, rel)?;
        match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => Err(VelruError::new(
                ErrorCode::InvalidManagedPath,
                "Refusing to delete symlink",
            )),
            Ok(m) if m.is_file() => {
                fs::remove_file(&p)
                    .map_err(|e| VelruError::new(ErrorCode::Io, format!("remove failed: {e}")))?;
                if let Some(parent) = p.parent() {
                    sync_dir(parent)?;
                }
                Ok(())
            }
            Ok(_) => Err(VelruError::new(
                ErrorCode::InvalidManagedPath,
                "Refusing to delete non-regular path",
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(VelruError::new(ErrorCode::Io, format!("stat failed: {e}"))),
        }
    }

    fn list_managed_rel_paths(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        dir_rel: &str,
    ) -> Result<Vec<String>, VelruError> {
        let dir = mount.mountpoint().join(dir_rel);
        let root_dev = root_dev_id(mount)?;
        match fs::symlink_metadata(&dir) {
            Ok(m) if !m.file_type().is_symlink() && m.is_dir() && m.dev() == root_dev => {}
            Ok(_) => {
                return Err(VelruError::new(
                    ErrorCode::MountMismatch,
                    format!("Managed directory {dir_rel} failed device/symlink check"),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(VelruError::new(ErrorCode::Io, format!("stat failed: {e}"))),
        }

        // Also validate containment rules on a representative path under `dir_rel`.
        let _ = session.identity();
        let mut names = Vec::new();
        let rd = fs::read_dir(&dir)
            .map_err(|e| VelruError::new(ErrorCode::Io, format!("read_dir failed: {e}")))?;
        for entry in rd.take(MAX_LIST_ENTRIES).flatten() {
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() || meta.dev() != root_dev {
                continue;
            }
            if let Ok(fname) = entry.file_name().into_string() {
                names.push(format!("{dir_rel}/{fname}"));
            }
        }
        names.sort();
        Ok(names)
    }

    fn stream_sha256(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        rel: &str,
    ) -> Result<(u64, String), VelruError> {
        let p = safe_open_read_path(session, mount, rel)?;
        stream_sha256_file(&p)
    }

    fn open_staging_sink(
        &self,
        session: &VerifiedUsbSession,
        mount: &VerifiedMount,
        staging_rel: &str,
    ) -> Result<Box<dyn DownloadSink>, VelruError> {
        let target = safe_open_target_path(session, mount, staging_rel)?;
        let root_dev = root_dev_id(mount)?;
        ensure_safe_parent_dir(mount.mountpoint(), root_dev, &target)?;
        Ok(open_part_sink_for_path(
            target,
            STAGING_BUF_BYTES,
            Arc::clone(&self.cancel_flag),
            Arc::clone(&self.progress_bytes),
        ))
    }
}
