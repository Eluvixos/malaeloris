use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::Command;

/// Linux ioctl constants from <linux/fs.h>
pub const FICLONE: libc::c_ulong = 0x4004_9409;
pub const FICLONERANGE: libc::c_ulong = 0x4020_940d;
pub const FIDEDUPERANGE: libc::c_ulong = 0xc018_9436;

pub const FILE_DEDUPE_RANGE_SAME: i32 = 0;
pub const FILE_DEDUPE_RANGE_DIFFERS: i32 = 1;

/// Maximum per-ioctl chunk for FIDEDUPERANGE (16 MiB) for broad kernel compatibility.
const MAX_DEDUPE_CHUNK: u64 = 16 * 1024 * 1024;
const VERIFY_BUF_SIZE: usize = 128 * 1024;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FileCloneRange {
    pub src_fd: i64,
    pub src_offset: u64,
    pub src_length: u64,
    pub dest_offset: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FileDedupeRangeInfo {
    pub dest_fd: i64,
    pub dest_offset: u64,
    pub bytes_deduped: u64,
    pub status: i32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FileDedupeRange {
    pub src_offset: u64,
    pub src_length: u64,
    pub dest_count: u16,
    pub reserved1: u16,
    pub reserved2: u32,
    pub info: [FileDedupeRangeInfo; 1],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CloneOutcome {
    /// Deduplicated atomically inside the kernel via FIDEDUPERANGE (OpenZFS 2.5+, Btrfs, XFS).
    Fideduperange(u64),
    /// Cloned via locked + byte-verified FICLONE (whole file, OpenZFS 2.2+).
    Ficlone(u64),
    /// Cloned via locked + byte-verified FICLONERANGE (recordsize block, OpenZFS 2.2+).
    Ficlonerange(u64),
    /// Replaced duplicate file atomically with a POSIX hardlink.
    Hardlinked(u64),
    /// Bytes differed during in-kernel or pre-clone verification; safely skipped.
    ContentDiffers,
    /// File was modified or busy between hashing and cloning; safely skipped.
    SkippedBusyOrChanged,
    /// Kernel returned EOPNOTSUPP/ENOTTY and fallback cloning was not enabled.
    UnsupportedNeedsFallback,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ZfsContext {
    pub is_zfs: bool,
    pub fs_type: String,
    pub dataset: Option<String>,
    pub pool: Option<String>,
    pub mountpoint: Option<String>,
    pub recordsize: u64,
    pub encryption: Option<String>,
    pub encryption_root: Option<String>,
    pub snapshot_count: usize,
    pub block_cloning_feature: Option<String>,
    pub zfs_bclone_enabled: Option<bool>,
    pub bclone_used_bytes: Option<u64>,
    pub bclone_saved_bytes: Option<u64>,
    pub bclone_ratio: Option<String>,
    pub warnings: Vec<String>,
}

/// Inspects the filesystem backing `target` and gathers OpenZFS pool/dataset properties if present.
pub fn inspect_target_filesystem(target: &Path) -> ZfsContext {
    let canonical = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let mut ctx = ZfsContext {
        is_zfs: false,
        fs_type: "unknown".to_string(),
        recordsize: 131_072, // Default 128 KiB block alignment
        ..Default::default()
    };

    if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
        let target_str = canonical.to_string_lossy();
        let mut best_len = 0usize;
        for line in mounts.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 3 {
                continue;
            }
            let source = parts[0];
            let mnt = unescape_mount_path(parts[1]);
            let fstype = parts[2];
            let matches = if mnt == "/" {
                target_str.starts_with('/')
            } else {
                target_str == mnt || target_str.starts_with(&format!("{mnt}/"))
            };
            if matches && mnt.len() >= best_len {
                best_len = mnt.len();
                ctx.fs_type = fstype.to_string();
                ctx.mountpoint = Some(mnt);
                if fstype == "zfs" {
                    ctx.is_zfs = true;
                    ctx.dataset = Some(source.to_string());
                    ctx.pool = source.split('/').next().map(|s| s.to_string());
                } else {
                    ctx.is_zfs = false;
                    ctx.dataset = None;
                    ctx.pool = None;
                }
            }
        }
    }

    if let Ok(meta) = fs::metadata(&canonical) {
        let blk = meta.blksize();
        if blk >= 4096 && blk.is_power_of_two() && blk <= 16 * 1024 * 1024 {
            ctx.recordsize = blk;
        }
    }

    if let Ok(param) = fs::read_to_string("/sys/module/zfs/parameters/zfs_bclone_enabled") {
        let trimmed = param.trim();
        ctx.zfs_bclone_enabled = Some(trimmed == "1" || trimmed.eq_ignore_ascii_case("y"));
    }

    if ctx.is_zfs {
        if let Some(false) = ctx.zfs_bclone_enabled {
            ctx.warnings.push(
                "Kernel parameter zfs_bclone_enabled=0; enable it (/sys/module/zfs/parameters/zfs_bclone_enabled) for block cloning."
                    .to_string(),
            );
        }

        if let Some(ds) = ctx.dataset.clone() {
            if let Some(out) = run_cmd(
                "zfs",
                &[
                    "get",
                    "-Hp",
                    "-o",
                    "property,value",
                    "recordsize,encryption,encryptionroot",
                    &ds,
                ],
            ) {
                for line in out.lines() {
                    let mut kv = line.splitn(2, '\t');
                    if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
                        match k.trim() {
                            "recordsize" => {
                                if let Ok(rs) = v.trim().parse::<u64>() {
                                    if rs >= 512 {
                                        ctx.recordsize = rs;
                                    }
                                }
                            }
                            "encryption" => ctx.encryption = Some(v.trim().to_string()),
                            "encryptionroot" => {
                                if v.trim() != "-" {
                                    ctx.encryption_root = Some(v.trim().to_string());
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }

            if let Some(snaps) = run_cmd(
                "zfs",
                &["list", "-H", "-t", "snapshot", "-o", "name", "-d", "1", &ds],
            ) {
                let count = snaps.lines().filter(|l| !l.trim().is_empty()).count();
                ctx.snapshot_count = count;
                if count > 0 {
                    ctx.warnings.push(format!(
                        "Dataset '{ds}' has {count} existing snapshot(s). Blocks pinned by older snapshots will not free physical pool space until those snapshots expire."
                    ));
                }
            }
        }

        if let Some(pool) = ctx.pool.clone() {
            refresh_pool_bclone_stats(&pool, &mut ctx);
            if let Some(ref feat) = ctx.block_cloning_feature {
                if feat != "enabled" && feat != "active" {
                    ctx.warnings.push(format!(
                        "Pool '{pool}' has feature@block_cloning={feat}. Run `zpool set feature@block_cloning=enabled {pool}` first."
                    ));
                }
            }
        }
    }

    ctx
}

pub fn refresh_pool_bclone_stats(pool: &str, ctx: &mut ZfsContext) {
    if let Some(out) = run_cmd(
        "zpool",
        &[
            "get",
            "-Hp",
            "-o",
            "property,value",
            "feature@block_cloning,bcloneused,bclonesaved,bcloneratio",
            pool,
        ],
    ) {
        for line in out.lines() {
            let mut kv = line.splitn(2, '\t');
            if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
                let val = v.trim();
                match k.trim() {
                    "feature@block_cloning" => ctx.block_cloning_feature = Some(val.to_string()),
                    "bcloneused" => ctx.bclone_used_bytes = val.parse::<u64>().ok(),
                    "bclonesaved" => ctx.bclone_saved_bytes = val.parse::<u64>().ok(),
                    "bcloneratio" => ctx.bclone_ratio = Some(val.to_string()),
                    _ => {}
                }
            }
        }
    }
}

fn unescape_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ").replace("\\011", "\t")
}

fn run_cmd(bin: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(bin).args(args).output().ok()?;
    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        None
    }
}

pub fn drop_page_cache_hint(file: &File, offset: u64, len: u64) {
    unsafe {
        let _ = libc::posix_fadvise(
            file.as_raw_fd(),
            offset as libc::off_t,
            len as libc::off_t,
            libc::POSIX_FADV_DONTNEED,
        );
    }
}

pub fn pread_exact_or_eof(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<usize> {
    let fd = file.as_raw_fd();
    let mut total = 0usize;
    while !buf.is_empty() {
        let ret = unsafe {
            libc::pread64(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                offset as libc::off64_t,
            )
        };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if ret == 0 {
            break;
        }
        let n = ret as usize;
        total += n;
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(total)
}

#[allow(clippy::too_many_arguments)]
pub fn dedupe_extent(
    src_path: &Path,
    src_expected_size: u64,
    src_expected_mtime: (i64, i64),
    src_offset: u64,
    dst_path: &Path,
    dst_expected_size: u64,
    dst_expected_mtime: (i64, i64),
    dst_offset: u64,
    length: u64,
    whole_file: bool,
    allow_clone_fallback: bool,
) -> io::Result<CloneOutcome> {
    if length == 0 {
        return Ok(CloneOutcome::SkippedBusyOrChanged);
    }
    let same_path = src_path == dst_path;
    if same_path {
        let non_overlapping =
            src_offset.saturating_add(length) <= dst_offset || dst_offset.saturating_add(length) <= src_offset;
        if !non_overlapping {
            return Ok(CloneOutcome::SkippedBusyOrChanged);
        }
    }

    let src_file = File::open(src_path)?;
    let dst_file = match OpenOptions::new().read(true).write(true).open(dst_path) {
        Ok(f) => f,
        Err(e)
            if e.kind() == io::ErrorKind::PermissionDenied
                || e.raw_os_error() == Some(libc::ETXTBSY) =>
        {
            return Ok(CloneOutcome::SkippedBusyOrChanged);
        }
        Err(e) => return Err(e),
    };

    let src_meta_initial = src_file.metadata()?;
    let dst_meta_initial = dst_file.metadata()?;
    let same_inode =
        src_meta_initial.dev() == dst_meta_initial.dev() && src_meta_initial.ino() == dst_meta_initial.ino();
    if same_inode {
        let non_overlapping =
            src_offset.saturating_add(length) <= dst_offset || dst_offset.saturating_add(length) <= src_offset;
        if !non_overlapping {
            return Ok(CloneOutcome::SkippedBusyOrChanged);
        }
    }

    match try_fideduperange(&src_file, src_offset, &dst_file, dst_offset, length) {
        Ok(Some(outcome)) => return Ok(outcome),
        Ok(None) => {
            if !allow_clone_fallback {
                return Ok(CloneOutcome::UnsupportedNeedsFallback);
            }
        }
        Err(e) => return Err(e),
    }

    // Avoid self-conflicting flock(LOCK_SH) + flock(LOCK_EX) when cloning intra-file blocks on the same inode.
    let _src_guard = if !same_inode {
        match FlockGuard::try_lock(src_file.as_raw_fd(), libc::LOCK_SH) {
            Some(g) => Some(g),
            None => return Ok(CloneOutcome::SkippedBusyOrChanged),
        }
    } else {
        None
    };
    let _dst_guard = match FlockGuard::try_lock(dst_file.as_raw_fd(), libc::LOCK_EX) {
        Some(g) => g,
        None => return Ok(CloneOutcome::SkippedBusyOrChanged),
    };

    let src_meta = src_file.metadata()?;
    let dst_meta = dst_file.metadata()?;

    if src_meta.len() != src_expected_size
        || (src_meta.mtime(), src_meta.mtime_nsec()) != src_expected_mtime
        || dst_meta.len() != dst_expected_size
        || (dst_meta.mtime(), dst_meta.mtime_nsec()) != dst_expected_mtime
    {
        return Ok(CloneOutcome::SkippedBusyOrChanged);
    }

    if !ranges_equal(&src_file, src_offset, &dst_file, dst_offset, length)? {
        return Ok(CloneOutcome::ContentDiffers);
    }

    let saved_times = [
        libc::timespec {
            tv_sec: dst_meta.atime() as libc::time_t,
            tv_nsec: dst_meta.atime_nsec() as libc::c_long,
        },
        libc::timespec {
            tv_sec: dst_meta.mtime() as libc::time_t,
            tv_nsec: dst_meta.mtime_nsec() as libc::c_long,
        },
    ];

    let rc = if whole_file
        && !same_inode
        && src_offset == 0
        && dst_offset == 0
        && src_expected_size == dst_expected_size
    {
        unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) }
    } else {
        let req = FileCloneRange {
            src_fd: src_file.as_raw_fd() as i64,
            src_offset,
            src_length: length,
            dest_offset: dst_offset,
        };
        unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONERANGE, &req as *const FileCloneRange) }
    };

    if rc < 0 {
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EOPNOTSUPP) | Some(libc::ENOTTY) | Some(libc::EXDEV) => {
                return Ok(CloneOutcome::UnsupportedNeedsFallback);
            }
            Some(libc::EBUSY) | Some(libc::ETXTBSY) | Some(libc::EAGAIN) => {
                return Ok(CloneOutcome::SkippedBusyOrChanged);
            }
            _ => return Err(err),
        }
    }

    unsafe {
        let _ = libc::futimens(dst_file.as_raw_fd(), saved_times.as_ptr());
    }

    if whole_file
        && !same_inode
        && src_offset == 0
        && dst_offset == 0
        && src_expected_size == dst_expected_size
    {
        Ok(CloneOutcome::Ficlone(length))
    } else {
        Ok(CloneOutcome::Ficlonerange(length))
    }
}

fn try_fideduperange(
    src_file: &File,
    mut src_offset: u64,
    dst_file: &File,
    mut dst_offset: u64,
    mut remaining: u64,
) -> io::Result<Option<CloneOutcome>> {
    let mut total_deduped = 0u64;
    while remaining > 0 {
        let chunk = remaining.min(MAX_DEDUPE_CHUNK);
        let mut req = FileDedupeRange {
            src_offset,
            src_length: chunk,
            dest_count: 1,
            reserved1: 0,
            reserved2: 0,
            info: [FileDedupeRangeInfo {
                dest_fd: dst_file.as_raw_fd() as i64,
                dest_offset: dst_offset,
                bytes_deduped: 0,
                status: 0,
                reserved: 0,
            }],
        };

        let rc = unsafe {
            libc::ioctl(
                src_file.as_raw_fd(),
                FIDEDUPERANGE,
                &mut req as *mut FileDedupeRange,
            )
        };

        if rc < 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::EOPNOTSUPP)
                | Some(libc::ENOTTY)
                | Some(libc::EINVAL)
                | Some(libc::ENOSYS) => {
                    if total_deduped > 0 {
                        Ok(Some(CloneOutcome::Fideduperange(total_deduped)))
                    } else {
                        Ok(None)
                    }
                }
                Some(libc::EBUSY) | Some(libc::ETXTBSY) => {
                    Ok(Some(CloneOutcome::SkippedBusyOrChanged))
                }
                _ => Err(err),
            };
        }

        let info = req.info[0];
        if info.status == FILE_DEDUPE_RANGE_DIFFERS {
            return Ok(Some(CloneOutcome::ContentDiffers));
        }
        if info.status < 0 {
            let errno = -info.status;
            if errno == libc::EOPNOTSUPP || errno == libc::ENOTTY || errno == libc::EINVAL {
                return if total_deduped > 0 {
                    Ok(Some(CloneOutcome::Fideduperange(total_deduped)))
                } else {
                    Ok(None)
                };
            }
            if errno == libc::EBUSY || errno == libc::ETXTBSY {
                return Ok(Some(CloneOutcome::SkippedBusyOrChanged));
            }
            return Err(io::Error::from_raw_os_error(errno));
        }
        if info.status == FILE_DEDUPE_RANGE_SAME {
            if info.bytes_deduped == 0 {
                break;
            }
            total_deduped += info.bytes_deduped;
            src_offset += info.bytes_deduped;
            dst_offset += info.bytes_deduped;
            remaining = remaining.saturating_sub(info.bytes_deduped);
        } else {
            break;
        }
    }

    if total_deduped > 0 {
        Ok(Some(CloneOutcome::Fideduperange(total_deduped)))
    } else {
        Ok(None)
    }
}

fn ranges_equal(
    src: &File,
    mut src_off: u64,
    dst: &File,
    mut dst_off: u64,
    mut remaining: u64,
) -> io::Result<bool> {
    let mut buf_a = vec![0u8; VERIFY_BUF_SIZE];
    let mut buf_b = vec![0u8; VERIFY_BUF_SIZE];
    while remaining > 0 {
        let to_read = (remaining as usize).min(VERIFY_BUF_SIZE);
        let na = pread_exact_or_eof(src, &mut buf_a[..to_read], src_off)?;
        let nb = pread_exact_or_eof(dst, &mut buf_b[..to_read], dst_off)?;
        if na != to_read || nb != to_read || buf_a[..na] != buf_b[..nb] {
            return Ok(false);
        }
        src_off += to_read as u64;
        dst_off += to_read as u64;
        remaining -= to_read as u64;
    }
    Ok(true)
}

pub fn hardlink_replace(
    src_path: &Path,
    src_expected_size: u64,
    src_expected_mtime: (i64, i64),
    dst_path: &Path,
    dst_expected_size: u64,
    dst_expected_mtime: (i64, i64),
) -> io::Result<CloneOutcome> {
    if src_path == dst_path {
        return Ok(CloneOutcome::SkippedBusyOrChanged);
    }
    let src_file = File::open(src_path)?;
    let dst_file = File::open(dst_path)?;

    let src_meta = src_file.metadata()?;
    let dst_meta = dst_file.metadata()?;

    if src_meta.dev() != dst_meta.dev() {
        return Ok(CloneOutcome::UnsupportedNeedsFallback);
    }
    if src_meta.ino() == dst_meta.ino() {
        return Ok(CloneOutcome::SkippedBusyOrChanged);
    }
    if src_meta.len() != src_expected_size
        || dst_meta.len() != dst_expected_size
        || src_meta.len() != dst_meta.len()
        || (src_meta.mtime(), src_meta.mtime_nsec()) != src_expected_mtime
        || (dst_meta.mtime(), dst_meta.mtime_nsec()) != dst_expected_mtime
    {
        return Ok(CloneOutcome::SkippedBusyOrChanged);
    }

    if !ranges_equal(&src_file, 0, &dst_file, 0, src_expected_size)? {
        return Ok(CloneOutcome::ContentDiffers);
    }

    let parent = match dst_path.parent() {
        Some(p) => p,
        None => return Ok(CloneOutcome::SkippedBusyOrChanged),
    };
    let nonce = std::process::id();
    let tid = format!("{:?}", std::thread::current().id())
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect::<String>();
    let tmp_name = format!(".malaeloris-hl-{}-{}-{}", nonce, tid, dst_meta.ino());
    let tmp_path = parent.join(tmp_name);

    if tmp_path.exists() {
        let _ = fs::remove_file(&tmp_path);
    }
    fs::hard_link(src_path, &tmp_path)?;
    if let Err(e) = fs::rename(&tmp_path, dst_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    Ok(CloneOutcome::Hardlinked(src_expected_size))
}

struct FlockGuard {
    fd: libc::c_int,
}

impl FlockGuard {
    fn try_lock(fd: libc::c_int, op: libc::c_int) -> Option<Self> {
        let rc = unsafe { libc::flock(fd, op | libc::LOCK_NB) };
        if rc == 0 {
            Some(Self { fd })
        } else {
            None
        }
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.fd, libc::LOCK_UN);
        }
    }
}
