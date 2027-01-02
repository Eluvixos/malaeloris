use serde::Serialize;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::Command;

/// Linux ioctl constants from <linux/fs.h> and <linux/fiemap.h>
pub const FICLONE: libc::c_ulong = 0x4004_9409;
pub const FICLONERANGE: libc::c_ulong = 0x4020_940d;
pub const FIDEDUPERANGE: libc::c_ulong = 0xc018_9436;
const FS_IOC_FIEMAP: libc::c_ulong = 0xc020_660b;

const FIEMAP_EXTENT_LAST: u32 = 0x0000_0001;
const FIEMAP_EXTENT_UNUSABLE_MASK: u32 =
    0x0000_0002 | 0x0000_0004 | 0x0000_0100 | 0x0000_0200 | 0x0000_0800;

pub const FILE_DEDUPE_RANGE_SAME: i32 = 0;
pub const FILE_DEDUPE_RANGE_DIFFERS: i32 = 1;

/// Maximum per-ioctl chunk for FIDEDUPERANGE (16 MiB) for broad kernel compatibility.
const MAX_DEDUPE_CHUNK: u64 = 16 * 1024 * 1024;
const VERIFY_BUF_SIZE: usize = 128 * 1024;
const FIEMAP_PAGE_EXTENTS: usize = 32;
const FIEMAP_MAX_PAGES: usize = 32;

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

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Fiemap {
    fm_start: u64,
    fm_length: u64,
    fm_flags: u32,
    fm_mapped_extents: u32,
    fm_extent_count: u32,
    fm_reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FiemapExtent {
    fe_logical: u64,
    fe_physical: u64,
    fe_length: u64,
    fe_reserved64: [u64; 2],
    fe_flags: u32,
    fe_reserved: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FiemapBuf {
    header: Fiemap,
    extents: [FiemapExtent; FIEMAP_PAGE_EXTENTS],
}

const _: () = assert!(std::mem::size_of::<Fiemap>() == 32);
const _: () = assert!(std::mem::size_of::<FiemapExtent>() == 56);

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
    /// Physical extents are already shared (FIEMAP or persistent dedup ledger); skipped.
    AlreadyShared(u64),
    /// Bytes differed during in-kernel or pre-clone verification; safely skipped.
    ContentDiffers,
    /// File was modified or busy between hashing and cloning; safely skipped.
    SkippedBusyOrChanged,
    /// Hardlink mode skipped because uid/gid/mode or xattrs differed.
    SkippedMetadataMismatch,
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
    pub zfs_module_version: Option<String>,
    pub fideduperange_supported_hint: Option<bool>,
    pub reflink_supported_hint: Option<bool>,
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
    if let Ok(ver) = fs::read_to_string("/sys/module/zfs/version") {
        let trimmed = ver.trim();
        if !trimmed.is_empty() {
            ctx.zfs_module_version = Some(trimmed.to_string());
        }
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

    ctx.fideduperange_supported_hint = compute_fideduperange_hint(&ctx);
    ctx.reflink_supported_hint = compute_reflink_hint(&ctx);

    ctx
}

fn parse_zfs_major_minor(version: &str) -> Option<(u32, u32)> {
    let trimmed = version.trim();
    let stripped = trimmed
        .strip_prefix("zfs-")
        .or_else(|| trimmed.strip_prefix("ZFS-"))
        .unwrap_or(trimmed);
    let core = stripped.split('-').next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    Some((major, minor))
}

fn compute_fideduperange_hint(ctx: &ZfsContext) -> Option<bool> {
    if ctx.is_zfs {
        if let Some(ref ver) = ctx.zfs_module_version {
            if let Some((major, minor)) = parse_zfs_major_minor(ver) {
                return Some(major > 2 || (major == 2 && minor >= 5));
            }
        }
        return None;
    }
    match ctx.fs_type.as_str() {
        "btrfs" | "xfs" | "ocfs2" | "bcachefs" => Some(true),
        "tmpfs" | "ext4" | "ext3" | "ext2" | "vfat" | "exfat" | "ntfs" | "nfs" | "nfs4"
        | "proc" | "sysfs" | "devtmpfs" => Some(false),
        _ => None,
    }
}

fn compute_reflink_hint(ctx: &ZfsContext) -> Option<bool> {
    if ctx.is_zfs {
        let enabled = ctx.zfs_bclone_enabled != Some(false)
            && !matches!(ctx.block_cloning_feature.as_deref(), Some("disabled"));
        return Some(enabled);
    }
    match ctx.fs_type.as_str() {
        "btrfs" | "xfs" | "ocfs2" | "bcachefs" => Some(true),
        "tmpfs" | "ext4" | "ext3" | "ext2" | "vfat" | "exfat" | "ntfs" | "nfs" | "nfs4" => {
            Some(false)
        }
        _ => None,
    }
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

/// Inspects local nftables / Axonwall rules to warn when a non-loopback listen port is dropped.
pub fn inspect_firewall_warnings(listen: SocketAddr) -> Vec<String> {
    if listen.ip().is_loopback() {
        return Vec::new();
    }
    let port = listen.port();
    let mut warnings = Vec::new();

    if let Some(out) = run_cmd("nft", &["list", "table", "inet", "axonwall"]) {
        if chain_has_policy_drop(&out, "input")
            && !chain_accepts_port(&out, "input", port)
            && !chain_accepts_port(&out, "input_opt1", port)
        {
            warnings.push(format!(
                "Axonwall firewall ('table inet axonwall') drops inbound TCP port {port} (axonwalld refreshes rules every 30m). Allow TCP {port} in EluvixOS Web Console (port 2966) or tunnel via: ssh -L {port}:127.0.0.1:{port} <user>@<host>"
            ));
        }
        return warnings;
    }

    if let Some(out) = run_cmd("nft", &["list", "ruleset"]) {
        if ruleset_drops_input(&out) && !ruleset_mentions_port(&out, port) {
            warnings.push(format!(
                "Local nftables input chain has policy drop and no rule matching TCP port {port}. Allow inbound TCP {port} or use an SSH tunnel: ssh -L {port}:127.0.0.1:{port} <user>@<host>"
            ));
        }
    }

    warnings
}

fn extract_chain_body<'a>(nft_out: &'a str, chain_name: &str) -> Option<&'a str> {
    let needle = format!("chain {chain_name} {{");
    let start = nft_out.find(&needle)? + needle.len();
    let rest = &nft_out[start..];
    let mut depth = 1usize;
    for (idx, ch) in rest.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&rest[..idx]);
                }
            }
            _ => {}
        }
    }
    None
}

fn chain_has_policy_drop(nft_out: &str, chain_name: &str) -> bool {
    extract_chain_body(nft_out, chain_name)
        .map(|b| b.contains("policy drop"))
        .unwrap_or(false)
}

fn line_has_standalone_port(line: &str, port_str: &str) -> bool {
    line.split(|c: char| !c.is_ascii_digit())
        .any(|tok| tok == port_str)
}

fn chain_accepts_port(nft_out: &str, chain_name: &str, port: u16) -> bool {
    let Some(body) = extract_chain_body(nft_out, chain_name) else {
        return false;
    };
    let port_str = port.to_string();
    body.lines().any(|line| {
        line.contains("dport") && line.contains("accept") && line_has_standalone_port(line, &port_str)
    })
}

fn ruleset_drops_input(nft_out: &str) -> bool {
    nft_out
        .lines()
        .any(|l| l.contains("hook input") && l.contains("policy drop"))
}

fn ruleset_mentions_port(nft_out: &str, port: u16) -> bool {
    let port_str = port.to_string();
    nft_out
        .lines()
        .any(|l| l.contains("dport") && line_has_standalone_port(l, &port_str))
}

fn unescape_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn run_cmd(bin: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(bin).args(args).output().ok()?;
    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        None
    }
}

/// Queries file birth time (`stx_btime`) via Linux `statx(2)` without following symlinks.
pub fn query_birth_time(path: &Path) -> Option<(i64, i64)> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::statx(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
            libc::STATX_BTIME,
            &mut stx,
        )
    };
    if rc == 0 && (stx.stx_mask & libc::STATX_BTIME) != 0 && stx.stx_btime.tv_sec > 0 {
        Some((stx.stx_btime.tv_sec, stx.stx_btime.tv_nsec as i64))
    } else {
        None
    }
}

pub fn drop_page_cache_hint(file: &File, offset: u64, len: u64) {
    if len == 0 {
        return;
    }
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

/// Checks via `FS_IOC_FIEMAP` whether two byte ranges already map to identical physical extents.
/// Returns `None` if the filesystem does not support reliable FIEMAP (e.g. sparse/inline/unwritten/error).
pub fn ranges_already_share_physical_extents(
    src: &File,
    src_off: u64,
    dst: &File,
    dst_off: u64,
    len: u64,
) -> Option<bool> {
    if len == 0 {
        return Some(false);
    }
    let src_segs = collect_physical_segments(src, src_off, len)?;
    let dst_segs = collect_physical_segments(dst, dst_off, len)?;
    Some(src_segs == dst_segs)
}

fn collect_physical_segments(file: &File, start: u64, len: u64) -> Option<Vec<(u64, u64, u64)>> {
    let end = start.checked_add(len)?;
    let mut cursor = start;
    let mut segs: Vec<(u64, u64, u64)> = Vec::new();
    let mut covered = 0u64;

    for _ in 0..FIEMAP_MAX_PAGES {
        if cursor >= end {
            break;
        }
        let mut buf = FiemapBuf {
            header: Fiemap {
                fm_start: cursor,
                fm_length: end - cursor,
                fm_flags: 0,
                fm_mapped_extents: 0,
                fm_extent_count: FIEMAP_PAGE_EXTENTS as u32,
                fm_reserved: 0,
            },
            extents: [FiemapExtent::default(); FIEMAP_PAGE_EXTENTS],
        };

        let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_FIEMAP, &mut buf as *mut FiemapBuf) };
        if rc < 0 {
            return None;
        }

        let mapped = buf.header.fm_mapped_extents as usize;
        if mapped == 0 {
            return None;
        }

        let mut last_seen = false;
        let mut advanced = false;

        for ext in &buf.extents[..mapped.min(FIEMAP_PAGE_EXTENTS)] {
            if (ext.fe_flags & FIEMAP_EXTENT_LAST) != 0 {
                last_seen = true;
            }
            let ext_end = ext.fe_logical.saturating_add(ext.fe_length);
            if ext_end <= cursor || ext.fe_logical >= end {
                continue;
            }
            if (ext.fe_flags & FIEMAP_EXTENT_UNUSABLE_MASK) != 0 || ext.fe_physical == 0 {
                return None;
            }

            let clip_start = ext.fe_logical.max(cursor);
            let clip_end = ext_end.min(end);
            if clip_start > cursor {
                // Sparse hole inside requested range
                return None;
            }
            let seg_len = clip_end - clip_start;
            let phys_start = ext.fe_physical.checked_add(clip_start - ext.fe_logical)?;
            let rel_off = clip_start - start;

            if let Some(prev) = segs.last_mut() {
                if prev.0 + prev.2 == rel_off && prev.1 + prev.2 == phys_start {
                    prev.2 += seg_len;
                } else {
                    segs.push((rel_off, phys_start, seg_len));
                }
            } else {
                segs.push((rel_off, phys_start, seg_len));
            }
            covered += seg_len;
            cursor = clip_end;
            advanced = true;
        }

        if cursor >= end || last_seen || !advanced {
            break;
        }
    }

    if covered == len {
        Some(segs)
    } else {
        None
    }
}

pub struct PlannedTargetExtent<'a> {
    pub donor_path: &'a Path,
    pub donor_expected_size: u64,
    pub donor_expected_mtime: (i64, i64),
    pub donor_offset: u64,
    pub dst_offset: u64,
    pub length: u64,
    pub whole_file: bool,
}

#[derive(Debug)]
pub struct ExtentBatchResult {
    pub outcomes: Vec<CloneOutcome>,
    pub device_fidedupe_unsupported: bool,
}

enum FidedupeAttempt {
    Outcome(CloneOutcome),
    DeviceUnsupported,
    ExtentUnsupported,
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
    skip_fideduperange: bool,
) -> io::Result<(CloneOutcome, bool)> {
    let ext = PlannedTargetExtent {
        donor_path: src_path,
        donor_expected_size: src_expected_size,
        donor_expected_mtime: src_expected_mtime,
        donor_offset: src_offset,
        dst_offset,
        length,
        whole_file,
    };
    let mut batch = dedupe_target_extents(
        dst_path,
        dst_expected_size,
        dst_expected_mtime,
        &[ext],
        allow_clone_fallback,
        skip_fideduperange,
    )?;
    let outcome = batch
        .outcomes
        .pop()
        .unwrap_or(CloneOutcome::SkippedBusyOrChanged);
    Ok((outcome, batch.device_fidedupe_unsupported))
}

/// Deduplicates one or more coalesced extents targeting the SAME `dst_path`, opening `dst_path`
/// `O_RDWR`, locking, and restoring `futimens` at most once per target file.
pub fn dedupe_target_extents(
    dst_path: &Path,
    dst_expected_size: u64,
    dst_expected_mtime: (i64, i64),
    extents: &[PlannedTargetExtent<'_>],
    allow_clone_fallback: bool,
    mut skip_fideduperange: bool,
) -> io::Result<ExtentBatchResult> {
    if extents.is_empty() {
        return Ok(ExtentBatchResult {
            outcomes: Vec::new(),
            device_fidedupe_unsupported: false,
        });
    }

    let is_root = unsafe { libc::geteuid() } == 0;
    let dst_ro = match File::open(dst_path) {
        Ok(f) => f,
        Err(e)
            if e.kind() == io::ErrorKind::PermissionDenied
                || e.raw_os_error() == Some(libc::ETXTBSY) =>
        {
            return Ok(ExtentBatchResult {
                outcomes: vec![CloneOutcome::SkippedBusyOrChanged; extents.len()],
                device_fidedupe_unsupported: false,
            });
        }
        Err(e) => return Err(e),
    };
    let dst_ro_meta = dst_ro.metadata()?;
    if dst_ro_meta.len() != dst_expected_size
        || (dst_ro_meta.mtime(), dst_ro_meta.mtime_nsec()) != dst_expected_mtime
    {
        return Ok(ExtentBatchResult {
            outcomes: vec![CloneOutcome::SkippedBusyOrChanged; extents.len()],
            device_fidedupe_unsupported: false,
        });
    }

    let mut outcomes = Vec::with_capacity(extents.len());
    let mut device_fidedupe_unsupported = false;

    // Lazily opened O_RDWR descriptor + lock + saved timestamps for fallback cloning
    let mut dst_rw_state: Option<(File, FlockGuard, [libc::timespec; 2], bool)> = None;
    let mut rw_unavailable = false;

    for ext in extents {
        if ext.length == 0 {
            outcomes.push(CloneOutcome::SkippedBusyOrChanged);
            continue;
        }
        if ext.donor_path == dst_path && !ranges_non_overlapping(ext.donor_offset, ext.dst_offset, ext.length) {
            outcomes.push(CloneOutcome::SkippedBusyOrChanged);
            continue;
        }

        let src_file = match File::open(ext.donor_path) {
            Ok(f) => f,
            Err(_) => {
                outcomes.push(CloneOutcome::SkippedBusyOrChanged);
                continue;
            }
        };
        let src_meta_initial = src_file.metadata()?;
        let same_inode = src_meta_initial.dev() == dst_ro_meta.dev()
            && src_meta_initial.ino() == dst_ro_meta.ino();
        if same_inode && !ranges_non_overlapping(ext.donor_offset, ext.dst_offset, ext.length) {
            outcomes.push(CloneOutcome::SkippedBusyOrChanged);
            continue;
        }
        if src_meta_initial.len() != ext.donor_expected_size
            || (src_meta_initial.mtime(), src_meta_initial.mtime_nsec()) != ext.donor_expected_mtime
        {
            outcomes.push(CloneOutcome::SkippedBusyOrChanged);
            continue;
        }

        // Fast skip when extents are already physically shared (zero O_RDWR open, zero IN_CLOSE_WRITE).
        if ranges_already_share_physical_extents(
            &src_file,
            ext.donor_offset,
            &dst_ro,
            ext.dst_offset,
            ext.length,
        ) == Some(true)
        {
            outcomes.push(CloneOutcome::AlreadyShared(ext.length));
            continue;
        }

        // Tier 1: FIDEDUPERANGE (atomic in-kernel byte verify + clone).
        if !skip_fideduperange {
            let fidedupe_dst: &File = if is_root {
                // Under CAP_SYS_ADMIN Linux accepts O_RDONLY dst_fd for FIDEDUPERANGE (avoids IN_CLOSE_WRITE).
                &dst_ro
            } else {
                if rw_unavailable {
                    outcomes.push(CloneOutcome::SkippedBusyOrChanged);
                    continue;
                }
                if dst_rw_state.is_none() {
                    match open_and_lock_dst_rw(dst_path, &dst_ro_meta, dst_expected_size, dst_expected_mtime)? {
                        Some(state) => dst_rw_state = Some(state),
                        None => {
                            rw_unavailable = true;
                            outcomes.push(CloneOutcome::SkippedBusyOrChanged);
                            continue;
                        }
                    }
                }
                &dst_rw_state.as_ref().unwrap().0
            };

            match try_fideduperange(
                &src_file,
                ext.donor_offset,
                fidedupe_dst,
                ext.dst_offset,
                ext.length,
            )? {
                FidedupeAttempt::Outcome(o) => {
                    outcomes.push(o);
                    continue;
                }
                FidedupeAttempt::DeviceUnsupported => {
                    device_fidedupe_unsupported = true;
                    skip_fideduperange = true;
                    if !allow_clone_fallback {
                        outcomes.push(CloneOutcome::UnsupportedNeedsFallback);
                        continue;
                    }
                }
                FidedupeAttempt::ExtentUnsupported => {
                    if !allow_clone_fallback {
                        outcomes.push(CloneOutcome::UnsupportedNeedsFallback);
                        continue;
                    }
                }
            }
        } else if !allow_clone_fallback {
            outcomes.push(CloneOutcome::UnsupportedNeedsFallback);
            continue;
        }

        // Tier 2: locked + byte-verified FICLONE / FICLONERANGE fallback.
        if rw_unavailable {
            outcomes.push(CloneOutcome::SkippedBusyOrChanged);
            continue;
        }
        if dst_rw_state.is_none() {
            match open_and_lock_dst_rw(dst_path, &dst_ro_meta, dst_expected_size, dst_expected_mtime)? {
                Some(state) => dst_rw_state = Some(state),
                None => {
                    rw_unavailable = true;
                    outcomes.push(CloneOutcome::SkippedBusyOrChanged);
                    continue;
                }
            }
        }

        let _src_guard = if !same_inode {
            match FlockGuard::try_lock(src_file.as_raw_fd(), libc::LOCK_SH) {
                Some(g) => Some(g),
                None => {
                    outcomes.push(CloneOutcome::SkippedBusyOrChanged);
                    continue;
                }
            }
        } else {
            None
        };

        let src_meta = src_file.metadata()?;
        let (dst_rw, _dst_guard, _saved_times, cloned_any) = dst_rw_state.as_mut().unwrap();
        let dst_meta = dst_rw.metadata()?;

        if src_meta.len() != ext.donor_expected_size
            || (src_meta.mtime(), src_meta.mtime_nsec()) != ext.donor_expected_mtime
            || dst_meta.len() != dst_expected_size
            || (dst_meta.mtime(), dst_meta.mtime_nsec()) != dst_expected_mtime
        {
            outcomes.push(CloneOutcome::SkippedBusyOrChanged);
            continue;
        }

        if !ranges_equal(
            &src_file,
            ext.donor_offset,
            dst_rw,
            ext.dst_offset,
            ext.length,
        )? {
            outcomes.push(CloneOutcome::ContentDiffers);
            continue;
        }

        let use_whole_ficlone = ext.whole_file
            && !same_inode
            && ext.donor_offset == 0
            && ext.dst_offset == 0
            && ext.donor_expected_size == dst_expected_size;

        let rc = if use_whole_ficlone {
            unsafe { libc::ioctl(dst_rw.as_raw_fd(), FICLONE, src_file.as_raw_fd()) }
        } else {
            let req = FileCloneRange {
                src_fd: src_file.as_raw_fd() as i64,
                src_offset: ext.donor_offset,
                src_length: ext.length,
                dest_offset: ext.dst_offset,
            };
            unsafe { libc::ioctl(dst_rw.as_raw_fd(), FICLONERANGE, &req as *const FileCloneRange) }
        };

        if rc < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EOPNOTSUPP) | Some(libc::ENOTTY) | Some(libc::EXDEV) => {
                    outcomes.push(CloneOutcome::UnsupportedNeedsFallback);
                }
                Some(libc::EBUSY) | Some(libc::ETXTBSY) | Some(libc::EAGAIN) => {
                    outcomes.push(CloneOutcome::SkippedBusyOrChanged);
                }
                _ => return Err(err),
            }
            continue;
        }

        *cloned_any = true;
        if use_whole_ficlone {
            outcomes.push(CloneOutcome::Ficlone(ext.length));
        } else {
            outcomes.push(CloneOutcome::Ficlonerange(ext.length));
        }
    }

    if let Some((dst_rw, _guard, saved_times, cloned_any)) = dst_rw_state {
        if cloned_any {
            unsafe {
                let _ = libc::futimens(dst_rw.as_raw_fd(), saved_times.as_ptr());
            }
        }
    }

    Ok(ExtentBatchResult {
        outcomes,
        device_fidedupe_unsupported,
    })
}

fn open_and_lock_dst_rw(
    dst_path: &Path,
    expected_ro_meta: &fs::Metadata,
    expected_size: u64,
    expected_mtime: (i64, i64),
) -> io::Result<Option<(File, FlockGuard, [libc::timespec; 2], bool)>> {
    let dst_rw = match OpenOptions::new().read(true).write(true).open(dst_path) {
        Ok(f) => f,
        Err(e)
            if e.kind() == io::ErrorKind::PermissionDenied
                || e.raw_os_error() == Some(libc::ETXTBSY) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let guard = match FlockGuard::try_lock(dst_rw.as_raw_fd(), libc::LOCK_EX) {
        Some(g) => g,
        None => return Ok(None),
    };
    let meta = dst_rw.metadata()?;
    if meta.dev() != expected_ro_meta.dev()
        || meta.ino() != expected_ro_meta.ino()
        || meta.len() != expected_size
        || (meta.mtime(), meta.mtime_nsec()) != expected_mtime
    {
        return Ok(None);
    }
    let saved_times = [
        libc::timespec {
            tv_sec: meta.atime() as libc::time_t,
            tv_nsec: meta.atime_nsec() as libc::c_long,
        },
        libc::timespec {
            tv_sec: meta.mtime() as libc::time_t,
            tv_nsec: meta.mtime_nsec() as libc::c_long,
        },
    ];
    Ok(Some((dst_rw, guard, saved_times, false)))
}

fn ranges_non_overlapping(a_off: u64, b_off: u64, len: u64) -> bool {
    a_off.saturating_add(len) <= b_off || b_off.saturating_add(len) <= a_off
}

fn try_fideduperange(
    src_file: &File,
    mut src_offset: u64,
    dst_file: &File,
    mut dst_offset: u64,
    mut remaining: u64,
) -> io::Result<FidedupeAttempt> {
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
                Some(libc::EOPNOTSUPP) | Some(libc::ENOTTY) | Some(libc::ENOSYS) => {
                    if total_deduped > 0 {
                        Ok(FidedupeAttempt::Outcome(CloneOutcome::Fideduperange(
                            total_deduped,
                        )))
                    } else {
                        Ok(FidedupeAttempt::DeviceUnsupported)
                    }
                }
                Some(libc::EINVAL) => {
                    if total_deduped > 0 {
                        Ok(FidedupeAttempt::Outcome(CloneOutcome::Fideduperange(
                            total_deduped,
                        )))
                    } else {
                        Ok(FidedupeAttempt::ExtentUnsupported)
                    }
                }
                Some(libc::EBUSY) | Some(libc::ETXTBSY) => {
                    Ok(FidedupeAttempt::Outcome(CloneOutcome::SkippedBusyOrChanged))
                }
                _ => Err(err),
            };
        }

        let info = req.info[0];
        if info.status == FILE_DEDUPE_RANGE_DIFFERS {
            return Ok(FidedupeAttempt::Outcome(CloneOutcome::ContentDiffers));
        }
        if info.status < 0 {
            let errno = -info.status;
            if errno == libc::EOPNOTSUPP || errno == libc::ENOTTY || errno == libc::ENOSYS {
                return if total_deduped > 0 {
                    Ok(FidedupeAttempt::Outcome(CloneOutcome::Fideduperange(
                        total_deduped,
                    )))
                } else {
                    Ok(FidedupeAttempt::DeviceUnsupported)
                };
            }
            if errno == libc::EINVAL {
                return if total_deduped > 0 {
                    Ok(FidedupeAttempt::Outcome(CloneOutcome::Fideduperange(
                        total_deduped,
                    )))
                } else {
                    Ok(FidedupeAttempt::ExtentUnsupported)
                };
            }
            if errno == libc::EBUSY || errno == libc::ETXTBSY {
                return Ok(FidedupeAttempt::Outcome(CloneOutcome::SkippedBusyOrChanged));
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
        Ok(FidedupeAttempt::Outcome(CloneOutcome::Fideduperange(
            total_deduped,
        )))
    } else {
        Ok(FidedupeAttempt::ExtentUnsupported)
    }
}

fn ranges_equal(
    src: &File,
    mut src_off: u64,
    dst: &File,
    mut dst_off: u64,
    mut remaining: u64,
) -> io::Result<bool> {
    let start_src = src_off;
    let start_dst = dst_off;
    let total = remaining;
    let mut buf_a = vec![0u8; VERIFY_BUF_SIZE];
    let mut buf_b = vec![0u8; VERIFY_BUF_SIZE];
    let mut equal = true;
    while remaining > 0 {
        let to_read = (remaining as usize).min(VERIFY_BUF_SIZE);
        let na = pread_exact_or_eof(src, &mut buf_a[..to_read], src_off)?;
        let nb = pread_exact_or_eof(dst, &mut buf_b[..to_read], dst_off)?;
        if na != to_read || nb != to_read || buf_a[..na] != buf_b[..nb] {
            equal = false;
            break;
        }
        src_off += to_read as u64;
        dst_off += to_read as u64;
        remaining -= to_read as u64;
    }
    drop_page_cache_hint(src, start_src, total);
    drop_page_cache_hint(dst, start_dst, total);
    Ok(equal)
}

#[allow(clippy::too_many_arguments)]
pub fn hardlink_replace(
    src_path: &Path,
    src_expected_size: u64,
    src_expected_mtime: (i64, i64),
    dst_path: &Path,
    dst_expected_size: u64,
    dst_expected_mtime: (i64, i64),
    ignore_metadata: bool,
) -> io::Result<CloneOutcome> {
    if src_path == dst_path {
        return Ok(CloneOutcome::SkippedBusyOrChanged);
    }
    let src_file = File::open(src_path)?;
    let dst_file = File::open(dst_path)?;

    let _src_guard = match FlockGuard::try_lock(src_file.as_raw_fd(), libc::LOCK_SH) {
        Some(g) => g,
        None => return Ok(CloneOutcome::SkippedBusyOrChanged),
    };
    let _dst_guard = match FlockGuard::try_lock(dst_file.as_raw_fd(), libc::LOCK_EX) {
        Some(g) => g,
        None => return Ok(CloneOutcome::SkippedBusyOrChanged),
    };

    let src_meta = src_file.metadata()?;
    let dst_meta = dst_file.metadata()?;

    if src_meta.dev() != dst_meta.dev() {
        return Ok(CloneOutcome::UnsupportedNeedsFallback);
    }
    if src_meta.ino() == dst_meta.ino() {
        return Ok(CloneOutcome::AlreadyShared(src_expected_size));
    }
    if src_meta.len() != src_expected_size
        || dst_meta.len() != dst_expected_size
        || src_meta.len() != dst_meta.len()
        || (src_meta.mtime(), src_meta.mtime_nsec()) != src_expected_mtime
        || (dst_meta.mtime(), dst_meta.mtime_nsec()) != dst_expected_mtime
    {
        return Ok(CloneOutcome::SkippedBusyOrChanged);
    }

    if !ignore_metadata {
        if src_meta.uid() != dst_meta.uid()
            || src_meta.gid() != dst_meta.gid()
            || (src_meta.mode() & 0o7777) != (dst_meta.mode() & 0o7777)
        {
            return Ok(CloneOutcome::SkippedMetadataMismatch);
        }
        if !xattrs_equal(src_path, dst_path) {
            return Ok(CloneOutcome::SkippedMetadataMismatch);
        }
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

fn read_all_xattrs(path: &Path) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let list_len = unsafe { libc::llistxattr(c_path.as_ptr(), std::ptr::null_mut(), 0) };
    if list_len < 0 {
        let err = io::Error::last_os_error().raw_os_error();
        if matches!(err, Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS)) {
            return Some(Vec::new());
        }
        return None;
    }
    if list_len == 0 {
        return Some(Vec::new());
    }
    let mut name_buf = vec![0u8; list_len as usize];
    let n = unsafe {
        libc::llistxattr(
            c_path.as_ptr(),
            name_buf.as_mut_ptr() as *mut libc::c_char,
            name_buf.len(),
        )
    };
    if n < 0 {
        return None;
    }
    name_buf.truncate(n as usize);

    let mut pairs = Vec::new();
    for raw_name in name_buf.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let c_name = CString::new(raw_name).ok()?;
        let val_len = unsafe {
            libc::lgetxattr(c_path.as_ptr(), c_name.as_ptr(), std::ptr::null_mut(), 0)
        };
        if val_len < 0 {
            continue;
        }
        let mut val = vec![0u8; val_len as usize];
        if val_len > 0 {
            let vn = unsafe {
                libc::lgetxattr(
                    c_path.as_ptr(),
                    c_name.as_ptr(),
                    val.as_mut_ptr() as *mut libc::c_void,
                    val.len(),
                )
            };
            if vn < 0 {
                return None;
            }
            val.truncate(vn as usize);
        }
        pairs.push((raw_name.to_vec(), val));
    }
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    Some(pairs)
}

fn xattrs_equal(src_path: &Path, dst_path: &Path) -> bool {
    match (read_all_xattrs(src_path), read_all_xattrs(dst_path)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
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
