use crate::zfs::{
    dedupe_extent, dedupe_target_extents, drop_page_cache_hint, hardlink_replace,
    inspect_target_filesystem, pread_exact_or_eof, query_birth_time, refresh_pool_bclone_stats,
    CloneOutcome, PlannedTargetExtent, ZfsContext,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const EDGE_PREHASH_BYTES: usize = 4096;
const MAX_AUDIT_EVENTS: usize = 250;
const MAX_TOP_ENTRIES: usize = 20;
const MAX_JOB_HISTORY: usize = 50;

const HASH_CACHE_MAGIC: &[u8; 8] = b"MLHC0002";
const MAX_CACHE_INLINE_BLOCKS: usize = 2048;
const MAX_CACHE_FILES: usize = 250_000;
const MAX_CACHE_TOTAL_BLOCKS: usize = 2_000_000;

const LEDGER_MAGIC: &[u8; 8] = b"MLDL0001";
const MAX_LEDGER_ENTRIES: usize = 300_000;
const LEDGER_TTL_SECS: u64 = 30 * 24 * 3600;

const IN_RAM_BLOCK_LIMIT: u64 = 524_288;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DedupMode {
    /// Block-level cloning (recordsize-aligned) with whole-file FICLONE optimization when entire files match.
    Auto,
    /// Strict recordsize-aligned sub-file block cloning.
    Block,
    /// Whole-file reflinking only (FIDEDUPERANGE / FICLONE).
    File,
    /// Whole-file atomic POSIX hardlinking (strictly for immutable data).
    Hardlink,
}

impl DedupMode {
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "block" => Some(Self::Block),
            "file" | "reflink" => Some(Self::File),
            "hardlink" | "link" => Some(Self::Hardlink),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Block => "block",
            Self::File => "file",
            Self::Hardlink => "hardlink",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobConfig {
    pub target_path: String,
    pub mode: DedupMode,
    /// 0 means auto-detect from ZFS dataset `recordsize` (defaulting to 128 KiB).
    pub block_size: u64,
    pub min_file_size: u64,
    pub dry_run: bool,
    /// Permits locked + byte-verified FICLONE/FICLONERANGE when FIDEDUPERANGE returns EOPNOTSUPP (OpenZFS <= 2.4.x).
    pub allow_clone_fallback: bool,
    pub threads: usize,
    #[serde(default)]
    pub one_file_system: bool,
    #[serde(default)]
    pub ignore_metadata: bool,
}

impl Default for JobConfig {
    fn default() -> Self {
        Self {
            target_path: String::new(),
            mode: DedupMode::Auto,
            block_size: 0,
            min_file_size: 4096,
            dry_run: false,
            allow_clone_fallback: false,
            threads: 0,
            one_file_system: false,
            ignore_metadata: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub unix_ms: u64,
    pub action: String,
    pub path: String,
    pub bytes: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceSaverEntry {
    pub kind: String,
    pub copies: u64,
    pub unit_bytes: u64,
    pub reclaimed_bytes: u64,
    pub donor_path: String,
    pub sample_target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirSavingEntry {
    pub directory: String,
    pub reclaimed_bytes: u64,
    pub extents_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobHistoryEntry {
    pub job_id: u64,
    pub finished_unix_ms: u64,
    pub target_path: String,
    pub mode: String,
    pub dry_run: bool,
    pub phase: String,
    pub method: String,
    pub elapsed_ms: u64,
    pub files_discovered: u64,
    pub bytes_reclaimed: u64,
    pub zfs_bclone_saved_delta: Option<i64>,
    pub extents_deduped: u64,
    pub already_shared_extents: u64,
    pub errors_count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineSnapshot {
    pub job_id: u64,
    pub phase: String,
    pub active: bool,
    pub config: JobConfig,
    pub effective_block_size: u64,
    pub active_kernel_method: String,
    pub progress_pct: f64,
    pub elapsed_ms: u64,
    pub eta_ms: Option<u64>,
    pub throughput_mib_s: f64,
    pub files_discovered: u64,
    pub bytes_discovered: u64,
    pub candidate_files: u64,
    pub files_hashed: u64,
    pub bytes_hashed: u64,
    pub cache_hits: u64,
    pub duplicate_groups: u64,
    pub extents_deduped: u64,
    pub files_deduped: u64,
    pub bytes_reclaimed: u64,
    pub zfs_bclone_saved_delta: Option<i64>,
    pub skipped_busy_or_changed: u64,
    pub skipped_metadata_mismatch: u64,
    pub already_shared_extents: u64,
    pub coalesced_extents_merged: u64,
    pub fallback_blocked_extents: u64,
    pub errors_count: u64,
    pub last_error: Option<String>,
    pub zfs_before: Option<ZfsContext>,
    pub zfs_after: Option<ZfsContext>,
    pub system_warnings: Vec<String>,
    pub recent_events: Vec<AuditEvent>,
    pub top_savings: Vec<SpaceSaverEntry>,
    pub top_directories: Vec<DirSavingEntry>,
    pub job_history: Vec<JobHistoryEntry>,
}

struct MutableJobMeta {
    job_id: u64,
    phase: String,
    active: bool,
    config: JobConfig,
    effective_block_size: u64,
    active_kernel_method: String,
    started_at: Option<Instant>,
    finished_elapsed_ms: u64,
    last_error: Option<String>,
    zfs_before: Option<ZfsContext>,
    zfs_after: Option<ZfsContext>,
    events: VecDeque<AuditEvent>,
    top_savings: Vec<SpaceSaverEntry>,
    top_directories: Vec<DirSavingEntry>,
    job_history: Vec<JobHistoryEntry>,
}

pub struct EngineController {
    state_dir: PathBuf,
    allowed_roots: Mutex<Vec<PathBuf>>,
    allow_any_path: AtomicBool,
    system_warnings: Mutex<Vec<String>>,
    meta: Mutex<MutableJobMeta>,
    notify: (Mutex<u64>, Condvar),
    cancel_flag: AtomicBool,
    files_discovered: AtomicU64,
    bytes_discovered: AtomicU64,
    candidate_files: AtomicU64,
    files_hashed: AtomicU64,
    bytes_hashed: AtomicU64,
    cache_hits: AtomicU64,
    duplicate_groups: AtomicU64,
    dedupe_total_ops: AtomicU64,
    dedupe_done_ops: AtomicU64,
    extents_deduped: AtomicU64,
    files_deduped: AtomicU64,
    bytes_reclaimed: AtomicU64,
    skipped_busy_or_changed: AtomicU64,
    skipped_metadata_mismatch: AtomicU64,
    already_shared_extents: AtomicU64,
    coalesced_extents_merged: AtomicU64,
    fallback_blocked_extents: AtomicU64,
    errors_count: AtomicU64,
}

#[derive(Debug, Clone)]
struct ScannedFile {
    path: PathBuf,
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    btime: Option<(i64, i64)>,
    nlink: u64,
    blksize: u64,
}

impl ScannedFile {
    fn donor_sort_key(&self) -> ((i64, i64), (i64, i64), (i64, i64), std::cmp::Reverse<u64>, &Path) {
        (
            self.btime.unwrap_or(self.mtime),
            self.mtime,
            self.ctime,
            std::cmp::Reverse(self.nlink),
            self.path.as_path(),
        )
    }
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct CacheKey {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    last_seen_sec: u64,
    whole_hash: [u8; 32],
    block_size: u64,
    blocks: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct LedgerKey {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    offset: u64,
    length: u64,
}

#[derive(Debug, Clone)]
struct LedgerVal {
    content_hash: [u8; 32],
    last_seen_sec: u64,
}

#[derive(Debug, Clone)]
enum BlockStorage {
    None,
    InRam(Vec<[u8; 32]>),
    Spooled { byte_offset: u64, count: u32 },
}

#[derive(Debug, Clone)]
struct HashedFile {
    file: ScannedFile,
    file_block_size: u64,
    whole_hash: [u8; 32],
    blocks: BlockStorage,
}

struct SpoolFile {
    path: PathBuf,
    writer: Mutex<(File, u64)>,
}

impl SpoolFile {
    fn create(state_dir: &Path) -> std::io::Result<Self> {
        let path = state_dir.join(format!("blocks_spool.{}.tmp", std::process::id()));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?;
        Ok(Self {
            path,
            writer: Mutex::new((file, 0)),
        })
    }

    fn append_blocks(&self, blocks: &[[u8; 32]]) -> std::io::Result<u64> {
        let mut guard = self.writer.lock().unwrap();
        let offset = guard.1;
        guard.0.seek(SeekFrom::Start(offset))?;
        let raw_bytes = unsafe {
            std::slice::from_raw_parts(blocks.as_ptr() as *const u8, blocks.len() * 32)
        };
        guard.0.write_all(raw_bytes)?;
        guard.1 = offset + raw_bytes.len() as u64;
        Ok(offset)
    }

    fn read_blocks(&self, byte_offset: u64, count: u32) -> std::io::Result<Vec<[u8; 32]>> {
        let mut guard = self.writer.lock().unwrap();
        guard.0.seek(SeekFrom::Start(byte_offset))?;
        let mut out = vec![[0u8; 32]; count as usize];
        let raw_bytes = unsafe {
            std::slice::from_raw_parts_mut(out.as_mut_ptr() as *mut u8, out.len() * 32)
        };
        guard.0.read_exact(raw_bytes)?;
        Ok(out)
    }
}

impl Drop for SpoolFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct CountingFilter2Bit {
    words: Vec<AtomicU64>,
    mask: usize,
}

impl CountingFilter2Bit {
    fn new(est_blocks: u64) -> Self {
        let slots = (est_blocks.saturating_mul(4))
            .next_power_of_two()
            .clamp(65_536, 268_435_456) as usize;
        let word_count = slots / 32;
        let mut words = Vec::with_capacity(word_count);
        words.resize_with(word_count, || AtomicU64::new(0));
        Self {
            words,
            mask: slots - 1,
        }
    }

    #[inline]
    fn indices(&self, dev: u64, block_size: u64, hash: &[u8; 32]) -> [usize; 3] {
        let h0 = u64::from_le_bytes(hash[0..8].try_into().unwrap());
        let h1 = u64::from_le_bytes(hash[8..16].try_into().unwrap());
        let h2 = u64::from_le_bytes(hash[16..24].try_into().unwrap());
        let salt = dev ^ block_size.rotate_left(17);
        [
            (splitmix64(h0 ^ salt) as usize) & self.mask,
            (splitmix64(h1 ^ salt.rotate_left(23)) as usize) & self.mask,
            (splitmix64(h2 ^ salt.rotate_left(41)) as usize) & self.mask,
        ]
    }

    #[inline]
    fn increment(&self, dev: u64, block_size: u64, hash: &[u8; 32]) {
        for idx in self.indices(dev, block_size, hash) {
            let word_idx = idx >> 5;
            let shift = (idx & 31) * 2;
            let slot_mask = 0b11u64 << shift;
            let atom = &self.words[word_idx];
            let mut cur = atom.load(Ordering::Relaxed);
            loop {
                let val = (cur & slot_mask) >> shift;
                if val >= 2 {
                    break;
                }
                let next = (cur & !slot_mask) | ((val + 1) << shift);
                match atom.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
    }

    #[inline]
    fn may_have_duplicates(&self, dev: u64, block_size: u64, hash: &[u8; 32]) -> bool {
        self.indices(dev, block_size, hash).into_iter().all(|idx| {
            let word_idx = idx >> 5;
            let shift = (idx & 31) * 2;
            let val = (self.words[word_idx].load(Ordering::Relaxed) >> shift) & 0b11;
            val >= 2
        })
    }
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[derive(Default)]
struct SavingsAggregator {
    top_entries: Vec<SpaceSaverEntry>,
    dir_totals: HashMap<String, (u64, u64)>,
}

impl SavingsAggregator {
    fn record(
        &mut self,
        kind: &str,
        copies: u64,
        unit_bytes: u64,
        reclaimed_bytes: u64,
        donor_path: &Path,
        sample_target: &Path,
    ) {
        if reclaimed_bytes == 0 {
            return;
        }
        let dir = sample_target
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/".to_string());
        let entry = self.dir_totals.entry(dir).or_insert((0, 0));
        entry.0 += reclaimed_bytes;
        entry.1 += 1;

        self.top_entries.push(SpaceSaverEntry {
            kind: kind.to_string(),
            copies,
            unit_bytes,
            reclaimed_bytes,
            donor_path: donor_path.to_string_lossy().into_owned(),
            sample_target: sample_target.to_string_lossy().into_owned(),
        });
        if self.top_entries.len() > MAX_TOP_ENTRIES * 4 {
            self.trim();
        }
    }

    fn trim(&mut self) {
        self.top_entries
            .sort_by(|a, b| b.reclaimed_bytes.cmp(&a.reclaimed_bytes));
        self.top_entries.truncate(MAX_TOP_ENTRIES);
    }

    fn finalize(mut self) -> (Vec<SpaceSaverEntry>, Vec<DirSavingEntry>) {
        self.trim();
        let mut dirs: Vec<DirSavingEntry> = self
            .dir_totals
            .into_iter()
            .map(|(directory, (reclaimed_bytes, extents_count))| DirSavingEntry {
                directory,
                reclaimed_bytes,
                extents_count,
            })
            .collect();
        dirs.sort_by(|a, b| b.reclaimed_bytes.cmp(&a.reclaimed_bytes));
        dirs.truncate(MAX_TOP_ENTRIES);
        (self.top_entries, dirs)
    }
}

impl EngineController {
    pub fn new(state_dir: PathBuf, initial_target: Option<String>) -> Arc<Self> {
        let _ = fs::create_dir_all(&state_dir);
        let mut cfg = JobConfig::default();
        if let Some(t) = initial_target {
            cfg.target_path = t;
        }
        let zfs_initial = if !cfg.target_path.is_empty() {
            Some(inspect_target_filesystem(Path::new(&cfg.target_path)))
        } else {
            None
        };
        let eff_bs = zfs_initial.as_ref().map(|z| z.recordsize).unwrap_or(131_072);
        let history = load_job_history(&state_dir.join("job_history.json"));

        Arc::new(Self {
            state_dir,
            allowed_roots: Mutex::new(Vec::new()),
            allow_any_path: AtomicBool::new(false),
            system_warnings: Mutex::new(Vec::new()),
            meta: Mutex::new(MutableJobMeta {
                job_id: 0,
                phase: "idle".to_string(),
                active: false,
                config: cfg,
                effective_block_size: eff_bs,
                active_kernel_method: "standby".to_string(),
                started_at: None,
                finished_elapsed_ms: 0,
                last_error: None,
                zfs_before: zfs_initial,
                zfs_after: None,
                events: VecDeque::with_capacity(MAX_AUDIT_EVENTS),
                top_savings: Vec::new(),
                top_directories: Vec::new(),
                job_history: history,
            }),
            notify: (Mutex::new(0), Condvar::new()),
            cancel_flag: AtomicBool::new(false),
            files_discovered: AtomicU64::new(0),
            bytes_discovered: AtomicU64::new(0),
            candidate_files: AtomicU64::new(0),
            files_hashed: AtomicU64::new(0),
            bytes_hashed: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            duplicate_groups: AtomicU64::new(0),
            dedupe_total_ops: AtomicU64::new(0),
            dedupe_done_ops: AtomicU64::new(0),
            extents_deduped: AtomicU64::new(0),
            files_deduped: AtomicU64::new(0),
            bytes_reclaimed: AtomicU64::new(0),
            skipped_busy_or_changed: AtomicU64::new(0),
            skipped_metadata_mismatch: AtomicU64::new(0),
            already_shared_extents: AtomicU64::new(0),
            coalesced_extents_merged: AtomicU64::new(0),
            fallback_blocked_extents: AtomicU64::new(0),
            errors_count: AtomicU64::new(0),
        })
    }

    pub fn set_allowed_roots(&self, roots: Vec<PathBuf>, allow_any: bool) {
        self.allow_any_path.store(allow_any, Ordering::Relaxed);
        let canonical_roots = roots
            .into_iter()
            .filter_map(|p| fs::canonicalize(&p).ok().or(Some(p)))
            .collect();
        *self.allowed_roots.lock().unwrap() = canonical_roots;
    }

    pub fn set_system_warnings(&self, warnings: Vec<String>) {
        *self.system_warnings.lock().unwrap() = warnings;
        self.bump_notify();
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    fn bump_notify(&self) {
        let (lock, cvar) = &self.notify;
        let mut seq = lock.lock().unwrap();
        *seq = seq.wrapping_add(1);
        cvar.notify_all();
    }

    pub fn current_seq(&self) -> u64 {
        *self.notify.0.lock().unwrap()
    }

    pub fn wait_for_update(&self, last_seq: u64, timeout: Duration) -> (u64, EngineSnapshot) {
        let (lock, cvar) = &self.notify;
        let mut guard = lock.lock().unwrap();
        if *guard == last_seq {
            let (g, _) = cvar.wait_timeout(guard, timeout).unwrap();
            guard = g;
        }
        let seq = *guard;
        drop(guard);
        (seq, self.snapshot())
    }

    pub fn request_cancel(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        self.bump_notify();
    }

    pub fn cancel_current(&self) -> bool {
        let meta = self.meta.lock().unwrap();
        if meta.active {
            self.cancel_flag.store(true, Ordering::SeqCst);
            drop(meta);
            self.bump_notify();
            true
        } else {
            false
        }
    }

    pub fn validate_target_path(&self, raw_path: &str) -> Result<PathBuf, String> {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return Err("Target path cannot be empty.".to_string());
        }
        let target = PathBuf::from(trimmed);
        if !target.exists() {
            return Err(format!("Target path does not exist: {}", target.display()));
        }
        let canonical = fs::canonicalize(&target)
            .map_err(|e| format!("Failed resolving target path {}: {e}", target.display()))?;

        const FORBIDDEN_EXACT: &[&str] = &["/", "/etc", "/proc", "/sys", "/dev", "/boot", "/run"];
        for &f in FORBIDDEN_EXACT {
            if canonical == Path::new(f) {
                return Err(format!(
                    "Refusing to scan protected system directory: {}",
                    canonical.display()
                ));
            }
        }
        const FORBIDDEN_PREFIX: &[&str] = &["/proc", "/sys", "/dev"];
        for &prefix in FORBIDDEN_PREFIX {
            if canonical.starts_with(prefix) {
                return Err(format!(
                    "Refusing to scan virtual system path: {}",
                    canonical.display()
                ));
            }
        }
        if let Ok(state_canon) = fs::canonicalize(&self.state_dir) {
            if canonical.starts_with(&state_canon) {
                return Err("Refusing to scan malaeloris state directory.".to_string());
            }
        }

        if !self.allow_any_path.load(Ordering::Relaxed) {
            let roots = self.allowed_roots.lock().unwrap();
            if !roots.is_empty() && !roots.iter().any(|r| canonical.starts_with(r)) {
                let allowed_list = roots
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(format!(
                    "Target path '{}' is outside configured --allowed-root directories ({allowed_list}).",
                    canonical.display()
                ));
            }
        }

        Ok(canonical)
    }

    pub fn start_job(self: &Arc<Self>, config: JobConfig) -> Result<u64, String> {
        let _ = self.validate_target_path(&config.target_path)?;

        let job_id = {
            let mut meta = self.meta.lock().unwrap();
            if meta.active {
                return Err("A deduplication job is already running.".to_string());
            }
            meta.job_id += 1;
            meta.phase = "initializing".to_string();
            meta.active = true;
            meta.config = config.clone();
            meta.active_kernel_method = if config.dry_run {
                "dry-run".to_string()
            } else {
                "probing".to_string()
            };
            meta.started_at = Some(Instant::now());
            meta.finished_elapsed_ms = 0;
            meta.last_error = None;
            meta.zfs_before = None;
            meta.zfs_after = None;
            meta.events.clear();
            meta.top_savings.clear();
            meta.top_directories.clear();
            meta.job_id
        };

        self.reset_counters();
        self.cancel_flag.store(false, Ordering::SeqCst);
        self.bump_notify();

        let engine = Arc::clone(self);
        std::thread::Builder::new()
            .name(format!("malaeloris-job-{job_id}"))
            .spawn(move || {
                engine.execute_job_blocking(config);
            })
            .map_err(|e| format!("Failed spawning worker thread: {e}"))?;

        Ok(job_id)
    }

    pub fn run_job_sync(self: &Arc<Self>, config: JobConfig) -> Result<EngineSnapshot, String> {
        let _ = self.validate_target_path(&config.target_path)?;
        {
            let mut meta = self.meta.lock().unwrap();
            if meta.active {
                return Err("A deduplication job is already running.".to_string());
            }
            meta.job_id += 1;
            meta.phase = "initializing".to_string();
            meta.active = true;
            meta.config = config.clone();
            meta.started_at = Some(Instant::now());
            meta.finished_elapsed_ms = 0;
            meta.last_error = None;
            meta.events.clear();
            meta.top_savings.clear();
            meta.top_directories.clear();
        }
        self.reset_counters();
        self.cancel_flag.store(false, Ordering::SeqCst);
        self.execute_job_blocking(config);
        let snap = self.snapshot();
        if snap.phase == "failed" {
            return Err(snap
                .last_error
                .unwrap_or_else(|| "Deduplication job failed.".to_string()));
        }
        Ok(snap)
    }

    fn reset_counters(&self) {
        for counter in [
            &self.files_discovered,
            &self.bytes_discovered,
            &self.candidate_files,
            &self.files_hashed,
            &self.bytes_hashed,
            &self.cache_hits,
            &self.duplicate_groups,
            &self.dedupe_total_ops,
            &self.dedupe_done_ops,
            &self.extents_deduped,
            &self.files_deduped,
            &self.bytes_reclaimed,
            &self.skipped_busy_or_changed,
            &self.skipped_metadata_mismatch,
            &self.already_shared_extents,
            &self.coalesced_extents_merged,
            &self.fallback_blocked_extents,
            &self.errors_count,
        ] {
            counter.store(0, Ordering::SeqCst);
        }
    }

    pub fn snapshot(&self) -> EngineSnapshot {
        let meta = self.meta.lock().unwrap();
        let elapsed_ms = if meta.active {
            meta.started_at
                .map(|t| t.elapsed().as_millis() as u64)
                .unwrap_or(0)
        } else {
            meta.finished_elapsed_ms
        };

        let files_discovered = self.files_discovered.load(Ordering::Relaxed);
        let bytes_discovered = self.bytes_discovered.load(Ordering::Relaxed);
        let candidate_files = self.candidate_files.load(Ordering::Relaxed);
        let files_hashed = self.files_hashed.load(Ordering::Relaxed);
        let bytes_hashed = self.bytes_hashed.load(Ordering::Relaxed);
        let dedupe_total = self.dedupe_total_ops.load(Ordering::Relaxed);
        let dedupe_done = self.dedupe_done_ops.load(Ordering::Relaxed);

        let throughput_mib_s = if elapsed_ms > 0 && bytes_hashed > 0 {
            (bytes_hashed as f64 / (1024.0 * 1024.0)) / (elapsed_ms as f64 / 1000.0)
        } else {
            0.0
        };

        let progress_pct = match meta.phase.as_str() {
            "idle" => 0.0,
            "initializing" | "walking" => 8.0,
            "prehashing" => 18.0,
            "hashing" => {
                if candidate_files > 0 {
                    18.0 + 57.0 * (files_hashed as f64 / candidate_files as f64).min(1.0)
                } else {
                    60.0
                }
            }
            "deduping" => {
                if dedupe_total > 0 {
                    75.0 + 24.0 * (dedupe_done as f64 / dedupe_total as f64).min(1.0)
                } else {
                    82.0
                }
            }
            "completed" | "cancelled" | "failed" => 100.0,
            _ => 0.0,
        };

        let eta_ms = if meta.active && elapsed_ms >= 500 && progress_pct > 18.0 && progress_pct < 99.5 {
            let rem_frac = (100.0 - progress_pct) / progress_pct;
            Some((elapsed_ms as f64 * rem_frac) as u64)
        } else {
            None
        };

        let zfs_bclone_saved_delta = match (&meta.zfs_before, &meta.zfs_after) {
            (Some(b), Some(a)) => match (b.bclone_saved_bytes, a.bclone_saved_bytes) {
                (Some(before), Some(after)) => Some(after as i64 - before as i64),
                _ => None,
            },
            _ => None,
        };

        let system_warnings = self.system_warnings.lock().unwrap().clone();

        EngineSnapshot {
            job_id: meta.job_id,
            phase: meta.phase.clone(),
            active: meta.active,
            config: meta.config.clone(),
            effective_block_size: meta.effective_block_size,
            active_kernel_method: meta.active_kernel_method.clone(),
            progress_pct,
            elapsed_ms,
            eta_ms,
            throughput_mib_s,
            files_discovered,
            bytes_discovered,
            candidate_files,
            files_hashed,
            bytes_hashed,
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            duplicate_groups: self.duplicate_groups.load(Ordering::Relaxed),
            extents_deduped: self.extents_deduped.load(Ordering::Relaxed),
            files_deduped: self.files_deduped.load(Ordering::Relaxed),
            bytes_reclaimed: self.bytes_reclaimed.load(Ordering::Relaxed),
            zfs_bclone_saved_delta,
            skipped_busy_or_changed: self.skipped_busy_or_changed.load(Ordering::Relaxed),
            skipped_metadata_mismatch: self.skipped_metadata_mismatch.load(Ordering::Relaxed),
            already_shared_extents: self.already_shared_extents.load(Ordering::Relaxed),
            coalesced_extents_merged: self.coalesced_extents_merged.load(Ordering::Relaxed),
            fallback_blocked_extents: self.fallback_blocked_extents.load(Ordering::Relaxed),
            errors_count: self.errors_count.load(Ordering::Relaxed),
            last_error: meta.last_error.clone(),
            zfs_before: meta.zfs_before.clone(),
            zfs_after: meta.zfs_after.clone(),
            system_warnings,
            recent_events: meta.events.iter().cloned().collect(),
            top_savings: meta.top_savings.clone(),
            top_directories: meta.top_directories.clone(),
            job_history: meta.job_history.clone(),
        }
    }

    fn push_event(&self, action: &str, path: &Path, bytes: u64, detail: impl Into<String>) {
        let unix_ms = now_unix_ms();
        {
            let mut meta = self.meta.lock().unwrap();
            if meta.events.len() >= MAX_AUDIT_EVENTS {
                meta.events.pop_back();
            }
            meta.events.push_front(AuditEvent {
                unix_ms,
                action: action.to_string(),
                path: path.to_string_lossy().into_owned(),
                bytes,
                detail: detail.into(),
            });
        }
        self.bump_notify();
    }

    fn set_phase(&self, phase: &str) {
        self.meta.lock().unwrap().phase = phase.to_string();
        self.bump_notify();
    }

    fn set_kernel_method(&self, method: &str) {
        self.meta.lock().unwrap().active_kernel_method = method.to_string();
        self.bump_notify();
    }

    fn is_cancelled(&self) -> bool {
        self.cancel_flag.load(Ordering::Relaxed)
    }

    fn execute_job_blocking(&self, config: JobConfig) {
        let root = PathBuf::from(config.target_path.trim());
        let zfs_before = inspect_target_filesystem(&root);
        let default_bs = if config.block_size >= 4096 {
            config.block_size
        } else {
            zfs_before.recordsize.max(4096)
        };

        for w in &zfs_before.warnings {
            self.push_event("WARN", &root, 0, w.clone());
        }

        {
            let mut meta = self.meta.lock().unwrap();
            meta.effective_block_size = default_bs;
            meta.zfs_before = Some(zfs_before.clone());
            meta.active_kernel_method = if config.dry_run {
                "DRY-RUN".to_string()
            } else {
                match config.mode {
                    DedupMode::Hardlink => "HARDLINK".to_string(),
                    _ => "PROBING".to_string(),
                }
            };
        }
        self.bump_notify();

        // Preflight fail-fast check before spending time hashing large datasets.
        if !config.dry_run && config.mode != DedupMode::Hardlink {
            if !config.allow_clone_fallback && zfs_before.fideduperange_supported_hint == Some(false) {
                let msg = if zfs_before.is_zfs {
                    format!(
                        "FIDEDUPERANGE is unsupported on OpenZFS {} (requires 2.5+). Re-run with --allow-clone-fallback (-f) on quiescent datasets or --dry-run (-n).",
                        zfs_before.zfs_module_version.as_deref().unwrap_or("<=2.4")
                    )
                } else {
                    format!(
                        "Filesystem '{}' ({}) does not support FIDEDUPERANGE. Use --dry-run (-n) or --mode hardlink on immutable data.",
                        zfs_before.fs_type,
                        root.display()
                    )
                };
                self.set_kernel_method("NEEDS-FALLBACK");
                self.push_event("ERROR", &root, 0, msg.clone());
                self.finish_job("failed", Some(msg), None, Vec::new(), Vec::new());
                return;
            }
            if config.allow_clone_fallback && zfs_before.reflink_supported_hint == Some(false) {
                let msg = format!(
                    "Block cloning / reflink is unavailable on filesystem '{}' ({}). Check ZFS feature@block_cloning / zfs_bclone_enabled or use --dry-run.",
                    zfs_before.fs_type,
                    root.display()
                );
                self.set_kernel_method("UNSUPPORTED");
                self.push_event("ERROR", &root, 0, msg.clone());
                self.finish_job("failed", Some(msg), None, Vec::new(), Vec::new());
                return;
            }
        }

        let pool_builder = if config.threads > 0 {
            rayon::ThreadPoolBuilder::new().num_threads(config.threads)
        } else {
            rayon::ThreadPoolBuilder::new()
        };
        let pool = match pool_builder.build() {
            Ok(p) => p,
            Err(e) => {
                self.finish_job(
                    "failed",
                    Some(format!("Rayon pool error: {e}")),
                    None,
                    Vec::new(),
                    Vec::new(),
                );
                return;
            }
        };

        self.set_phase("walking");
        let root_dev = fs::symlink_metadata(&root).map(|m| m.dev()).ok();
        let mut all_files = Vec::new();
        let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
        let mut dev_sample_paths: HashMap<u64, PathBuf> = HashMap::new();
        self.walk_dir(
            &root,
            root_dev,
            config.one_file_system,
            config.min_file_size.max(1),
            &mut seen_inodes,
            &mut dev_sample_paths,
            &mut all_files,
        );

        if self.is_cancelled() {
            self.finish_job("cancelled", None, None, Vec::new(), Vec::new());
            return;
        }

        // Inspect ZFS context per discovered filesystem device so child datasets get accurate recordsize.
        let mut dev_contexts: HashMap<u64, ZfsContext> = HashMap::new();
        for (&dev, sample_path) in &dev_sample_paths {
            let ctx = if root_dev == Some(dev) {
                zfs_before.clone()
            } else {
                inspect_target_filesystem(sample_path)
            };
            dev_contexts.insert(dev, ctx);
        }

        self.set_phase("prehashing");
        let candidates: Vec<ScannedFile> = match config.mode {
            DedupMode::File | DedupMode::Hardlink => {
                pool.install(|| self.prefilter_whole_files(all_files))
            }
            DedupMode::Auto | DedupMode::Block => {
                let mut large = Vec::new();
                let mut small = Vec::new();
                for f in all_files {
                    let fbs = file_block_size(&f, &config, &dev_contexts, default_bs);
                    if f.size >= fbs {
                        large.push(f);
                    } else {
                        small.push(f);
                    }
                }
                let mut filtered_small = if config.mode == DedupMode::Auto {
                    pool.install(|| self.prefilter_whole_files(small))
                } else {
                    Vec::new()
                };
                large.append(&mut filtered_small);
                large
            }
        };

        self.candidate_files
            .store(candidates.len() as u64, Ordering::Relaxed);

        if self.is_cancelled() {
            self.finish_job("cancelled", None, None, Vec::new(), Vec::new());
            return;
        }

        // Compute block storage budget & load persistent caches.
        let need_blocks = matches!(config.mode, DedupMode::Auto | DedupMode::Block);
        let est_total_blocks: u64 = if need_blocks {
            candidates
                .iter()
                .map(|sf| {
                    let fbs = file_block_size(sf, &config, &dev_contexts, default_bs);
                    sf.size / fbs.max(4096)
                })
                .sum()
        } else {
            0
        };

        let counting_filter = if need_blocks {
            Some(CountingFilter2Bit::new(est_total_blocks.max(1)))
        } else {
            None
        };

        let spool_file = if need_blocks && est_total_blocks > IN_RAM_BLOCK_LIMIT {
            let needed_bytes = est_total_blocks.saturating_mul(32).saturating_mul(2);
            if available_bytes(&self.state_dir).unwrap_or(0) > needed_bytes {
                SpoolFile::create(&self.state_dir).ok()
            } else {
                None
            }
        } else {
            None
        };
        let keep_blocks_in_ram = need_blocks && est_total_blocks <= IN_RAM_BLOCK_LIMIT;

        self.set_phase("hashing");
        let cache_path = self.state_dir.join("hash_cache.v2.bin");
        let mut cache_map = load_hash_cache_v2(&cache_path);
        let ledger_path = self.state_dir.join("dedup_ledger.v1.bin");
        let mut ledger = load_dedup_ledger(&ledger_path);
        let now_sec = now_unix_secs();

        let new_cache_entries: Mutex<Vec<(CacheKey, CacheEntry)>> = Mutex::new(Vec::new());

        let mut hashed_files: Vec<HashedFile> = pool.install(|| {
            candidates
                .into_par_iter()
                .filter_map(|sf| {
                    if self.is_cancelled() {
                        return None;
                    }
                    let fbs = file_block_size(&sf, &config, &dev_contexts, default_bs);
                    let res = self.hash_single_file(
                        sf,
                        fbs,
                        need_blocks,
                        keep_blocks_in_ram,
                        spool_file.as_ref(),
                        counting_filter.as_ref(),
                        &cache_map,
                        now_sec,
                    );
                    match res {
                        Some((hf, maybe_entry)) => {
                            if let Some((k, e)) = maybe_entry {
                                new_cache_entries.lock().unwrap().push((k, e));
                            }
                            Some(hf)
                        }
                        None => {
                            if !self.is_cancelled() {
                                self.errors_count.fetch_add(1, Ordering::Relaxed);
                            }
                            None
                        }
                    }
                })
                .collect()
        });

        // Merge newly computed cache entries (never clobbering other datasets) and persist even on cancel!
        for (k, e) in new_cache_entries.into_inner().unwrap() {
            cache_map.insert(k, e);
        }
        save_hash_cache_v2(&cache_path, cache_map);

        if self.is_cancelled() {
            self.finish_job("cancelled", None, None, Vec::new(), Vec::new());
            return;
        }

        // Populate birth time lazily ONLY for candidate files before donor selection.
        pool.install(|| {
            hashed_files.par_iter_mut().for_each(|hf| {
                if hf.file.btime.is_none() {
                    hf.file.btime = query_birth_time(&hf.file.path);
                }
            });
        });

        self.set_phase("deduping");
        let mut whole_file_deduped_paths: HashSet<PathBuf> = HashSet::new();
        let mut fidedupe_unsupported_devs: HashSet<u64> = HashSet::new();
        let mut savings = SavingsAggregator::default();

        if matches!(
            config.mode,
            DedupMode::Auto | DedupMode::File | DedupMode::Hardlink
        ) {
            self.dedupe_whole_files(
                &hashed_files,
                &config,
                &mut whole_file_deduped_paths,
                &mut fidedupe_unsupported_devs,
                &mut ledger,
                now_sec,
                &mut savings,
            );
        }

        if !self.is_cancelled() && matches!(config.mode, DedupMode::Auto | DedupMode::Block) {
            if let Some(ref filter) = counting_filter {
                self.dedupe_aligned_blocks(
                    &hashed_files,
                    filter,
                    spool_file.as_ref(),
                    &config,
                    &whole_file_deduped_paths,
                    &mut fidedupe_unsupported_devs,
                    &mut ledger,
                    now_sec,
                    &mut savings,
                );
            }
        }

        save_dedup_ledger(&ledger_path, ledger);

        let mut zfs_after = inspect_target_filesystem(&root);
        if let Some(ref pool_name) = zfs_after.pool.clone() {
            refresh_pool_bclone_stats(pool_name, &mut zfs_after);
        }

        let (top_savings, top_directories) = savings.finalize();
        let final_phase = if self.is_cancelled() {
            "cancelled"
        } else {
            "completed"
        };
        self.finish_job(final_phase, None, Some(zfs_after), top_savings, top_directories);
    }

    fn finish_job(
        &self,
        phase: &str,
        err: Option<String>,
        zfs_after: Option<ZfsContext>,
        top_savings: Vec<SpaceSaverEntry>,
        top_directories: Vec<DirSavingEntry>,
    ) {
        let mut meta = self.meta.lock().unwrap();
        meta.phase = phase.to_string();
        meta.active = false;
        meta.finished_elapsed_ms = meta
            .started_at
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(0);
        if let Some(e) = err {
            meta.last_error = Some(e);
        }
        meta.zfs_after = zfs_after;
        meta.top_savings = top_savings;
        meta.top_directories = top_directories;

        let zfs_bclone_saved_delta = match (&meta.zfs_before, &meta.zfs_after) {
            (Some(b), Some(a)) => match (b.bclone_saved_bytes, a.bclone_saved_bytes) {
                (Some(before), Some(after)) => Some(after as i64 - before as i64),
                _ => None,
            },
            _ => None,
        };

        let hist = JobHistoryEntry {
            job_id: meta.job_id,
            finished_unix_ms: now_unix_ms(),
            target_path: meta.config.target_path.clone(),
            mode: meta.config.mode.as_str().to_string(),
            dry_run: meta.config.dry_run,
            phase: meta.phase.clone(),
            method: meta.active_kernel_method.clone(),
            elapsed_ms: meta.finished_elapsed_ms,
            files_discovered: self.files_discovered.load(Ordering::Relaxed),
            bytes_reclaimed: self.bytes_reclaimed.load(Ordering::Relaxed),
            zfs_bclone_saved_delta,
            extents_deduped: self.extents_deduped.load(Ordering::Relaxed),
            already_shared_extents: self.already_shared_extents.load(Ordering::Relaxed),
            errors_count: self.errors_count.load(Ordering::Relaxed),
        };
        meta.job_history.insert(0, hist);
        meta.job_history.truncate(MAX_JOB_HISTORY);
        let history_clone = meta.job_history.clone();
        drop(meta);

        save_job_history(&self.state_dir.join("job_history.json"), &history_clone);
        self.bump_notify();
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_dir(
        &self,
        path: &Path,
        root_dev: Option<u64>,
        one_file_system: bool,
        min_size: u64,
        seen_inodes: &mut HashSet<(u64, u64)>,
        dev_sample_paths: &mut HashMap<u64, PathBuf>,
        out: &mut Vec<ScannedFile>,
    ) {
        if self.is_cancelled() {
            return;
        }
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(_) => {
                self.errors_count.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        if one_file_system {
            if let Some(rdev) = root_dev {
                if meta.dev() != rdev {
                    return;
                }
            }
        }
        let ft = meta.file_type();
        if ft.is_symlink()
            || ft.is_fifo()
            || ft.is_socket()
            || ft.is_block_device()
            || ft.is_char_device()
        {
            return;
        }
        if ft.is_file() {
            let sz = meta.len();
            self.files_discovered.fetch_add(1, Ordering::Relaxed);
            self.bytes_discovered.fetch_add(sz, Ordering::Relaxed);
            if sz >= min_size && seen_inodes.insert((meta.dev(), meta.ino())) {
                dev_sample_paths
                    .entry(meta.dev())
                    .or_insert_with(|| path.to_path_buf());
                out.push(ScannedFile {
                    path: path.to_path_buf(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                    size: sz,
                    mtime: (meta.mtime(), meta.mtime_nsec()),
                    ctime: (meta.ctime(), meta.ctime_nsec()),
                    btime: None,
                    nlink: meta.nlink(),
                    blksize: meta.blksize(),
                });
            }
            return;
        }
        if !ft.is_dir() {
            return;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name == ".zfs" || name == ".malaeloris-state" {
                return;
            }
        }
        let entries = match fs::read_dir(path) {
            Ok(rd) => rd,
            Err(_) => {
                self.errors_count.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
        children.sort();
        for child in children {
            self.walk_dir(
                &child,
                root_dev,
                one_file_system,
                min_size,
                seen_inodes,
                dev_sample_paths,
                out,
            );
        }
    }

    fn prefilter_whole_files(&self, files: Vec<ScannedFile>) -> Vec<ScannedFile> {
        let mut by_size: HashMap<(u64, u64), Vec<ScannedFile>> = HashMap::new();
        for f in files {
            by_size.entry((f.dev, f.size)).or_default().push(f);
        }
        let multi_groups: Vec<Vec<ScannedFile>> =
            by_size.into_values().filter(|g| g.len() >= 2).collect();

        multi_groups
            .into_par_iter()
            .flat_map(|group| {
                let mut by_edge: HashMap<[u8; 32], Vec<ScannedFile>> = HashMap::new();
                for f in group {
                    if self.is_cancelled() {
                        break;
                    }
                    if let Ok(edge_hash) = compute_edge_hash(&f.path, f.size) {
                        by_edge.entry(edge_hash).or_default().push(f);
                    } else {
                        self.errors_count.fetch_add(1, Ordering::Relaxed);
                    }
                }
                by_edge
                    .into_values()
                    .filter(|g| g.len() >= 2)
                    .flatten()
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn hash_single_file(
        &self,
        sf: ScannedFile,
        block_size: u64,
        need_blocks: bool,
        keep_blocks_in_ram: bool,
        spool: Option<&SpoolFile>,
        filter: Option<&CountingFilter2Bit>,
        cache: &HashMap<CacheKey, CacheEntry>,
        now_sec: u64,
    ) -> Option<(HashedFile, Option<(CacheKey, CacheEntry)>)> {
        let key = CacheKey {
            dev: sf.dev,
            ino: sf.ino,
            size: sf.size,
            mtime_sec: sf.mtime.0,
            mtime_nsec: sf.mtime.1,
        };

        let expected_block_count = if need_blocks && sf.size >= block_size {
            (sf.size / block_size) as usize
        } else {
            0
        };

        if let Some(entry) = cache.get(&key) {
            let whole_only_hit = !need_blocks || sf.size < block_size;
            let full_block_hit = need_blocks
                && sf.size >= block_size
                && entry.block_size == block_size
                && entry.blocks.len() == expected_block_count;

            if whole_only_hit {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                self.files_hashed.fetch_add(1, Ordering::Relaxed);
                return Some((
                    HashedFile {
                        file: sf,
                        file_block_size: block_size,
                        whole_hash: entry.whole_hash,
                        blocks: BlockStorage::None,
                    },
                    None,
                ));
            }
            if full_block_hit {
                if let Some(flt) = filter {
                    for bh in &entry.blocks {
                        flt.increment(sf.dev, block_size, bh);
                    }
                }
                let storage = if keep_blocks_in_ram {
                    BlockStorage::InRam(entry.blocks.clone())
                } else if let Some(sp) = spool {
                    match sp.append_blocks(&entry.blocks) {
                        Ok(byte_offset) => BlockStorage::Spooled {
                            byte_offset,
                            count: entry.blocks.len() as u32,
                        },
                        Err(_) => BlockStorage::None,
                    }
                } else {
                    BlockStorage::None
                };
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                self.files_hashed.fetch_add(1, Ordering::Relaxed);
                return Some((
                    HashedFile {
                        file: sf,
                        file_block_size: block_size,
                        whole_hash: entry.whole_hash,
                        blocks: storage,
                    },
                    None,
                ));
            }
        }

        let file = File::open(&sf.path).ok()?;
        let chunk_sz = (block_size as usize).clamp(4096, 4 * 1024 * 1024);
        let mut buf = vec![0u8; chunk_sz];
        let mut whole_hasher = blake3::Hasher::new();
        let mut raw_blocks: Vec<[u8; 32]> = if need_blocks
            && (keep_blocks_in_ram || spool.is_some() || expected_block_count <= MAX_CACHE_INLINE_BLOCKS)
        {
            Vec::with_capacity(expected_block_count)
        } else {
            Vec::new()
        };
        let mut offset = 0u64;

        while offset < sf.size {
            if self.is_cancelled() {
                return None;
            }
            let want = ((sf.size - offset) as usize).min(chunk_sz);
            let n = pread_exact_or_eof(&file, &mut buf[..want], offset).ok()?;
            if n == 0 {
                break;
            }
            whole_hasher.update(&buf[..n]);
            if need_blocks && (n as u64) == block_size && (offset % block_size == 0) {
                let bh = *blake3::hash(&buf[..n]).as_bytes();
                if let Some(flt) = filter {
                    flt.increment(sf.dev, block_size, &bh);
                }
                if keep_blocks_in_ram || spool.is_some() || expected_block_count <= MAX_CACHE_INLINE_BLOCKS {
                    raw_blocks.push(bh);
                }
            }
            offset += n as u64;
            self.bytes_hashed.fetch_add(n as u64, Ordering::Relaxed);
        }

        drop_page_cache_hint(&file, 0, sf.size);
        let whole_hash = *whole_hasher.finalize().as_bytes();
        self.files_hashed.fetch_add(1, Ordering::Relaxed);

        let cache_blocks = if need_blocks && raw_blocks.len() <= MAX_CACHE_INLINE_BLOCKS {
            raw_blocks.clone()
        } else {
            Vec::new()
        };
        let new_entry = CacheEntry {
            last_seen_sec: now_sec,
            whole_hash,
            block_size: if cache_blocks.is_empty() { 0 } else { block_size },
            blocks: cache_blocks,
        };

        let storage = if !need_blocks || raw_blocks.is_empty() {
            BlockStorage::None
        } else if keep_blocks_in_ram {
            BlockStorage::InRam(raw_blocks)
        } else if let Some(sp) = spool {
            match sp.append_blocks(&raw_blocks) {
                Ok(byte_offset) => BlockStorage::Spooled {
                    byte_offset,
                    count: raw_blocks.len() as u32,
                },
                Err(_) => BlockStorage::None,
            }
        } else {
            BlockStorage::None
        };

        Some((
            HashedFile {
                file: sf,
                file_block_size: block_size,
                whole_hash,
                blocks: storage,
            },
            Some((key, new_entry)),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn dedupe_whole_files(
        &self,
        hashed: &[HashedFile],
        config: &JobConfig,
        deduped_paths: &mut HashSet<PathBuf>,
        fidedupe_unsupported_devs: &mut HashSet<u64>,
        ledger: &mut HashMap<LedgerKey, LedgerVal>,
        now_sec: u64,
        savings: &mut SavingsAggregator,
    ) {
        let mut groups: HashMap<(u64, u64, [u8; 32]), Vec<&HashedFile>> = HashMap::new();
        for hf in hashed {
            groups
                .entry((hf.file.dev, hf.file.size, hf.whole_hash))
                .or_default()
                .push(hf);
        }

        let mut total_ops = 0u64;
        for group in groups.values() {
            if group.len() >= 2 {
                total_ops += (group.len() - 1) as u64;
            }
        }
        self.dedupe_total_ops.fetch_add(total_ops, Ordering::Relaxed);

        for ((dev, size, whole_hash), mut group) in groups {
            if self.is_cancelled() {
                break;
            }
            if group.len() < 2 {
                continue;
            }
            group.sort_by(|a, b| a.file.donor_sort_key().cmp(&b.file.donor_sort_key()));
            self.duplicate_groups.fetch_add(1, Ordering::Relaxed);
            let donor = group[0];

            let mut group_reclaimed = 0u64;
            for target in &group[1..] {
                if self.is_cancelled() {
                    break;
                }
                self.dedupe_done_ops.fetch_add(1, Ordering::Relaxed);

                if config.dry_run {
                    self.files_deduped.fetch_add(1, Ordering::Relaxed);
                    self.extents_deduped.fetch_add(1, Ordering::Relaxed);
                    self.bytes_reclaimed.fetch_add(size, Ordering::Relaxed);
                    group_reclaimed += size;
                    deduped_paths.insert(target.file.path.clone());
                    self.push_event(
                        "DRY-RUN",
                        &target.file.path,
                        size,
                        format!(
                            "Would deduplicate whole file against {}",
                            donor.file.path.display()
                        ),
                    );
                    continue;
                }

                let lkey = LedgerKey {
                    dev: target.file.dev,
                    ino: target.file.ino,
                    size: target.file.size,
                    mtime_sec: target.file.mtime.0,
                    mtime_nsec: target.file.mtime.1,
                    offset: 0,
                    length: size,
                };
                if config.mode != DedupMode::Hardlink {
                    if let Some(lv) = ledger.get_mut(&lkey) {
                        if lv.content_hash == whole_hash {
                            lv.last_seen_sec = now_sec;
                            self.already_shared_extents.fetch_add(1, Ordering::Relaxed);
                            deduped_paths.insert(target.file.path.clone());
                            continue;
                        }
                    }
                }

                let res = if config.mode == DedupMode::Hardlink {
                    hardlink_replace(
                        &donor.file.path,
                        donor.file.size,
                        donor.file.mtime,
                        &target.file.path,
                        target.file.size,
                        target.file.mtime,
                        config.ignore_metadata,
                    )
                    .map(|o| (o, false))
                } else {
                    let skip_fd = fidedupe_unsupported_devs.contains(&dev);
                    dedupe_extent(
                        &donor.file.path,
                        donor.file.size,
                        donor.file.mtime,
                        0,
                        &target.file.path,
                        target.file.size,
                        target.file.mtime,
                        0,
                        size,
                        true,
                        config.allow_clone_fallback,
                        skip_fd,
                    )
                };

                match res {
                    Ok((outcome, dev_unsupported)) => {
                        if dev_unsupported {
                            fidedupe_unsupported_devs.insert(dev);
                        }
                        if matches!(
                            outcome,
                            CloneOutcome::Fideduperange(_)
                                | CloneOutcome::Ficlone(_)
                                | CloneOutcome::Ficlonerange(_)
                                | CloneOutcome::AlreadyShared(_)
                        ) {
                            ledger.insert(
                                lkey,
                                LedgerVal {
                                    content_hash: whole_hash,
                                    last_seen_sec: now_sec,
                                },
                            );
                        }
                        if let Some(saved) = self.record_outcome(
                            Ok(outcome),
                            &donor.file.path,
                            &target.file.path,
                            0,
                            true,
                            size,
                            deduped_paths,
                        ) {
                            group_reclaimed += saved;
                        }
                    }
                    Err(e) => {
                        self.record_outcome(
                            Err(e),
                            &donor.file.path,
                            &target.file.path,
                            0,
                            true,
                            size,
                            deduped_paths,
                        );
                    }
                }
            }

            if group_reclaimed > 0 {
                savings.record(
                    "whole-file",
                    group.len() as u64,
                    size,
                    group_reclaimed,
                    &donor.file.path,
                    &group[1].file.path,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dedupe_aligned_blocks(
        &self,
        hashed: &[HashedFile],
        filter: &CountingFilter2Bit,
        spool: Option<&SpoolFile>,
        config: &JobConfig,
        whole_file_deduped: &HashSet<PathBuf>,
        fidedupe_unsupported_devs: &mut HashSet<u64>,
        ledger: &mut HashMap<LedgerKey, LedgerVal>,
        now_sec: u64,
        savings: &mut SavingsAggregator,
    ) {
        #[derive(Clone, Copy)]
        struct CompactBlockRef {
            file_idx: u32,
            block_idx: u32,
        }

        let mut block_groups: HashMap<(u64, u64, [u8; 32]), Vec<CompactBlockRef>> = HashMap::new();
        for (file_idx, hf) in hashed.iter().enumerate() {
            if self.is_cancelled() {
                return;
            }
            if whole_file_deduped.contains(&hf.file.path) {
                continue;
            }
            let fbs = hf.file_block_size;
            match &hf.blocks {
                BlockStorage::InRam(blocks) => {
                    for (bidx, bh) in blocks.iter().enumerate() {
                        if filter.may_have_duplicates(hf.file.dev, fbs, bh) {
                            block_groups
                                .entry((hf.file.dev, fbs, *bh))
                                .or_default()
                                .push(CompactBlockRef {
                                    file_idx: file_idx as u32,
                                    block_idx: bidx as u32,
                                });
                        }
                    }
                }
                BlockStorage::Spooled { byte_offset, count } => {
                    if let Some(sp) = spool {
                        if let Ok(blocks) = sp.read_blocks(*byte_offset, *count) {
                            for (bidx, bh) in blocks.iter().enumerate() {
                                if filter.may_have_duplicates(hf.file.dev, fbs, bh) {
                                    block_groups
                                        .entry((hf.file.dev, fbs, *bh))
                                        .or_default()
                                        .push(CompactBlockRef {
                                            file_idx: file_idx as u32,
                                            block_idx: bidx as u32,
                                        });
                                }
                            }
                        }
                    }
                }
                BlockStorage::None => {
                    if hf.file.size >= fbs {
                        if let Ok(file) = File::open(&hf.file.path) {
                            let chunk_sz = fbs as usize;
                            let mut buf = vec![0u8; chunk_sz];
                            let n_blocks = (hf.file.size / fbs) as usize;
                            for bidx in 0..n_blocks {
                                let off = (bidx as u64) * fbs;
                                if pread_exact_or_eof(&file, &mut buf, off).ok() == Some(chunk_sz) {
                                    let bh = *blake3::hash(&buf).as_bytes();
                                    if filter.may_have_duplicates(hf.file.dev, fbs, &bh) {
                                        block_groups
                                            .entry((hf.file.dev, fbs, bh))
                                            .or_default()
                                            .push(CompactBlockRef {
                                                file_idx: file_idx as u32,
                                                block_idx: bidx as u32,
                                            });
                                    }
                                }
                            }
                            drop_page_cache_hint(&file, 0, hf.file.size);
                        }
                    }
                }
            }
        }

        // Convert duplicate block groups into coalesced extent runs per target file.
        struct PlannedRun {
            donor_idx: u32,
            target_idx: u32,
            donor_offset: u64,
            target_offset: u64,
            length: u64,
            bhash_acc: [u8; 32],
        }

        let mut planned: Vec<PlannedRun> = Vec::new();
        for ((_dev, fbs, bhash), mut refs) in block_groups {
            if refs.len() < 2 {
                continue;
            }
            refs.sort_by(|a, b| {
                let fa = &hashed[a.file_idx as usize].file;
                let fb = &hashed[b.file_idx as usize].file;
                fa.donor_sort_key()
                    .cmp(&fb.donor_sort_key())
                    .then_with(|| a.block_idx.cmp(&b.block_idx))
            });
            self.duplicate_groups.fetch_add(1, Ordering::Relaxed);
            let donor = refs[0];
            for target in &refs[1..] {
                if donor.file_idx == target.file_idx && donor.block_idx == target.block_idx {
                    continue;
                }
                planned.push(PlannedRun {
                    donor_idx: donor.file_idx,
                    target_idx: target.file_idx,
                    donor_offset: (donor.block_idx as u64) * fbs,
                    target_offset: (target.block_idx as u64) * fbs,
                    length: fbs,
                    bhash_acc: bhash,
                });
            }
        }

        planned.sort_by_key(|r| (r.target_idx, r.target_offset, r.donor_idx, r.donor_offset));
        planned.dedup_by_key(|r| (r.target_idx, r.target_offset));

        // Coalesce adjacent matching runs targeting the same file from the same donor.
        let mut coalesced: Vec<PlannedRun> = Vec::with_capacity(planned.len());
        for run in planned {
            let can_merge = if let Some(prev) = coalesced.last() {
                if prev.target_idx == run.target_idx
                    && prev.donor_idx == run.donor_idx
                    && prev.target_offset + prev.length == run.target_offset
                    && prev.donor_offset + prev.length == run.donor_offset
                {
                    if prev.donor_idx == prev.target_idx {
                        let new_len = prev.length + run.length;
                        prev.donor_offset.saturating_add(new_len) <= prev.target_offset
                            || prev.target_offset.saturating_add(new_len) <= prev.donor_offset
                    } else {
                        true
                    }
                } else {
                    false
                }
            } else {
                false
            };
            if can_merge {
                let prev = coalesced.last_mut().unwrap();
                prev.length += run.length;
                let mut h = blake3::Hasher::new();
                h.update(&prev.bhash_acc);
                h.update(&run.bhash_acc);
                prev.bhash_acc = *h.finalize().as_bytes();
                self.coalesced_extents_merged.fetch_add(1, Ordering::Relaxed);
            } else {
                coalesced.push(run);
            }
        }

        self.dedupe_total_ops
            .fetch_add(coalesced.len() as u64, Ordering::Relaxed);

        let mut touched_files: HashSet<PathBuf> = HashSet::new();
        let mut idx = 0usize;
        while idx < coalesced.len() {
            if self.is_cancelled() {
                break;
            }
            let target_idx = coalesced[idx].target_idx;
            let group_start = idx;
            while idx < coalesced.len() && coalesced[idx].target_idx == target_idx {
                idx += 1;
            }
            let target_runs = &coalesced[group_start..idx];
            let target_hf = &hashed[target_idx as usize];
            let dev = target_hf.file.dev;

            if config.dry_run {
                for run in target_runs {
                    self.dedupe_done_ops.fetch_add(1, Ordering::Relaxed);
                    let donor_hf = &hashed[run.donor_idx as usize];
                    self.extents_deduped.fetch_add(1, Ordering::Relaxed);
                    self.bytes_reclaimed.fetch_add(run.length, Ordering::Relaxed);
                    if touched_files.insert(target_hf.file.path.clone()) {
                        self.files_deduped.fetch_add(1, Ordering::Relaxed);
                    }
                    savings.record(
                        "block-extent",
                        2,
                        run.length,
                        run.length,
                        &donor_hf.file.path,
                        &target_hf.file.path,
                    );
                    self.push_event(
                        "DRY-RUN-BLOCK",
                        &target_hf.file.path,
                        run.length,
                        format!(
                            "Would clone extent @ offset {} ({} B) from {}:{}",
                            run.target_offset,
                            run.length,
                            donor_hf.file.path.display(),
                            run.donor_offset
                        ),
                    );
                }
                continue;
            }

            let mut to_execute: Vec<(&PlannedRun, LedgerKey)> = Vec::new();
            for run in target_runs {
                let lkey = LedgerKey {
                    dev: target_hf.file.dev,
                    ino: target_hf.file.ino,
                    size: target_hf.file.size,
                    mtime_sec: target_hf.file.mtime.0,
                    mtime_nsec: target_hf.file.mtime.1,
                    offset: run.target_offset,
                    length: run.length,
                };
                if let Some(lv) = ledger.get_mut(&lkey) {
                    if lv.content_hash == run.bhash_acc {
                        lv.last_seen_sec = now_sec;
                        self.already_shared_extents.fetch_add(1, Ordering::Relaxed);
                        self.dedupe_done_ops.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
                to_execute.push((run, lkey));
            }
            if to_execute.is_empty() {
                continue;
            }

            let planned_exts: Vec<PlannedTargetExtent<'_>> = to_execute
                .iter()
                .map(|(run, _)| {
                    let donor_hf = &hashed[run.donor_idx as usize];
                    PlannedTargetExtent {
                        donor_path: &donor_hf.file.path,
                        donor_expected_size: donor_hf.file.size,
                        donor_expected_mtime: donor_hf.file.mtime,
                        donor_offset: run.donor_offset,
                        dst_offset: run.target_offset,
                        length: run.length,
                        whole_file: false,
                    }
                })
                .collect();

            let skip_fd = fidedupe_unsupported_devs.contains(&dev);
            match dedupe_target_extents(
                &target_hf.file.path,
                target_hf.file.size,
                target_hf.file.mtime,
                &planned_exts,
                config.allow_clone_fallback,
                skip_fd,
            ) {
                Ok(batch) => {
                    if batch.device_fidedupe_unsupported {
                        fidedupe_unsupported_devs.insert(dev);
                    }
                    for ((run, lkey), outcome) in to_execute.into_iter().zip(batch.outcomes.into_iter()) {
                        self.dedupe_done_ops.fetch_add(1, Ordering::Relaxed);
                        let donor_hf = &hashed[run.donor_idx as usize];
                        if matches!(
                            outcome,
                            CloneOutcome::Fideduperange(_)
                                | CloneOutcome::Ficlone(_)
                                | CloneOutcome::Ficlonerange(_)
                                | CloneOutcome::AlreadyShared(_)
                        ) {
                            ledger.insert(
                                lkey,
                                LedgerVal {
                                    content_hash: run.bhash_acc,
                                    last_seen_sec: now_sec,
                                },
                            );
                        }
                        if let Some(saved) = self.record_outcome(
                            Ok(outcome),
                            &donor_hf.file.path,
                            &target_hf.file.path,
                            run.target_offset,
                            false,
                            run.length,
                            &mut touched_files,
                        ) {
                            savings.record(
                                "block-extent",
                                2,
                                run.length,
                                saved,
                                &donor_hf.file.path,
                                &target_hf.file.path,
                            );
                        }
                    }
                }
                Err(e) => {
                    self.dedupe_done_ops
                        .fetch_add(to_execute.len() as u64, Ordering::Relaxed);
                    self.errors_count.fetch_add(1, Ordering::Relaxed);
                    self.push_event(
                        "ERROR",
                        &target_hf.file.path,
                        0,
                        format!("Batch dedupe ioctl error: {e}"),
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_outcome(
        &self,
        res: std::io::Result<CloneOutcome>,
        donor_path: &Path,
        target_path: &Path,
        target_offset: u64,
        is_whole_file: bool,
        attempted_bytes: u64,
        counted_files: &mut HashSet<PathBuf>,
    ) -> Option<u64> {
        match res {
            Ok(CloneOutcome::Fideduperange(saved)) => {
                self.set_kernel_method("FIDEDUPERANGE");
                self.extents_deduped.fetch_add(1, Ordering::Relaxed);
                self.bytes_reclaimed.fetch_add(saved, Ordering::Relaxed);
                if counted_files.insert(target_path.to_path_buf()) {
                    self.files_deduped.fetch_add(1, Ordering::Relaxed);
                }
                self.push_event(
                    "FIDEDUPERANGE",
                    target_path,
                    saved,
                    if is_whole_file {
                        format!("Cloned whole file from {}", donor_path.display())
                    } else {
                        format!("Cloned extent @ {target_offset} from {}", donor_path.display())
                    },
                );
                Some(saved)
            }
            Ok(CloneOutcome::Ficlone(saved)) => {
                self.set_kernel_method("FICLONE");
                self.extents_deduped.fetch_add(1, Ordering::Relaxed);
                self.bytes_reclaimed.fetch_add(saved, Ordering::Relaxed);
                if counted_files.insert(target_path.to_path_buf()) {
                    self.files_deduped.fetch_add(1, Ordering::Relaxed);
                }
                self.push_event(
                    "FICLONE",
                    target_path,
                    saved,
                    format!("Reflinked whole file from {}", donor_path.display()),
                );
                Some(saved)
            }
            Ok(CloneOutcome::Ficlonerange(saved)) => {
                self.set_kernel_method("FICLONERANGE");
                self.extents_deduped.fetch_add(1, Ordering::Relaxed);
                self.bytes_reclaimed.fetch_add(saved, Ordering::Relaxed);
                if counted_files.insert(target_path.to_path_buf()) {
                    self.files_deduped.fetch_add(1, Ordering::Relaxed);
                }
                self.push_event(
                    "FICLONERANGE",
                    target_path,
                    saved,
                    format!("Reflinked extent @ {target_offset} from {}", donor_path.display()),
                );
                Some(saved)
            }
            Ok(CloneOutcome::Hardlinked(saved)) => {
                self.set_kernel_method("HARDLINK");
                self.extents_deduped.fetch_add(1, Ordering::Relaxed);
                self.bytes_reclaimed.fetch_add(saved, Ordering::Relaxed);
                if counted_files.insert(target_path.to_path_buf()) {
                    self.files_deduped.fetch_add(1, Ordering::Relaxed);
                }
                self.push_event(
                    "HARDLINK",
                    target_path,
                    saved,
                    format!("Hardlinked duplicate to {}", donor_path.display()),
                );
                Some(saved)
            }
            Ok(CloneOutcome::AlreadyShared(_)) => {
                self.already_shared_extents.fetch_add(1, Ordering::Relaxed);
                None
            }
            Ok(CloneOutcome::SkippedMetadataMismatch) => {
                self.skipped_metadata_mismatch.fetch_add(1, Ordering::Relaxed);
                None
            }
            Ok(CloneOutcome::ContentDiffers) | Ok(CloneOutcome::SkippedBusyOrChanged) => {
                self.skipped_busy_or_changed.fetch_add(1, Ordering::Relaxed);
                None
            }
            Ok(CloneOutcome::UnsupportedNeedsFallback) => {
                let prev = self
                    .fallback_blocked_extents
                    .fetch_add(1, Ordering::Relaxed);
                if prev == 0 {
                    self.set_kernel_method("NEEDS-FALLBACK");
                    self.push_event(
                        "WARN",
                        target_path,
                        attempted_bytes,
                        "FIDEDUPERANGE returned EOPNOTSUPP (expected on OpenZFS <= 2.4.x or non-CoW FS). Enable --allow-clone-fallback on quiescent ZFS datasets to use locked FICLONE/FICLONERANGE.",
                    );
                }
                None
            }
            Err(e) => {
                self.errors_count.fetch_add(1, Ordering::Relaxed);
                self.push_event("ERROR", target_path, 0, format!("Dedupe ioctl error: {e}"));
                None
            }
        }
    }
}

fn file_block_size(
    sf: &ScannedFile,
    config: &JobConfig,
    dev_contexts: &HashMap<u64, ZfsContext>,
    default_bs: u64,
) -> u64 {
    if config.block_size >= 4096 {
        return config.block_size;
    }
    if let Some(ctx) = dev_contexts.get(&sf.dev) {
        if ctx.is_zfs
            && sf.size >= ctx.recordsize
            && sf.blksize >= 4096
            && sf.blksize.is_power_of_two()
            && sf.blksize <= 16 * 1024 * 1024
        {
            return sf.blksize;
        }
        return ctx.recordsize.max(4096);
    }
    default_bs.max(4096)
}

fn available_bytes(path: &Path) -> Option<u64> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc == 0 {
        Some((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
    } else {
        None
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn compute_edge_hash(path: &Path, size: u64) -> std::io::Result<[u8; 32]> {
    let f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&size.to_le_bytes());
    let mut buf = [0u8; EDGE_PREHASH_BYTES];
    let head_len = (size as usize).min(EDGE_PREHASH_BYTES);
    let n1 = pread_exact_or_eof(&f, &mut buf[..head_len], 0)?;
    hasher.update(&buf[..n1]);
    if size > EDGE_PREHASH_BYTES as u64 {
        let tail_off = size - EDGE_PREHASH_BYTES as u64;
        let n2 = pread_exact_or_eof(&f, &mut buf, tail_off)?;
        hasher.update(&buf[..n2]);
    }
    Ok(*hasher.finalize().as_bytes())
}

fn read_u64(r: &mut impl Read) -> std::io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn read_i64(r: &mut impl Read) -> std::io::Result<i64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(i64::from_le_bytes(b))
}

fn read_u32(r: &mut impl Read) -> std::io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn load_hash_cache_v2(path: &Path) -> HashMap<CacheKey, CacheEntry> {
    let mut map = HashMap::new();
    let Ok(file) = File::open(path) else {
        return map;
    };
    let mut r = BufReader::new(file);
    let mut magic = [0u8; 8];
    if r.read_exact(&mut magic).is_err() || &magic != HASH_CACHE_MAGIC {
        return map;
    }
    let Ok(count) = read_u64(&mut r) else {
        return map;
    };
    for _ in 0..count.min(MAX_CACHE_FILES as u64) {
        let (Ok(dev), Ok(ino), Ok(size), Ok(mtime_sec), Ok(mtime_nsec), Ok(last_seen_sec)) = (
            read_u64(&mut r),
            read_u64(&mut r),
            read_u64(&mut r),
            read_i64(&mut r),
            read_i64(&mut r),
            read_u64(&mut r),
        ) else {
            break;
        };
        let mut whole_hash = [0u8; 32];
        if r.read_exact(&mut whole_hash).is_err() {
            break;
        }
        let (Ok(block_size), Ok(n_blocks)) = (read_u64(&mut r), read_u32(&mut r)) else {
            break;
        };
        if (n_blocks as usize) > MAX_CACHE_INLINE_BLOCKS {
            break;
        }
        let mut blocks = Vec::with_capacity(n_blocks as usize);
        let mut ok = true;
        for _ in 0..n_blocks {
            let mut bh = [0u8; 32];
            if r.read_exact(&mut bh).is_err() {
                ok = false;
                break;
            }
            blocks.push(bh);
        }
        if !ok {
            break;
        }
        map.insert(
            CacheKey {
                dev,
                ino,
                size,
                mtime_sec,
                mtime_nsec,
            },
            CacheEntry {
                last_seen_sec,
                whole_hash,
                block_size,
                blocks,
            },
        );
    }
    map
}

fn save_hash_cache_v2(path: &Path, map: HashMap<CacheKey, CacheEntry>) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut items: Vec<(CacheKey, CacheEntry)> = map.into_iter().collect();
    if items.len() > MAX_CACHE_FILES {
        items.sort_by(|a, b| b.1.last_seen_sec.cmp(&a.1.last_seen_sec));
        items.truncate(MAX_CACHE_FILES);
    }

    let tmp = path.with_extension("bin.tmp");
    let Ok(file) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
    else {
        return;
    };
    let mut w = BufWriter::new(file);
    let _ = w.write_all(HASH_CACHE_MAGIC);
    let _ = w.write_all(&(items.len() as u64).to_le_bytes());

    let mut total_blocks = 0usize;
    for (k, e) in items {
        let include_blocks =
            !e.blocks.is_empty() && total_blocks + e.blocks.len() <= MAX_CACHE_TOTAL_BLOCKS;
        let _ = w.write_all(&k.dev.to_le_bytes());
        let _ = w.write_all(&k.ino.to_le_bytes());
        let _ = w.write_all(&k.size.to_le_bytes());
        let _ = w.write_all(&k.mtime_sec.to_le_bytes());
        let _ = w.write_all(&k.mtime_nsec.to_le_bytes());
        let _ = w.write_all(&e.last_seen_sec.to_le_bytes());
        let _ = w.write_all(&e.whole_hash);
        if include_blocks {
            total_blocks += e.blocks.len();
            let _ = w.write_all(&e.block_size.to_le_bytes());
            let _ = w.write_all(&(e.blocks.len() as u32).to_le_bytes());
            for bh in &e.blocks {
                let _ = w.write_all(bh);
            }
        } else {
            let _ = w.write_all(&0u64.to_le_bytes());
            let _ = w.write_all(&0u32.to_le_bytes());
        }
    }
    if w.flush().is_ok() {
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        let _ = fs::rename(&tmp, path);
    }
}

fn load_dedup_ledger(path: &Path) -> HashMap<LedgerKey, LedgerVal> {
    let mut map = HashMap::new();
    let Ok(file) = File::open(path) else {
        return map;
    };
    let mut r = BufReader::new(file);
    let mut magic = [0u8; 8];
    if r.read_exact(&mut magic).is_err() || &magic != LEDGER_MAGIC {
        return map;
    }
    let Ok(count) = read_u64(&mut r) else {
        return map;
    };
    let cutoff = now_unix_secs().saturating_sub(LEDGER_TTL_SECS);
    for _ in 0..count.min(MAX_LEDGER_ENTRIES as u64) {
        let (Ok(dev), Ok(ino), Ok(size), Ok(mtime_sec), Ok(mtime_nsec), Ok(offset), Ok(length)) = (
            read_u64(&mut r),
            read_u64(&mut r),
            read_u64(&mut r),
            read_i64(&mut r),
            read_i64(&mut r),
            read_u64(&mut r),
            read_u64(&mut r),
        ) else {
            break;
        };
        let mut content_hash = [0u8; 32];
        if r.read_exact(&mut content_hash).is_err() {
            break;
        }
        let Ok(last_seen_sec) = read_u64(&mut r) else {
            break;
        };
        if last_seen_sec >= cutoff {
            map.insert(
                LedgerKey {
                    dev,
                    ino,
                    size,
                    mtime_sec,
                    mtime_nsec,
                    offset,
                    length,
                },
                LedgerVal {
                    content_hash,
                    last_seen_sec,
                },
            );
        }
    }
    map
}

fn save_dedup_ledger(path: &Path, map: HashMap<LedgerKey, LedgerVal>) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let cutoff = now_unix_secs().saturating_sub(LEDGER_TTL_SECS);
    let mut items: Vec<(LedgerKey, LedgerVal)> = map
        .into_iter()
        .filter(|(_, v)| v.last_seen_sec >= cutoff)
        .collect();
    if items.len() > MAX_LEDGER_ENTRIES {
        items.sort_by(|a, b| b.1.last_seen_sec.cmp(&a.1.last_seen_sec));
        items.truncate(MAX_LEDGER_ENTRIES);
    }
    let tmp = path.with_extension("bin.tmp");
    let Ok(file) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
    else {
        return;
    };
    let mut w = BufWriter::new(file);
    let _ = w.write_all(LEDGER_MAGIC);
    let _ = w.write_all(&(items.len() as u64).to_le_bytes());
    for (k, v) in items {
        let _ = w.write_all(&k.dev.to_le_bytes());
        let _ = w.write_all(&k.ino.to_le_bytes());
        let _ = w.write_all(&k.size.to_le_bytes());
        let _ = w.write_all(&k.mtime_sec.to_le_bytes());
        let _ = w.write_all(&k.mtime_nsec.to_le_bytes());
        let _ = w.write_all(&k.offset.to_le_bytes());
        let _ = w.write_all(&k.length.to_le_bytes());
        let _ = w.write_all(&v.content_hash);
        let _ = w.write_all(&v.last_seen_sec.to_le_bytes());
    }
    if w.flush().is_ok() {
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        let _ = fs::rename(&tmp, path);
    }
}

fn load_job_history(path: &Path) -> Vec<JobHistoryEntry> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_job_history(path: &Path, history: &[JobHistoryEntry]) {
    let tmp = path.with_extension("json.tmp");
    if let Ok(bytes) = serde_json::to_vec_pretty(history) {
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
        {
            if f.write_all(&bytes).is_ok() && f.sync_all().is_ok() {
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
                let _ = fs::rename(&tmp, path);
            }
        }
    }
}
