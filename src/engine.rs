use crate::zfs::{
    dedupe_extent, drop_page_cache_hint, hardlink_replace, inspect_target_filesystem,
    pread_exact_or_eof, refresh_pool_bclone_stats, CloneOutcome, ZfsContext,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const EDGE_PREHASH_BYTES: usize = 4096;
const MAX_AUDIT_EVENTS: usize = 250;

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
    pub fallback_blocked_extents: u64,
    pub errors_count: u64,
    pub last_error: Option<String>,
    pub zfs_before: Option<ZfsContext>,
    pub zfs_after: Option<ZfsContext>,
    pub recent_events: Vec<AuditEvent>,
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
}

pub struct EngineController {
    state_dir: PathBuf,
    meta: Mutex<MutableJobMeta>,
    cancel_flag: AtomicBool,
    files_discovered: AtomicU64,
    bytes_discovered: AtomicU64,
    candidate_files: AtomicU64,
    files_hashed: AtomicU64,
    bytes_hashed: AtomicU64,
    cache_hits: AtomicU64,
    duplicate_groups: AtomicU64,
    extents_deduped: AtomicU64,
    files_deduped: AtomicU64,
    bytes_reclaimed: AtomicU64,
    skipped_busy_or_changed: AtomicU64,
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
struct HashedFile {
    file: ScannedFile,
    whole_hash: [u8; 32],
    blocks: Vec<(u64, u64, [u8; 32])>,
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
        let eff_bs = zfs_initial
            .as_ref()
            .map(|z| z.recordsize)
            .unwrap_or(131_072);

        Arc::new(Self {
            state_dir,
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
            }),
            cancel_flag: AtomicBool::new(false),
            files_discovered: AtomicU64::new(0),
            bytes_discovered: AtomicU64::new(0),
            candidate_files: AtomicU64::new(0),
            files_hashed: AtomicU64::new(0),
            bytes_hashed: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            duplicate_groups: AtomicU64::new(0),
            extents_deduped: AtomicU64::new(0),
            files_deduped: AtomicU64::new(0),
            bytes_reclaimed: AtomicU64::new(0),
            skipped_busy_or_changed: AtomicU64::new(0),
            fallback_blocked_extents: AtomicU64::new(0),
            errors_count: AtomicU64::new(0),
        })
    }

    pub fn cancel_current(&self) -> bool {
        let meta = self.meta.lock().unwrap();
        if meta.active {
            self.cancel_flag.store(true, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    pub fn start_job(self: &Arc<Self>, config: JobConfig) -> Result<u64, String> {
        let target = PathBuf::from(config.target_path.trim());
        if config.target_path.trim().is_empty() {
            return Err("Target path cannot be empty.".to_string());
        }
        if !target.exists() {
            return Err(format!("Target path does not exist: {}", target.display()));
        }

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
            meta.job_id
        };

        self.reset_counters();
        self.cancel_flag.store(false, Ordering::SeqCst);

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
        let target = PathBuf::from(config.target_path.trim());
        if !target.exists() {
            return Err(format!("Target path does not exist: {}", target.display()));
        }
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
        }
        self.reset_counters();
        self.cancel_flag.store(false, Ordering::SeqCst);
        self.execute_job_blocking(config);
        Ok(self.snapshot())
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
            &self.extents_deduped,
            &self.files_deduped,
            &self.bytes_reclaimed,
            &self.skipped_busy_or_changed,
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

        let throughput_mib_s = if elapsed_ms > 0 && bytes_hashed > 0 {
            (bytes_hashed as f64 / (1024.0 * 1024.0)) / (elapsed_ms as f64 / 1000.0)
        } else {
            0.0
        };

        let progress_pct = match meta.phase.as_str() {
            "idle" => 0.0,
            "initializing" | "walking" => 10.0,
            "prehashing" => 25.0,
            "hashing" => {
                if candidate_files > 0 {
                    25.0 + 50.0 * (files_hashed as f64 / candidate_files as f64).min(1.0)
                } else {
                    60.0
                }
            }
            "deduping" => 88.0,
            "completed" | "cancelled" | "failed" => 100.0,
            _ => 0.0,
        };

        let zfs_bclone_saved_delta = match (&meta.zfs_before, &meta.zfs_after) {
            (Some(b), Some(a)) => match (b.bclone_saved_bytes, a.bclone_saved_bytes) {
                (Some(before), Some(after)) => Some(after as i64 - before as i64),
                _ => None,
            },
            _ => None,
        };

        EngineSnapshot {
            job_id: meta.job_id,
            phase: meta.phase.clone(),
            active: meta.active,
            config: meta.config.clone(),
            effective_block_size: meta.effective_block_size,
            active_kernel_method: meta.active_kernel_method.clone(),
            progress_pct,
            elapsed_ms,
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
            fallback_blocked_extents: self.fallback_blocked_extents.load(Ordering::Relaxed),
            errors_count: self.errors_count.load(Ordering::Relaxed),
            last_error: meta.last_error.clone(),
            zfs_before: meta.zfs_before.clone(),
            zfs_after: meta.zfs_after.clone(),
            recent_events: meta.events.iter().cloned().collect(),
        }
    }

    fn push_event(&self, action: &str, path: &Path, bytes: u64, detail: impl Into<String>) {
        let unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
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

    fn set_phase(&self, phase: &str) {
        self.meta.lock().unwrap().phase = phase.to_string();
    }

    fn set_kernel_method(&self, method: &str) {
        self.meta.lock().unwrap().active_kernel_method = method.to_string();
    }

    fn is_cancelled(&self) -> bool {
        self.cancel_flag.load(Ordering::Relaxed)
    }

    fn execute_job_blocking(&self, config: JobConfig) {
        let root = PathBuf::from(config.target_path.trim());
        let zfs_before = inspect_target_filesystem(&root);
        let block_size = if config.block_size >= 4096 {
            config.block_size
        } else {
            zfs_before.recordsize.max(4096)
        };

        for w in &zfs_before.warnings {
            self.push_event("WARN", &root, 0, w.clone());
        }

        {
            let mut meta = self.meta.lock().unwrap();
            meta.effective_block_size = block_size;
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

        let pool_builder = if config.threads > 0 {
            rayon::ThreadPoolBuilder::new().num_threads(config.threads)
        } else {
            rayon::ThreadPoolBuilder::new()
        };
        let pool = match pool_builder.build() {
            Ok(p) => p,
            Err(e) => {
                self.finish_job("failed", Some(format!("Rayon pool error: {e}")), None);
                return;
            }
        };

        self.set_phase("walking");
        let mut all_files = Vec::new();
        let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
        self.walk_dir(
            &root,
            config.min_file_size.max(1),
            &mut seen_inodes,
            &mut all_files,
        );

        if self.is_cancelled() {
            self.finish_job("cancelled", None, None);
            return;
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
                    if f.size >= block_size {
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
            self.finish_job("cancelled", None, None);
            return;
        }

        self.set_phase("hashing");
        let cache_path = self.state_dir.join("hash_cache.tsv");
        let cached_map = load_hash_cache(&cache_path);
        let need_blocks = matches!(config.mode, DedupMode::Auto | DedupMode::Block);

        let hashed_files: Vec<HashedFile> = pool.install(|| {
            candidates
                .into_par_iter()
                .filter_map(|sf| {
                    if self.is_cancelled() {
                        return None;
                    }
                    let res = self.hash_single_file(sf, block_size, need_blocks, &cached_map);
                    if res.is_none() {
                        self.errors_count.fetch_add(1, Ordering::Relaxed);
                    }
                    res
                })
                .collect()
        });

        if self.is_cancelled() {
            self.finish_job("cancelled", None, None);
            return;
        }

        save_hash_cache(&cache_path, &hashed_files);

        self.set_phase("deduping");
        let mut whole_file_deduped_paths: HashSet<PathBuf> = HashSet::new();

        if matches!(
            config.mode,
            DedupMode::Auto | DedupMode::File | DedupMode::Hardlink
        ) {
            self.dedupe_whole_files(&hashed_files, &config, &mut whole_file_deduped_paths);
        }

        if !self.is_cancelled() && matches!(config.mode, DedupMode::Auto | DedupMode::Block) {
            self.dedupe_aligned_blocks(
                &hashed_files,
                block_size,
                &config,
                &whole_file_deduped_paths,
            );
        }

        let mut zfs_after = inspect_target_filesystem(&root);
        if let Some(ref pool_name) = zfs_after.pool.clone() {
            refresh_pool_bclone_stats(pool_name, &mut zfs_after);
        }

        let final_phase = if self.is_cancelled() {
            "cancelled"
        } else {
            "completed"
        };
        self.finish_job(final_phase, None, Some(zfs_after));
    }

    fn finish_job(&self, phase: &str, err: Option<String>, zfs_after: Option<ZfsContext>) {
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
    }

    fn walk_dir(
        &self,
        path: &Path,
        min_size: u64,
        seen_inodes: &mut HashSet<(u64, u64)>,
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
                out.push(ScannedFile {
                    path: path.to_path_buf(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                    size: sz,
                    mtime: (meta.mtime(), meta.mtime_nsec()),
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
            self.walk_dir(&child, min_size, seen_inodes, out);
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

    fn hash_single_file(
        &self,
        sf: ScannedFile,
        block_size: u64,
        need_blocks: bool,
        cache: &HashMap<CacheKey, [u8; 32]>,
    ) -> Option<HashedFile> {
        let key = CacheKey {
            dev: sf.dev,
            ino: sf.ino,
            size: sf.size,
            mtime_sec: sf.mtime.0,
            mtime_nsec: sf.mtime.1,
        };

        if !need_blocks || sf.size < block_size {
            if let Some(&cached_hash) = cache.get(&key) {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                self.files_hashed.fetch_add(1, Ordering::Relaxed);
                return Some(HashedFile {
                    file: sf,
                    whole_hash: cached_hash,
                    blocks: Vec::new(),
                });
            }
        }

        let file = File::open(&sf.path).ok()?;
        let chunk_sz = (block_size as usize).clamp(4096, 4 * 1024 * 1024);
        let mut buf = vec![0u8; chunk_sz];
        let mut whole_hasher = blake3::Hasher::new();
        let mut blocks = Vec::new();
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
                blocks.push((offset, block_size, bh));
            }
            offset += n as u64;
            self.bytes_hashed.fetch_add(n as u64, Ordering::Relaxed);
        }

        drop_page_cache_hint(&file, 0, sf.size);
        self.files_hashed.fetch_add(1, Ordering::Relaxed);

        Some(HashedFile {
            file: sf,
            whole_hash: *whole_hasher.finalize().as_bytes(),
            blocks,
        })
    }

    fn dedupe_whole_files(
        &self,
        hashed: &[HashedFile],
        config: &JobConfig,
        deduped_paths: &mut HashSet<PathBuf>,
    ) {
        let mut groups: HashMap<(u64, u64, [u8; 32]), Vec<&HashedFile>> = HashMap::new();
        for hf in hashed {
            groups
                .entry((hf.file.dev, hf.file.size, hf.whole_hash))
                .or_default()
                .push(hf);
        }

        for ((_dev, size, _hash), mut group) in groups {
            if self.is_cancelled() {
                break;
            }
            if group.len() < 2 {
                continue;
            }
            group.sort_by(|a, b| a.file.path.cmp(&b.file.path));
            self.duplicate_groups.fetch_add(1, Ordering::Relaxed);
            let donor = group[0];

            for target in &group[1..] {
                if self.is_cancelled() {
                    break;
                }
                if config.dry_run {
                    self.files_deduped.fetch_add(1, Ordering::Relaxed);
                    self.extents_deduped.fetch_add(1, Ordering::Relaxed);
                    self.bytes_reclaimed.fetch_add(size, Ordering::Relaxed);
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

                let res = if config.mode == DedupMode::Hardlink {
                    hardlink_replace(
                        &donor.file.path,
                        donor.file.size,
                        donor.file.mtime,
                        &target.file.path,
                        target.file.size,
                        target.file.mtime,
                    )
                } else {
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
                    )
                };

                self.record_outcome(
                    res,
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

    fn dedupe_aligned_blocks(
        &self,
        hashed: &[HashedFile],
        block_size: u64,
        config: &JobConfig,
        whole_file_deduped: &HashSet<PathBuf>,
    ) {
        #[derive(Clone)]
        struct BlockRef<'a> {
            hf: &'a HashedFile,
            offset: u64,
        }

        let mut block_groups: HashMap<(u64, [u8; 32]), Vec<BlockRef<'_>>> = HashMap::new();
        for hf in hashed {
            if whole_file_deduped.contains(&hf.file.path) {
                continue;
            }
            for &(offset, len, bhash) in &hf.blocks {
                if len == block_size {
                    block_groups
                        .entry((hf.file.dev, bhash))
                        .or_default()
                        .push(BlockRef { hf, offset });
                }
            }
        }

        let mut touched_files: HashSet<PathBuf> = HashSet::new();

        for ((_dev, _bhash), mut refs) in block_groups {
            if self.is_cancelled() {
                break;
            }
            if refs.len() < 2 {
                continue;
            }
            refs.sort_by(|a, b| {
                a.hf.file
                    .path
                    .cmp(&b.hf.file.path)
                    .then_with(|| a.offset.cmp(&b.offset))
            });
            self.duplicate_groups.fetch_add(1, Ordering::Relaxed);
            let donor = &refs[0];

            for target in &refs[1..] {
                if self.is_cancelled() {
                    break;
                }
                if donor.hf.file.path == target.hf.file.path && donor.offset == target.offset {
                    continue;
                }
                if config.dry_run {
                    self.extents_deduped.fetch_add(1, Ordering::Relaxed);
                    self.bytes_reclaimed.fetch_add(block_size, Ordering::Relaxed);
                    if touched_files.insert(target.hf.file.path.clone()) {
                        self.files_deduped.fetch_add(1, Ordering::Relaxed);
                    }
                    self.push_event(
                        "DRY-RUN-BLOCK",
                        &target.hf.file.path,
                        block_size,
                        format!(
                            "Would clone block @ offset {} from {}:{}",
                            target.offset,
                            donor.hf.file.path.display(),
                            donor.offset
                        ),
                    );
                    continue;
                }

                let res = dedupe_extent(
                    &donor.hf.file.path,
                    donor.hf.file.size,
                    donor.hf.file.mtime,
                    donor.offset,
                    &target.hf.file.path,
                    target.hf.file.size,
                    target.hf.file.mtime,
                    target.offset,
                    block_size,
                    false,
                    config.allow_clone_fallback,
                );

                self.record_outcome(
                    res,
                    &donor.hf.file.path,
                    &target.hf.file.path,
                    target.offset,
                    false,
                    block_size,
                    &mut touched_files,
                );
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
    ) {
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
                        format!("Cloned block @ {target_offset} from {}", donor_path.display())
                    },
                );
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
                    format!("Reflinked block @ {target_offset} from {}", donor_path.display()),
                );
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
            }
            Ok(CloneOutcome::ContentDiffers) | Ok(CloneOutcome::SkippedBusyOrChanged) => {
                self.skipped_busy_or_changed.fetch_add(1, Ordering::Relaxed);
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
            }
            Err(e) => {
                self.errors_count.fetch_add(1, Ordering::Relaxed);
                self.push_event("ERROR", target_path, 0, format!("Dedupe ioctl error: {e}"));
            }
        }
    }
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

fn load_hash_cache(path: &Path) -> HashMap<CacheKey, [u8; 32]> {
    let mut map = HashMap::new();
    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return map,
    };
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        let mut parts = line.split('\t');
        let (Some(dev), Some(ino), Some(sz), Some(sec), Some(nsec), Some(hex)) = (
            parts.next().and_then(|v| v.parse().ok()),
            parts.next().and_then(|v| v.parse().ok()),
            parts.next().and_then(|v| v.parse().ok()),
            parts.next().and_then(|v| v.parse().ok()),
            parts.next().and_then(|v| v.parse().ok()),
            parts.next(),
        ) else {
            continue;
        };
        if let Some(raw) = crate::tls_auth::hex_decode(hex.trim()) {
            if let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice()) {
                map.insert(
                    CacheKey {
                        dev,
                        ino,
                        size: sz,
                        mtime_sec: sec,
                        mtime_nsec: nsec,
                    },
                    arr,
                );
            }
        }
    }
    map
}

fn save_hash_cache(path: &Path, items: &[HashedFile]) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("tsv.tmp");
    let Ok(file) = File::create(&tmp) else {
        return;
    };
    let mut w = BufWriter::new(file);
    for hf in items {
        let _ = writeln!(
            w,
            "{}\t{}\t{}\t{}\t{}\t{}",
            hf.file.dev,
            hf.file.ino,
            hf.file.size,
            hf.file.mtime.0,
            hf.file.mtime.1,
            crate::tls_auth::hex_encode(&hf.whole_hash)
        );
    }
    if w.flush().is_ok() {
        let _ = fs::rename(&tmp, path);
    }
}
