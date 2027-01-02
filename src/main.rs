pub mod engine;
pub mod server;
pub mod tls_auth;
pub mod zfs;

use crate::engine::{DedupMode, EngineController, JobConfig};
use crate::server::HttpsServer;
use crate::tls_auth::{build_tls_acceptor, ensure_or_load_tls_identity, AuthManager};
use crate::zfs::inspect_firewall_warnings;
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_shutdown_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());
    }
}

struct CliOptions {
    target_path: Option<String>,
    listen: SocketAddr,
    state_dir: PathBuf,
    mode: DedupMode,
    block_size: u64,
    min_file_size: u64,
    threads: usize,
    dry_run: bool,
    allow_clone_fallback: bool,
    one_file_system: bool,
    ignore_metadata: bool,
    allowed_roots: Vec<PathBuf>,
    allow_any_path: bool,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    regenerate_cert: bool,
    once_no_server: bool,
    reset_password: bool,
}

fn default_state_dir() -> PathBuf {
    if unsafe { libc::geteuid() } == 0 {
        return PathBuf::from("/var/lib/malaeloris");
    }
    if let Ok(xdg) = env::var("XDG_STATE_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("malaeloris");
        }
    }
    if let Ok(home) = env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".local/share/malaeloris");
        }
    }
    PathBuf::from(".malaeloris-state")
}

fn print_usage() {
    eprintln!(
        "malaeloris v0.1.0 — High-throughput ZFS offline block-cloning deduplicator\n\
         \n\
         USAGE:\n\
           malaeloris [OPTIONS] [TARGET_PATH]\n\
           malaeloris reset-password [--state-dir DIR]\n\
         \n\
         ARGUMENTS:\n\
           [TARGET_PATH]              Optional directory/dataset path to immediately scan on startup\n\
         \n\
         OPTIONS:\n\
           -l, --listen ADDR:PORT     HTTPS bind address (default: 0.0.0.0:8443)\n\
           -s, --state-dir DIR        TLS cert, auth.json, cache, and history directory\n\
           -m, --mode MODE            auto | block | file | hardlink (default: auto)\n\
           -b, --block-size BYTES     Block alignment in bytes (0 = auto ZFS recordsize)\n\
               --min-size BYTES       Minimum file size to consider (default: 4096)\n\
           -j, --threads N            Worker threads (0 = all cores)\n\
           -n, --dry-run              Simulate deduplication savings without modifying files\n\
           -f, --allow-clone-fallback Enable locked + byte-verified FICLONE/FICLONERANGE on OpenZFS 2.2-2.4\n\
           -x, --one-file-system      Do not cross filesystem / child ZFS dataset mount boundaries\n\
               --ignore-metadata      Allow --mode hardlink even if uid/gid/mode/xattrs differ\n\
               --allowed-root DIR     Restrict web UI job target paths to DIR (repeatable)\n\
               --allow-any-path       Disable custom --allowed-root restrictions\n\
               --tls-cert FILE        Use a custom PEM TLS certificate instead of self-signed\n\
               --tls-key FILE         Use a custom PEM TLS private key\n\
               --regenerate-cert      Regenerate the self-signed X.509v3 SAN certificate\n\
               --once                 Run deduplication synchronously on TARGET_PATH and exit (no web UI)\n\
               --reset-password       Regenerate a fresh random admin password on startup\n\
           -h, --help                 Print help information"
    );
}

fn parse_cli() -> Result<Option<CliOptions>, String> {
    let mut opts = CliOptions {
        target_path: None,
        listen: "0.0.0.0:8443".parse().unwrap(),
        state_dir: default_state_dir(),
        mode: DedupMode::Auto,
        block_size: 0,
        min_file_size: 4096,
        threads: 0,
        dry_run: false,
        allow_clone_fallback: false,
        one_file_system: false,
        ignore_metadata: false,
        allowed_roots: Vec::new(),
        allow_any_path: false,
        tls_cert: None,
        tls_key: None,
        regenerate_cert: false,
        once_no_server: false,
        reset_password: false,
    };

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "reset-password" | "--reset-password" => {
                opts.reset_password = true;
            }
            "serve" | "scan" => {}
            "-l" | "--listen" => {
                let val = args.next().ok_or("--listen requires ADDR:PORT")?;
                opts.listen = val
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("Invalid --listen address '{val}': {e}"))?;
            }
            "-s" | "--state-dir" => {
                let val = args.next().ok_or("--state-dir requires a path")?;
                opts.state_dir = PathBuf::from(val);
            }
            "-m" | "--mode" => {
                let val = args.next().ok_or("--mode requires auto|block|file|hardlink")?;
                opts.mode = DedupMode::from_str_opt(&val)
                    .ok_or_else(|| format!("Invalid mode '{val}'. Expected auto|block|file|hardlink"))?;
            }
            "-b" | "--block-size" => {
                let val = args.next().ok_or("--block-size requires bytes")?;
                opts.block_size = val
                    .parse::<u64>()
                    .map_err(|e| format!("Invalid --block-size '{val}': {e}"))?;
            }
            "--min-size" => {
                let val = args.next().ok_or("--min-size requires bytes")?;
                opts.min_file_size = val
                    .parse::<u64>()
                    .map_err(|e| format!("Invalid --min-size '{val}': {e}"))?;
            }
            "-j" | "--threads" => {
                let val = args.next().ok_or("--threads requires an integer")?;
                opts.threads = val
                    .parse::<usize>()
                    .map_err(|e| format!("Invalid --threads '{val}': {e}"))?;
            }
            "-n" | "--dry-run" => {
                opts.dry_run = true;
            }
            "-f" | "--allow-clone-fallback" | "--force" => {
                opts.allow_clone_fallback = true;
            }
            "-x" | "--one-file-system" => {
                opts.one_file_system = true;
            }
            "--ignore-metadata" => {
                opts.ignore_metadata = true;
            }
            "--allowed-root" => {
                let val = args.next().ok_or("--allowed-root requires a directory path")?;
                opts.allowed_roots.push(PathBuf::from(val));
            }
            "--allow-any-path" => {
                opts.allow_any_path = true;
            }
            "--tls-cert" => {
                let val = args.next().ok_or("--tls-cert requires a PEM file path")?;
                opts.tls_cert = Some(PathBuf::from(val));
            }
            "--tls-key" => {
                let val = args.next().ok_or("--tls-key requires a PEM key file path")?;
                opts.tls_key = Some(PathBuf::from(val));
            }
            "--regenerate-cert" => {
                opts.regenerate_cert = true;
            }
            "--once" => {
                opts.once_no_server = true;
            }
            other if other.starts_with('-') => {
                return Err(format!("Unknown flag: {other}. Pass --help for usage."));
            }
            positional => {
                if opts.target_path.is_some() {
                    return Err(format!("Unexpected extra positional argument: {positional}"));
                }
                opts.target_path = Some(positional.to_string());
            }
        }
    }

    Ok(Some(opts))
}

fn main() -> ExitCode {
    install_signal_handlers();

    let opts = match parse_cli() {
        Ok(Some(o)) => o,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::from(2);
        }
    };

    if opts.once_no_server {
        let Some(target) = opts.target_path.clone() else {
            eprintln!("Error: --once requires a TARGET_PATH.");
            return ExitCode::from(2);
        };
        let _ = std::fs::create_dir_all(&opts.state_dir);
        let engine = EngineController::new(opts.state_dir.clone(), Some(target.clone()));
        engine.set_allowed_roots(opts.allowed_roots.clone(), opts.allow_any_path);

        let eng_watch = Arc::clone(&engine);
        std::thread::spawn(move || {
            while !SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(200));
            }
            eng_watch.request_cancel();
        });

        let cfg = JobConfig {
            target_path: target,
            mode: opts.mode,
            block_size: opts.block_size,
            min_file_size: opts.min_file_size,
            dry_run: opts.dry_run,
            allow_clone_fallback: opts.allow_clone_fallback,
            threads: opts.threads,
            one_file_system: opts.one_file_system,
            ignore_metadata: opts.ignore_metadata,
        };
        match engine.run_job_sync(cfg) {
            Ok(snap) => {
                println!(
                    "[malaeloris] phase={} method={} files_scanned={} dup_groups={} extents_deduped={} coalesced={} already_shared={} bytes_reclaimed={} errors={}",
                    snap.phase,
                    snap.active_kernel_method,
                    snap.files_discovered,
                    snap.duplicate_groups,
                    snap.extents_deduped,
                    snap.coalesced_extents_merged,
                    snap.already_shared_extents,
                    snap.bytes_reclaimed,
                    snap.errors_count
                );
                if let Some(delta) = snap.zfs_bclone_saved_delta {
                    println!("[malaeloris] zfs_bclonesaved_delta_bytes={delta}");
                }
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("Error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    let identity = match ensure_or_load_tls_identity(
        &opts.state_dir,
        opts.tls_cert.as_deref(),
        opts.tls_key.as_deref(),
        opts.regenerate_cert,
    ) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("Fatal TLS initialization error: {e}");
            return ExitCode::from(1);
        }
    };

    let acceptor = match build_tls_acceptor(&identity) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Fatal TLS configuration error: {e}");
            return ExitCode::from(1);
        }
    };

    let (auth_mgr, bootstrap_info) = match AuthManager::initialize(
        &opts.state_dir,
        identity.sha256_fingerprint.clone(),
        opts.reset_password,
    ) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("Fatal auth initialization error: {e}");
            return ExitCode::from(1);
        }
    };

    if opts.reset_password && opts.target_path.is_none() {
        if let Some(pw) = &bootstrap_info.generated_password {
            println!("Admin password reset complete.");
            println!("  Username: {}", bootstrap_info.username);
            println!("  Password: {pw}");
            println!("  Auth DB : {}", auth_mgr.auth_file_path().display());
            return ExitCode::SUCCESS;
        }
    }

    let fw_warnings = inspect_firewall_warnings(opts.listen);

    eprintln!("======================================================================");
    eprintln!(" MALAELORIS HTTPS CONSOLE READY (TLS 1.2/1.3 STRICTLY ENFORCED)");
    eprintln!("======================================================================");
    eprintln!(" Listen URL      : https://{}", opts.listen);
    if opts.listen.ip().is_unspecified() {
        let port = opts.listen.port();
        eprintln!("   Local Loopback: https://127.0.0.1:{port}");
        for ip in &identity.san_ips {
            let formatted = match ip {
                std::net::IpAddr::V4(v4) => format!("https://{v4}:{port}"),
                std::net::IpAddr::V6(v6) => format!("https://[{v6}]:{port}"),
            };
            eprintln!("   Interface URL : {formatted}");
        }
    }
    eprintln!(" State Dir       : {}", opts.state_dir.display());
    if unsafe { libc::geteuid() } == 0 {
        if let Ok(sudo_user) = env::var("SUDO_USER") {
            let user_auth = PathBuf::from(format!("/home/{sudo_user}/.local/share/malaeloris/auth.json"));
            if user_auth.exists() {
                eprintln!(
                    " Note (sudo)     : Running as root uses {} (separate cert/password from {sudo_user}'s state dir).",
                    opts.state_dir.display()
                );
            }
        }
    }
    if identity.custom {
        eprintln!(" TLS Certificate : CUSTOM ({})", identity.cert_path.display());
    } else if identity.newly_generated {
        eprintln!(" Self-Signed Cert: GENERATED ({})", identity.cert_path.display());
    } else {
        eprintln!(" Self-Signed Cert: LOADED ({})", identity.cert_path.display());
    }
    eprintln!(" Cert SHA-256    : {}", identity.sha256_fingerprint);

    if let Some(ref pw) = bootstrap_info.generated_password {
        eprintln!("----------------------------------------------------------------------");
        eprintln!(" FIRST-STARTUP ADMIN CREDENTIALS GENERATED:");
        eprintln!("   Username      : {}", bootstrap_info.username);
        eprintln!("   Password      : {pw}");
        if let Some(ref f) = bootstrap_info.credentials_file {
            eprintln!("   Saved (0600)  : {}", f.display());
        }
        eprintln!("----------------------------------------------------------------------");
    } else {
        eprintln!(
            " Admin Account   : {} (existing PBKDF2-SHA256 hash loaded)",
            bootstrap_info.username
        );
        if let Some(ref f) = bootstrap_info.credentials_file {
            eprintln!(" Bootstrap File  : {}", f.display());
        }
    }
    for w in &fw_warnings {
        eprintln!(" WARNING         : {w}");
    }
    eprintln!("======================================================================");

    let engine = EngineController::new(opts.state_dir.clone(), opts.target_path.clone());
    engine.set_allowed_roots(opts.allowed_roots, opts.allow_any_path);
    engine.set_system_warnings(fw_warnings);

    if let Some(target) = opts.target_path {
        let cfg = JobConfig {
            target_path: target.clone(),
            mode: opts.mode,
            block_size: opts.block_size,
            min_file_size: opts.min_file_size,
            dry_run: opts.dry_run,
            allow_clone_fallback: opts.allow_clone_fallback,
            threads: opts.threads,
            one_file_system: opts.one_file_system,
            ignore_metadata: opts.ignore_metadata,
        };
        match engine.start_job(cfg) {
            Ok(id) => eprintln!("[malaeloris] Started background job #{id} on {target}"),
            Err(e) => eprintln!("[malaeloris] Warning: initial job did not start: {e}"),
        }
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_srv = Arc::clone(&shutdown);
    let eng_sig = Arc::clone(&engine);
    std::thread::spawn(move || {
        while !SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(200));
        }
        eprintln!("[malaeloris] Signal received; cancelling active job and flushing state...");
        eng_sig.request_cancel();
        shutdown_srv.store(true, Ordering::SeqCst);
    });

    let server = HttpsServer::with_shutdown(
        opts.listen,
        acceptor,
        Arc::new(auth_mgr),
        engine,
        shutdown,
    );
    if let Err(e) = server.run_blocking() {
        eprintln!("Server error: {e}");
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "malaeloris-test-{}-{}-{}",
            label,
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn seeded_buffer(seed: &[u8], len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut hasher = blake3::Hasher::new();
        hasher.update(seed);
        hasher.finalize_xof().fill(&mut out);
        out
    }

    fn set_file_mtime_secs(path: &Path, secs: i64) {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let times = [
            libc::timespec {
                tv_sec: secs,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: secs,
                tv_nsec: 0,
            },
        ];
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(rc, 0);
    }

    fn read_http_response_from_tls(stream: &mut openssl::ssl::SslStream<TcpStream>) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end;
        loop {
            let n = stream.read(&mut tmp).unwrap();
            assert!(n > 0, "unexpected EOF reading headers");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos;
                break;
            }
        }
        let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let content_len = header_str
            .lines()
            .find_map(|l| {
                let lower = l.to_ascii_lowercase();
                lower
                    .strip_prefix("content-length:")
                    .and_then(|v| v.trim().parse::<usize>().ok())
            })
            .unwrap_or(0);
        while buf.len() < header_end + 4 + content_len {
            let n = stream.read(&mut tmp).unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[test]
    fn test_first_startup_tls_cert_and_admin_auth_lifecycle() {
        let state = make_temp_dir("tls-auth");
        let id = ensure_or_load_tls_identity(&state, None, None, false)
            .expect("generate self-signed cert");
        assert!(id.newly_generated);
        assert!(id.cert_path.exists());
        assert!(id.key_path.exists());
        assert_eq!(
            fs::metadata(&id.key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let (auth, boot) =
            AuthManager::initialize(&state, id.sha256_fingerprint.clone(), false).unwrap();
        let pw = boot.generated_password.expect("password generated on first run");
        assert_eq!(pw.len(), 24);
        assert!(auth.has_bootstrap_credentials_file());

        let auth_raw = fs::read_to_string(state.join("auth.json")).unwrap();
        assert!(!auth_raw.contains(&pw));

        assert!(auth.login("127.0.0.1", "admin", "wrong-pass").is_err());

        let (sid, csrf) = auth.login("127.0.0.1", "admin", &pw).expect("valid login");
        assert!(auth.validate_session(&sid).is_some());
        assert!(auth.validate_csrf(&sid, &csrf));
        assert!(!auth.validate_csrf(&sid, "bad-csrf"));

        let (_auth2, boot2) =
            AuthManager::initialize(&state, id.sha256_fingerprint, false).unwrap();
        assert!(boot2.generated_password.is_none());

        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn test_dedup_engine_whole_file_subblock_and_hardlink_integrity() {
        let root = make_temp_dir("engine");
        let state = root.join(".malaeloris-state");
        let data = root.join("dataset");
        fs::create_dir_all(&data).unwrap();

        let file_a = seeded_buffer(b"alpha-payload", 65536);
        let mut file_partial = seeded_buffer(b"gamma-payload", 65536);
        file_partial[16384..32768].copy_from_slice(&file_a[16384..32768]);

        let f1 = data.join("alpha.bin");
        let f2 = data.join("beta_exact_copy.bin");
        let f3 = data.join("gamma_partial_block.bin");
        fs::write(&f1, &file_a).unwrap();
        fs::write(&f2, &file_a).unwrap();
        fs::write(&f3, &file_partial).unwrap();

        let engine = EngineController::new(state.clone(), Some(data.to_string_lossy().into_owned()));

        let snap_dry = engine
            .run_job_sync(JobConfig {
                target_path: data.to_string_lossy().into_owned(),
                mode: DedupMode::Auto,
                block_size: 16384,
                min_file_size: 4096,
                dry_run: true,
                allow_clone_fallback: false,
                threads: 2,
                one_file_system: false,
                ignore_metadata: false,
            })
            .unwrap();
        assert_eq!(snap_dry.phase, "completed");
        assert_eq!(snap_dry.bytes_reclaimed, 65536 + 16384);
        assert_ne!(
            fs::metadata(&f1).unwrap().ino(),
            fs::metadata(&f2).unwrap().ino()
        );

        let snap_hl = engine
            .run_job_sync(JobConfig {
                target_path: data.to_string_lossy().into_owned(),
                mode: DedupMode::Hardlink,
                block_size: 16384,
                min_file_size: 4096,
                dry_run: false,
                allow_clone_fallback: false,
                threads: 2,
                one_file_system: false,
                ignore_metadata: false,
            })
            .unwrap();
        assert_eq!(snap_hl.phase, "completed");
        assert_eq!(snap_hl.bytes_reclaimed, 65536);
        assert!(snap_hl.cache_hits >= 2);
        assert_eq!(
            fs::metadata(&f1).unwrap().ino(),
            fs::metadata(&f2).unwrap().ino()
        );
        assert_eq!(fs::read(&f2).unwrap(), file_a);
        assert_eq!(fs::read(&f3).unwrap(), file_partial);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_oldest_donor_selection_and_hardlink_metadata_guard() {
        let root = make_temp_dir("donor-meta");
        let state = root.join("state");
        let data = root.join("data");
        fs::create_dir_all(&data).unwrap();

        let payload = seeded_buffer(b"donor-selection-seed", 32768);
        let a_newer = data.join("a_newer.bin");
        let z_older = data.join("z_older.bin");
        fs::write(&a_newer, &payload).unwrap();
        fs::write(&z_older, &payload).unwrap();

        set_file_mtime_secs(&z_older, 1_600_000_000);
        set_file_mtime_secs(&a_newer, 1_700_000_000);
        let older_ino = fs::metadata(&z_older).unwrap().ino();

        // Different modes must be skipped when ignore_metadata is false.
        fs::set_permissions(&z_older, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&a_newer, fs::Permissions::from_mode(0o644)).unwrap();

        let engine = EngineController::new(state.clone(), None);
        let snap_skip = engine
            .run_job_sync(JobConfig {
                target_path: data.to_string_lossy().into_owned(),
                mode: DedupMode::Hardlink,
                block_size: 16384,
                min_file_size: 4096,
                dry_run: false,
                allow_clone_fallback: false,
                threads: 2,
                one_file_system: false,
                ignore_metadata: false,
            })
            .unwrap();
        assert_eq!(snap_skip.skipped_metadata_mismatch, 1);
        assert_eq!(fs::metadata(&a_newer).unwrap().permissions().mode() & 0o777, 0o644);
        assert_ne!(fs::metadata(&a_newer).unwrap().ino(), older_ino);

        // With ignore_metadata=true, z_older.bin MUST be chosen as donor over a_newer.bin.
        let snap_ok = engine
            .run_job_sync(JobConfig {
                target_path: data.to_string_lossy().into_owned(),
                mode: DedupMode::Hardlink,
                block_size: 16384,
                min_file_size: 4096,
                dry_run: false,
                allow_clone_fallback: false,
                threads: 2,
                one_file_system: false,
                ignore_metadata: true,
            })
            .unwrap();
        assert_eq!(snap_ok.bytes_reclaimed, 32768);
        assert_eq!(fs::metadata(&a_newer).unwrap().ino(), older_ino);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_coalescing_auto_mode_cache_merge_and_preflight_fail_fast() {
        let root = make_temp_dir("coalesce-cache");
        let state = root.join("state");
        let dir_a = root.join("dir_a");
        let dir_b = root.join("dir_b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();

        // Two 128 KiB files sharing 64 KiB contiguous middle span (4 x 16 KiB blocks).
        let shared_span = seeded_buffer(b"shared-64k-middle", 65536);
        let mut buf1 = seeded_buffer(b"unique-file-1", 131072);
        let mut buf2 = seeded_buffer(b"unique-file-2", 131072);
        buf1[32768..98304].copy_from_slice(&shared_span);
        buf2[32768..98304].copy_from_slice(&shared_span);

        fs::write(dir_a.join("vm1.img"), &buf1).unwrap();
        fs::write(dir_a.join("vm2.img"), &buf2).unwrap();
        fs::write(dir_b.join("other1.bin"), seeded_buffer(b"other-b", 32768)).unwrap();
        fs::write(dir_b.join("other2.bin"), seeded_buffer(b"other-b", 32768)).unwrap();

        let engine = EngineController::new(state.clone(), None);

        // First Auto dry-run: 4 adjacent 16 KiB blocks coalesce into 1 run (3 merges).
        let s1 = engine
            .run_job_sync(JobConfig {
                target_path: dir_a.to_string_lossy().into_owned(),
                mode: DedupMode::Auto,
                block_size: 16384,
                min_file_size: 4096,
                dry_run: true,
                allow_clone_fallback: false,
                threads: 2,
                one_file_system: false,
                ignore_metadata: false,
            })
            .unwrap();
        assert_eq!(s1.bytes_reclaimed, 65536);
        assert_eq!(s1.extents_deduped, 1);
        assert!(s1.coalesced_extents_merged >= 3);
        assert_eq!(s1.cache_hits, 0);

        // Scanning dir_b must merge into hash_cache.v2.bin without wiping dir_a.
        let _sb = engine
            .run_job_sync(JobConfig {
                target_path: dir_b.to_string_lossy().into_owned(),
                mode: DedupMode::Auto,
                block_size: 16384,
                min_file_size: 4096,
                dry_run: true,
                allow_clone_fallback: false,
                threads: 2,
                one_file_system: false,
                ignore_metadata: false,
            })
            .unwrap();

        // Second Auto dry-run on dir_a must hit hash_cache.v2.bin for both files!
        let s2 = engine
            .run_job_sync(JobConfig {
                target_path: dir_a.to_string_lossy().into_owned(),
                mode: DedupMode::Auto,
                block_size: 16384,
                min_file_size: 4096,
                dry_run: true,
                allow_clone_fallback: false,
                threads: 2,
                one_file_system: false,
                ignore_metadata: false,
            })
            .unwrap();
        assert_eq!(s2.bytes_reclaimed, 65536);
        assert!(s2.cache_hits >= 2, "expected Auto mode cache hits >= 2, got {}", s2.cache_hits);

        // Preflight fail-fast on non-cloning filesystem (tmpfs/ext4) without --dry-run.
        let ctx = crate::zfs::inspect_target_filesystem(&dir_a);
        if ctx.fideduperange_supported_hint == Some(false) {
            let err = engine.run_job_sync(JobConfig {
                target_path: dir_a.to_string_lossy().into_owned(),
                mode: DedupMode::Auto,
                block_size: 16384,
                min_file_size: 4096,
                dry_run: false,
                allow_clone_fallback: false,
                threads: 2,
                one_file_system: false,
                ignore_metadata: false,
            });
            assert!(err.is_err(), "expected preflight fail-fast on {}", ctx.fs_type);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_https_enforcement_redirects_plaintext_and_serves_authenticated_tls() {
        let state = make_temp_dir("https");
        let id = ensure_or_load_tls_identity(&state, None, None, false).unwrap();
        let acceptor = build_tls_acceptor(&id).unwrap();
        let (auth, boot) =
            AuthManager::initialize(&state, id.sha256_fingerprint.clone(), false).unwrap();
        let pw = boot.generated_password.unwrap();
        let engine = EngineController::new(state.clone(), None);
        let shutdown = Arc::new(AtomicBool::new(false));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::new(HttpsServer::with_shutdown(
            addr,
            acceptor,
            Arc::new(auth),
            engine,
            Arc::clone(&shutdown),
        ));
        let srv_clone = Arc::clone(&server);
        let srv_handle = std::thread::spawn(move || {
            let _ = srv_clone.serve_listener(listener);
        });

        // 1. Plaintext HTTP must receive 308 Permanent Redirect to https://
        {
            let mut plain = TcpStream::connect(addr).unwrap();
            plain
                .write_all(
                    format!(
                        "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                        addr.port()
                    )
                    .as_bytes(),
                )
                .unwrap();
            let mut resp = String::new();
            plain.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 308 Permanent Redirect"));
            assert!(resp.contains(&format!(
                "Location: https://127.0.0.1:{}/api/status",
                addr.port()
            )));
        }

        let mut connector_builder = SslConnector::builder(SslMethod::tls()).unwrap();
        connector_builder.set_verify(SslVerifyMode::NONE);
        let connector = connector_builder.build();

        // 2. HTTP/1.1 Keep-Alive: two requests over the SAME TLS stream!
        {
            let tcp = TcpStream::connect(addr).unwrap();
            let mut tls = connector.connect("localhost", tcp).unwrap();
            tls.write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let resp1 = read_http_response_from_tls(&mut tls);
            assert!(resp1.starts_with("HTTP/1.1 401 Unauthorized"));
            assert!(resp1.contains("Connection: keep-alive"));

            tls.write_all(
                b"GET /api/auth/session HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            let resp2 = read_http_response_from_tls(&mut tls);
            assert!(resp2.starts_with("HTTP/1.1 200 OK"));
            assert!(resp2.contains("\"authenticated\":false"));
        }

        // 3. Login
        let cookie_sid;
        let csrf_token;
        {
            let body = serde_json::to_string(&serde_json::json!({
                "username": "admin",
                "password": pw
            }))
            .unwrap();
            let tcp = TcpStream::connect(addr).unwrap();
            let mut tls = connector.connect("localhost", tcp).unwrap();
            let req = format!(
                "POST /api/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            tls.write_all(req.as_bytes()).unwrap();
            let resp = read_http_response_from_tls(&mut tls);
            assert!(resp.starts_with("HTTP/1.1 200 OK"));
            assert!(resp.contains("HttpOnly; Secure; SameSite=Strict"));
            assert!(resp.contains("\"bootstrap_notice_present\":true"));
            let marker = "Set-Cookie: malaeloris_sid=";
            let start = resp.find(marker).unwrap() + marker.len();
            let end = resp[start..].find(';').unwrap() + start;
            cookie_sid = resp[start..end].to_string();

            let json_body = resp.split("\r\n\r\n").nth(1).unwrap();
            let val: serde_json::Value = serde_json::from_str(json_body).unwrap();
            csrf_token = val["csrf_token"].as_str().unwrap().to_string();
        }

        // 4. Reports & protected path guard
        {
            let tcp = TcpStream::connect(addr).unwrap();
            let mut tls = connector.connect("localhost", tcp).unwrap();
            let req = format!(
                "GET /api/report.json HTTP/1.1\r\nHost: localhost\r\nCookie: malaeloris_sid={cookie_sid}\r\n\r\n"
            );
            tls.write_all(req.as_bytes()).unwrap();
            let resp = read_http_response_from_tls(&mut tls);
            assert!(resp.starts_with("HTTP/1.1 200 OK"));
            assert!(resp.contains("\"phase\":\"idle\"") || resp.contains("\"phase\": \"idle\""));

            let req_csv = format!(
                "GET /api/report.csv HTTP/1.1\r\nHost: localhost\r\nCookie: malaeloris_sid={cookie_sid}\r\n\r\n"
            );
            tls.write_all(req_csv.as_bytes()).unwrap();
            let resp_csv = read_http_response_from_tls(&mut tls);
            assert!(resp_csv.starts_with("HTTP/1.1 200 OK"));
            assert!(resp_csv.contains("kind,copies,unit_bytes,reclaimed_bytes,donor_path,sample_target"));

            let bad_job = serde_json::json!({
                "target_path": "/etc",
                "mode": "auto",
                "block_size": 0,
                "min_file_size": 4096,
                "dry_run": true,
                "allow_clone_fallback": false,
                "threads": 1
            })
            .to_string();
            let req_bad = format!(
                "POST /api/job/start HTTP/1.1\r\nHost: localhost\r\nCookie: malaeloris_sid={cookie_sid}\r\nX-CSRF-Token: {csrf_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                bad_job.len(),
                bad_job
            );
            tls.write_all(req_bad.as_bytes()).unwrap();
            let resp_bad = read_http_response_from_tls(&mut tls);
            assert!(resp_bad.starts_with("HTTP/1.1 409 Conflict"));
            assert!(resp_bad.contains("protected system directory"));
        }

        // 5. SSE /api/events initial snapshot
        {
            let tcp = TcpStream::connect(addr).unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
            let mut tls = connector.connect("localhost", tcp).unwrap();
            let req = format!(
                "GET /api/events HTTP/1.1\r\nHost: localhost\r\nCookie: malaeloris_sid={cookie_sid}\r\n\r\n"
            );
            tls.write_all(req.as_bytes()).unwrap();
            let mut first = String::new();
            let mut chunk = [0u8; 4096];
            while !first.contains("data: {") {
                let n = tls.read(&mut chunk).unwrap();
                assert!(n > 0, "unexpected EOF waiting for SSE snapshot");
                first.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
            assert!(first.starts_with("HTTP/1.1 200 OK"));
            assert!(first.contains("text/event-stream"));
            assert!(first.contains("data: {"));
        }

        // 6. Password rotation removes initial-admin-credentials.txt
        {
            let new_pw = "RotatedStrongPass!2027";
            let body = serde_json::json!({
                "current_password": pw,
                "new_password": new_pw
            })
            .to_string();
            let tcp = TcpStream::connect(addr).unwrap();
            let mut tls = connector.connect("localhost", tcp).unwrap();
            let req = format!(
                "POST /api/auth/password HTTP/1.1\r\nHost: localhost\r\nCookie: malaeloris_sid={cookie_sid}\r\nX-CSRF-Token: {csrf_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            tls.write_all(req.as_bytes()).unwrap();
            let resp = read_http_response_from_tls(&mut tls);
            assert!(resp.starts_with("HTTP/1.1 200 OK"));
            assert!(!state.join("initial-admin-credentials.txt").exists());
        }

        shutdown.store(true, Ordering::SeqCst);
        let _ = srv_handle.join();
        let _ = fs::remove_dir_all(&state);
    }
}
