pub mod engine;
pub mod server;
pub mod tls_auth;
pub mod zfs;

use crate::engine::{DedupMode, EngineController, JobConfig};
use crate::server::HttpsServer;
use crate::tls_auth::{build_tls_acceptor, ensure_tls_identity, AuthManager};
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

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
           -s, --state-dir DIR        TLS cert, auth.json, and hash cache directory\n\
           -m, --mode MODE            auto | block | file | hardlink (default: auto)\n\
           -b, --block-size BYTES     Block alignment in bytes (0 = auto ZFS recordsize)\n\
               --min-size BYTES       Minimum file size to consider (default: 4096)\n\
           -j, --threads N            Worker threads (0 = all cores)\n\
           -n, --dry-run              Simulate deduplication savings without modifying files\n\
           -f, --allow-clone-fallback Enable locked + byte-verified FICLONE/FICLONERANGE on OpenZFS 2.2-2.4\n\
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
        let cfg = JobConfig {
            target_path: target,
            mode: opts.mode,
            block_size: opts.block_size,
            min_file_size: opts.min_file_size,
            dry_run: opts.dry_run,
            allow_clone_fallback: opts.allow_clone_fallback,
            threads: opts.threads,
        };
        match engine.run_job_sync(cfg) {
            Ok(snap) => {
                println!(
                    "[malaeloris] phase={} method={} files_scanned={} dup_groups={} extents_deduped={} bytes_reclaimed={} errors={}",
                    snap.phase,
                    snap.active_kernel_method,
                    snap.files_discovered,
                    snap.duplicate_groups,
                    snap.extents_deduped,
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

    let identity = match ensure_tls_identity(&opts.state_dir) {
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

    eprintln!("======================================================================");
    eprintln!(" MALAELORIS HTTPS CONSOLE READY (TLS 1.2/1.3 STRICTLY ENFORCED)");
    eprintln!("======================================================================");
    eprintln!(" Listen URL      : https://{}", opts.listen);
    if identity.newly_generated {
        eprintln!(
            " Self-Signed Cert: GENERATED ({})",
            identity.cert_path.display()
        );
    } else {
        eprintln!(
            " Self-Signed Cert: LOADED ({})",
            identity.cert_path.display()
        );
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
    eprintln!("======================================================================");

    let engine = EngineController::new(opts.state_dir.clone(), opts.target_path.clone());

    if let Some(target) = opts.target_path {
        let cfg = JobConfig {
            target_path: target.clone(),
            mode: opts.mode,
            block_size: opts.block_size,
            min_file_size: opts.min_file_size,
            dry_run: opts.dry_run,
            allow_clone_fallback: opts.allow_clone_fallback,
            threads: opts.threads,
        };
        match engine.start_job(cfg) {
            Ok(id) => eprintln!("[malaeloris] Started background job #{id} on {target}"),
            Err(e) => eprintln!("[malaeloris] Warning: initial job did not start: {e}"),
        }
    }

    let server = HttpsServer::new(opts.listen, acceptor, Arc::new(auth_mgr), engine);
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

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "malaeloris-test-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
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

    #[test]
    fn test_first_startup_tls_cert_and_admin_auth_lifecycle() {
        let state = make_temp_dir("tls-auth");
        let id = ensure_tls_identity(&state).expect("generate self-signed cert");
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

        // High-entropy non-repeating blocks via BLAKE3 XOF
        let file_a = seeded_buffer(b"alpha-payload", 65536);
        let mut file_partial = seeded_buffer(b"gamma-payload", 65536);
        // Share the second 16 KiB block [16384..32768] between alpha.bin and partial_share.bin
        file_partial[16384..32768].copy_from_slice(&file_a[16384..32768]);

        let f1 = data.join("alpha.bin");
        let f2 = data.join("beta_exact_copy.bin");
        let f3 = data.join("gamma_partial_block.bin");
        fs::write(&f1, &file_a).unwrap();
        fs::write(&f2, &file_a).unwrap();
        fs::write(&f3, &file_partial).unwrap();

        let engine = EngineController::new(state.clone(), Some(data.to_string_lossy().into_owned()));

        // 1. Dry-run Auto mode detects 64 KiB whole-file duplicate + 16 KiB sub-file shared block = 80 KiB (81920 B)
        let snap_dry = engine
            .run_job_sync(JobConfig {
                target_path: data.to_string_lossy().into_owned(),
                mode: DedupMode::Auto,
                block_size: 16384,
                min_file_size: 4096,
                dry_run: true,
                allow_clone_fallback: false,
                threads: 2,
            })
            .unwrap();
        assert_eq!(snap_dry.phase, "completed");
        assert_eq!(snap_dry.bytes_reclaimed, 65536 + 16384);
        assert_ne!(
            fs::metadata(&f1).unwrap().ino(),
            fs::metadata(&f2).unwrap().ino()
        );

        // 2. Hardlink execution links whole duplicate files atomically and hits incremental hash cache
        let snap_hl = engine
            .run_job_sync(JobConfig {
                target_path: data.to_string_lossy().into_owned(),
                mode: DedupMode::Hardlink,
                block_size: 16384,
                min_file_size: 4096,
                dry_run: false,
                allow_clone_fallback: false,
                threads: 2,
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
    fn test_https_enforcement_redirects_plaintext_and_serves_authenticated_tls() {
        let state = make_temp_dir("https");
        let id = ensure_tls_identity(&state).unwrap();
        let acceptor = build_tls_acceptor(&id).unwrap();
        let (auth, boot) =
            AuthManager::initialize(&state, id.sha256_fingerprint.clone(), false).unwrap();
        let pw = boot.generated_password.unwrap();
        let engine = EngineController::new(state.clone(), None);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::new(HttpsServer::new(addr, acceptor, Arc::new(auth), engine));
        let srv_clone = Arc::clone(&server);
        std::thread::spawn(move || {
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

        // 2. HTTPS TLS connection enforces auth on /api/status and allows login
        let mut connector_builder = SslConnector::builder(SslMethod::tls()).unwrap();
        connector_builder.set_verify(SslVerifyMode::NONE);
        let connector = connector_builder.build();

        {
            let tcp = TcpStream::connect(addr).unwrap();
            let mut tls = connector.connect("localhost", tcp).unwrap();
            tls.write_all(
                b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            let mut resp = String::new();
            tls.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"));
        }

        let cookie_sid;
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
            let mut resp = String::new();
            tls.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 200 OK"));
            assert!(resp.contains("HttpOnly; Secure; SameSite=Strict"));
            let marker = "Set-Cookie: malaeloris_sid=";
            let start = resp.find(marker).unwrap() + marker.len();
            let end = resp[start..].find(';').unwrap() + start;
            cookie_sid = resp[start..end].to_string();
        }

        {
            let tcp = TcpStream::connect(addr).unwrap();
            let mut tls = connector.connect("localhost", tcp).unwrap();
            let req = format!(
                "GET /api/status HTTP/1.1\r\nHost: localhost\r\nCookie: malaeloris_sid={cookie_sid}\r\nConnection: close\r\n\r\n"
            );
            tls.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            tls.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 200 OK"));
            assert!(resp.contains("\"phase\":\"idle\""));
        }

        let _ = fs::remove_dir_all(&state);
    }
}
