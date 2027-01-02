use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::memcmp;
use openssl::nid::Nid;
use openssl::pkcs5::pbkdf2_hmac;
use openssl::pkey::PKey;
use openssl::rand::rand_bytes;
use openssl::ssl::{SslAcceptor, SslAcceptorBuilder, SslFiletype, SslMethod, SslVersion};
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509Builder, X509NameBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PBKDF2_ITERATIONS: usize = 600_000;
const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
const MAX_FAILED_LOGINS: u32 = 8;
const LOCKOUT_WINDOW: Duration = Duration::from_secs(60);
const MAX_RATE_LIMIT_ENTRIES: usize = 4096;

#[derive(Debug, Clone)]
pub struct TlsIdentity {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub sha256_fingerprint: String,
    pub newly_generated: bool,
    pub custom: bool,
    pub san_ips: Vec<IpAddr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredAuth {
    username: String,
    salt_hex: String,
    pbkdf2_sha256_hex: String,
    iterations: usize,
    created_unix_sec: u64,
}

#[derive(Debug, Clone)]
pub struct BootstrapAuthInfo {
    pub username: String,
    pub generated_password: Option<String>,
    pub credentials_file: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub username: String,
    pub csrf_token: String,
    pub expires_at: Instant,
}

struct RateBucket {
    failures: u32,
    locked_until: Option<Instant>,
    last_seen: Instant,
}

pub struct AuthManager {
    auth_file: PathBuf,
    creds_notice_file: PathBuf,
    stored: Mutex<StoredAuth>,
    pbkdf2_gate: Mutex<()>,
    sessions: Mutex<HashMap<String, SessionRecord>>,
    rate_limits: Mutex<HashMap<String, RateBucket>>,
    pub cert_fingerprint: String,
}

/// Ensures an ECDSA P-256 X.509v3 self-signed certificate and 0600 private key exist in `<state_dir>/tls/`.
pub fn ensure_tls_identity(state_dir: &Path) -> Result<TlsIdentity, String> {
    ensure_or_load_tls_identity(state_dir, None, None, false)
}

/// Loads custom PEM certificate/key when supplied, or ensures/regenerates a self-signed ECDSA P-256 cert
/// populated with all non-loopback local interface IPs in the X.509v3 SAN extension.
pub fn ensure_or_load_tls_identity(
    state_dir: &Path,
    custom_cert: Option<&Path>,
    custom_key: Option<&Path>,
    regenerate: bool,
) -> Result<TlsIdentity, String> {
    if custom_cert.is_some() != custom_key.is_some() {
        return Err("Both --tls-cert and --tls-key must be specified together.".to_string());
    }

    let san_ips = enumerate_local_interface_ips();

    if let (Some(cert_p), Some(key_p)) = (custom_cert, custom_key) {
        if !cert_p.exists() {
            return Err(format!("TLS certificate file not found: {}", cert_p.display()));
        }
        if !key_p.exists() {
            return Err(format!("TLS private key file not found: {}", key_p.display()));
        }
        let sha256_fingerprint = compute_cert_fingerprint(cert_p)?;
        return Ok(TlsIdentity {
            cert_path: cert_p.to_path_buf(),
            key_path: key_p.to_path_buf(),
            sha256_fingerprint,
            newly_generated: false,
            custom: true,
            san_ips,
        });
    }

    let tls_dir = state_dir.join("tls");
    create_dir_secure(&tls_dir, 0o700)?;

    let cert_path = tls_dir.join("cert.pem");
    let key_path = tls_dir.join("key.pem");

    let mut newly_generated = false;
    if regenerate || !cert_path.exists() || !key_path.exists() {
        generate_self_signed_cert(&cert_path, &key_path, &san_ips)?;
        newly_generated = true;
    } else {
        // Enforce 0600 on existing private key
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
    }

    let sha256_fingerprint = compute_cert_fingerprint(&cert_path)?;

    Ok(TlsIdentity {
        cert_path,
        key_path,
        sha256_fingerprint,
        newly_generated,
        custom: false,
        san_ips,
    })
}

fn compute_cert_fingerprint(cert_path: &Path) -> Result<String, String> {
    let pem_bytes = fs::read(cert_path)
        .map_err(|e| format!("Failed reading TLS certificate {}: {e}", cert_path.display()))?;
    let x509 = openssl::x509::X509::from_pem(&pem_bytes)
        .map_err(|e| format!("Invalid TLS certificate PEM: {e}"))?;
    let digest = x509
        .digest(MessageDigest::sha256())
        .map_err(|e| format!("Failed computing cert digest: {e}"))?;
    Ok(digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":"))
}

pub fn build_tls_acceptor(identity: &TlsIdentity) -> Result<SslAcceptor, String> {
    let mut builder: SslAcceptorBuilder =
        SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())
            .map_err(|e| format!("Failed initializing OpenSSL acceptor: {e}"))?;
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(|e| format!("Failed setting TLS 1.2 floor: {e}"))?;
    builder
        .set_private_key_file(&identity.key_path, SslFiletype::PEM)
        .map_err(|e| format!("Failed loading TLS private key: {e}"))?;
    builder
        .set_certificate_chain_file(&identity.cert_path)
        .map_err(|e| format!("Failed loading TLS certificate chain: {e}"))?;
    builder
        .check_private_key()
        .map_err(|e| format!("TLS certificate and private key mismatch: {e}"))?;
    Ok(builder.build())
}

fn generate_self_signed_cert(
    cert_path: &Path,
    key_path: &Path,
    san_ips: &[IpAddr],
) -> Result<(), String> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|e| format!("EC group init failed: {e}"))?;
    let ec_key = EcKey::generate(&group).map_err(|e| format!("EC keygen failed: {e}"))?;
    let pkey = PKey::from_ec_key(ec_key).map_err(|e| format!("PKey wrap failed: {e}"))?;

    let hostname = read_hostname();
    let mut name_builder = X509NameBuilder::new().map_err(|e| e.to_string())?;
    name_builder
        .append_entry_by_text("O", "Eluvixos")
        .map_err(|e| e.to_string())?;
    name_builder
        .append_entry_by_text("CN", &hostname)
        .map_err(|e| e.to_string())?;
    let name = name_builder.build();

    let mut x509 = X509Builder::new().map_err(|e| e.to_string())?;
    x509.set_version(2).map_err(|e| e.to_string())?;

    let mut serial_bn = BigNum::new().map_err(|e| e.to_string())?;
    serial_bn
        .rand(128, MsbOption::MAYBE_ZERO, false)
        .map_err(|e| e.to_string())?;
    let serial = serial_bn.to_asn1_integer().map_err(|e| e.to_string())?;
    x509.set_serial_number(&serial).map_err(|e| e.to_string())?;

    x509.set_subject_name(&name).map_err(|e| e.to_string())?;
    x509.set_issuer_name(&name).map_err(|e| e.to_string())?;
    x509.set_pubkey(&pkey).map_err(|e| e.to_string())?;

    let not_before = Asn1Time::days_from_now(0).map_err(|e| e.to_string())?;
    let not_after = Asn1Time::days_from_now(3650).map_err(|e| e.to_string())?;
    x509.set_not_before(&not_before).map_err(|e| e.to_string())?;
    x509.set_not_after(&not_after).map_err(|e| e.to_string())?;

    let bc = BasicConstraints::new()
        .critical()
        .ca()
        .pathlen(0)
        .build()
        .map_err(|e| e.to_string())?;
    x509.append_extension(bc).map_err(|e| e.to_string())?;

    let ku = KeyUsage::new()
        .critical()
        .digital_signature()
        .key_encipherment()
        .key_cert_sign()
        .build()
        .map_err(|e| e.to_string())?;
    x509.append_extension(ku).map_err(|e| e.to_string())?;

    let eku = ExtendedKeyUsage::new()
        .server_auth()
        .build()
        .map_err(|e| e.to_string())?;
    x509.append_extension(eku).map_err(|e| e.to_string())?;

    let mut san = SubjectAlternativeName::new();
    san.dns("localhost");
    san.dns("malaeloris.local");
    if hostname != "localhost" && !hostname.is_empty() {
        if hostname.parse::<IpAddr>().is_ok() {
            san.ip(&hostname);
        } else {
            san.dns(&hostname);
        }
    }
    san.ip("127.0.0.1");
    san.ip("::1");
    for ip in san_ips {
        san.ip(&ip.to_string());
    }
    let san_ext = san
        .build(&x509.x509v3_context(None, None))
        .map_err(|e| e.to_string())?;
    x509.append_extension(san_ext).map_err(|e| e.to_string())?;

    x509.sign(&pkey, MessageDigest::sha256())
        .map_err(|e| e.to_string())?;
    let cert = x509.build();

    let key_pem = pkey
        .private_key_to_pem_pkcs8()
        .map_err(|e| format!("PKCS#8 serialize failed: {e}"))?;
    let cert_pem = cert
        .to_pem()
        .map_err(|e| format!("X509 PEM serialize failed: {e}"))?;

    write_file_secure(key_path, &key_pem, 0o600)?;
    write_file_secure(cert_path, &cert_pem, 0o644)?;
    Ok(())
}

impl AuthManager {
    /// Loads existing PBKDF2-HMAC-SHA256 admin credentials or generates a random 24-char admin password on first startup.
    pub fn initialize(
        state_dir: &Path,
        cert_fingerprint: String,
        force_reset: bool,
    ) -> Result<(Self, BootstrapAuthInfo), String> {
        create_dir_secure(state_dir, 0o700)?;
        let auth_file = state_dir.join("auth.json");
        let creds_notice_file = state_dir.join("initial-admin-credentials.txt");

        if auth_file.exists() && !force_reset {
            let raw = fs::read_to_string(&auth_file)
                .map_err(|e| format!("Failed reading {}: {e}", auth_file.display()))?;
            let stored: StoredAuth = serde_json::from_str(&raw)
                .map_err(|e| format!("Corrupt auth.json ({}): {e}", auth_file.display()))?;
            let info = BootstrapAuthInfo {
                username: stored.username.clone(),
                generated_password: None,
                credentials_file: if creds_notice_file.exists() {
                    Some(creds_notice_file.clone())
                } else {
                    None
                },
            };
            let mgr = Self {
                auth_file,
                creds_notice_file,
                stored: Mutex::new(stored),
                pbkdf2_gate: Mutex::new(()),
                sessions: Mutex::new(HashMap::new()),
                rate_limits: Mutex::new(HashMap::new()),
                cert_fingerprint,
            };
            return Ok((mgr, info));
        }

        let password = generate_random_password(24)?;
        let stored = derive_stored_auth("admin", &password)?;
        let json_bytes = serde_json::to_vec_pretty(&stored).map_err(|e| e.to_string())?;
        write_file_secure(&auth_file, &json_bytes, 0o600)?;

        let notice = format!(
            "# malaeloris initial bootstrap credentials (mode 0600)\n\
             # Delete this file after storing the password in your password manager.\n\
             username: admin\n\
             password: {password}\n"
        );
        write_file_secure(&creds_notice_file, notice.as_bytes(), 0o600)?;

        let info = BootstrapAuthInfo {
            username: "admin".to_string(),
            generated_password: Some(password),
            credentials_file: Some(creds_notice_file.clone()),
        };
        let mgr = Self {
            auth_file,
            creds_notice_file,
            stored: Mutex::new(stored),
            pbkdf2_gate: Mutex::new(()),
            sessions: Mutex::new(HashMap::new()),
            rate_limits: Mutex::new(HashMap::new()),
            cert_fingerprint,
        };
        Ok((mgr, info))
    }

    pub fn auth_file_path(&self) -> &Path {
        &self.auth_file
    }

    pub fn has_bootstrap_credentials_file(&self) -> bool {
        self.creds_notice_file.exists()
    }

    /// Authenticates `username` + `password` with per-peer brute-force throttling and issues `(session_id, csrf_token)`.
    pub fn login(
        &self,
        peer_key: &str,
        username: &str,
        password: &str,
    ) -> Result<(String, String), LoginError> {
        let now = Instant::now();
        {
            let mut limits = self.rate_limits.lock().unwrap();
            if let Some(bucket) = limits.get_mut(peer_key) {
                bucket.last_seen = now;
                if let Some(until) = bucket.locked_until {
                    if now < until {
                        return Err(LoginError::RateLimited(
                            until.saturating_duration_since(now).as_secs().max(1),
                        ));
                    } else {
                        bucket.failures = 0;
                        bucket.locked_until = None;
                    }
                }
            }
        }

        let stored = self.stored.lock().unwrap().clone();
        let (user_ok, pass_ok) = {
            // Serialize expensive 600k-iteration PBKDF2 checks to prevent CPU exhaustion DoS.
            let _gate = self.pbkdf2_gate.lock().unwrap();
            let salt = hex_decode(&stored.salt_hex).unwrap_or_default();
            let expected = hex_decode(&stored.pbkdf2_sha256_hex).unwrap_or_default();

            let mut candidate = [0u8; 32];
            let _ = pbkdf2_hmac(
                password.as_bytes(),
                &salt,
                stored.iterations,
                MessageDigest::sha256(),
                &mut candidate,
            );
            let u = constant_time_str_eq(username.trim(), &stored.username);
            let p = expected.len() == candidate.len() && memcmp::eq(&expected, &candidate);
            (u, p)
        };

        if !(user_ok && pass_ok) {
            let mut limits = self.rate_limits.lock().unwrap();
            prune_rate_limits(&mut limits, now);
            let entry = limits.entry(peer_key.to_string()).or_insert(RateBucket {
                failures: 0,
                locked_until: None,
                last_seen: now,
            });
            entry.failures += 1;
            entry.last_seen = now;
            if entry.failures >= MAX_FAILED_LOGINS {
                entry.locked_until = Some(now + LOCKOUT_WINDOW);
            }
            return Err(LoginError::InvalidCredentials);
        }

        {
            let mut limits = self.rate_limits.lock().unwrap();
            limits.remove(peer_key);
        }

        let mut sid_bytes = [0u8; 32];
        let mut csrf_bytes = [0u8; 16];
        rand_bytes(&mut sid_bytes).map_err(|_| LoginError::Internal)?;
        rand_bytes(&mut csrf_bytes).map_err(|_| LoginError::Internal)?;

        let sid = hex_encode(&sid_bytes);
        let csrf = hex_encode(&csrf_bytes);

        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, v| v.expires_at > now);
        sessions.insert(
            sid.clone(),
            SessionRecord {
                username: stored.username,
                csrf_token: csrf.clone(),
                expires_at: now + SESSION_TTL,
            },
        );

        Ok((sid, csrf))
    }

    /// Rotates the admin password, invalidates all other sessions, and securely deletes
    /// `initial-admin-credentials.txt` if it still exists.
    pub fn change_password(
        &self,
        active_sid: &str,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), String> {
        let new_len = new_password.chars().count();
        if new_len < 12 {
            return Err("New password must be at least 12 characters long.".to_string());
        }
        if new_len > 256 {
            return Err("New password must be at most 256 characters long.".to_string());
        }

        let stored_snapshot = self.stored.lock().unwrap().clone();
        let new_stored = {
            let _gate = self.pbkdf2_gate.lock().unwrap();
            let salt = hex_decode(&stored_snapshot.salt_hex).unwrap_or_default();
            let expected = hex_decode(&stored_snapshot.pbkdf2_sha256_hex).unwrap_or_default();

            let mut candidate = [0u8; 32];
            pbkdf2_hmac(
                current_password.as_bytes(),
                &salt,
                stored_snapshot.iterations,
                MessageDigest::sha256(),
                &mut candidate,
            )
            .map_err(|e| format!("PBKDF2 failure: {e}"))?;

            if expected.len() != candidate.len() || !memcmp::eq(&expected, &candidate) {
                return Err("Current password is incorrect.".to_string());
            }

            derive_stored_auth(&stored_snapshot.username, new_password)?
        };

        let json_bytes = serde_json::to_vec_pretty(&new_stored).map_err(|e| e.to_string())?;
        write_file_secure(&self.auth_file, &json_bytes, 0o600)?;

        *self.stored.lock().unwrap() = new_stored;

        // Revoke all other sessions except the caller's active session.
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|sid, _| sid == active_sid);

        // Zero and remove bootstrap plaintext credentials notice.
        if self.creds_notice_file.exists() {
            if let Ok(meta) = fs::metadata(&self.creds_notice_file) {
                let len = meta.len() as usize;
                if let Ok(mut f) = OpenOptions::new().write(true).open(&self.creds_notice_file) {
                    let zeroes = vec![0u8; len.max(64).min(4096)];
                    let _ = f.write_all(&zeroes);
                    let _ = f.sync_all();
                }
            }
            let _ = fs::remove_file(&self.creds_notice_file);
        }

        Ok(())
    }

    pub fn validate_session(&self, sid: &str) -> Option<SessionRecord> {
        let now = Instant::now();
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(rec) = sessions.get_mut(sid) {
            if rec.expires_at > now {
                rec.expires_at = now + SESSION_TTL;
                return Some(rec.clone());
            }
        }
        sessions.remove(sid);
        None
    }

    pub fn validate_csrf(&self, sid: &str, csrf_header: &str) -> bool {
        if let Some(rec) = self.validate_session(sid) {
            constant_time_str_eq(&rec.csrf_token, csrf_header.trim())
        } else {
            false
        }
    }

    pub fn logout(&self, sid: &str) {
        self.sessions.lock().unwrap().remove(sid);
    }
}

fn derive_stored_auth(username: &str, password: &str) -> Result<StoredAuth, String> {
    let mut salt = [0u8; 16];
    rand_bytes(&mut salt).map_err(|e| format!("CSPRNG failure: {e}"))?;
    let mut derived = [0u8; 32];
    pbkdf2_hmac(
        password.as_bytes(),
        &salt,
        PBKDF2_ITERATIONS,
        MessageDigest::sha256(),
        &mut derived,
    )
    .map_err(|e| format!("PBKDF2 failure: {e}"))?;

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    Ok(StoredAuth {
        username: username.to_string(),
        salt_hex: hex_encode(&salt),
        pbkdf2_sha256_hex: hex_encode(&derived),
        iterations: PBKDF2_ITERATIONS,
        created_unix_sec: now_sec,
    })
}

fn prune_rate_limits(limits: &mut HashMap<String, RateBucket>, now: Instant) {
    limits.retain(|_, b| match b.locked_until {
        Some(until) => until > now,
        None => now.saturating_duration_since(b.last_seen) < Duration::from_secs(300),
    });
    if limits.len() >= MAX_RATE_LIMIT_ENTRIES {
        // Evict unlocked entries first, then oldest entry if still full.
        limits.retain(|_, b| b.locked_until.is_some());
    }
    while limits.len() >= MAX_RATE_LIMIT_ENTRIES {
        let oldest = limits
            .iter()
            .min_by_key(|(_, b)| b.last_seen)
            .map(|(k, _)| k.clone());
        match oldest {
            Some(k) => {
                limits.remove(&k);
            }
            None => break,
        }
    }
}

#[derive(Debug)]
pub enum LoginError {
    InvalidCredentials,
    RateLimited(u64),
    Internal,
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && memcmp::eq(ab, bb)
}

fn generate_random_password(len: usize) -> Result<String, String> {
    const CHARSET: &[u8] =
        b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+";
    let alphabet_len = CHARSET.len(); // 69
    let limit = 256 - (256 % alphabet_len);
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        rand_bytes(&mut buf).map_err(|e| format!("CSPRNG error: {e}"))?;
        for &b in &buf {
            if (b as usize) < limit {
                out.push(CHARSET[(b as usize) % alphabet_len] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }
    Ok(out)
}

fn create_dir_secure(dir: &Path, mode: u32) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("Failed creating directory {}: {e}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("Failed setting permissions on {}: {e}", dir.display()))?;
    Ok(())
}

fn write_file_secure(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)
            .map_err(|e| format!("Failed opening {} for write: {e}", tmp.display()))?;
        f.write_all(content)
            .map_err(|e| format!("Failed writing {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("Failed syncing {}: {e}", tmp.display()))?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("Failed chmod {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path)
        .map_err(|e| format!("Failed atomic rename to {}: {e}", path.display()))?;
    Ok(())
}

fn read_hostname() -> String {
    if let Ok(h) = fs::read_to_string("/etc/hostname") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "localhost".to_string()
}

/// Enumerates all non-loopback, non-unspecified IPv4 and non-link-local IPv6 addresses across
/// active network interfaces via `getifaddrs(3)`.
pub fn enumerate_local_interface_ips() -> Vec<IpAddr> {
    let mut ips: Vec<IpAddr> = Vec::new();
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();

    let rc = unsafe { libc::getifaddrs(&mut addrs) };
    if rc == 0 && !addrs.is_null() {
        let mut cur = addrs;
        while !cur.is_null() {
            let ifa = unsafe { &*cur };
            if !ifa.ifa_addr.is_null() {
                let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
                if family == libc::AF_INET {
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() {
                        let addr = IpAddr::V4(ip);
                        if !ips.contains(&addr) {
                            ips.push(addr);
                        }
                    }
                } else if family == libc::AF_INET6 {
                    let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let is_link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
                    if !ip.is_loopback() && !ip.is_unspecified() && !is_link_local {
                        let addr = IpAddr::V6(ip);
                        if !ips.contains(&addr) {
                            ips.push(addr);
                        }
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        unsafe { libc::freeifaddrs(addrs) };
    }

    if ips.is_empty() {
        if let Some(ip_str) = detect_outbound_local_ip() {
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                if !ip.is_loopback() && !ip.is_unspecified() {
                    ips.push(ip);
                }
            }
        }
    }

    ips
}

fn detect_outbound_local_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    Some(sock.local_addr().ok()?.ip().to_string())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        out.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
    }
    Some(out)
}
