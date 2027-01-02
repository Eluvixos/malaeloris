use crate::engine::{EngineController, JobConfig};
use crate::tls_auth::{AuthManager, LoginError};
use openssl::ssl::{SslAcceptor, SslStream};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const UI_HTML: &str = include_str!("ui.html");
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_CONNS: usize = 128;
const MAX_SSE_CONNS: usize = 16;
const MAX_KEEPALIVE_REQUESTS: usize = 64;
const KEEPALIVE_TIMEOUT_SECS: u64 = 15;

pub struct HttpsServer {
    pub listen_addr: SocketAddr,
    acceptor: Arc<SslAcceptor>,
    auth: Arc<AuthManager>,
    engine: Arc<EngineController>,
    shutdown_flag: Arc<AtomicBool>,
}

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    keep_alive: bool,
}

#[derive(Deserialize)]
struct LoginPayload {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct ChangePasswordPayload {
    current_password: String,
    new_password: String,
}

impl HttpsServer {
    pub fn new(
        listen_addr: SocketAddr,
        acceptor: SslAcceptor,
        auth: Arc<AuthManager>,
        engine: Arc<EngineController>,
    ) -> Self {
        Self::with_shutdown(listen_addr, acceptor, auth, engine, Arc::new(AtomicBool::new(false)))
    }

    pub fn with_shutdown(
        listen_addr: SocketAddr,
        acceptor: SslAcceptor,
        auth: Arc<AuthManager>,
        engine: Arc<EngineController>,
        shutdown_flag: Arc<AtomicBool>,
    ) -> Self {
        Self {
            listen_addr,
            acceptor: Arc::new(acceptor),
            auth,
            engine,
            shutdown_flag,
        }
    }

    pub fn run_blocking(&self) -> Result<(), String> {
        let listener = TcpListener::bind(self.listen_addr)
            .map_err(|e| format!("Failed binding HTTPS server on {}: {e}", self.listen_addr))?;
        self.serve_listener(listener)
    }

    pub fn serve_listener(&self, listener: TcpListener) -> Result<(), String> {
        let active_conns = Arc::new(AtomicUsize::new(0));
        let active_sse = Arc::new(AtomicUsize::new(0));
        let default_port = listener.local_addr().map(|a| a.port()).unwrap_or(8443);
        let listen_fd = listener.as_raw_fd();

        while !self.shutdown_flag.load(Ordering::Relaxed) {
            let mut pfd = libc::pollfd {
                fd: listen_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let prc = unsafe { libc::poll(&mut pfd, 1, 250) };
            if prc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if prc == 0 || (pfd.revents & libc::POLLIN) == 0 {
                continue;
            }

            let stream = match listener.accept() {
                Ok((s, _)) => s,
                Err(_) => continue,
            };
            if active_conns.load(Ordering::Relaxed) >= MAX_CONCURRENT_CONNS {
                continue;
            }
            let counter = Arc::clone(&active_conns);
            let sse_counter = Arc::clone(&active_sse);
            counter.fetch_add(1, Ordering::Relaxed);

            let acceptor = Arc::clone(&self.acceptor);
            let auth = Arc::clone(&self.auth);
            let engine = Arc::clone(&self.engine);
            let shutdown = Arc::clone(&self.shutdown_flag);

            std::thread::spawn(move || {
                let _ = handle_connection(
                    stream,
                    default_port,
                    &acceptor,
                    &auth,
                    &engine,
                    &sse_counter,
                    &shutdown,
                );
                counter.fetch_sub(1, Ordering::Relaxed);
            });
        }
        Ok(())
    }
}

fn handle_connection(
    mut tcp: TcpStream,
    default_port: u16,
    acceptor: &SslAcceptor,
    auth: &AuthManager,
    engine: &Arc<EngineController>,
    active_sse: &AtomicUsize,
    shutdown_flag: &AtomicBool,
) -> std::io::Result<()> {
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(KEEPALIVE_TIMEOUT_SECS)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_nodelay(true);

    let peer_ip = tcp
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    // Strict TLS enforcement: peek first byte; if not TLS Handshake (0x16), reject plaintext
    // immediately with HTTP 308 Permanent Redirect to https:// + HSTS.
    let mut first = [0u8; 1];
    let n = tcp.peek(&mut first)?;
    if n == 0 {
        return Ok(());
    }
    if first[0] != 0x16 {
        return redirect_plaintext_to_https(&mut tcp, default_port);
    }

    let mut tls_stream = match acceptor.accept(tcp) {
        Ok(s) => s,
        Err(_) => return Ok(()),
    };

    for req_idx in 0..MAX_KEEPALIVE_REQUESTS {
        if shutdown_flag.load(Ordering::Relaxed) {
            break;
        }
        let req = match read_http_request(&mut tls_stream) {
            Ok(Some(r)) => r,
            Ok(None) | Err(_) => break,
        };
        let client_wants_keepalive = req.keep_alive && (req_idx + 1) < MAX_KEEPALIVE_REQUESTS;
        let can_continue = route_https_request(
            &mut tls_stream,
            &peer_ip,
            req,
            client_wants_keepalive,
            auth,
            engine,
            active_sse,
            shutdown_flag,
        )?;
        if !can_continue {
            break;
        }
    }
    let _ = tls_stream.shutdown();
    Ok(())
}

fn redirect_plaintext_to_https(tcp: &mut TcpStream, default_port: u16) -> std::io::Result<()> {
    let mut buf = [0u8; 2048];
    let n = tcp.read(&mut buf).unwrap_or(0);
    let raw = String::from_utf8_lossy(&buf[..n]);
    let mut lines = raw.lines();
    let req_line = lines.next().unwrap_or("GET / HTTP/1.1");
    let raw_path = req_line.split_whitespace().nth(1).unwrap_or("/");
    let safe_path: String = raw_path
        .chars()
        .filter(|c| !c.is_control() && *c != ' ')
        .take(512)
        .collect();
    let path = if safe_path.starts_with('/') {
        safe_path
    } else {
        "/".to_string()
    };

    let mut host = format!("localhost:{default_port}");
    for line in lines {
        if let Some(rest) = line.strip_prefix("Host:").or_else(|| line.strip_prefix("host:")) {
            let cleaned: String = rest
                .trim()
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || ".:-[]".contains(*c))
                .take(128)
                .collect();
            if !cleaned.is_empty() {
                host = cleaned;
            }
            break;
        }
    }

    let body = b"TLS/HTTPS is strictly enforced. Redirecting to HTTPS.\n";
    let resp = format!(
        "HTTP/1.1 308 Permanent Redirect\r\n\
         Location: https://{host}{path}\r\n\
         Strict-Transport-Security: max-age=63072000; includeSubDomains\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    tcp.write_all(resp.as_bytes())?;
    tcp.write_all(body)?;
    tcp.flush()
}

fn read_http_request(stream: &mut SslStream<TcpStream>) -> std::io::Result<Option<HttpRequest>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end;

    loop {
        let n = match stream.read(&mut tmp) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::UnexpectedEof
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Ok(None);
        }
    }

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.split("\r\n");
    let req_line = match lines.next() {
        Some(l) if !l.is_empty() => l,
        _ => return Ok(None),
    };
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next().unwrap_or("GET").to_ascii_uppercase();
    let full_target = req_parts.next().unwrap_or("/");
    let version = req_parts.next().unwrap_or("HTTP/1.1");
    let path = full_target.split('?').next().unwrap_or("/").to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let conn_hdr = headers
        .get("connection")
        .map(|v| v.to_ascii_lowercase())
        .unwrap_or_default();
    let keep_alive = if version.eq_ignore_ascii_case("HTTP/1.0") {
        conn_hdr.contains("keep-alive")
    } else {
        !conn_hdr.contains("close")
    };

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0)
        .min(MAX_BODY_BYTES);

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_len);
    if buf.len() > body_start {
        let already = (buf.len() - body_start).min(content_len);
        body.extend_from_slice(&buf[body_start..body_start + already]);
    }
    while body.len() < content_len {
        let want = (content_len - body.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..want])?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }

    Ok(Some(HttpRequest {
        method,
        path,
        headers,
        body,
        keep_alive,
    }))
}

#[allow(clippy::too_many_arguments)]
fn route_https_request(
    stream: &mut SslStream<TcpStream>,
    peer_ip: &str,
    req: HttpRequest,
    keep_alive: bool,
    auth: &AuthManager,
    engine: &Arc<EngineController>,
    active_sse: &AtomicUsize,
    shutdown_flag: &AtomicBool,
) -> std::io::Result<bool> {
    let sid = extract_cookie(&req.headers, "malaeloris_sid");

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_response(
                stream,
                "200 OK",
                "text/html; charset=utf-8",
                None,
                &[],
                keep_alive,
                UI_HTML.as_bytes(),
            )?;
            Ok(keep_alive)
        }
        ("GET", "/api/auth/session") => {
            if let Some(ref s) = sid {
                if let Some(rec) = auth.validate_session(s) {
                    let body = json!({
                        "authenticated": true,
                        "username": rec.username,
                        "csrf_token": rec.csrf_token,
                        "cert_fingerprint": auth.cert_fingerprint,
                        "bootstrap_notice_present": auth.has_bootstrap_credentials_file(),
                    });
                    write_json(stream, "200 OK", None, keep_alive, &body)?;
                    return Ok(keep_alive);
                }
            }
            let body = json!({
                "authenticated": false,
                "cert_fingerprint": auth.cert_fingerprint,
                "bootstrap_notice_present": false,
            });
            write_json(stream, "200 OK", None, keep_alive, &body)?;
            Ok(keep_alive)
        }
        ("POST", "/api/login") => {
            let parsed: LoginPayload = match serde_json::from_slice(&req.body) {
                Ok(p) => p,
                Err(_) => {
                    write_json(
                        stream,
                        "400 Bad Request",
                        None,
                        keep_alive,
                        &json!({ "ok": false, "error": "Malformed JSON payload." }),
                    )?;
                    return Ok(keep_alive);
                }
            };
            match auth.login(peer_ip, &parsed.username, &parsed.password) {
                Ok((new_sid, csrf)) => {
                    let cookie = format!(
                        "malaeloris_sid={new_sid}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=43200"
                    );
                    write_json(
                        stream,
                        "200 OK",
                        Some(&cookie),
                        keep_alive,
                        &json!({
                            "ok": true,
                            "username": "admin",
                            "csrf_token": csrf,
                            "bootstrap_notice_present": auth.has_bootstrap_credentials_file(),
                        }),
                    )?;
                }
                Err(LoginError::InvalidCredentials) => {
                    write_json(
                        stream,
                        "401 Unauthorized",
                        None,
                        keep_alive,
                        &json!({ "ok": false, "error": "Invalid username or password." }),
                    )?;
                }
                Err(LoginError::RateLimited(secs)) => {
                    write_json(
                        stream,
                        "429 Too Many Requests",
                        None,
                        keep_alive,
                        &json!({
                            "ok": false,
                            "error": format!("Too many failed login attempts. Locked for {secs}s.")
                        }),
                    )?;
                }
                Err(LoginError::Internal) => {
                    write_json(
                        stream,
                        "500 Internal Server Error",
                        None,
                        keep_alive,
                        &json!({ "ok": false, "error": "Internal authentication error." }),
                    )?;
                }
            }
            Ok(keep_alive)
        }
        ("POST", "/api/auth/password") => {
            let Some(ref s) = sid else {
                write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    keep_alive,
                    &json!({ "ok": false, "error": "Authentication required." }),
                )?;
                return Ok(keep_alive);
            };
            let csrf = req.headers.get("x-csrf-token").map(|x| x.as_str()).unwrap_or("");
            if !auth.validate_csrf(s, csrf) {
                write_json(
                    stream,
                    "403 Forbidden",
                    None,
                    keep_alive,
                    &json!({ "ok": false, "error": "Invalid or missing CSRF token." }),
                )?;
                return Ok(keep_alive);
            }
            let parsed: ChangePasswordPayload = match serde_json::from_slice(&req.body) {
                Ok(p) => p,
                Err(_) => {
                    write_json(
                        stream,
                        "400 Bad Request",
                        None,
                        keep_alive,
                        &json!({ "ok": false, "error": "Malformed JSON payload." }),
                    )?;
                    return Ok(keep_alive);
                }
            };
            match auth.change_password(s, &parsed.current_password, &parsed.new_password) {
                Ok(()) => {
                    write_json(
                        stream,
                        "200 OK",
                        None,
                        keep_alive,
                        &json!({ "ok": true, "bootstrap_notice_present": false }),
                    )?;
                }
                Err(msg) => {
                    write_json(
                        stream,
                        "400 Bad Request",
                        None,
                        keep_alive,
                        &json!({ "ok": false, "error": msg }),
                    )?;
                }
            }
            Ok(keep_alive)
        }
        ("POST", "/api/logout") => {
            if let Some(ref s) = sid {
                let csrf = req.headers.get("x-csrf-token").map(|x| x.as_str()).unwrap_or("");
                if !auth.validate_csrf(s, csrf) {
                    write_json(
                        stream,
                        "403 Forbidden",
                        None,
                        keep_alive,
                        &json!({ "ok": false, "error": "Invalid CSRF token." }),
                    )?;
                    return Ok(keep_alive);
                }
                auth.logout(s);
            }
            let clear_cookie =
                "malaeloris_sid=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
            write_json(
                stream,
                "200 OK",
                Some(clear_cookie),
                keep_alive,
                &json!({ "ok": true }),
            )?;
            Ok(keep_alive)
        }
        ("GET", "/api/status") => {
            let Some(ref s) = sid else {
                write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    keep_alive,
                    &json!({ "ok": false, "error": "Authentication required." }),
                )?;
                return Ok(keep_alive);
            };
            if auth.validate_session(s).is_none() {
                write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    keep_alive,
                    &json!({ "ok": false, "error": "Session expired." }),
                )?;
                return Ok(keep_alive);
            }
            let snap = engine.snapshot();
            let bytes = serde_json::to_vec(&snap).unwrap_or_else(|_| b"{}".to_vec());
            write_response(
                stream,
                "200 OK",
                "application/json; charset=utf-8",
                None,
                &[],
                keep_alive,
                &bytes,
            )?;
            Ok(keep_alive)
        }
        ("GET", "/api/events") => {
            let Some(ref s) = sid else {
                write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    false,
                    &json!({ "ok": false, "error": "Authentication required." }),
                )?;
                return Ok(false);
            };
            if auth.validate_session(s).is_none() {
                write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    false,
                    &json!({ "ok": false, "error": "Session expired." }),
                )?;
                return Ok(false);
            }
            if active_sse.load(Ordering::Relaxed) >= MAX_SSE_CONNS {
                write_json(
                    stream,
                    "429 Too Many Requests",
                    None,
                    false,
                    &json!({ "ok": false, "error": "Too many active live event streams." }),
                )?;
                return Ok(false);
            }
            active_sse.fetch_add(1, Ordering::Relaxed);
            let res = stream_sse_events(stream, s, auth, engine, shutdown_flag);
            active_sse.fetch_sub(1, Ordering::Relaxed);
            res?;
            Ok(false)
        }
        ("GET", "/api/report.json") => {
            let Some(ref s) = sid else {
                write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    keep_alive,
                    &json!({ "ok": false, "error": "Authentication required." }),
                )?;
                return Ok(keep_alive);
            };
            if auth.validate_session(s).is_none() {
                write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    keep_alive,
                    &json!({ "ok": false, "error": "Session expired." }),
                )?;
                return Ok(keep_alive);
            }
            let snap = engine.snapshot();
            let bytes = serde_json::to_vec_pretty(&snap).unwrap_or_else(|_| b"{}".to_vec());
            let extra = [("Content-Disposition", "attachment; filename=\"malaeloris-report.json\"")];
            write_response(
                stream,
                "200 OK",
                "application/json; charset=utf-8",
                None,
                &extra,
                keep_alive,
                &bytes,
            )?;
            Ok(keep_alive)
        }
        ("GET", "/api/report.csv") => {
            let Some(ref s) = sid else {
                write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    keep_alive,
                    &json!({ "ok": false, "error": "Authentication required." }),
                )?;
                return Ok(keep_alive);
            };
            if auth.validate_session(s).is_none() {
                write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    keep_alive,
                    &json!({ "ok": false, "error": "Session expired." }),
                )?;
                return Ok(keep_alive);
            }
            let snap = engine.snapshot();
            let mut csv = String::from("kind,copies,unit_bytes,reclaimed_bytes,donor_path,sample_target\n");
            for row in &snap.top_savings {
                csv.push_str(&format!(
                    "{},{},{},{},{},{}\n",
                    csv_escape(&row.kind),
                    row.copies,
                    row.unit_bytes,
                    row.reclaimed_bytes,
                    csv_escape(&row.donor_path),
                    csv_escape(&row.sample_target),
                ));
            }
            let extra = [("Content-Disposition", "attachment; filename=\"malaeloris-top-savings.csv\"")];
            write_response(
                stream,
                "200 OK",
                "text/csv; charset=utf-8",
                None,
                &extra,
                keep_alive,
                csv.as_bytes(),
            )?;
            Ok(keep_alive)
        }
        ("POST", "/api/job/start") => {
            let Some(ref s) = sid else {
                write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    keep_alive,
                    &json!({ "ok": false, "error": "Authentication required." }),
                )?;
                return Ok(keep_alive);
            };
            let csrf = req.headers.get("x-csrf-token").map(|x| x.as_str()).unwrap_or("");
            if !auth.validate_csrf(s, csrf) {
                write_json(
                    stream,
                    "403 Forbidden",
                    None,
                    keep_alive,
                    &json!({ "ok": false, "error": "Invalid or missing CSRF token." }),
                )?;
                return Ok(keep_alive);
            }
            let cfg: JobConfig = match serde_json::from_slice(&req.body) {
                Ok(c) => c,
                Err(e) => {
                    write_json(
                        stream,
                        "400 Bad Request",
                        None,
                        keep_alive,
                        &json!({ "ok": false, "error": format!("Invalid job config: {e}") }),
                    )?;
                    return Ok(keep_alive);
                }
            };
            match engine.start_job(cfg) {
                Ok(job_id) => {
                    write_json(
                        stream,
                        "200 OK",
                        None,
                        keep_alive,
                        &json!({ "ok": true, "job_id": job_id }),
                    )?;
                }
                Err(err) => {
                    write_json(
                        stream,
                        "409 Conflict",
                        None,
                        keep_alive,
                        &json!({ "ok": false, "error": err }),
                    )?;
                }
            }
            Ok(keep_alive)
        }
        ("POST", "/api/job/cancel") => {
            let Some(ref s) = sid else {
                write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    keep_alive,
                    &json!({ "ok": false, "error": "Authentication required." }),
                )?;
                return Ok(keep_alive);
            };
            let csrf = req.headers.get("x-csrf-token").map(|x| x.as_str()).unwrap_or("");
            if !auth.validate_csrf(s, csrf) {
                write_json(
                    stream,
                    "403 Forbidden",
                    None,
                    keep_alive,
                    &json!({ "ok": false, "error": "Invalid or missing CSRF token." }),
                )?;
                return Ok(keep_alive);
            }
            let cancelled = engine.cancel_current();
            write_json(
                stream,
                "200 OK",
                None,
                keep_alive,
                &json!({ "ok": true, "cancelled": cancelled }),
            )?;
            Ok(keep_alive)
        }
        _ => {
            write_json(
                stream,
                "404 Not Found",
                None,
                keep_alive,
                &json!({ "ok": false, "error": "Endpoint not found." }),
            )?;
            Ok(keep_alive)
        }
    }
}

fn stream_sse_events(
    stream: &mut SslStream<TcpStream>,
    sid: &str,
    auth: &AuthManager,
    engine: &EngineController,
    shutdown_flag: &AtomicBool,
) -> std::io::Result<()> {
    let header = "HTTP/1.1 200 OK\r\n\
         Content-Type: text/event-stream; charset=utf-8\r\n\
         Cache-Control: no-store\r\n\
         X-Accel-Buffering: no\r\n\
         Strict-Transport-Security: max-age=63072000; includeSubDomains\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n";
    stream.write_all(header.as_bytes())?;

    let mut last_seq = engine.current_seq();
    let initial = engine.snapshot();
    if let Ok(json_bytes) = serde_json::to_vec(&initial) {
        stream.write_all(b"data: ")?;
        stream.write_all(&json_bytes)?;
        stream.write_all(b"\n\n")?;
        stream.flush()?;
    }

    let mut active = initial.active;
    while !shutdown_flag.load(Ordering::Relaxed) {
        if auth.validate_session(sid).is_none() {
            break;
        }
        let wait = if active {
            Duration::from_millis(400)
        } else {
            Duration::from_millis(2000)
        };
        let (next_seq, snap) = engine.wait_for_update(last_seq, wait);
        last_seq = next_seq;
        active = snap.active;

        let res = if let Ok(json_bytes) = serde_json::to_vec(&snap) {
            stream
                .write_all(b"data: ")
                .and_then(|_| stream.write_all(&json_bytes))
                .and_then(|_| stream.write_all(b"\n\n"))
                .and_then(|_| stream.flush())
        } else {
            stream.write_all(b": keepalive\n\n").and_then(|_| stream.flush())
        };
        if res.is_err() {
            break;
        }
    }
    Ok(())
}

fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

fn write_json(
    stream: &mut SslStream<TcpStream>,
    status: &str,
    set_cookie: Option<&str>,
    keep_alive: bool,
    val: &serde_json::Value,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    write_response(
        stream,
        status,
        "application/json; charset=utf-8",
        set_cookie,
        &[],
        keep_alive,
        &bytes,
    )
}

fn write_response(
    stream: &mut SslStream<TcpStream>,
    status: &str,
    content_type: &str,
    set_cookie: Option<&str>,
    extra_headers: &[(&str, &str)],
    keep_alive: bool,
    body: &[u8],
) -> std::io::Result<()> {
    let cookie_line = set_cookie
        .map(|c| format!("Set-Cookie: {c}\r\n"))
        .unwrap_or_default();
    let mut extras = String::new();
    for (k, v) in extra_headers {
        extras.push_str(&format!("{k}: {v}\r\n"));
    }
    let conn_line = if keep_alive {
        format!("Connection: keep-alive\r\nKeep-Alive: timeout={KEEPALIVE_TIMEOUT_SECS}, max={MAX_KEEPALIVE_REQUESTS}\r\n")
    } else {
        "Connection: close\r\n".to_string()
    };

    let header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Strict-Transport-Security: max-age=63072000; includeSubDomains\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\n\
         Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'\r\n\
         {extras}\
         {cookie_line}\
         {conn_line}\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn extract_cookie(headers: &HashMap<String, String>, name: &str) -> Option<String> {
    let raw = headers.get("cookie")?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == name {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}
