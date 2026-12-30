use crate::engine::{EngineController, JobConfig};
use crate::tls_auth::{AuthManager, LoginError};
use openssl::ssl::{SslAcceptor, SslStream};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const UI_HTML: &str = include_str!("ui.html");
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_CONNS: usize = 128;

pub struct HttpsServer {
    pub listen_addr: SocketAddr,
    acceptor: Arc<SslAcceptor>,
    auth: Arc<AuthManager>,
    engine: Arc<EngineController>,
}

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Deserialize)]
struct LoginPayload {
    username: String,
    password: String,
}

impl HttpsServer {
    pub fn new(
        listen_addr: SocketAddr,
        acceptor: SslAcceptor,
        auth: Arc<AuthManager>,
        engine: Arc<EngineController>,
    ) -> Self {
        Self {
            listen_addr,
            acceptor: Arc::new(acceptor),
            auth,
            engine,
        }
    }

    pub fn run_blocking(&self) -> Result<(), String> {
        let listener = TcpListener::bind(self.listen_addr)
            .map_err(|e| format!("Failed binding HTTPS server on {}: {e}", self.listen_addr))?;
        self.serve_listener(listener)
    }

    pub fn serve_listener(&self, listener: TcpListener) -> Result<(), String> {
        let active_conns = Arc::new(AtomicUsize::new(0));
        let default_port = listener.local_addr().map(|a| a.port()).unwrap_or(8443);

        for incoming in listener.incoming() {
            let stream = match incoming {
                Ok(s) => s,
                Err(_) => continue,
            };
            if active_conns.load(Ordering::Relaxed) >= MAX_CONCURRENT_CONNS {
                continue;
            }
            let counter = Arc::clone(&active_conns);
            counter.fetch_add(1, Ordering::Relaxed);

            let acceptor = Arc::clone(&self.acceptor);
            let auth = Arc::clone(&self.auth);
            let engine = Arc::clone(&self.engine);

            std::thread::spawn(move || {
                let _ = handle_connection(stream, default_port, &acceptor, &auth, &engine);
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
) -> std::io::Result<()> {
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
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

    if let Some(req) = read_http_request(&mut tls_stream)? {
        route_https_request(&mut tls_stream, &peer_ip, req, auth, engine)?;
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
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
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
    let path = full_target
        .split('?')
        .next()
        .unwrap_or("/")
        .to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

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
    }))
}

fn route_https_request(
    stream: &mut SslStream<TcpStream>,
    peer_ip: &str,
    req: HttpRequest,
    auth: &AuthManager,
    engine: &Arc<EngineController>,
) -> std::io::Result<()> {
    let sid = extract_cookie(&req.headers, "malaeloris_sid");

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_response(
                stream,
                "200 OK",
                "text/html; charset=utf-8",
                None,
                UI_HTML.as_bytes(),
            )
        }
        ("GET", "/api/auth/session") => {
            if let Some(ref s) = sid {
                if let Some(rec) = auth.validate_session(s) {
                    let body = json!({
                        "authenticated": true,
                        "username": rec.username,
                        "csrf_token": rec.csrf_token,
                        "cert_fingerprint": auth.cert_fingerprint,
                    });
                    return write_json(stream, "200 OK", None, &body);
                }
            }
            let body = json!({
                "authenticated": false,
                "cert_fingerprint": auth.cert_fingerprint,
            });
            write_json(stream, "200 OK", None, &body)
        }
        ("POST", "/api/login") => {
            let parsed: LoginPayload = match serde_json::from_slice(&req.body) {
                Ok(p) => p,
                Err(_) => {
                    return write_json(
                        stream,
                        "400 Bad Request",
                        None,
                        &json!({ "ok": false, "error": "Malformed JSON payload." }),
                    );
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
                        &json!({
                            "ok": true,
                            "username": "admin",
                            "csrf_token": csrf,
                        }),
                    )
                }
                Err(LoginError::InvalidCredentials) => write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    &json!({ "ok": false, "error": "Invalid username or password." }),
                ),
                Err(LoginError::RateLimited(secs)) => write_json(
                    stream,
                    "429 Too Many Requests",
                    None,
                    &json!({
                        "ok": false,
                        "error": format!("Too many failed login attempts. Locked for {secs}s.")
                    }),
                ),
                Err(LoginError::Internal) => write_json(
                    stream,
                    "500 Internal Server Error",
                    None,
                    &json!({ "ok": false, "error": "Internal authentication error." }),
                ),
            }
        }
        ("POST", "/api/logout") => {
            if let Some(ref s) = sid {
                let csrf = req.headers.get("x-csrf-token").map(|x| x.as_str()).unwrap_or("");
                if !auth.validate_csrf(s, csrf) {
                    return write_json(
                        stream,
                        "403 Forbidden",
                        None,
                        &json!({ "ok": false, "error": "Invalid CSRF token." }),
                    );
                }
                auth.logout(s);
            }
            let clear_cookie =
                "malaeloris_sid=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
            write_json(stream, "200 OK", Some(clear_cookie), &json!({ "ok": true }))
        }
        ("GET", "/api/status") => {
            let Some(ref s) = sid else {
                return write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    &json!({ "ok": false, "error": "Authentication required." }),
                );
            };
            if auth.validate_session(s).is_none() {
                return write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    &json!({ "ok": false, "error": "Session expired." }),
                );
            }
            let snap = engine.snapshot();
            let bytes = serde_json::to_vec(&snap).unwrap_or_else(|_| b"{}".to_vec());
            write_response(stream, "200 OK", "application/json; charset=utf-8", None, &bytes)
        }
        ("POST", "/api/job/start") => {
            let Some(ref s) = sid else {
                return write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    &json!({ "ok": false, "error": "Authentication required." }),
                );
            };
            let csrf = req.headers.get("x-csrf-token").map(|x| x.as_str()).unwrap_or("");
            if !auth.validate_csrf(s, csrf) {
                return write_json(
                    stream,
                    "403 Forbidden",
                    None,
                    &json!({ "ok": false, "error": "Invalid or missing CSRF token." }),
                );
            }
            let cfg: JobConfig = match serde_json::from_slice(&req.body) {
                Ok(c) => c,
                Err(e) => {
                    return write_json(
                        stream,
                        "400 Bad Request",
                        None,
                        &json!({ "ok": false, "error": format!("Invalid job config: {e}") }),
                    );
                }
            };
            match engine.start_job(cfg) {
                Ok(job_id) => write_json(stream, "200 OK", None, &json!({ "ok": true, "job_id": job_id })),
                Err(err) => write_json(stream, "409 Conflict", None, &json!({ "ok": false, "error": err })),
            }
        }
        ("POST", "/api/job/cancel") => {
            let Some(ref s) = sid else {
                return write_json(
                    stream,
                    "401 Unauthorized",
                    None,
                    &json!({ "ok": false, "error": "Authentication required." }),
                );
            };
            let csrf = req.headers.get("x-csrf-token").map(|x| x.as_str()).unwrap_or("");
            if !auth.validate_csrf(s, csrf) {
                return write_json(
                    stream,
                    "403 Forbidden",
                    None,
                    &json!({ "ok": false, "error": "Invalid or missing CSRF token." }),
                );
            }
            let cancelled = engine.cancel_current();
            write_json(stream, "200 OK", None, &json!({ "ok": true, "cancelled": cancelled }))
        }
        _ => write_json(
            stream,
            "404 Not Found",
            None,
            &json!({ "ok": false, "error": "Endpoint not found." }),
        ),
    }
}

fn write_json(
    stream: &mut SslStream<TcpStream>,
    status: &str,
    set_cookie: Option<&str>,
    val: &serde_json::Value,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    write_response(
        stream,
        status,
        "application/json; charset=utf-8",
        set_cookie,
        &bytes,
    )
}

fn write_response(
    stream: &mut SslStream<TcpStream>,
    status: &str,
    content_type: &str,
    set_cookie: Option<&str>,
    body: &[u8],
) -> std::io::Result<()> {
    let cookie_line = set_cookie
        .map(|c| format!("Set-Cookie: {c}\r\n"))
        .unwrap_or_default();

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
         {cookie_line}\
         Connection: close\r\n\r\n",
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
