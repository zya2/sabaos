//! The HTTP/1.1 + HTTPS server. Static files are served directly;
//! `.php` files are executed by the real php-cgi binary, either via
//! the FastCGI resident pool (default, src/fastcgi.rs) or classic
//! per-request CGI (setting php_engine=cgi, also the fallback).
//! HTTPS (port 443 by default) terminates TLS with rustls
//! (src/tls.rs); HTTP can 301-redirect to HTTPS and HTTPS responses
//! can carry HSTS, both from settings.
//!
//! Virtual hosts (v0.6.0, src/sites.rs): requests route by Host
//! header to the default site (/www, catch-all) or a named site
//! (/www/sites/<id>/); TLS certificates are selected by SNI. Each
//! site's PHP runs in its own FastCGI pool with its own
//! open_basedir + session directory, and ACME HTTP-01 challenge
//! tokens are served
//! from memory at /.well-known/acme-challenge/ while validation is
//! in flight (exempt from the HTTPS redirect).
//!
//! Display speedup (v0.7.0): HTTP keep-alive, gzip for text-like
//! responses (Accept-Encoding honoured), ETag/Last-Modified with
//! 304, Cache-Control and Range (206) for static files. Every
//! request feeds the persistent statistics + log files
//! (src/stats.rs).
//!
//! Security basics: decoded paths are normalised segment by segment
//! and can never escape the document root, dotfiles are hidden
//! (except .well-known), PHP source is never served as a static
//! file, request sizes and PHP runtime are capped, and php-cgi runs
//! as uid/gid 65534 (nobody) when we are root.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const VERSION: &str = "0.7.0";
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_CGI_OUTPUT: usize = 32 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 64;

#[derive(Clone)]
pub struct Config {
    pub root: PathBuf,
    pub php_cgi: PathBuf,
    /// HTTP port bound at boot (changing it needs a reboot).
    pub port: u16,
    /// HTTPS port bound at boot (changing it needs a reboot).
    pub https_port: u16,
}

#[derive(Clone, Copy, PartialEq)]
enum Scheme {
    Http,
    Https,
}

struct Ctx {
    scheme: Scheme,
    server_port: u16,
    settings: crate::settings::Settings,
    /// Site this request routed to (default until Host is known).
    resolved: crate::sites::ResolvedSite,
    /// Keep this connection open for another request (v0.7.0).
    keep_alive: bool,
    /// Client sent Accept-Encoding: gzip.
    accept_gzip: bool,
}

trait ReadWrite: Read + Write {
    fn set_read_timeout_ms(&self, _ms: u64) {}
}
impl ReadWrite for std::net::TcpStream {
    fn set_read_timeout_ms(&self, ms: u64) {
        let _ = self.set_read_timeout(Some(Duration::from_millis(ms)));
    }
}
impl ReadWrite for rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream> {
    fn set_read_timeout_ms(&self, ms: u64) {
        let _ = self
            .sock
            .set_read_timeout(Some(Duration::from_millis(ms)));
    }
}
type BoxStream = Box<dyn ReadWrite + Send>;

struct Request {
    method: String,
    raw_target: String,
    path: String, // percent-decoded, normalised, starts with '/'
    query: String,
    version: String,
    headers: Vec<(String, String)>, // names lower-cased
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

/// HTTP listener (blocking; run on its own thread or as main).
pub fn serve(config: Config) -> io::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", config.port))?;
    println!("[http] listening on 0.0.0.0:{} (root {})", config.port, config.root.display());
    let shared = crate::state::shared();
    shared.port.store(config.port as u64, Ordering::Relaxed);
    shared.listening.store(true, Ordering::Relaxed);
    let active = std::sync::Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if !claim(&active) {
                    let mut boxed: BoxStream = Box::new(stream);
                    let _ = respond_text(&mut boxed, &plain_ctx(Scheme::Http, config.port), 503, "Service Unavailable", "server busy\n", false);
                    continue;
                }
                let config = config.clone();
                let active = active.clone();
                std::thread::spawn(move || {
                    let peer = stream.peer_addr().unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                    let _ = stream.set_nodelay(true);
                    let mut boxed: BoxStream = Box::new(stream);
                    handle_connection(&mut boxed, &config, peer, Scheme::Http, config.port);
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) => eprintln!("[http] accept failed: {e}"),
        }
    }
    Ok(())
}

/// HTTPS listener thread: binds https_port while settings say HTTPS
/// is enabled, unbinds when disabled, picks up certificate reloads
/// (import/regenerate) per connection.
pub fn spawn_https(config: Config) {
    std::thread::spawn(move || {
        let active = std::sync::Arc::new(AtomicUsize::new(0));
        loop {
            if !crate::sites::https_wanted() {
                crate::tls::set_listening(false);
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
            if crate::tls::server_config().is_none() {
                crate::tls::set_listening(false);
                eprintln!("[https] no certificate available; retrying");
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
            let listener = match TcpListener::bind(("0.0.0.0", config.https_port)) {
                Ok(l) => l,
                Err(e) => {
                    crate::tls::set_listening(false);
                    eprintln!("[https] cannot bind {}: {e}; retrying", config.https_port);
                    std::thread::sleep(Duration::from_secs(5));
                    continue;
                }
            };
            let _ = listener.set_nonblocking(true);
            crate::tls::set_listening(true);
            println!("[https] listening on 0.0.0.0:{} (TLS 1.2/1.3)", config.https_port);
            loop {
                if !crate::sites::https_wanted() {
                    println!("[https] disabled in settings; closing listener");
                    crate::tls::set_listening(false);
                    break;
                }
                match listener.accept() {
                    Ok((stream, peer)) => {
                        if !claim(&active) {
                            continue;
                        }
                        let config = config.clone();
                        let active = active.clone();
                        std::thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                            let _ = stream.set_nodelay(true);
                            if let Some(tls_config) = crate::tls::server_config() {
                                match rustls::ServerConnection::new(tls_config) {
                                    Ok(conn) => {
                                        let mut boxed: BoxStream =
                                            Box::new(rustls::StreamOwned::new(conn, stream));
                                        handle_connection(&mut boxed, &config, peer, Scheme::Https, config.https_port);
                                    }
                                    Err(e) => eprintln!("[https] TLS setup failed: {e}"),
                                }
                            }
                            active.fetch_sub(1, Ordering::SeqCst);
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    Err(e) => {
                        eprintln!("[https] accept failed: {e}");
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            }
        }
    });
}

fn claim(active: &AtomicUsize) -> bool {
    if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
        active.fetch_sub(1, Ordering::SeqCst);
        false
    } else {
        true
    }
}

fn plain_ctx(scheme: Scheme, server_port: u16) -> Ctx {
    Ctx {
        scheme,
        server_port,
        settings: crate::settings::get(),
        resolved: crate::sites::default_resolved(),
        keep_alive: false,
        accept_gzip: false,
    }
}

/// One TCP/TLS connection: serve requests until the client closes,
/// keep-alive is off/exhausted, or an error forces a close.
fn handle_connection(
    stream: &mut BoxStream,
    config: &Config,
    peer: SocketAddr,
    scheme: Scheme,
    server_port: u16,
) {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut count: u32 = 0;
    loop {
        count += 1;
        let settings = crate::settings::get();
        let may_keep = settings.keepalive_enabled
            && count < settings.keepalive_max_requests.max(1);
        match handle_one(stream, &mut buf, config, peer, scheme, server_port, may_keep) {
            true => {
                // Idle timeout for the next request on this socket.
                stream.set_read_timeout_ms(
                    (settings.keepalive_timeout_secs.max(1) as u64) * 1000,
                );
            }
            false => break,
        }
    }
}

/// Serve one request; returns true when the connection stays open.
fn handle_one(
    stream: &mut BoxStream,
    buf: &mut Vec<u8>,
    config: &Config,
    peer: SocketAddr,
    scheme: Scheme,
    server_port: u16,
    may_keep: bool,
) -> bool {
    let started = Instant::now();
    let ctx = plain_ctx(scheme, server_port);
    let max_body = (ctx.settings.max_body_mb as usize) * 1024 * 1024;

    let request = match read_request(stream, buf, max_body) {
        Ok(r) => r,
        Err((0, _)) => return false, // clean EOF / idle timeout
        Err((status, msg)) => {
            let _ = respond_text(stream, &ctx, status, reason(status), msg, false);
            if ctx.settings.access_log {
                println!("[http] {} - {} {} ({} ms)", peer.ip(), status, msg.trim(), started.elapsed().as_millis());
            }
            crate::state::shared().record_logged("-", "-", status, 0, started.elapsed().as_millis(), &peer.ip().to_string(), ctx.settings.access_log);
            return false;
        }
    };

    let mut ctx = ctx;
    // Keep-alive: HTTP/1.1 defaults on, HTTP/1.0 defaults off,
    // explicit Connection header wins; settings cap the count.
    let conn_hdr = request
        .header("connection")
        .unwrap_or("")
        .to_ascii_lowercase();
    ctx.keep_alive = may_keep
        && !conn_hdr.contains("close")
        && (request.version != "HTTP/1.0" || conn_hdr.contains("keep-alive"));
    ctx.accept_gzip = request
        .header("accept-encoding")
        .map(|v| {
            v.split(',').any(|part| {
                let part = part.trim();
                part == "gzip" || part.starts_with("gzip;")
            })
        })
        .unwrap_or(false);
    let keep = ctx.keep_alive;
    let head_only = request.method == "HEAD";

    // ACME HTTP-01 challenge: served from memory only while a
    // validation is in flight, exempt from redirect and site
    // routing (Let's Encrypt fetches it on port 80 by Host name).
    if let Some(token) = request.path.strip_prefix("/.well-known/acme-challenge/") {
        if let Some(key_auth) = crate::acme::challenge_response(token) {
            let sent = respond(stream, &ctx, 200, "OK", &[("Cache-Control", "no-store")], "text/plain", key_auth.as_bytes(), head_only).unwrap_or(0);
            record(&ctx, &request, 200, sent, started, peer);
            return keep;
        }
    }

    // Virtual-host routing by Host header.
    ctx.resolved = crate::sites::resolve_host(request.header("host"));
    let site = &ctx.resolved.site;

    if !site.enabled {
        let body = "<!doctype html><html lang=\"ja\"><meta charset=\"utf-8\"><title>503</title><h1>503 Service Unavailable</h1><p>このサイトは現在停止中です。</p></html>\n";
        let sent = respond(stream, &ctx, 503, "Service Unavailable", &[], "text/html; charset=utf-8", body.as_bytes(), head_only).unwrap_or(0);
        record(&ctx, &request, 503, sent, started, peer);
        return keep;
    }

    if scheme == Scheme::Https && site.https_mode == "off" {
        let body = "https is disabled for this site\n";
        let sent = respond_text(stream, &ctx, 403, "Forbidden", body, head_only).unwrap_or(0);
        record(&ctx, &request, 403, sent, started, peer);
        return keep;
    }

    // HTTP -> HTTPS redirect (per-site effective setting). The ACME
    // challenge path above already returned, so it stays exempt.
    if scheme == Scheme::Http
        && crate::sites::https_available(site, &ctx.settings)
        && crate::sites::effective_redirect(site, &ctx.settings)
    {
        let host = request
            .header("host")
            .map(|h| crate::sites::normalise_host(h))
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "sabaos".to_string());
        let location = if ctx.settings.https_port == 443 {
            format!("https://{host}{}", request.raw_target)
        } else {
            format!("https://{host}:{}{}", ctx.settings.https_port, request.raw_target)
        };
        let sent = respond(stream, &ctx, 301, "Moved Permanently", &[("Location", &location)], "text/plain; charset=utf-8", b"moved to https\n", head_only).unwrap_or(0);
        record(&ctx, &request, 301, sent, started, peer);
        return keep;
    }

    let (status, bytes) = dispatch(stream, config, &ctx, &request, peer, head_only);
    record(&ctx, &request, status, bytes, started, peer);
    keep
}

fn record(ctx: &Ctx, request: &Request, status: u16, bytes: usize, started: Instant, peer: SocketAddr) {
    let host = request
        .header("host")
        .map(|h| crate::sites::normalise_host(h))
        .unwrap_or_default();
    if ctx.settings.access_log {
        println!(
            "[http] {} [{} {}] {} {} -> {} ({} bytes, {} ms)",
            peer.ip(),
            ctx.resolved.site.id,
            if host.is_empty() { "-" } else { &host },
            request.method,
            request.raw_target,
            status,
            bytes,
            started.elapsed().as_millis()
        );
    }
    // GUI log path carries the site for named sites.
    let logged_path = if ctx.resolved.site.is_default() {
        request.raw_target.clone()
    } else {
        format!("[{}] {}", ctx.resolved.site.id, request.raw_target)
    };
    crate::state::shared().record_logged(
        &request.method,
        &logged_path,
        status,
        bytes,
        started.elapsed().as_millis(),
        &peer.ip().to_string(),
        ctx.settings.access_log,
    );
    // Persistent statistics + log files (v0.7.0).
    crate::stats::record(
        &ctx.resolved.site.id,
        &request.path,
        status,
        bytes,
        request.header("referer"),
        request.header("user-agent"),
    );
    if ctx.settings.access_log {
        crate::stats::log_access(format!(
            "{} [{}] {} {} {} {} {} {}ms",
            crate::state::fmt_unix_local(crate::state::unix_now()),
            ctx.resolved.site.id,
            peer.ip(),
            request.method,
            request.raw_target,
            status,
            bytes,
            started.elapsed().as_millis()
        ));
    }
    if status >= 500 {
        crate::stats::log_error(format!(
            "{} [{}] {} {} -> {}",
            crate::state::fmt_unix_local(crate::state::unix_now()),
            ctx.resolved.site.id,
            request.method,
            request.raw_target,
            status
        ));
    }
}

// ------------------------------------------------------------ parsing ------

fn read_request(
    stream: &mut BoxStream,
    buf: &mut Vec<u8>,
    max_body: usize,
) -> Result<Request, (u16, &'static str)> {
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if let Some(pos) = find(&buf, b"\n\n") {
            break pos + 2;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err((431, "request headers too large\n"));
        }
        match stream.read(&mut chunk) {
            Ok(0) => {
                return if buf.is_empty() {
                    Err((0, "eof\n"))
                } else {
                    Err((400, "empty request\n"))
                }
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => {
                return if buf.is_empty() {
                    Err((0, "idle timeout\n"))
                } else {
                    Err((400, "read error\n"))
                }
            }
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next().ok_or((400, "bad request\n"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or((400, "bad request line\n"))?.to_ascii_uppercase();
    let raw_target = parts.next().ok_or((400, "bad request line\n"))?.to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }

    if headers.iter().any(|(n, v)| n == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked")) {
        return Err((411, "chunked request bodies are not supported; send Content-Length\n"));
    }

    let content_length: usize = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .map(|(_, v)| v.parse().unwrap_or(usize::MAX))
        .unwrap_or(0);
    if content_length > max_body {
        return Err((413, "request body too large\n"));
    }
    if headers.iter().any(|(n, v)| n == "expect" && v.eq_ignore_ascii_case("100-continue")) {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = stream.flush();
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => return Err((400, "read error\n")),
        }
    }
    // Keep any pipelined bytes for the next request on this socket.
    let consumed = header_end + content_length.min(body.len());
    let leftover: Vec<u8> = if buf.len() > consumed {
        buf[consumed..].to_vec()
    } else if body.len() > content_length {
        body[content_length..].to_vec()
    } else {
        Vec::new()
    };
    *buf = leftover;
    body.truncate(content_length);

    let target = strip_absolute_form(&raw_target);
    let (raw_path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };
    let decoded = percent_decode(&raw_path).ok_or((400, "bad percent-encoding\n"))?;
    let path = normalise_path(&decoded).ok_or((403, "forbidden path\n"))?;

    Ok(Request { method, raw_target, path, query, version, headers, body })
}

fn strip_absolute_form(target: &str) -> &str {
    for scheme in ["http://", "https://"] {
        if let Some(rest) = target.strip_prefix(scheme) {
            return match rest.find('/') {
                Some(i) => &rest[i..],
                None => "/",
            };
        }
    }
    target
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Normalise to a root-relative path. Returns None for traversal attempts,
/// backslashes, NULs and dotfiles (except .well-known).
fn normalise_path(decoded: &str) -> Option<String> {
    if decoded.contains('\\') || decoded.contains('\0') {
        return None;
    }
    let trailing_slash = decoded.ends_with('/') && decoded.len() > 1;
    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => return None,
            s if s.starts_with('.') && s != ".well-known" => return None,
            s => segments.push(s),
        }
    }
    let mut path = format!("/{}", segments.join("/"));
    if trailing_slash && path != "/" {
        path.push('/');
    }
    Some(path)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ----------------------------------------------------------- dispatch ------

fn dispatch(stream: &mut BoxStream, config: &Config, ctx: &Ctx, req: &Request, peer: SocketAddr, head_only: bool) -> (u16, usize) {
    if !matches!(req.method.as_str(), "GET" | "HEAD" | "POST") {
        let body = "method not allowed\n";
        let sent = respond(stream, ctx, 405, "Method Not Allowed", &[("Allow", "GET, HEAD, POST")], "text/plain; charset=utf-8", body.as_bytes(), head_only).unwrap_or(0);
        return (405, sent);
    }

    // Named-site docroots live under www/sites/<id>/; never expose
    // them through the default site's Host.
    if ctx.resolved.site.is_default()
        && (req.path == "/sites" || req.path.starts_with("/sites/"))
    {
        return not_found(stream, ctx, head_only);
    }

    let fs_path = ctx.resolved.docroot.join(req.path.trim_start_matches('/'));

    if fs_path.is_dir() {
        if !req.path.ends_with('/') {
            let location = if req.query.is_empty() {
                format!("{}/", req.path)
            } else {
                format!("{}/?{}", req.path, req.query)
            };
            let sent = respond(stream, ctx, 301, "Moved Permanently", &[("Location", &location)], "text/plain; charset=utf-8", b"moved\n", head_only).unwrap_or(0);
            return (301, sent);
        }
        for index in ctx.settings.index_list() {
            let candidate = fs_path.join(&index);
            if candidate.is_file() {
                let script_name = format!("{}{}", req.path, index);
                return serve_file(stream, config, ctx, req, peer, &candidate, &script_name, head_only);
            }
        }
        return not_found(stream, ctx, head_only);
    }

    if fs_path.is_file() {
        return serve_file(stream, config, ctx, req, peer, &fs_path, &req.path, head_only);
    }

    not_found(stream, ctx, head_only)
}

fn not_found(stream: &mut BoxStream, ctx: &Ctx, head_only: bool) -> (u16, usize) {
    let body = "<!doctype html><html lang=\"ja\"><meta charset=\"utf-8\"><title>404</title><h1>404 Not Found</h1><p>ページが見つかりません。</p></html>\n";
    let sent = respond(stream, ctx, 404, "Not Found", &[], "text/html; charset=utf-8", body.as_bytes(), head_only).unwrap_or(0);
    (404, sent)
}

fn serve_file(
    stream: &mut BoxStream,
    config: &Config,
    ctx: &Ctx,
    req: &Request,
    peer: SocketAddr,
    fs_path: &Path,
    script_name: &str,
    head_only: bool,
) -> (u16, usize) {
    if let (Ok(root), Ok(real)) = (ctx.resolved.docroot.canonicalize(), fs_path.canonicalize()) {
        if !real.starts_with(&root) {
            let sent = respond_text(stream, ctx, 403, "Forbidden", "forbidden\n", head_only).unwrap_or(0);
            return (403, sent);
        }
    }

    let is_php = fs_path
        .extension()
        .map(|e| e.eq_ignore_ascii_case("php"))
        .unwrap_or(false);
    if is_php {
        if !ctx.resolved.site.php_enabled {
            // Never serve PHP source as a static file.
            let sent = respond_text(stream, ctx, 403, "Forbidden", "php is disabled for this site\n", head_only).unwrap_or(0);
            return (403, sent);
        }
        return run_php(stream, config, ctx, req, peer, fs_path, script_name, head_only);
    }

    let meta = match std::fs::metadata(fs_path) {
        Ok(m) => m,
        Err(_) => return not_found(stream, ctx, head_only),
    };
    let len = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let etag = format!("\"{len:x}-{mtime:x}\"");
    let last_modified = http_date(mtime);
    let cache_control = if ctx.settings.static_cache_max_age == 0 {
        "no-cache".to_string()
    } else {
        format!("public, max-age={}", ctx.settings.static_cache_max_age)
    };
    // Conditional requests (v0.7.0): If-None-Match wins over
    // If-Modified-Since, per RFC 9110.
    let not_modified = match req.header("if-none-match") {
        Some(v) => v
            .split(',')
            .any(|tag| {
                let tag = tag.trim().trim_start_matches("W/");
                tag == "*" || tag == etag
            }),
        None => req
            .header("if-modified-since")
            .and_then(parse_http_date)
            .map(|since| mtime <= since)
            .unwrap_or(false),
    };
    if not_modified && matches!(req.method.as_str(), "GET" | "HEAD") {
        let sent = respond(
            stream,
            ctx,
            304,
            "Not Modified",
            &[
                ("ETag", &etag),
                ("Last-Modified", &last_modified),
                ("Cache-Control", &cache_control),
            ],
            mime_type(fs_path),
            &[],
            true,
        )
        .unwrap_or(0);
        return (304, sent);
    }
    match std::fs::read(fs_path) {
        Ok(data) => {
            let mime = mime_type(fs_path);
            // Range (single range, GET only): 206 / 416.
            if req.method == "GET" {
                if let Some(range) = req.header("range") {
                    return serve_range(
                        stream, ctx, range, &data, mime, &etag, &last_modified,
                        &cache_control,
                    );
                }
            }
            let sent = respond(
                stream,
                ctx,
                200,
                "OK",
                &[
                    ("Cache-Control", &cache_control),
                    ("ETag", &etag),
                    ("Last-Modified", &last_modified),
                    ("Accept-Ranges", "bytes"),
                ],
                mime,
                &data,
                head_only,
            )
            .unwrap_or(0);
            (200, sent)
        }
        Err(_) => not_found(stream, ctx, head_only),
    }
}

fn serve_range(
    stream: &mut BoxStream,
    ctx: &Ctx,
    range: &str,
    data: &[u8],
    mime: &str,
    etag: &str,
    last_modified: &str,
    cache_control: &str,
) -> (u16, usize) {
    let len = data.len() as i64;
    let spec = range.trim().strip_prefix("bytes=").unwrap_or("");
    // Multi-range is not supported; answer the full body instead
    // (allowed by RFC 9110) rather than multipart/byteranges.
    if spec.contains(',') || spec.is_empty() {
        let sent = respond(
            stream, ctx, 200, "OK",
            &[("Cache-Control", cache_control), ("ETag", etag),
              ("Last-Modified", last_modified), ("Accept-Ranges", "bytes")],
            mime, data, false,
        )
        .unwrap_or(0);
        return (200, sent);
    }
    let (start_s, end_s) = spec.split_once('-').unwrap_or(("", ""));
    let parsed: Option<(i64, i64)> = if start_s.is_empty() {
        // Suffix range: last N bytes.
        end_s.parse::<i64>().ok().and_then(|n| {
            if n <= 0 {
                None
            } else {
                Some(((len - n).max(0), len - 1))
            }
        })
    } else {
        start_s.parse::<i64>().ok().and_then(|start| {
            if end_s.is_empty() {
                Some((start, len - 1))
            } else {
                end_s.parse::<i64>().ok().map(|end| (start, end.min(len - 1)))
            }
        })
    };
    match parsed {
        Some((start, end)) if start >= 0 && start < len && end >= start => {
            let slice = &data[start as usize..=end as usize];
            let content_range = format!("bytes {start}-{end}/{len}");
            let sent = respond(
                stream, ctx, 206, "Partial Content",
                &[("Cache-Control", cache_control), ("ETag", etag),
                  ("Last-Modified", last_modified), ("Accept-Ranges", "bytes"),
                  ("Content-Range", &content_range)],
                mime, slice, false,
            )
            .unwrap_or(0);
            (206, sent)
        }
        _ => {
            let content_range = format!("bytes */{len}");
            let sent = respond(
                stream, ctx, 416, "Range Not Satisfiable",
                &[("Content-Range", &content_range), ("Accept-Ranges", "bytes")],
                "text/plain; charset=utf-8", b"range not satisfiable\n", false,
            )
            .unwrap_or(0);
            (416, sent)
        }
    }
}

const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// IMF-fixdate (GMT) for Last-Modified.
fn http_date(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let weekday = WEEKDAYS[days.rem_euclid(7) as usize];
    // Civil-from-days (Howard Hinnant), same as state::local_from_unix
    // but in UTC.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{weekday}, {d:02} {} {year} {:02}:{:02}:{:02} GMT",
        MONTHS[(m - 1) as usize],
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Parse an IMF-fixdate (If-Modified-Since) back to unix seconds.
fn parse_http_date(s: &str) -> Option<i64> {
    // "Wed, 21 Oct 2015 07:28:00 GMT"
    let mut parts = s.split_whitespace();
    let _weekday = parts.next()?;
    let day: i64 = parts.next()?.parse().ok()?;
    let month_name = parts.next()?;
    let month = MONTHS.iter().position(|m| *m == month_name)? as i64 + 1;
    let year: i64 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    let mut tp = time.split(':');
    let hh: i64 = tp.next()?.parse().ok()?;
    let mm: i64 = tp.next()?.parse().ok()?;
    let ss: i64 = tp.next().unwrap_or("0").parse().ok()?;
    // Days-from-civil (Howard Hinnant).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

fn mime_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "txt" | "md" => "text/plain; charset=utf-8",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "pdf" => "application/pdf",
        "wasm" => "application/wasm",
        "mp3" => "audio/mpeg",
        "mp4" => "video/mp4",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

// ---------------------------------------------------------------- PHP ------

/// CGI environment shared by FastCGI params and CGI env vars.
fn php_params(
    _config: &Config,
    ctx: &Ctx,
    req: &Request,
    peer: SocketAddr,
    script: &Path,
    script_name: &str,
    engine: &str,
) -> Vec<(String, String)> {
    let mut params: Vec<(String, String)> = vec![
        ("GATEWAY_INTERFACE".into(), "CGI/1.1".into()),
        ("SERVER_SOFTWARE".into(), format!("SabaOS/{VERSION}")),
        ("SERVER_PROTOCOL".into(), req.version.clone()),
        ("SERVER_NAME".into(), {
            let host = req.header("host").map(|h| crate::sites::normalise_host(h)).unwrap_or_default();
            if !host.is_empty() {
                host
            } else if let Some(first) = ctx.resolved.site.hostnames.first() {
                first.clone()
            } else {
                "sabaos".to_string()
            }
        }),
        ("SERVER_PORT".into(), ctx.server_port.to_string()),
        ("REQUEST_METHOD".into(), req.method.clone()),
        ("REQUEST_URI".into(), req.raw_target.clone()),
        ("REQUEST_SCHEME".into(), if ctx.scheme == Scheme::Https { "https".into() } else { "http".into() }),
        ("DOCUMENT_ROOT".into(), ctx.resolved.docroot.display().to_string()),
        ("DOCUMENT_URI".into(), script_name.to_string()),
        ("SCRIPT_NAME".into(), script_name.to_string()),
        ("SCRIPT_FILENAME".into(), script.display().to_string()),
        ("PHP_SELF".into(), script_name.to_string()),
        ("PATH_INFO".into(), String::new()),
        ("QUERY_STRING".into(), req.query.clone()),
        ("REMOTE_ADDR".into(), peer.ip().to_string()),
        ("REMOTE_PORT".into(), peer.port().to_string()),
        ("REDIRECT_STATUS".into(), "200".into()),
        ("SABAOS_ENGINE".into(), engine.to_string()),
        ("SABAOS_MODE".into(), ctx.settings.mode.clone()),
        ("SABAOS_SITE".into(), ctx.resolved.site.id.clone()),
        // Per-site isolation (open_basedir + session path) is baked
        // into each site's FastCGI pool / CGI command line; see
        // fastcgi::site_ini_args. Per-request PHP_ADMIN_VALUE is
        // deliberately not used: php-cgi does not reliably reset it
        // between requests on a shared worker.
    ];
    if ctx.scheme == Scheme::Https {
        params.push(("HTTPS".into(), "on".into()));
    }
    if let Some(ct) = req.header("content-type") {
        params.push(("CONTENT_TYPE".into(), ct.to_string()));
    }
    if req.method == "POST" || req.header("content-length").is_some() {
        params.push(("CONTENT_LENGTH".into(), req.body.len().to_string()));
    }
    for (name, value) in &req.headers {
        if name == "content-type" || name == "content-length" {
            continue;
        }
        params.push((
            format!("HTTP_{}", name.to_ascii_uppercase().replace('-', "_")),
            value.clone(),
        ));
    }
    params
}

fn run_php(
    stream: &mut BoxStream,
    config: &Config,
    ctx: &Ctx,
    req: &Request,
    peer: SocketAddr,
    script: &Path,
    script_name: &str,
    head_only: bool,
) -> (u16, usize) {
    // FastCGI first when configured; CGI fallback when the pool is
    // unavailable (server must not die because PHP did).
    if ctx.settings.php_engine == "fastcgi" {
        let params = php_params(config, ctx, req, peer, script, script_name, "fastcgi");
        match crate::fastcgi::execute(&ctx.resolved.site.id, &params, &req.body) {
            Ok(output) => return respond_php_output(stream, ctx, &output, head_only),
            Err(crate::fastcgi::PhpError::Unavailable(why)) => {
                eprintln!("[php] FastCGI unavailable ({why}); falling back to CGI for this request");
            }
            Err(crate::fastcgi::PhpError::Busy) => {
                let _ = respond_text(stream, ctx, 503, "Service Unavailable", "php workers busy\n", head_only);
                return (503, 0);
            }
            Err(crate::fastcgi::PhpError::Timeout) => {
                let _ = respond_text(stream, ctx, 504, "Gateway Timeout", "php timed out\n", head_only);
                return (504, 0);
            }
            Err(crate::fastcgi::PhpError::Failed(msg)) => {
                eprintln!("[php] FastCGI failed: {msg}");
                let _ = respond_text(stream, ctx, 502, "Bad Gateway", "php worker failed\n", head_only);
                return (502, 0);
            }
        }
    }
    let params = php_params(config, ctx, req, peer, script, script_name, "cgi");
    match run_cgi(config, ctx, &params, &req.body) {
        Ok(output) => respond_php_output(stream, ctx, &output, head_only),
        Err((status, msg)) => {
            let _ = respond_text(stream, ctx, status, reason(status), msg, head_only);
            (status, 0)
        }
    }
}

/// Classic per-request CGI execution.
fn run_cgi(
    config: &Config,
    ctx: &Ctx,
    params: &[(String, String)],
    body: &[u8],
) -> Result<Vec<u8>, (u16, &'static str)> {
    let mut cmd = Command::new(&config.php_cgi);
    cmd.args(crate::fastcgi::php_ini_args(&ctx.settings))
        .args(crate::fastcgi::site_ini_args(
            &ctx.resolved.docroot,
            &ctx.resolved.data_dir,
        ))
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TZ", &ctx.settings.timezone)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .current_dir(&ctx.resolved.docroot);
    for (k, v) in params {
        cmd.env(k, v);
    }
    if crate::sys::is_root() {
        cmd.uid(65534).gid(65534);
    }

    let mut child = cmd.spawn().map_err(|e| {
        eprintln!("[php] cannot start {}: {e}", config.php_cgi.display());
        (500, "php-cgi failed to start\n")
    })?;
    let pid = child.id();

    if let Some(mut stdin) = child.stdin.take() {
        let body = body.to_vec();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&body);
        });
    }
    if let Some(stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            use std::io::BufRead;
            let reader = std::io::BufReader::new(stderr);
            for line in reader.lines() {
                match line {
                    Ok(line) => crate::state::php_log_push(&line),
                    Err(_) => break,
                }
            }
        });
    }
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    if let Some(mut stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                match stdout.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        out.extend_from_slice(&buf[..n]);
                        if out.len() > MAX_CGI_OUTPUT {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = tx.send(out);
        });
    }

    let timeout = Duration::from_secs(ctx.settings.php_timeout as u64 + 5);
    let output = match rx.recv_timeout(timeout) {
        Ok(out) => out,
        Err(_) => {
            crate::sys::kill_pid(pid, 9);
            let _ = child.wait();
            return Err((504, "php timed out\n"));
        }
    };
    let _ = child.wait();
    Ok(output)
}

/// Parse CGI/FastCGI output headers and send the response.
fn respond_php_output(stream: &mut BoxStream, ctx: &Ctx, output: &[u8], head_only: bool) -> (u16, usize) {
    let (head, body) = if let Some(pos) = find(output, b"\r\n\r\n") {
        (&output[..pos], &output[pos + 4..])
    } else if let Some(pos) = find(output, b"\n\n") {
        (&output[..pos], &output[pos + 2..])
    } else {
        (&output[..0], &output[..])
    };

    let mut status = 200u16;
    let mut status_text = "OK".to_string();
    let mut content_type = "text/html; charset=utf-8".to_string();
    let mut extra: Vec<(String, String)> = Vec::new();
    let mut has_location = false;
    for line in String::from_utf8_lossy(head).lines() {
        let Some((name, value)) = line.split_once(':') else { continue };
        let (name, value) = (name.trim(), value.trim());
        match name.to_ascii_lowercase().as_str() {
            "status" => {
                let mut it = value.splitn(2, ' ');
                if let Some(code) = it.next().and_then(|c| c.parse::<u16>().ok()) {
                    status = code;
                    status_text = it.next().unwrap_or(reason(code)).to_string();
                }
            }
            "content-type" => content_type = value.to_string(),
            // We set our own; X-Powered-By is dropped so the PHP
            // version is not advertised (expose_php=Off too).
            "content-length" | "connection" | "server" | "x-powered-by" => {}
            "location" => {
                has_location = true;
                extra.push((name.to_string(), value.to_string()));
            }
            _ => extra.push((name.to_string(), value.to_string())),
        }
    }
    if has_location && status == 200 {
        status = 302;
        status_text = "Found".to_string();
    }

    let extra_refs: Vec<(&str, &str)> = extra.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
    let sent = respond(stream, ctx, status, &status_text, &extra_refs, &content_type, body, head_only).unwrap_or(0);
    (status, sent)
}

// ------------------------------------------------------------ responses ----

fn compressible(content_type: &str) -> bool {
    let ct = content_type.split(';').next().unwrap_or("").trim();
    ct.starts_with("text/")
        || matches!(
            ct,
            "application/json"
                | "application/xml"
                | "application/javascript"
                | "application/x-javascript"
                | "image/svg+xml"
                | "application/xhtml+xml"
        )
}

fn gzip_compress(data: &[u8]) -> Option<Vec<u8>> {
    use std::io::Write as _;
    let mut enc =
        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(data).ok()?;
    enc.finish().ok()
}

/// Send a response; returns body bytes actually written (0 for
/// HEAD/304). Applies gzip when the client accepts it, the setting
/// is on, the type is text-like, the body is big enough, and the
/// response is not already encoded / a Range slice.
fn respond(
    stream: &mut BoxStream,
    ctx: &Ctx,
    status: u16,
    status_text: &str,
    extra: &[(&str, &str)],
    content_type: &str,
    body: &[u8],
    head_only: bool,
) -> io::Result<usize> {
    let already_encoded = extra
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("content-encoding"));
    let is_range = extra
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("content-range"));
    let want_gzip = ctx.accept_gzip
        && ctx.settings.gzip_enabled
        && status == 200
        && !already_encoded
        && !is_range
        && compressible(content_type)
        && body.len() >= ctx.settings.gzip_min_bytes as usize;
    let gzipped: Option<Vec<u8>> = if want_gzip {
        gzip_compress(body).filter(|g| g.len() < body.len())
    } else {
        None
    };
    let (payload, encoding): (&[u8], Option<&str>) = match &gzipped {
        Some(g) => (g.as_slice(), Some("gzip")),
        None => (body, None),
    };
    let connection = if ctx.keep_alive {
        format!(
            "keep-alive\r\nKeep-Alive: timeout={}, max={}",
            ctx.settings.keepalive_timeout_secs, ctx.settings.keepalive_max_requests
        )
    } else {
        "close".to_string()
    };
    let mut head = format!(
        "HTTP/1.1 {status} {status_text}\r\nServer: SabaOS/{VERSION}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {connection}\r\nX-Content-Type-Options: nosniff\r\n",
        payload.len()
    );
    if encoding.is_some() {
        head.push_str("Content-Encoding: gzip\r\n");
    }
    if ctx.settings.gzip_enabled && compressible(content_type) {
        head.push_str("Vary: Accept-Encoding\r\n");
    }
    if ctx.scheme == Scheme::Https && crate::sites::effective_hsts(&ctx.resolved.site, &ctx.settings) {
        head.push_str("Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n");
    }
    for (name, value) in extra {
        if value.contains('\r') || value.contains('\n') || name.contains(':') {
            continue;
        }
        // A gzipped variant must not share the identity ETag.
        if encoding.is_some() && name.eq_ignore_ascii_case("etag") {
            let v = value.trim();
            if v.starts_with('"') && v.ends_with('"') && v.len() >= 2 {
                head.push_str(&format!("{name}: \"{}-gz\"\r\n", &v[1..v.len() - 1]));
                continue;
            }
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    // Single write: head+body in two writes interacts with Nagle /
    // delayed ACK on keep-alive connections and adds ~10ms+ per
    // reused request (measured in QEMU).
    let sent = if head_only || status == 304 {
        stream.write_all(head.as_bytes())?;
        0
    } else {
        let mut out = Vec::with_capacity(head.len() + payload.len());
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(payload);
        stream.write_all(&out)?;
        payload.len()
    };
    stream.flush()?;
    Ok(sent)
}

fn respond_text(stream: &mut BoxStream, ctx: &Ctx, status: u16, status_text: &str, body: &str, head_only: bool) -> io::Result<usize> {
    respond(stream, ctx, status, status_text, &[], "text/plain; charset=utf-8", body.as_bytes(), head_only)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        206 => "Partial Content",
        301 => "Moved Permanently",
        304 => "Not Modified",
        302 => "Found",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        416 => "Range Not Satisfiable",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}
