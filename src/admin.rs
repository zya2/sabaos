//! Built-in web admin (port 8080): change the published site from a
//! browser on the LAN, without shutting the machine down or moving
//! the USB stick.
//!
//! Served by our Rust init, NOT by PHP, so a broken site can never
//! break the admin. Auth is a 6-digit PIN generated every boot from
//! /dev/urandom and shown only on the physical screen (GUI console)
//! and the serial/text console — whoever can see the machine can
//! administer it. Login yields an HttpOnly SameSite=Strict session
//! cookie; state-changing POSTs also need a CSRF token. Since
//! v0.6.0 the admin is HTTPS by default (settings admin_https,
//! own persisted self-signed certificate, fingerprint shown on the
//! GUI); plain HTTP requests get a redirect to HTTPS. LAN use
//! only, never port-forward the admin port (the UI and the README
//! both say so). The サイト管理 page manages virtual hosts
//! (src/sites.rs); file operations are scoped per site.
//!
//! File operations are confined to the www root by segment validation
//! (no `..`, no absolute paths, no backslashes, FAT-safe names, no
//! symlink following) and writes are atomic (temp file + fsync +
//! rename) so a power cut mid-upload cannot truncate a live page.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const ADMIN_PORT: u16 = 8080;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 68 * 1024 * 1024; // 64 MiB file + multipart overhead
const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_EDIT_BYTES: usize = 2 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 2000;
const MAX_ZIP_TOTAL: usize = 200 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 16;
const TEXT_EXTS: [&str; 16] = [
    "php", "html", "htm", "css", "js", "mjs", "txt", "md", "json", "xml", "svg", "ini", "conf",
    "csv", "htaccess", "env",
];

#[derive(Clone)]
pub struct AdminConfig {
    pub root: PathBuf, // www document root
    pub data: PathBuf, // /data (backups, admin.conf)
    pub port: u16,
}

struct Session {
    csrf: String,
    expires: Instant,
}

pub struct Admin {
    cfg: AdminConfig,
    enabled: AtomicBool,
    pin: Mutex<String>,
    sessions: Mutex<HashMap<String, Session>>,
    failures: Mutex<HashMap<String, Vec<Instant>>>,
    /// Serialises deploy/restore/backup so two admins cannot interleave.
    deploy_lock: Mutex<()>,
    /// Latest event for the GUI status bar: (sequence, message).
    event: Mutex<(u64, String)>,
    event_seq: AtomicU64,
}

static ADMIN: OnceLock<Arc<Admin>> = OnceLock::new();

pub fn admin() -> Option<&'static Arc<Admin>> {
    ADMIN.get()
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    // Fallback (dev host without /dev/urandom is not expected): mix
    // time, pid and a counter through xorshift. PINs on real boots
    // always come from urandom (virtio-rng / kernel entropy).
    let mut state = (crate::state::unix_now() as u64)
        ^ ((std::process::id() as u64) << 32)
        ^ 0x9e37_79b9_7f4a_7c15;
    for b in buf.iter_mut() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = (state >> 32) as u8;
    }
    buf
}

fn new_pin() -> String {
    let b = random_bytes(4);
    let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) % 1_000_000;
    format!("{v:06}")
}

fn new_token() -> String {
    random_bytes(32).iter().map(|b| format!("{b:02x}")).collect()
}

impl Admin {
    pub fn pin(&self) -> String {
        self.pin.lock().unwrap().clone()
    }
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }
    pub fn port(&self) -> u16 {
        self.cfg.port
    }
    pub fn https(&self) -> bool {
        crate::settings::get().admin_https
    }
    /// Admin URL for display, given the machine's LAN IP if known.
    pub fn url(&self, ip: Option<&str>) -> String {
        let scheme = if self.https() { "https" } else { "http" };
        match ip {
            Some(ip) => format!("{scheme}://{ip}:{}/", self.cfg.port),
            None => format!("{scheme}://---.---.---.---:{}/", self.cfg.port),
        }
    }
    pub fn reissue_pin(&self) -> String {
        let pin = new_pin();
        *self.pin.lock().unwrap() = pin.clone();
        self.sessions.lock().unwrap().clear();
        self.failures.lock().unwrap().clear();
        println!("[admin] PIN reissued from GUI: {pin}");
        self.event("管理画面のPINを再発行しました".to_string());
        pin
    }
    /// GUI toggle: persist through settings.conf (v0.5.0 source of
    /// truth), which calls back into set_enabled_from_settings.
    pub fn set_enabled(&self, on: bool) {
        let mut s = crate::settings::get();
        s.admin_enabled = on;
        if let Err(errors) = crate::settings::save_and_apply(s) {
            eprintln!("[admin] settings save failed: {}", errors.join(" / "));
            self.set_enabled_from_settings(on);
        }
    }
    /// Apply the enable flag from settings (no file write here;
    /// settings.conf already persisted it). admin.conf is still
    /// written for v0.4.0 downgrade compatibility.
    pub fn set_enabled_from_settings(&self, on: bool) {
        self.enabled.store(on, Ordering::Relaxed);
        if !on {
            self.sessions.lock().unwrap().clear();
        }
        let _ = std::fs::create_dir_all(&self.cfg.data);
        let conf = self.cfg.data.join("admin.conf");
        let tmp = self.cfg.data.join(".admin.conf.tmp");
        if std::fs::write(&tmp, format!("enabled={}\n", if on { 1 } else { 0 })).is_ok() {
            let _ = std::fs::rename(&tmp, &conf);
            crate::sys::sync_disks();
        }
        println!("[admin] admin UI {}", if on { "enabled" } else { "disabled" });
        self.event(format!(
            "管理画面を{}にしました",
            if on { "有効" } else { "無効" }
        ));
    }
    fn event(&self, msg: String) {
        println!("[admin] {msg}");
        let seq = self.event_seq.fetch_add(1, Ordering::Relaxed) + 1;
        *self.event.lock().unwrap() = (seq, msg);
    }
    /// GUI polls this; returns the message if newer than `seen`.
    pub fn event_since(&self, seen: u64) -> Option<(u64, String)> {
        let (seq, msg) = self.event.lock().unwrap().clone();
        if seq > seen && !msg.is_empty() {
            Some((seq, msg))
        } else {
            None
        }
    }
}

/// Initialise admin state (PIN, persisted enable flag) and spawn the
/// admin server thread. The PIN is printed to the console (serial /
/// text console, same trust as the physical screen) so the owner —
/// and the automated tests — can read it.
pub fn spawn(cfg: AdminConfig) {
    let enabled = crate::settings::get().admin_enabled;
    let pin = new_pin();
    let admin = Arc::new(Admin {
        cfg: cfg.clone(),
        enabled: AtomicBool::new(enabled),
        pin: Mutex::new(pin.clone()),
        sessions: Mutex::new(HashMap::new()),
        failures: Mutex::new(HashMap::new()),
        deploy_lock: Mutex::new(()),
        event: Mutex::new((0, String::new())),
        event_seq: AtomicU64::new(0),
    });
    let _ = ADMIN.set(admin.clone());
    println!(
        "[admin] 管理画面 {}://<このマシンのIP>:{}/ PIN: {pin} ({})",
        if crate::settings::get().admin_https { "https" } else { "http" },
        cfg.port,
        if enabled { "有効" } else { "無効" }
    );
    println!("[admin] PINは画面(GUI)にも表示されます。LAN内専用: ポート転送しないでください");
    std::thread::spawn(move || {
        if let Err(e) = serve(admin) {
            eprintln!("[admin] admin server stopped: {e}");
        }
    });
}

fn serve(admin: Arc<Admin>) -> io::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", admin.cfg.port))?;
    println!("[admin] listening on 0.0.0.0:{}", admin.cfg.port);
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    active.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let admin = admin.clone();
                let active = active.clone();
                std::thread::spawn(move || {
                    let _ = handle(stream, &admin);
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) => eprintln!("[admin] accept failed: {e}"),
        }
    }
    Ok(())
}

// ------------------------------------------------------------- HTTP core ---

struct Request {
    method: String,
    path: String, // percent-decoded
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
    fn query_get(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

enum Body {
    Bytes(Vec<u8>),
    /// Stream a file; delete it after sending when `cleanup` is set.
    File(PathBuf, bool),
}

struct Response {
    status: u16,
    content_type: String,
    body: Body,
    headers: Vec<(String, String)>,
}

impl Response {
    fn html(status: u16, body: String) -> Response {
        Response {
            status,
            content_type: "text/html; charset=utf-8".into(),
            body: Body::Bytes(body.into_bytes()),
            headers: vec![],
        }
    }
    fn redirect(location: &str) -> Response {
        Response {
            status: 303,
            content_type: "text/plain; charset=utf-8".into(),
            body: Body::Bytes(b"see other\n".to_vec()),
            headers: vec![("Location".into(), location.to_string())],
        }
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        301 => "Moved Permanently",
        303 => "See Other",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}
type BoxStream = Box<dyn ReadWrite + Send>;

fn handle(stream: TcpStream, admin: &Admin) -> io::Result<()> {
    let peer = stream.peer_addr().unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_nodelay(true);
    // Wake the GUI from burn-in dim on admin activity too.
    let shared = crate::state::shared();
    shared.last_request_ms.store(
        shared.started.elapsed().as_millis() as u64,
        Ordering::Relaxed,
    );
    // Admin HTTPS (default on): peek the first byte. A TLS
    // ClientHello starts with 0x16; anything else is plain HTTP.
    let want_https = admin.https();
    let mut first = [0u8; 1];
    let peeked = stream.peek(&mut first).unwrap_or(0);
    let is_tls = peeked == 1 && first[0] == 0x16;
    if want_https && !is_tls {
        // Plain HTTP to an HTTPS-only admin: redirect to HTTPS.
        let mut boxed: BoxStream = Box::new(stream);
        let location = match read_request(&mut boxed) {
            Ok(req) => {
                let host = req
                    .header("host")
                    .map(|h| crate::sites::normalise_host(h))
                    .filter(|h| !h.is_empty())
                    .unwrap_or_else(|| "sabaos".to_string());
                let mut loc = format!("https://{host}:{}{}", admin.port(), req.path);
                if !req.query.is_empty() {
                    let qs: Vec<String> = req
                        .query
                        .iter()
                        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
                        .collect();
                    loc.push('?');
                    loc.push_str(&qs.join("&"));
                }
                loc
            }
            Err(_) => format!("https://sabaos:{}/", admin.port()),
        };
        let body = format!(
            "<!doctype html><html lang=\"ja\"><meta charset=\"utf-8\"><title>管理画面はHTTPSです</title><p>管理画面はHTTPS化されています。<a href=\"{location}\">{location}</a> を開いてください（自己署名証明書のため警告が出ます。指紋はSabaOSの画面で確認できます）。</p></html>\n"
        );
        let mut resp = Response::html(301, body);
        resp.headers.push(("Location".into(), location));
        let result = send_response(&mut boxed, resp);
        return result;
    }
    if !want_https && is_tls {
        let mut stream = stream;
        let _ = stream.write_all(
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nadmin HTTPS is disabled in settings; use http:// for the admin UI\n",
        );
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return Ok(());
    }
    let secure = want_https && is_tls;
    let mut boxed: BoxStream = if secure {
        match crate::tls::admin_server_config() {
            Some(config) => match rustls::ServerConnection::new(config) {
                Ok(conn) => Box::new(rustls::StreamOwned::new(conn, stream)),
                Err(e) => {
                    eprintln!("[admin] TLS setup failed: {e}");
                    return Ok(());
                }
            },
            None => {
                eprintln!("[admin] no admin certificate available");
                return Ok(());
            }
        }
    } else {
        Box::new(stream)
    };
    let response = match read_request(&mut boxed) {
        Ok(req) => dispatch(admin, &req, peer, secure),
        Err((status, msg)) => error_page(status, msg),
    };
    send_response(&mut boxed, response)
}

fn send_response(stream: &mut BoxStream, resp: Response) -> io::Result<()> {
    let (len, file) = match &resp.body {
        Body::Bytes(b) => (b.len() as u64, None),
        Body::File(path, cleanup) => {
            let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            (len, Some((path.clone(), *cleanup)))
        }
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nServer: SabaOS/{}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n",
        resp.status,
        reason(resp.status),
        crate::http::VERSION,
        resp.content_type,
        len
    );
    for (name, value) in &resp.headers {
        if !value.contains('\r') && !value.contains('\n') {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    match resp.body {
        Body::Bytes(b) => stream.write_all(&b)?,
        Body::File(_, _) => {
            if let Some((path, cleanup)) = file {
                if let Ok(mut f) = std::fs::File::open(&path) {
                    let _ = io::copy(&mut f, stream);
                }
                if cleanup {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
    stream.flush()
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn read_request(stream: &mut BoxStream) -> Result<Request, (u16, &'static str)> {
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    let mut chunk = [0u8; 16384];
    let header_end = loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if let Some(pos) = find(&buf, b"\n\n") {
            break pos + 2;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err((431, "ヘッダが大きすぎます"));
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err((400, "空のリクエストです")),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return Err((400, "読み取りエラー")),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next().ok_or((400, "不正なリクエストです"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or((400, "不正なリクエストです"))?.to_ascii_uppercase();
    let raw_target = parts.next().ok_or((400, "不正なリクエストです"))?.to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    if headers
        .iter()
        .any(|(n, v)| n == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"))
    {
        return Err((411, "chunked送信は未対応です"));
    }
    let content_length: usize = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .map(|(_, v)| v.parse().unwrap_or(usize::MAX))
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return Err((413, "アップロードが大きすぎます (上限64MB)"));
    }
    if headers.iter().any(|(n, v)| n == "expect" && v.eq_ignore_ascii_case("100-continue")) {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => return Err((400, "読み取りエラー")),
        }
    }
    body.truncate(content_length);

    let (raw_path, raw_query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target.clone(), String::new()),
    };
    let path = percent_decode(&raw_path).ok_or((400, "不正なURLです"))?;
    let query = parse_form(&raw_query);
    Ok(Request { method, path, query, headers, body })
}

pub fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn parse_form(body: &str) -> Vec<(String, String)> {
    body.split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            Some((percent_decode(k)?, percent_decode(v)?))
        })
        .collect()
}

fn form_get<'a>(form: &'a [(String, String)], name: &str) -> Option<&'a str> {
    form.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

// ------------------------------------------------------------ multipart ----

struct Part {
    name: String,
    filename: Option<String>,
    data: Vec<u8>,
}

fn parse_multipart(body: &[u8], content_type: &str) -> Result<Vec<Part>, String> {
    let boundary = content_type
        .split(';')
        .find_map(|p| p.trim().strip_prefix("boundary="))
        .map(|b| b.trim().trim_matches('"').to_string())
        .ok_or("multipartのboundaryがありません")?;
    let delim = format!("--{boundary}").into_bytes();
    let mut parts = Vec::new();
    let mut pos = find(body, &delim).ok_or("multipart形式が不正です")? + delim.len();
    loop {
        // After a delimiter: "--" ends, CRLF starts a part.
        if body[pos..].starts_with(b"--") {
            break;
        }
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if body[pos..].starts_with(b"\n") {
            pos += 1;
        } else {
            return Err("multipart形式が不正です".into());
        }
        let head_end = find(&body[pos..], b"\r\n\r\n")
            .map(|i| pos + i)
            .or_else(|| find(&body[pos..], b"\n\n").map(|i| pos + i))
            .ok_or("multipart形式が不正です")?;
        let head = String::from_utf8_lossy(&body[pos..head_end]).into_owned();
        let data_start = head_end + if body[head_end..].starts_with(b"\r\n\r\n") { 4 } else { 2 };
        // Part data ends at CRLF + delimiter.
        let mut end_marker = b"\r\n".to_vec();
        end_marker.extend_from_slice(&delim);
        let data_end = find(&body[data_start..], &end_marker)
            .map(|i| data_start + i)
            .ok_or("multipart形式が不正です")?;
        let mut name = String::new();
        let mut filename = None;
        for line in head.lines() {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("content-disposition:") {
                for param in line.split(';').skip(1) {
                    let param = param.trim();
                    if let Some(v) = param.strip_prefix("name=") {
                        name = v.trim().trim_matches('"').to_string();
                    } else if let Some(v) = param.strip_prefix("filename=") {
                        filename = Some(v.trim().trim_matches('"').to_string());
                    }
                }
            }
        }
        parts.push(Part {
            name,
            filename,
            data: body[data_start..data_end].to_vec(),
        });
        pos = data_end + 2 + delim.len();
        if parts.len() > 64 {
            return Err("アップロードのファイル数が多すぎます".into());
        }
    }
    Ok(parts)
}

// --------------------------------------------------------- path safety -----

/// Validate a www-relative path and return its segments. Rejects
/// traversal, absolute paths, backslashes, control characters and
/// FAT-illegal names. Empty path = www root (only when allowed).
fn validate_rel(rel: &str, allow_empty: bool) -> Result<Vec<String>, String> {
    let rel = rel.trim().trim_matches('/');
    if rel.is_empty() {
        if allow_empty {
            return Ok(vec![]);
        }
        return Err("パスが空です".into());
    }
    if rel.contains('\\') || rel.contains('\0') {
        return Err("使えない文字が含まれています".into());
    }
    let mut segments = Vec::new();
    for seg in rel.split('/') {
        validate_segment(seg)?;
        segments.push(seg.to_string());
    }
    if segments.len() > 16 {
        return Err("フォルダが深すぎます".into());
    }
    Ok(segments)
}

fn validate_segment(seg: &str) -> Result<(), String> {
    if seg.is_empty() || seg == "." || seg == ".." {
        return Err(format!("不正なパスです: {seg}"));
    }
    if seg.len() > 120 {
        return Err("名前が長すぎます".into());
    }
    if seg.ends_with('.') || seg.ends_with(' ') {
        return Err(format!("末尾にドットや空白は使えません: {seg}"));
    }
    for ch in seg.chars() {
        if (ch as u32) < 0x20 || matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '/' | '\\')
        {
            return Err(format!("使えない文字が含まれています: {seg}"));
        }
    }
    let stem = seg.split('.').next().unwrap_or("").to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    ) {
        return Err(format!("予約名は使えません: {seg}"));
    }
    Ok(())
}

fn fs_path(root: &Path, segments: &[String]) -> PathBuf {
    let mut p = root.to_path_buf();
    for seg in segments {
        p.push(seg);
    }
    p
}

/// Refuse to follow symlinks anywhere along the path (www is FAT and
/// has none; a symlink could only come from a hostile deploy).
fn ensure_no_symlink(root: &Path, segments: &[String]) -> Result<(), String> {
    let mut p = root.to_path_buf();
    for seg in segments {
        p.push(seg);
        if let Ok(md) = std::fs::symlink_metadata(&p) {
            if md.file_type().is_symlink() {
                return Err("シンボリックリンクは操作できません".into());
            }
        }
    }
    Ok(())
}

fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("/"));
    std::fs::create_dir_all(dir)?;
    let tmp_name = format!(".sabaos-tmp-{}", &new_token()[..12]);
    let tmp = dir.join(tmp_name);
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
    }
    std::fs::rename(&tmp, path)?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn fmt_bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else if n < 1024 * 1024 * 1024 {
        format!("{:.1} MiB", n as f64 / 1048576.0)
    } else {
        format!("{:.2} GiB", n as f64 / 1073741824.0)
    }
}

fn session_ttl() -> Duration {
    Duration::from_secs(crate::settings::get().admin_session_minutes as u64 * 60)
}

// ------------------------------------------------------------------ auth ---

fn session_token(req: &Request) -> Option<String> {
    let cookie = req.header("cookie")?;
    for pair in cookie.split(';') {
        let pair = pair.trim();
        if let Some(v) = pair.strip_prefix("sabaos_admin=") {
            return Some(v.to_string());
        }
    }
    None
}

fn check_session(admin: &Admin, req: &Request) -> Option<String> {
    // Returns the session's CSRF token when authenticated.
    let token = session_token(req)?;
    let mut sessions = admin.sessions.lock().unwrap();
    sessions.retain(|_, s| s.expires > Instant::now());
    sessions.get(&token).map(|s| s.csrf.clone())
}

fn pin_matches(admin: &Admin, given: &str) -> bool {
    let pin = admin.pin();
    // Constant-time-ish compare over the fixed 6 digits.
    let mut diff = (pin.len() != given.len()) as u8;
    for (a, b) in pin.bytes().zip(given.bytes().chain(std::iter::repeat(0))) {
        diff |= a ^ b;
    }
    diff == 0
}

fn login(admin: &Admin, req: &Request, peer: SocketAddr, secure: bool) -> Response {
    let form = parse_form(&String::from_utf8_lossy(&req.body));
    let given = form_get(&form, "pin").unwrap_or("").trim().to_string();
    let ip = peer.ip().to_string();
    {
        let mut failures = admin.failures.lock().unwrap();
        let list = failures.entry(ip.clone()).or_default();
        list.retain(|t| t.elapsed() < Duration::from_secs(60));
        if list.len() >= 5 {
            admin.event(format!("管理画面ログインを一時的に拒否 (試行過多, {ip})"));
            return error_page(429, "PINの入力回数が多すぎます。1分ほど待ってから再度お試しください。");
        }
    }
    if !pin_matches(admin, &given) {
        admin
            .failures
            .lock()
            .unwrap()
            .entry(ip.clone())
            .or_default()
            .push(Instant::now());
        println!("[admin] login failed from {ip}");
        return login_page(Some("PINが違います。SabaOSの画面に表示されている6桁のPINを入力してください。"));
    }
    admin.failures.lock().unwrap().remove(&ip);
    let token = new_token();
    let csrf = new_token();
    admin.sessions.lock().unwrap().insert(
        token.clone(),
        Session { csrf, expires: Instant::now() + session_ttl() },
    );
    admin.event(format!("管理画面にログインしました ({ip})"));
    let mut resp = Response::redirect("/?msg=%E3%83%AD%E3%82%B0%E3%82%A4%E3%83%B3%E3%81%97%E3%81%BE%E3%81%97%E3%81%9F");
    resp.headers.push((
        "Set-Cookie".into(),
        format!(
            "sabaos_admin={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
            session_ttl().as_secs(),
            if secure { "; Secure" } else { "" }
        ),
    ));
    resp
}

fn csrf_ok(admin: &Admin, req: &Request, supplied: Option<&str>) -> bool {
    let Some(expected) = check_session(admin, req) else { return false };
    supplied.map_or(false, |s| s == expected)
}

// ---------------------------------------------------------- site scope -----

/// Site for a GET page (?site=<id>); unknown/absent = default site.
fn site_from_query(req: &Request) -> crate::sites::ResolvedSite {
    req.query_get("site")
        .and_then(|id| crate::sites::resolved_by_id(id))
        .unwrap_or_else(crate::sites::default_resolved)
}

/// Site for a POST form (hidden site field). Absent = default
/// (v0.5.0 forms); present-but-unknown is an error.
fn site_from_form(form: &[(String, String)]) -> Result<crate::sites::ResolvedSite, String> {
    match form_get(form, "site") {
        None | Some("") => Ok(crate::sites::default_resolved()),
        Some(id) => crate::sites::resolved_by_id(id)
            .ok_or_else(|| format!("サイト「{id}」が見つかりません")),
    }
}

fn site_field(resolved: &crate::sites::ResolvedSite) -> String {
    format!(
        r#"<input type="hidden" name="site" value="{}">"#,
        esc(&resolved.site.id)
    )
}

/// The default site's file manager must not touch www/sites/
/// (named-site docroots live there; use サイト管理 instead).
fn guard_default_sites_dir(
    resolved: &crate::sites::ResolvedSite,
    segs: &[String],
) -> Result<(), String> {
    if resolved.site.is_default() && segs.first().map(|s| s.as_str()) == Some("sites") {
        return Err("sites フォルダは名前付きサイト用です。「サイト管理」から操作してください".into());
    }
    Ok(())
}

// -------------------------------------------------------------- dispatch ---

fn dispatch(admin: &Admin, req: &Request, peer: SocketAddr, secure: bool) -> Response {
    if !admin.enabled() {
        return error_page(
            403,
            "管理画面は現在無効になっています。SabaOSの画面で ツール > 管理画面を有効にする を選んでください。",
        );
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/login") => {
            if check_session(admin, req).is_some() {
                Response::redirect("/")
            } else {
                login_page(None)
            }
        }
        ("POST", "/login") => login(admin, req, peer, secure),
        _ => {
            let Some(csrf) = check_session(admin, req) else {
                return if req.method == "GET" {
                    login_page(None)
                } else {
                    error_page(401, "ログインが必要です。")
                };
            };
            route_authed(admin, req, &csrf, secure)
        }
    }
}

fn route_authed(admin: &Admin, req: &Request, csrf: &str, secure: bool) -> Response {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/files") => {
            let resolved = site_from_query(req);
            let dir = req.query_get("dir").unwrap_or("");
            let msg = req.query_get("msg");
            match file_manager_page(admin, &resolved, dir, csrf, msg) {
                Ok(html) => Response::html(200, html),
                Err(e) => error_page(400, &e),
            }
        }
        ("GET", "/edit") => {
            let resolved = site_from_query(req);
            let path = req.query_get("path").unwrap_or("");
            match editor_page(&resolved, path, csrf) {
                Ok(html) => Response::html(200, html),
                Err(e) => error_page(400, &e),
            }
        }
        ("GET", "/download") => {
            let resolved = site_from_query(req);
            let path = req.query_get("path").unwrap_or("");
            download_file(&resolved, path)
        }
        ("GET", "/backup/download") => {
            let resolved = site_from_query(req);
            download_www_zip(admin, &resolved)
        }
        ("GET", "/sites") => {
            let msg = req.query_get("msg");
            Response::html(200, sites_page(admin, csrf, msg, &[]))
        }
        ("GET", "/settings") => {
            let msg = req.query_get("msg");
            Response::html(200, settings_page(admin, csrf, msg, &[]))
        }
        ("GET", "/stats") => Response::html(200, stats_page(admin, csrf, req)),
        ("GET", "/logs") => Response::html(200, logs_page(admin, csrf, req)),
        ("GET", "/logs/download") => {
            let name = req.query_get("file").unwrap_or("access.log");
            match crate::stats::log_file_path(name) {
                Some(path) => Response {
                    status: 200,
                    content_type: "text/plain; charset=utf-8".into(),
                    body: Body::File(path, false),
                    headers: vec![(
                        "Content-Disposition".into(),
                        format!("attachment; filename=\"{name}\""),
                    )],
                },
                None => error_page(404, "ログファイルが見つかりません。"),
            }
        }
        ("GET", "/backups") => {
            let msg = req.query_get("msg");
            Response::html(200, backups_page(admin, csrf, msg, None))
        }
        ("GET", "/backups/download") => {
            let name = req.query_get("name").unwrap_or("");
            match crate::backup::full_path(name) {
                Some(path) => Response {
                    status: 200,
                    content_type: "application/zip".into(),
                    body: Body::File(path, false),
                    headers: vec![(
                        "Content-Disposition".into(),
                        format!("attachment; filename=\"{name}\""),
                    )],
                },
                None => error_page(404, "バックアップが見つかりません。"),
            }
        }
        ("GET", "/update") => {
            let msg = req.query_get("msg");
            Response::html(200, update_page(admin, csrf, msg, None, false))
        }
        ("POST", "/update/apply") => update_apply(admin, req, csrf),
        ("POST", path) if path.starts_with("/backups/") || path.starts_with("/update/") => {
            let form = parse_form(&String::from_utf8_lossy(&req.body));
            if !csrf_ok(admin, req, form_get(&form, "_csrf")) {
                return error_page(403, "CSRFトークンが不正です。ページを再読み込みしてください。");
            }
            match path {
                "/backups/create" => match crate::backup::create_full("manual") {
                    Ok(name) => {
                        admin.event(format!("フルバックアップを作成: {name}"));
                        Response::redirect(&format!(
                            "/backups?msg={}",
                            percent_encode(&format!("フルバックアップを作成しました: {name}"))
                        ))
                    }
                    Err(e) => Response::html(500, backups_page(admin, csrf, None, Some(&e))),
                },
                "/backups/restore" => {
                    let name = form_get(&form, "name").unwrap_or("");
                    match crate::backup::restore_full(name) {
                        Ok(msg) => {
                            admin.event("フルバックアップから復元しました".to_string());
                            Response::redirect(&format!(
                                "/backups?msg={}",
                                percent_encode(&msg)
                            ))
                        }
                        Err(e) => {
                            Response::html(400, backups_page(admin, csrf, None, Some(&e)))
                        }
                    }
                }
                "/backups/delete" => {
                    let name = form_get(&form, "name").unwrap_or("");
                    match crate::backup::delete_full(name) {
                        Ok(()) => Response::redirect(&format!(
                            "/backups?msg={}",
                            percent_encode(&format!("バックアップ「{name}」を削除しました"))
                        )),
                        Err(e) => {
                            Response::html(400, backups_page(admin, csrf, None, Some(&e)))
                        }
                    }
                }
                "/update/rollback" => match crate::update::rollback() {
                    Ok(msg) => {
                        admin.event("OSロールバックを設定しました".to_string());
                        Response::html(200, update_page(admin, csrf, Some(&msg), None, true))
                    }
                    Err(e) => Response::html(400, update_page(admin, csrf, None, Some(&e), false)),
                },
                "/update/reboot" => {
                    admin.event("アップデート適用のため再起動します".to_string());
                    crate::update::reboot_soon();
                    Response::html(
                        200,
                        update_page(
                            admin,
                            csrf,
                            Some("再起動しています。1分ほど待ってから再読み込みしてください（PINは変わります）。"),
                            None,
                            false,
                        ),
                    )
                }
                _ => error_page(404, "ページが見つかりません。"),
            }
        }
        ("POST", "/settings/cert/import") => cert_import(admin, req, None),
        ("POST", "/sites/cert/import") => cert_import(admin, req, Some("sites")),
        ("POST", path) if path.starts_with("/settings/") => {
            let form = parse_form(&String::from_utf8_lossy(&req.body));
            if !csrf_ok(admin, req, form_get(&form, "_csrf")) {
                return error_page(403, "CSRFトークンが不正です。ページを再読み込みしてください。");
            }
            settings_post(admin, path, &form, csrf)
        }
        ("POST", path) if path.starts_with("/sites/") => {
            let form = parse_form(&String::from_utf8_lossy(&req.body));
            if !csrf_ok(admin, req, form_get(&form, "_csrf")) {
                return error_page(403, "CSRFトークンが不正です。ページを再読み込みしてください。");
            }
            sites_post(admin, path, &form, csrf)
        }
        ("POST", "/logout") => {
            let form = parse_form(&String::from_utf8_lossy(&req.body));
            if !csrf_ok(admin, req, form_get(&form, "_csrf")) {
                return error_page(403, "CSRFトークンが不正です。ページを再読み込みしてください。");
            }
            if let Some(token) = session_token(req) {
                admin.sessions.lock().unwrap().remove(&token);
            }
            admin.event("管理画面からログアウトしました".to_string());
            let mut resp = Response::redirect("/login");
            resp.headers.push((
                "Set-Cookie".into(),
                format!(
                    "sabaos_admin=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
                    if secure { "; Secure" } else { "" }
                ),
            ));
            resp
        }
        ("POST", "/upload") => upload(admin, req),
        ("POST", "/deploy") => deploy(admin, req),
        ("POST", path) => {
            let form = parse_form(&String::from_utf8_lossy(&req.body));
            if !csrf_ok(admin, req, form_get(&form, "_csrf")) {
                return error_page(403, "CSRFトークンが不正です。ページを再読み込みしてください。");
            }
            let resolved = match site_from_form(&form) {
                Ok(r) => r,
                Err(e) => return error_page(400, &e),
            };
            let result = match path {
                "/mkdir" => op_mkdir(admin, &resolved, &form),
                "/newfile" => op_newfile(admin, &resolved, &form),
                "/rename" => op_rename(admin, &resolved, &form),
                "/delete" => op_delete(admin, &resolved, &form),
                "/save" => op_save(admin, &resolved, &form),
                "/backup/create" => {
                    let _guard = admin.deploy_lock.lock().unwrap();
                    create_backup(admin, &resolved, "manual")
                        .map(|name| (format!("バックアップを作成しました: {name}"), String::new()))
                }
                "/backup/restore" => op_backup_restore(admin, &resolved, &form),
                "/backup/delete" => op_backup_delete(admin, &resolved, &form),
                _ => Err("不明な操作です".to_string()),
            };
            match result {
                Ok((msg, dir)) => {
                    let loc = format!(
                        "/?site={}&dir={}&msg={}",
                        percent_encode(&resolved.site.id),
                        percent_encode(&dir),
                        percent_encode(&msg)
                    );
                    Response::redirect(&loc)
                }
                Err(e) => error_page(400, &e),
            }
        }
        _ => error_page(404, "ページが見つかりません。"),
    }
}

// ------------------------------------------------------------ file ops -----

type OpResult = Result<(String, String), String>; // (message, dir to show)

fn parent_dir(rel: &str) -> String {
    match rel.rsplit_once('/') {
        Some((parent, _)) => parent.to_string(),
        None => String::new(),
    }
}

fn op_mkdir(admin: &Admin, resolved: &crate::sites::ResolvedSite, form: &[(String, String)]) -> OpResult {
    let root = &resolved.docroot;
    let dir = form_get(form, "dir").unwrap_or("");
    let name = form_get(form, "name").unwrap_or("").trim();
    validate_segment(name)?;
    let mut segs = validate_rel(dir, true)?;
    segs.push(name.to_string());
    guard_default_sites_dir(resolved, &segs)?;
    ensure_no_symlink(root, &segs)?;
    let path = fs_path(root, &segs);
    if path.exists() {
        return Err(format!("既に存在します: {name}"));
    }
    std::fs::create_dir_all(&path).map_err(|e| format!("フォルダを作成できません: {e}"))?;
    crate::sys::sync_disks();
    admin.event(format!("フォルダを作成: {}", segs.join("/")));
    Ok((format!("フォルダ「{name}」を作成しました"), dir.to_string()))
}

fn op_newfile(admin: &Admin, resolved: &crate::sites::ResolvedSite, form: &[(String, String)]) -> OpResult {
    let root = &resolved.docroot;
    let dir = form_get(form, "dir").unwrap_or("");
    let name = form_get(form, "name").unwrap_or("").trim();
    validate_segment(name)?;
    let mut segs = validate_rel(dir, true)?;
    segs.push(name.to_string());
    guard_default_sites_dir(resolved, &segs)?;
    ensure_no_symlink(root, &segs)?;
    let path = fs_path(root, &segs);
    if path.exists() {
        return Err(format!("既に存在します: {name}"));
    }
    atomic_write(&path, b"").map_err(|e| format!("ファイルを作成できません: {e}"))?;
    crate::sys::sync_disks();
    admin.event(format!("ファイルを作成: {}", segs.join("/")));
    Ok((format!("ファイル「{name}」を作成しました"), dir.to_string()))
}

fn op_rename(admin: &Admin, resolved: &crate::sites::ResolvedSite, form: &[(String, String)]) -> OpResult {
    let root = &resolved.docroot;
    let rel = form_get(form, "path").unwrap_or("");
    let new_name = form_get(form, "new_name").unwrap_or("").trim();
    validate_segment(new_name)?;
    let segs = validate_rel(rel, false)?;
    guard_default_sites_dir(resolved, &segs)?;
    ensure_no_symlink(root, &segs)?;
    let src = fs_path(root, &segs);
    if !src.exists() {
        return Err("対象が見つかりません".into());
    }
    let mut dst_segs = segs[..segs.len() - 1].to_vec();
    dst_segs.push(new_name.to_string());
    let dst = fs_path(root, &dst_segs);
    if dst.exists() {
        return Err(format!("既に存在します: {new_name}"));
    }
    std::fs::rename(&src, &dst).map_err(|e| format!("名前を変更できません: {e}"))?;
    crate::sys::sync_disks();
    admin.event(format!("名前変更: {rel} -> {}", dst_segs.join("/")));
    Ok((format!("「{new_name}」に名前を変更しました"), parent_dir(rel)))
}

fn op_delete(admin: &Admin, resolved: &crate::sites::ResolvedSite, form: &[(String, String)]) -> OpResult {
    let root = &resolved.docroot;
    let rel = form_get(form, "path").unwrap_or("");
    let segs = validate_rel(rel, false)?;
    guard_default_sites_dir(resolved, &segs)?;
    ensure_no_symlink(root, &segs)?;
    let path = fs_path(root, &segs);
    let md = std::fs::symlink_metadata(&path).map_err(|_| "対象が見つかりません".to_string())?;
    if md.is_dir() {
        std::fs::remove_dir_all(&path).map_err(|e| format!("削除できません: {e}"))?;
    } else {
        std::fs::remove_file(&path).map_err(|e| format!("削除できません: {e}"))?;
    }
    crate::sys::sync_disks();
    admin.event(format!("削除: {rel}"));
    Ok((format!("「{rel}」を削除しました"), parent_dir(rel)))
}

fn is_text_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == ".htaccess" || lower == ".env" {
        return true;
    }
    lower
        .rsplit('.')
        .next()
        .map(|ext| TEXT_EXTS.contains(&ext))
        .unwrap_or(false)
}

fn op_save(admin: &Admin, resolved: &crate::sites::ResolvedSite, form: &[(String, String)]) -> OpResult {
    let root = &resolved.docroot;
    let rel = form_get(form, "path").unwrap_or("");
    let content = form_get(form, "content").unwrap_or("");
    if content.len() > MAX_EDIT_BYTES {
        return Err("ファイルが大きすぎます (編集上限2MB)".into());
    }
    let segs = validate_rel(rel, false)?;
    if !is_text_file(segs.last().unwrap()) {
        return Err("この形式のファイルは編集できません".into());
    }
    guard_default_sites_dir(resolved, &segs)?;
    ensure_no_symlink(root, &segs)?;
    let path = fs_path(root, &segs);
    // Browsers submit textarea newlines as CRLF; store LF like a
    // normal text editor on the server would.
    let normalized = content.replace("\r\n", "\n");
    atomic_write(&path, normalized.as_bytes()).map_err(|e| format!("保存できません: {e}"))?;
    crate::sys::sync_disks();
    admin.event(format!("ファイルを保存: {rel}"));
    Ok((format!("「{rel}」を保存しました。サイトに即時反映されます"), parent_dir(rel)))
}

fn download_file(resolved: &crate::sites::ResolvedSite, rel: &str) -> Response {
    let root = &resolved.docroot;
    let segs = match validate_rel(rel, false) {
        Ok(s) => s,
        Err(e) => return error_page(400, &e),
    };
    if let Err(e) = guard_default_sites_dir(resolved, &segs) {
        return error_page(403, &e);
    }
    if let Err(e) = ensure_no_symlink(root, &segs) {
        return error_page(403, &e);
    }
    let path = fs_path(root, &segs);
    if !path.is_file() {
        return error_page(404, "ファイルが見つかりません。");
    }
    let name = segs.last().cloned().unwrap_or_else(|| "download".into());
    Response {
        status: 200,
        content_type: "application/octet-stream".into(),
        body: Body::File(path, false),
        headers: vec![(
            "Content-Disposition".into(),
            format!("attachment; filename*=UTF-8''{}", percent_encode(&name)),
        )],
    }
}

fn upload(admin: &Admin, req: &Request) -> Response {
    let ct = req.header("content-type").unwrap_or("");
    let parts = match parse_multipart(&req.body, ct) {
        Ok(p) => p,
        Err(e) => return error_page(400, &e),
    };
    let field = |name: &str| {
        parts
            .iter()
            .find(|p| p.name == name && p.filename.is_none())
            .map(|p| String::from_utf8_lossy(&p.data).into_owned())
    };
    if !csrf_ok(admin, req, field("_csrf").as_deref()) {
        return error_page(403, "CSRFトークンが不正です。ページを再読み込みしてください。");
    }
    let resolved = match field("site") {
        None => crate::sites::default_resolved(),
        Some(id) if id.is_empty() => crate::sites::default_resolved(),
        Some(id) => match crate::sites::resolved_by_id(&id) {
            Some(r) => r,
            None => return error_page(400, &format!("サイト「{id}」が見つかりません")),
        },
    };
    let root = &resolved.docroot;
    let dir = field("dir").unwrap_or_default();
    let dir_segs = match validate_rel(&dir, true) {
        Ok(s) => s,
        Err(e) => return error_page(400, &e),
    };
    if let Err(e) = guard_default_sites_dir(&resolved, &dir_segs) {
        return error_page(403, &e);
    }
    let mut saved = Vec::new();
    for part in parts.iter().filter(|p| p.filename.is_some()) {
        let raw_name = part.filename.clone().unwrap_or_default();
        // Browsers may send a full client path; keep only the basename.
        let base = raw_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if base.is_empty() {
            continue;
        }
        if let Err(e) = validate_segment(&base) {
            return error_page(400, &e);
        }
        if part.data.len() > MAX_FILE_BYTES {
            return error_page(413, &format!("「{base}」が大きすぎます (上限64MB)"));
        }
        let mut segs = dir_segs.clone();
        segs.push(base.clone());
        if let Err(e) = guard_default_sites_dir(&resolved, &segs) {
            return error_page(403, &e);
        }
        if let Err(e) = ensure_no_symlink(root, &segs) {
            return error_page(403, &e);
        }
        let path = fs_path(root, &segs);
        if path.is_dir() {
            return error_page(409, &format!("「{base}」はフォルダです"));
        }
        if let Err(e) = atomic_write(&path, &part.data) {
            return error_page(500, &format!("保存できません: {e}"));
        }
        saved.push(base);
    }
    if saved.is_empty() {
        return error_page(400, "アップロードするファイルが選ばれていません。");
    }
    crate::sys::sync_disks();
    let msg = format!("{}件アップロードしました: {}", saved.len(), saved.join(", "));
    admin.event(format!("アップロード: {}", saved.join(", ")));
    Response::redirect(&format!(
        "/?site={}&dir={}&msg={}",
        percent_encode(&resolved.site.id),
        percent_encode(&dir),
        percent_encode(&msg)
    ))
}

// ------------------------------------------------------- deploy / backup ---

fn backup_dir(admin: &Admin) -> PathBuf {
    admin.cfg.data.join("backups")
}

/// Per-site backup directory (default keeps the v0.5.0 location).
fn backup_dir_for(admin: &Admin, site_id: &str) -> PathBuf {
    if site_id == crate::sites::DEFAULT_ID {
        backup_dir(admin)
    } else {
        backup_dir(admin).join(site_id)
    }
}

fn timestamp_name() -> String {
    let (y, mo, d, h, mi, s) = crate::state::jst_now();
    format!("{y}{mo:02}{d:02}-{h:02}{mi:02}{s:02}")
}

fn dos_now() -> (u16, u16) {
    let (y, mo, d, h, mi, s) = crate::state::jst_now();
    crate::zip::dos_datetime(y, mo, d, h, mi, s)
}

/// Snapshot the current www into /data/backups/backup-<ts>[-label].zip
/// and prune to the newest backup_retention. Returns the backup file name.
fn create_backup(
    admin: &Admin,
    resolved: &crate::sites::ResolvedSite,
    label: &str,
) -> Result<String, String> {
    let dir = backup_dir_for(admin, &resolved.site.id);
    std::fs::create_dir_all(&dir).map_err(|e| format!("バックアップフォルダを作成できません: {e}"))?;
    let mut name = format!("backup-{}", timestamp_name());
    if !label.is_empty() {
        name.push('-');
        name.push_str(label);
    }
    name.push_str(".zip");
    // Same-second backups (deploy + restore) must not collide.
    let mut candidate = name.clone();
    let mut n = 2;
    while dir.join(&candidate).exists() {
        candidate = format!("{}-{n}.zip", name.trim_end_matches(".zip"));
        n += 1;
    }
    let files = crate::zip::collect_files_excluding(
        &resolved.docroot,
        if resolved.site.is_default() { Some("sites") } else { None },
    );
    let tmp = dir.join(format!(".tmp-{}", &new_token()[..10]));
    {
        let mut out = std::fs::File::create(&tmp)
            .map_err(|e| format!("バックアップを作成できません: {e}"))?;
        let (dd, dt) = dos_now();
        crate::zip::write_zip_files(&mut out, &files, dd, dt)
            .map_err(|e| format!("バックアップを作成できません: {e}"))?;
        out.sync_all().ok();
    }
    std::fs::rename(&tmp, dir.join(&candidate))
        .map_err(|e| format!("バックアップを作成できません: {e}"))?;
    crate::sys::sync_disks();
    // Prune oldest beyond the cap.
    let mut backups = list_backups(admin, &resolved.site.id);
    backups.sort();
    while backups.len() > crate::settings::get().backup_retention as usize {
        let old = backups.remove(0);
        let _ = std::fs::remove_file(dir.join(&old.0));
    }
    admin.event(format!("バックアップを作成: {candidate}"));
    Ok(candidate)
}

fn list_backups(admin: &Admin, site_id: &str) -> Vec<(String, u64, i64)> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(backup_dir_for(admin, site_id)) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("backup-") && name.ends_with(".zip") {
                if let Ok(md) = entry.metadata() {
                    let mtime = md
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    out.push((name, md.len(), mtime));
                }
            }
        }
    }
    out.sort_by(|a, b| b.0.cmp(&a.0)); // newest first (timestamped names)
    out
}

fn download_www_zip(admin: &Admin, resolved: &crate::sites::ResolvedSite) -> Response {
    let files = crate::zip::collect_files_excluding(
        &resolved.docroot,
        if resolved.site.is_default() { Some("sites") } else { None },
    );
    let tmp = admin
        .cfg
        .data
        .join(format!(".download-{}.zip", &new_token()[..10]));
    let _ = std::fs::create_dir_all(&admin.cfg.data);
    let result = (|| -> io::Result<()> {
        let mut out = std::fs::File::create(&tmp)?;
        let (dd, dt) = dos_now();
        crate::zip::write_zip_files(&mut out, &files, dd, dt)?;
        out.sync_all()
    })();
    match result {
        Ok(()) => Response {
            status: 200,
            content_type: "application/zip".into(),
            body: Body::File(tmp, true),
            headers: vec![(
                "Content-Disposition".into(),
                format!(
                    "attachment; filename=\"sabaos-{}-{}.zip\"",
                    resolved.site.id,
                    timestamp_name()
                ),
            )],
        },
        Err(e) => error_page(500, &format!("zipを作成できません: {e}")),
    }
}

/// Validate deploy entries and return (relative path, data) pairs.
/// Refuses traversal/absolute/drive paths, symlinks and duplicates.
/// A single wrapper folder containing index.php/index.html is stripped
/// (the common "zip of a folder" shape).
fn validate_entries(
    entries: Vec<crate::zip::ZipEntry>,
) -> Result<Vec<(Vec<String>, Vec<u8>)>, String> {
    let mut files: Vec<(Vec<String>, Vec<u8>)> = Vec::new();
    for entry in entries {
        if entry.is_symlink {
            return Err(format!("シンボリックリンクは含められません: {}", entry.name));
        }
        let normalized = entry.name.replace('\\', "/");
        if normalized.starts_with('/')
            || (normalized.len() >= 2 && normalized.as_bytes()[1] == b':')
        {
            return Err(format!("不正なパスです: {}", entry.name));
        }
        if entry.is_dir {
            validate_rel(&normalized, true)?;
            continue;
        }
        let segs = validate_rel(&normalized, false)
            .map_err(|e| format!("{} ({})", e, entry.name))?;
        if files.iter().any(|(s, _)| *s == segs) {
            return Err(format!("zip内に同じパスが重複しています: {}", entry.name));
        }
        files.push((segs, entry.data));
    }
    if files.is_empty() {
        return Err("zip内にファイルがありません".into());
    }
    // Strip a single wrapper folder when it holds the site root.
    let first = files[0].0.first().cloned();
    if let Some(top) = first {
        let all_same_top = files.iter().all(|(s, _)| s.len() >= 2 && s[0] == top);
        let has_index = files.iter().any(|(s, _)| {
            s.len() == 2 && s[0] == top && (s[1] == "index.php" || s[1] == "index.html")
        });
        let root_has_index = files
            .iter()
            .any(|(s, _)| s.len() == 1 && (s[0] == "index.php" || s[0] == "index.html"));
        if all_same_top && has_index && !root_has_index {
            for (segs, _) in files.iter_mut() {
                segs.remove(0);
            }
        }
    }
    Ok(files)
}

/// Extract validated files into www. Replace mode first snapshots the
/// current site to /data/backups, then clears www. Files are staged
/// on /data and copied in atomically, so a bad zip changes nothing.
fn deploy_files(
    admin: &Admin,
    resolved: &crate::sites::ResolvedSite,
    files: Vec<(Vec<String>, Vec<u8>)>,
    replace: bool,
    backup_label: &str,
) -> Result<String, String> {
    let root = &resolved.docroot;
    for (segs, _) in &files {
        guard_default_sites_dir(resolved, segs)?;
    }
    let _guard = admin.deploy_lock.lock().unwrap();
    // Stage on /data (ext4) first: validation already passed, but a
    // write error here must not leave a half-deployed site.
    let staging = admin.cfg.data.join(format!(".deploy-{}", &new_token()[..10]));
    let staged = (|| -> Result<(), String> {
        for (segs, data) in &files {
            let path = fs_path(&staging, segs);
            atomic_write(&path, data).map_err(|e| format!("展開できません: {e}"))?;
        }
        Ok(())
    })();
    if let Err(e) = staged {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(e);
    }

    let mut backup_note = String::new();
    if replace {
        match create_backup(admin, resolved, backup_label) {
            Ok(name) => backup_note = format!(" (旧サイトは {name} にバックアップ)"),
            Err(e) => {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(format!("置き換え前バックアップに失敗したため中止しました: {e}"));
            }
        }
        // Clear the site docroot (keep the root itself; the
        // default site keeps www/sites/ = named-site docroots).
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                if resolved.site.is_default()
                    && entry.file_name().to_string_lossy() == "sites"
                {
                    continue;
                }
                let path = entry.path();
                if path.is_dir() {
                    let _ = std::fs::remove_dir_all(&path);
                } else {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
    let mut copied = 0usize;
    let mut copy_err: Option<String> = None;
    for (segs, _) in &files {
        let src = fs_path(&staging, segs);
        let dst = fs_path(root, segs);
        if let Err(e) = ensure_no_symlink(root, segs) {
            copy_err = Some(e);
            break;
        }
        match std::fs::read(&src).and_then(|data| atomic_write(&dst, &data)) {
            Ok(()) => copied += 1,
            Err(e) => {
                copy_err = Some(format!("配置できません: {e}"));
                break;
            }
        }
    }
    let _ = std::fs::remove_dir_all(&staging);
    crate::sys::sync_disks();
    if let Some(e) = copy_err {
        return Err(format!(
            "{e} ({copied}件配置済み{backup_note})"
        ));
    }
    Ok(format!(
        "{}件を{}しました。サイトに即時反映されます{backup_note}",
        copied,
        if replace { "置き換え配置" } else { "配置" }
    ))
}

fn deploy(admin: &Admin, req: &Request) -> Response {
    let ct = req.header("content-type").unwrap_or("");
    let parts = match parse_multipart(&req.body, ct) {
        Ok(p) => p,
        Err(e) => return error_page(400, &e),
    };
    let field = |name: &str| {
        parts
            .iter()
            .find(|p| p.name == name && p.filename.is_none())
            .map(|p| String::from_utf8_lossy(&p.data).into_owned())
    };
    if !csrf_ok(admin, req, field("_csrf").as_deref()) {
        return error_page(403, "CSRFトークンが不正です。ページを再読み込みしてください。");
    }
    let resolved = match field("site") {
        None => crate::sites::default_resolved(),
        Some(id) if id.is_empty() => crate::sites::default_resolved(),
        Some(id) => match crate::sites::resolved_by_id(&id) {
            Some(r) => r,
            None => return error_page(400, &format!("サイト「{id}」が見つかりません")),
        },
    };
    let mode = field("mode").unwrap_or_else(|| "merge".into());
    let replace = mode == "replace";
    let Some(zip_part) = parts.iter().find(|p| p.name == "zipfile" && p.filename.is_some())
    else {
        return error_page(400, "zipファイルが選ばれていません。");
    };
    if zip_part.data.len() > MAX_FILE_BYTES {
        return error_page(413, "zipファイルが大きすぎます (上限64MB)");
    }
    let entries = match crate::zip::read_zip(
        &zip_part.data,
        MAX_ZIP_ENTRIES,
        MAX_ZIP_TOTAL,
        MAX_FILE_BYTES,
    ) {
        Ok(e) => e,
        Err(e) => return error_page(400, &e),
    };
    let files = match validate_entries(entries) {
        Ok(f) => f,
        Err(e) => return error_page(400, &e),
    };
    match deploy_files(admin, &resolved, files, replace, "before-deploy") {
        Ok(msg) => {
            admin.event(format!(
                "zipデプロイ完了 [{}] ({})",
                resolved.site.id,
                if replace { "置き換え" } else { "マージ" }
            ));
            Response::redirect(&format!(
                "/?site={}&msg={}",
                percent_encode(&resolved.site.id),
                percent_encode(&msg)
            ))
        }
        Err(e) => error_page(500, &e),
    }
}

fn op_backup_restore(admin: &Admin, resolved: &crate::sites::ResolvedSite, form: &[(String, String)]) -> OpResult {
    let name = form_get(form, "name").unwrap_or("");
    validate_segment(name)?;
    if !name.starts_with("backup-") || !name.ends_with(".zip") {
        return Err("バックアップ名が不正です".into());
    }
    let path = backup_dir_for(admin, &resolved.site.id).join(name);
    let bytes = std::fs::read(&path).map_err(|_| "バックアップが見つかりません".to_string())?;
    let entries = crate::zip::read_zip(&bytes, MAX_ZIP_ENTRIES, MAX_ZIP_TOTAL, MAX_FILE_BYTES)?;
    let files = validate_entries(entries)?;
    // deploy_files(replace) snapshots the current site first, so a
    // restore is itself undoable.
    let msg = deploy_files(admin, resolved, files, true, "before-restore")?;
    admin.event(format!("バックアップから復元: {name}"));
    Ok((format!("「{name}」から復元しました。{msg}"), String::new()))
}

fn op_backup_delete(admin: &Admin, resolved: &crate::sites::ResolvedSite, form: &[(String, String)]) -> OpResult {
    let _guard = admin.deploy_lock.lock().unwrap();
    let name = form_get(form, "name").unwrap_or("");
    validate_segment(name)?;
    if !name.starts_with("backup-") || !name.ends_with(".zip") {
        return Err("バックアップ名が不正です".into());
    }
    std::fs::remove_file(backup_dir_for(admin, &resolved.site.id).join(name))
        .map_err(|_| "バックアップが見つかりません".to_string())?;
    crate::sys::sync_disks();
    admin.event(format!("バックアップを削除: {name}"));
    Ok((format!("バックアップ「{name}」を削除しました"), String::new()))
}

// ------------------------------------------------------------------- UI ----

const CSS: &str = r#"
*{box-sizing:border-box}
body{margin:0;background:#008080;font-family:"MS UI Gothic","Hiragino Kaku Gothic ProN",sans-serif;font-size:14px;color:#000}
.win{max-width:980px;margin:18px auto;background:#d4d0c8;border:2px outset #fff;box-shadow:4px 4px 0 rgba(0,0,0,.35)}
.title{background:linear-gradient(90deg,#000080,#1084d0);color:#fff;font-weight:bold;padding:6px 10px;display:flex;align-items:center;gap:8px}
.title .sp{flex:1}
.title a{color:#fff}
.menu{padding:4px 10px;border-bottom:1px solid #808080;box-shadow:0 1px 0 #fff;display:flex;gap:14px;flex-wrap:wrap}
.body{padding:12px}
fieldset{border:2px groove #fff;margin:0 0 14px;padding:10px}
legend{padding:0 4px}
table{border-collapse:collapse;width:100%;background:#fff;border:2px inset #fff}
th{background:#d4d0c8;text-align:left;padding:4px 8px;border-bottom:1px solid #808080}
td{padding:4px 8px;border-bottom:1px solid #e4e0d8;vertical-align:middle}
tr:hover td{background:#e8e4f8}
button,input[type=submit]{background:#d4d0c8;border:2px outset #fff;padding:4px 14px;font:inherit;cursor:pointer}
button:active,input[type=submit]:active{border-style:inset}
input[type=text],input[type=password],textarea,select{border:2px inset #fff;padding:4px 6px;font:inherit;background:#fff}
.small{font-size:12px;color:#333}
.msg{background:#ffffe1;border:1px solid #808080;padding:8px 10px;margin:0 0 12px}
.warn{background:#fff0f0;border:1px solid #a00;color:#700;padding:8px 10px;margin:0 0 12px}
.drop{border:2px dashed #808080;background:#ece9e0;padding:18px;text-align:center;margin:8px 0}
.drop.over{background:#cfe0ff;border-color:#000080}
textarea{width:100%;height:55vh;font-family:Consolas,"Courier New",monospace;font-size:13px}
.pin{font-size:28px;letter-spacing:8px;text-align:center;width:220px}
.center{text-align:center}
form.inline{display:inline}
.statusbar{border-top:1px solid #808080;box-shadow:0 -1px 0 #fff;padding:4px 10px;display:flex;gap:8px;flex-wrap:wrap}
.statusbar span{border:1px inset #fff;padding:2px 8px}
a{color:#000080}
"#;

fn mackerel_svg(size: u32) -> String {
    // Original pixel-ish mackerel (鯖): steel-blue back with stripes,
    // silver belly. Inline SVG, no external assets.
    format!(
        r##"<svg width="{size}" height="{h}" viewBox="0 0 64 24" aria-label="SabaOS"><polygon points="4,12 18,4 44,3 60,12 44,21 18,20" fill="#c8d4dc"/><path d="M4,12 L18,4 L44,3 L60,12 L44,12 L18,12 Z" fill="#2e5a7c"/><path d="M22,5 l3,7 M30,4 l3,8 M38,4 l3,8 M46,6 l2,6" stroke="#16344c" stroke-width="2.4" fill="none"/><polygon points="4,12 0,6 1,12 0,18" fill="#2e5a7c"/><circle cx="52" cy="10" r="2" fill="#000"/></svg>"##,
        h = size * 3 / 8
    )
}

fn page_shell(title: &str, inner: &str, status: &str) -> String {
    format!(
        r#"<!doctype html><html lang="ja"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} - SabaOS 管理画面</title><style>{CSS}</style></head>
<body><div class="win">
<div class="title">{fish}<span>{title} - SabaOS 管理画面</span><span class="sp"></span></div>
{inner}
<div class="statusbar"><span>● READY</span><span>{status}</span><span>SabaOS v{ver} / 管理画面 (LAN内専用)</span></div>
</div></body></html>"#,
        fish = mackerel_svg(40),
        ver = crate::http::VERSION
    )
}

fn error_page(status: u16, msg: &str) -> Response {
    let inner = format!(
        r#"<div class="body"><div class="warn"><b>{status} {}</b><br>{}</div>
<p><a href="/">管理画面トップへ戻る</a></p></div>"#,
        reason(status),
        esc(msg)
    );
    Response::html(status, page_shell("エラー", &inner, "エラー"))
}

fn login_page(error: Option<&str>) -> Response {
    let err = error
        .map(|e| format!(r#"<div class="warn">{}</div>"#, esc(e)))
        .unwrap_or_default();
    let inner = format!(
        r#"<div class="body">
<p class="center">{fish}</p>
<p class="center"><b>SabaOS 管理画面</b><br>
<span class="small">公開ページの変更（アップロード・編集・zipデプロイ）ができます。</span></p>
{err}
<form method="post" action="/login" class="center">
<p>SabaOSの画面に表示されている<br>6桁のPINを入力してください</p>
<p><input class="pin" type="password" name="pin" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" autocomplete="one-time-code" autofocus required></p>
<p><button type="submit">ログイン</button></p>
</form>
<div class="warn">この管理画面はLAN内専用です。ルーターのポート転送でインターネットに公開しないでください。PINは起動のたびに変わります。</div>
</div>"#,
        fish = mackerel_svg(128)
    );
    Response::html(200, page_shell("ログイン", &inner, "ログイン待ち"))
}

fn csrf_field(csrf: &str) -> String {
    format!(r#"<input type="hidden" name="_csrf" value="{csrf}">"#)
}

/// Site selector tabs for the file manager.
fn site_tabs(current: &str) -> String {
    let mut out = String::from("サイト: ");
    for site in crate::sites::list() {
        if site.id == current {
            out.push_str(&format!("<b>[{}]</b> ", esc(&site.label())));
        } else {
            out.push_str(&format!(
                r#"<a href="/?site={}">{}</a> "#,
                percent_encode(&site.id),
                esc(&site.label())
            ));
        }
    }
    out.push_str(r#"| <a href="/sites">サイト管理で追加・編集</a>"#);
    out
}

fn file_manager_page(
    admin: &Admin,
    resolved: &crate::sites::ResolvedSite,
    dir: &str,
    csrf: &str,
    msg: Option<&str>,
) -> Result<String, String> {
    let root = &resolved.docroot;
    let site_id = resolved.site.id.clone();
    let dir_segs = validate_rel(dir, true)?;
    ensure_no_symlink(root, &dir_segs)?;
    let dir_path = fs_path(root, &dir_segs);
    if !dir_path.is_dir() {
        return Err("フォルダが見つかりません".into());
    }
    let (www_disk, data_disk) = *crate::state::shared().persistence.lock().unwrap();

    // Breadcrumb.
    let site_q = format!("site={}", percent_encode(&site_id));
    let mut crumbs = format!(
        r#"<a href="/?{site_q}&dir=">{}</a>"#,
        esc(if resolved.site.is_default() { "www" } else { &site_id })
    );
    let mut acc = String::new();
    for seg in &dir_segs {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        crumbs.push_str(&format!(
            r#" / <a href="/?{site_q}&dir={}">{}</a>"#,
            percent_encode(&acc),
            esc(seg)
        ));
    }

    // Listing.
    let mut rows = String::new();
    let mut items: Vec<(bool, String, u64, i64)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir_path) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".sabaos-tmp-") {
                continue;
            }
            if resolved.site.is_default() && dir_segs.is_empty() && name == "sites" {
                continue; // named-site docroots: use サイト管理
            }
            let Ok(md) = entry.metadata() else { continue };
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            items.push((md.is_dir(), name, md.len(), mtime));
        }
    }
    items.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.to_lowercase().cmp(&b.1.to_lowercase())));
    if !dir_segs.is_empty() {
        rows.push_str(&format!(
            r#"<tr><td>📁 <a href="/?{site_q}&dir={}">.. (上のフォルダ)</a></td><td></td><td></td><td></td></tr>"#,
            percent_encode(&parent_dir(dir))
        ));
    }
    for (is_dir, name, size, mtime) in &items {
        let rel = if dir.is_empty() {
            name.clone()
        } else {
            format!("{dir}/{name}")
        };
        let rel_enc = percent_encode(&rel);
        let name_cell = if *is_dir {
            format!(r#"📁 <a href="/?{site_q}&dir={rel_enc}">{}</a>"#, esc(name))
        } else if is_text_file(name) {
            format!(r#"📄 <a href="/edit?{site_q}&path={rel_enc}">{}</a>"#, esc(name))
        } else {
            format!("📄 {}", esc(name))
        };
        let edit_link = if !is_dir && is_text_file(name) {
            format!(r#"<a href="/edit?{site_q}&path={rel_enc}">編集</a> "#)
        } else {
            String::new()
        };
        let dl_link = if !is_dir {
            format!(r#"<a href="/download?{site_q}&path={rel_enc}">DL</a> "#)
        } else {
            String::new()
        };
        rows.push_str(&format!(
            r#"<tr><td>{name_cell}</td><td>{}</td><td>{}</td><td>
{edit_link}{dl_link}
<form class="inline" method="post" action="/rename">{csrf}{site_f}<input type="hidden" name="path" value="{rel_esc}">
<input type="text" name="new_name" value="{name_esc}" size="14" aria-label="新しい名前"><button type="submit">名前変更</button></form>
<form class="inline" method="post" action="/delete" onsubmit="return confirm('「{rel_js}」を削除しますか？')">{csrf}{site_f}
<input type="hidden" name="path" value="{rel_esc}"><button type="submit">削除</button></form>
</td></tr>"#,
            if *is_dir { "-".to_string() } else { fmt_bytes(*size) },
            crate::state::fmt_unix_local(*mtime),
            csrf = csrf_field(csrf),
            site_f = site_field(resolved),
            rel_esc = esc(&rel),
            name_esc = esc(name),
            rel_js = esc(&rel).replace('\'', ""),
        ));
    }
    if items.is_empty() {
        rows.push_str(r#"<tr><td colspan="4">(空のフォルダです)</td></tr>"#);
    }

    // Backups.
    let backups = list_backups(admin, &site_id);
    let mut backup_rows = String::new();
    for (name, size, mtime) in &backups {
        backup_rows.push_str(&format!(
            r#"<tr><td>{}</td><td>{}</td><td>{}</td><td>
<form class="inline" method="post" action="/backup/restore" onsubmit="return confirm('現在のサイトをこのバックアップに戻しますか？（現在の状態も自動でバックアップされます）')">{csrf}{site_f}
<input type="hidden" name="name" value="{name_esc}"><button type="submit">復元</button></form>
<form class="inline" method="post" action="/backup/delete" onsubmit="return confirm('このバックアップを削除しますか？')">{csrf}{site_f}
<input type="hidden" name="name" value="{name_esc}"><button type="submit">削除</button></form>
</td></tr>"#,
            esc(name),
            fmt_bytes(*size),
            crate::state::fmt_unix_local(*mtime),
            csrf = csrf_field(csrf),
            site_f = site_field(resolved),
            name_esc = esc(name),
        ));
    }
    if backups.is_empty() {
        backup_rows.push_str(r#"<tr><td colspan="4">(バックアップはまだありません)</td></tr>"#);
    }

    let msg_html = msg
        .map(|m| format!(r#"<div class="msg">{}</div>"#, esc(m)))
        .unwrap_or_default();
    let ram_warn = if !www_disk {
        r#"<div class="warn">注意: www がRAM上にあるため、ここでの変更は再起動で消えます（ディスクが見つかりませんでした）。</div>"#
    } else {
        ""
    };
    let data_note = if data_disk { "ディスク" } else { "RAM" };

    let inner = format!(
        r##"<div class="menu">
<a href="/?{site_q}">ファイル</a><a href="/sites">サイト管理</a><a href="#deploy">zipデプロイ</a><a href="/stats">統計</a><a href="/logs">ログ</a><a href="/backups">バックアップ</a><a href="/update">アップデート</a><a href="/settings">設定</a>
<span style="flex:1"></span>
<form class="inline" method="post" action="/logout">{csrf}<button type="submit">ログアウト</button></form>
</div>
<div class="body">
{msg_html}{ram_warn}
<fieldset><legend>公開ページ [{site_label}] — 変更は即時反映されます</legend>
<p class="small">{site_tabs}</p>
<p>場所: {crumbs}</p>
<table><tr><th>名前</th><th>サイズ</th><th>更新日時</th><th>操作</th></tr>{rows}</table>
<div class="drop" id="drop">ここにファイルをドラッグ＆ドロップでアップロード<br>
<span class="small">または下のボタンで選択（複数可・1ファイル64MBまで）</span></div>
<form method="post" action="/upload" enctype="multipart/form-data">
{csrf}{site_f}<input type="hidden" name="dir" value="{dir_esc}">
<input type="file" name="files" multiple required>
<button type="submit">アップロード</button>
</form>
<p>
<form class="inline" method="post" action="/mkdir">{csrf}{site_f}<input type="hidden" name="dir" value="{dir_esc}">
<input type="text" name="name" placeholder="新しいフォルダ名" required><button type="submit">フォルダ作成</button></form>
<form class="inline" method="post" action="/newfile">{csrf}{site_f}<input type="hidden" name="dir" value="{dir_esc}">
<input type="text" name="name" placeholder="新しいファイル名 (例: page.php)" required><button type="submit">ファイル作成</button></form>
</p>
</fieldset>

<fieldset id="deploy"><legend>zipデプロイ</legend>
<p class="small">サイト一式をzipにしてアップロードすると、このサイト [{site_label}] に配置します。フォルダごとzipにした形（中に index.php がある形）でも大丈夫です。</p>
<form method="post" action="/deploy" enctype="multipart/form-data"
 onsubmit="if(this.mode.value=='replace'&&!confirm('現在のサイトを置き換えますか？（旧サイトは自動でバックアップされます）'))return false">
{csrf}{site_f}
<input type="file" name="zipfile" accept=".zip" required>
<label><input type="radio" name="mode" value="merge" checked> マージ（上書き追加）</label>
<label><input type="radio" name="mode" value="replace"> 置き換え（全入れ替え＋自動バックアップ）</label>
<button type="submit">デプロイ</button>
</form>
</fieldset>

<fieldset id="backup"><legend>バックアップ (/data/backups, {data_note})</legend>
<p>
<form class="inline" method="post" action="/backup/create">{csrf}{site_f}<button type="submit">今すぐバックアップ</button></form>
<a href="/backup/download?{site_q}"><button type="button">このサイトをzipでダウンロード</button></a>
<span class="small">最大{max_backups}件まで保持します。</span></p>
<table><tr><th>バックアップ</th><th>サイズ</th><th>作成日時</th><th>操作</th></tr>{backup_rows}</table>
</fieldset>

<div class="warn">この管理画面はLAN内専用です。ルーターのポート転送でインターネットに公開しないでください。</div>
</div>
<script>
var drop=document.getElementById('drop');
['dragover','dragenter'].forEach(function(e){{drop.addEventListener(e,function(ev){{ev.preventDefault();drop.classList.add('over');}});}});
['dragleave','drop'].forEach(function(e){{drop.addEventListener(e,function(ev){{ev.preventDefault();drop.classList.remove('over');}});}});
drop.addEventListener('drop',function(ev){{
  var fd=new FormData();
  fd.append('_csrf','{csrf_token}');
  fd.append('dir','{dir_js}');
  fd.append('site','{site_js}');
  for(var i=0;i<ev.dataTransfer.files.length;i++)fd.append('files',ev.dataTransfer.files[i]);
  drop.textContent='アップロード中...';
  fetch('/upload',{{method:'POST',body:fd}}).then(function(r){{
    if(r.redirected){{location.href=r.url;}}else{{r.text().then(function(t){{document.open();document.write(t);document.close();}});}}
  }}).catch(function(e){{drop.textContent='アップロード失敗: '+e;}});
}});
</script>"##,
        csrf = csrf_field(csrf),
        site_f = site_field(resolved),
        site_q = site_q,
        site_label = esc(&resolved.site.label()),
        site_tabs = site_tabs(&site_id),
        csrf_token = csrf,
        site_js = esc(&site_id),
        dir_esc = esc(dir),
        dir_js = esc(dir).replace('\'', ""),
        max_backups = crate::settings::get().backup_retention,
    );
    Ok(page_shell(
        "ファイル管理",
        &inner,
        &format!(
            "site={} www={} data={}",
            site_id,
            if www_disk { "disk" } else { "RAM" },
            data_note
        ),
    ))
}

fn editor_page(resolved: &crate::sites::ResolvedSite, rel: &str, csrf: &str) -> Result<String, String> {
    let root = &resolved.docroot;
    let segs = validate_rel(rel, false)?;
    if !is_text_file(segs.last().unwrap()) {
        return Err("この形式のファイルは編集できません".into());
    }
    guard_default_sites_dir(resolved, &segs)?;
    ensure_no_symlink(root, &segs)?;
    let path = fs_path(root, &segs);
    let data = std::fs::read(&path).map_err(|_| "ファイルが見つかりません".to_string())?;
    if data.len() > MAX_EDIT_BYTES {
        return Err("ファイルが大きすぎます (編集上限2MB)".into());
    }
    let text = String::from_utf8(data)
        .map_err(|_| "UTF-8テキストではないため編集できません".to_string())?;
    let inner = format!(
        r##"<div class="menu"><a href="/?site={site_q}&dir={parent_enc}">← ファイル一覧へ戻る</a><a href="/sites">サイト管理</a><a href="/stats">統計</a><a href="/logs">ログ</a><a href="/backups">バックアップ</a><a href="/update">アップデート</a><a href="/settings">設定</a></div>
<div class="body">
<fieldset><legend>編集 [{site_label}]: {rel_esc}</legend>
<form method="post" action="/save">
{csrf}{site_f}<input type="hidden" name="path" value="{rel_esc}">
<textarea name="content" spellcheck="false">{content}</textarea>
<p><button type="submit">保存する（サイトに即時反映）</button>
<span class="small">UTF-8で保存されます。</span></p>
</form>
</fieldset>
</div>"##,
        parent_enc = percent_encode(&parent_dir(rel)),
        site_q = percent_encode(&resolved.site.id),
        site_label = esc(&resolved.site.label()),
        site_f = site_field(resolved),
        rel_esc = esc(rel),
        csrf = csrf_field(csrf),
        content = esc(&text),
    );
    Ok(page_shell("ファイル編集", &inner, rel))
}


// ------------------------------------------------------------ sites UI -----

fn https_mode_options() -> [(&'static str, &'static str); 5] {
    [
        ("inherit", "全体設定に従う"),
        ("off", "HTTPS無効"),
        ("self-signed", "自己署名証明書"),
        ("import", "インポート証明書"),
        ("acme", "Let's Encrypt (ACME自動取得)"),
    ]
}

fn inherit_options() -> [(&'static str, &'static str); 3] {
    [
        ("inherit", "全体設定に従う"),
        ("on", "有効"),
        ("off", "無効"),
    ]
}

fn cert_status_text(site: &crate::sites::Site) -> String {
    if site.https_mode == "off" {
        return "HTTPS無効".to_string();
    }
    match crate::tls::cert_info_for(&site.id) {
        Some(c) => format!(
            "{} / 有効期限 {} (残り{}日)<br><span class=\"small\">SHA-256: {}</span>",
            c.source_label(),
            crate::state::fmt_unix_local(c.not_after),
            c.days_left(),
            esc(&c.fingerprint)
        ),
        None => "証明書なし".to_string(),
    }
}

fn acme_status_text(site: &crate::sites::Site) -> String {
    if site.https_mode != "acme" {
        return String::new();
    }
    let st = crate::acme::status(&site.id);
    let next = crate::acme::next_renewal_unix(&site.id)
        .map(|t| format!(" / 次回更新目安 {}", crate::state::fmt_unix_local(t)))
        .unwrap_or_default();
    let label = match st.state.as_str() {
        "running" => "取得中",
        "ok" => "取得済み",
        "error" => "エラー",
        _ => "未取得",
    };
    format!(
        "<br>ACME: <b>{label}</b>{} {}",
        next,
        if st.message.is_empty() {
            String::new()
        } else {
            format!("<br><span class=\"small\">{}</span>", esc(&st.message))
        }
    )
}

fn sites_page(admin: &Admin, csrf: &str, msg: Option<&str>, errors: &[String]) -> String {
    let _ = admin;
    let settings = crate::settings::get();
    let msg_html = msg
        .map(|m| format!(r#"<div class="msg">{}</div>"#, esc(m)))
        .unwrap_or_default();
    let err_html = if errors.is_empty() {
        String::new()
    } else {
        format!(
            r#"<div class="warn"><b>保存できませんでした:</b><br>{}</div>"#,
            errors.iter().map(|e| esc(e)).collect::<Vec<_>>().join("<br>")
        )
    };
    let mut cards = String::new();
    for site in crate::sites::list() {
        let is_default = site.is_default();
        let toggle_form = if is_default {
            "<span class=\"small\">既定サイト（常時有効）</span>".to_string()
        } else {
            format!(
                r#"<form class="inline" method="post" action="/sites/toggle">{csrf}<input type="hidden" name="id" value="{id}"><button type="submit">{}</button></form>"#,
                if site.enabled { "無効にする" } else { "有効にする" },
                csrf = csrf_field(csrf),
                id = esc(&site.id),
            )
        };
        let delete_form = if is_default {
            String::new()
        } else {
            format!(
                r#"<form class="inline" method="post" action="/sites/delete" onsubmit="return confirm('サイト「{id}」を削除しますか？')">{csrf}<input type="hidden" name="id" value="{id}">
<label><input type="checkbox" name="keep_files" value="1" checked> ファイルを残す</label>
<button type="submit">削除</button></form>"#,
                csrf = csrf_field(csrf),
                id = esc(&site.id),
            )
        };
        cards.push_str(&format!(
            r##"<fieldset><legend>{label} {state}</legend>
<p class="small">ドキュメントルート: {docroot} / データ: {data}</p>
<form method="post" action="/sites/update">
{csrf}<input type="hidden" name="id" value="{id}">
<table>
<tr><td style="width:200px">ホスト名（ドメイン）</td><td>{hostnames}</td><td class="small">カンマ区切り。例: blog.example.com{default_note}</td></tr>
<tr><td>有効</td><td>{enabled}</td><td class="small"></td></tr>
<tr><td>PHP</td><td>{php}</td><td class="small">無効にすると .php は403になります（ソースは公開されません）</td></tr>
<tr><td>HTTPS方式</td><td>{https_mode}</td><td class="small">ACMEはLet's Encrypt自動取得・自動更新</td></tr>
<tr><td>HTTP→HTTPSリダイレクト</td><td>{redirect}</td><td class="small"></td></tr>
<tr><td>HSTS</td><td>{hsts}</td><td class="small"></td></tr>
<tr><td>証明書</td><td colspan="2">{cert}{acme}</td></tr>
</table>
<p><button type="submit">このサイトを保存</button>
<a href="/?site={id_q}"><button type="button">ファイル管理</button></a>
{toggle_form} {delete_form}</p>
</form>
<p>
<form class="inline" method="post" action="/sites/acme/obtain">{csrf}<input type="hidden" name="id" value="{id}">
<button type="submit">ACME今すぐ取得/更新</button></form>
<form class="inline" method="post" action="/sites/cert/regenerate" onsubmit="return confirm('自己署名証明書を作り直しますか？')">{csrf}<input type="hidden" name="id" value="{id}">
<button type="submit">自己署名証明書を再生成</button></form>
</p>
<details><summary>証明書をインポート（このサイト用）</summary>
<form method="post" action="/sites/cert/import" enctype="multipart/form-data">
{csrf}<input type="hidden" name="site" value="{id}">
<p>証明書チェーンPEM:<br><textarea name="cert_pem" style="height:90px" placeholder="-----BEGIN CERTIFICATE-----"></textarea><br>
またはファイル: <input type="file" name="cert_file"></p>
<p>秘密鍵PEM:<br><textarea name="key_pem" style="height:90px" placeholder="-----BEGIN PRIVATE KEY-----"></textarea><br>
またはファイル: <input type="file" name="key_file"></p>
<p><button type="submit">インポート</button></p>
</form></details>
</fieldset>"##,
            label = esc(&site.label()),
            state = if site.enabled { "" } else { "（無効）" },
            docroot = esc(&crate::sites::docroot_for(&site.id).display().to_string()),
            data = esc(&crate::sites::data_dir_for(&site.id).display().to_string()),
            csrf = csrf_field(csrf),
            id = esc(&site.id),
            id_q = percent_encode(&site.id),
            hostnames = text_input("hostnames", &site.hostnames.join(","), 40),
            default_note = if is_default {
                "。既定サイトは空欄でも全ホストを受けます。ACMEを使う場合はドメインを入れてください"
            } else {
                ""
            },
            enabled = checkbox("enabled", site.enabled, "このサイトを有効にする"),
            php = checkbox("php_enabled", site.php_enabled, "PHPを実行する"),
            https_mode = select_input("https_mode", &https_mode_options(), &site.https_mode),
            redirect = select_input("redirect", &inherit_options(), &site.redirect),
            hsts = select_input("hsts", &inherit_options(), &site.hsts),
            cert = cert_status_text(&site),
            acme = acme_status_text(&site),
            toggle_form = toggle_form,
            delete_form = delete_form,
        ));
    }

    let inner = format!(
        r##"<div class="menu">
<a href="/">ファイル</a><a href="/sites">サイト管理</a><a href="/stats">統計</a><a href="/logs">ログ</a><a href="/backups">バックアップ</a><a href="/update">アップデート</a><a href="/settings">設定</a>
<span style="flex:1"></span>
<form class="inline" method="post" action="/logout">{csrf}<button type="submit">ログアウト</button></form>
</div>
<div class="body">
{msg_html}{err_html}
<fieldset><legend>複数サイト（バーチャルホスト）について</legend>
<p class="small">ホスト名（ドメイン）ごとに別サイトを公開できます。名前付きサイトのファイルは www/sites/&lt;ID&gt;/、データは /data/sites/&lt;ID&gt;/ に置かれ、PHPは自分のサイト以外を読めません（open_basedir）。証明書はSNIでサイトごとに切り替わります。未知のホスト名は既定サイトが受けます。</p>
<p class="small">ACME（Let's Encrypt）を使う前に: ①ドメインのDNSがこのマシンを指す ②ルーターで80番と443番を転送する ③まず設定ページでACMEディレクトリを<b>staging</b>にして試す（本番はレート制限があります）。現在のACME設定: メール「{acme_email}」/ ディレクトリ「{acme_dir}」/ 自動更新{acme_auto}（<a href="/settings">設定ページ</a>で変更）。</p>
</fieldset>
{cards}
<fieldset><legend>サイトを追加</legend>
<form method="post" action="/sites/add">
{csrf}
<table>
<tr><td style="width:200px">サイトID</td><td>{new_id}</td><td class="small">英小文字・数字・ハイフン（フォルダ名になります）。例: blog</td></tr>
<tr><td>ホスト名（ドメイン）</td><td>{new_host}</td><td class="small">カンマ区切り。例: blog.example.com</td></tr>
<tr><td>PHP</td><td>{new_php}</td><td class="small"></td></tr>
<tr><td>HTTPS方式</td><td>{new_https}</td><td class="small"></td></tr>
</table>
<p><button type="submit">サイトを追加</button></p>
</form>
</fieldset>
<div class="warn">この管理画面はLAN内専用です。ルーターのポート転送でインターネットに公開しないでください（公開するのは80/443だけです）。</div>
</div>"##,
        csrf = csrf_field(csrf),
        acme_email = esc(if settings.acme_email.is_empty() { "未設定" } else { &settings.acme_email }),
        acme_dir = esc(&settings.acme_directory),
        acme_auto = if settings.acme_auto_renew { "有効" } else { "無効" },
        new_id = text_input("id", "", 24),
        new_host = text_input("hostnames", "", 40),
        new_php = checkbox("php_enabled", true, "PHPを実行する"),
        new_https = select_input("https_mode", &https_mode_options(), "inherit"),
    );
    page_shell(
        "サイト管理",
        &inner,
        &format!("サイト {}件", crate::sites::list().len()),
    )
}

fn site_from_fields(
    id: &str,
    form: &[(String, String)],
    base: Option<&crate::sites::Site>,
) -> crate::sites::Site {
    let get = |name: &str| form_get(form, name).unwrap_or("").trim().to_string();
    crate::sites::Site {
        id: id.to_string(),
        hostnames: crate::sites::parse_hostnames(&get("hostnames")),
        // Update form carries the checkbox; add form does not
        // (caller forces enabled=true there). Default site is
        // always enabled.
        enabled: id == crate::sites::DEFAULT_ID || form_get(form, "enabled").is_some(),
        php_enabled: form_get(form, "php_enabled").is_some(),
        https_mode: {
            let v = get("https_mode");
            if v.is_empty() { "inherit".to_string() } else { v }
        },
        redirect: {
            let v = get("redirect");
            if v.is_empty() { base.map(|b| b.redirect.clone()).unwrap_or_else(|| "inherit".into()) } else { v }
        },
        hsts: {
            let v = get("hsts");
            if v.is_empty() { base.map(|b| b.hsts.clone()).unwrap_or_else(|| "inherit".into()) } else { v }
        },
    }
}

/// After saving an ACME site without a valid ACME cert, kick off
/// issuance immediately so the user sees progress on this page.
fn maybe_kick_acme(admin: &Admin, site: &crate::sites::Site) -> String {
    if site.https_mode != "acme" || !site.enabled {
        return String::new();
    }
    let has_acme = crate::tls::cert_info_for(&site.id)
        .map(|c| c.source == "acme" && c.days_left() >= 30)
        .unwrap_or(false);
    if has_acme {
        return String::new();
    }
    match crate::acme::obtain_async(&site.id) {
        Ok(()) => {
            admin.event(format!("ACME証明書の取得を開始 [{}]", site.id));
            " ACME証明書の取得を開始しました（このページで状態を確認できます）".to_string()
        }
        Err(e) => format!(" ACME取得は開始できませんでした: {e}"),
    }
}

fn sites_post(admin: &Admin, path: &str, form: &[(String, String)], csrf: &str) -> Response {
    let id = form_get(form, "id").unwrap_or("").trim().to_string();
    let redirect_msg = |msg: String| {
        Response::redirect(&format!("/sites?msg={}", percent_encode(&msg)))
    };
    match path {
        "/sites/add" => {
            if !crate::sites::valid_site_id(&id) {
                return Response::html(
                    400,
                    sites_page(admin, csrf, None, &[format!(
                        "サイトID「{id}」が不正です（英小文字・数字・ハイフン、32文字まで）"
                    )]),
                );
            }
            let mut sites = crate::sites::list();
            if sites.iter().any(|s| s.id == id) {
                return Response::html(
                    400,
                    sites_page(admin, csrf, None, &[format!("サイトID「{id}」は既にあります")]),
                );
            }
            let mut site = site_from_fields(&id, form, None);
            site.enabled = true;
            sites.push(site.clone());
            match crate::sites::save_and_apply(sites) {
                Ok(()) => {
                    admin.event(format!("サイトを追加: {}", site.label()));
                    let kick = maybe_kick_acme(admin, &site);
                    redirect_msg(format!("サイト「{}」を追加しました。{kick}", site.label()))
                }
                Err(errors) => Response::html(400, sites_page(admin, csrf, None, &errors)),
            }
        }
        "/sites/update" => {
            let mut sites = crate::sites::list();
            let Some(pos) = sites.iter().position(|s| s.id == id) else {
                return error_page(404, "サイトが見つかりません。");
            };
            let base = sites[pos].clone();
            let site = site_from_fields(&id, form, Some(&base));
            sites[pos] = site.clone();
            match crate::sites::save_and_apply(sites) {
                Ok(()) => {
                    admin.event(format!("サイトを更新: {}", site.label()));
                    let kick = maybe_kick_acme(admin, &site);
                    redirect_msg(format!("サイト「{}」を保存しました。{kick}", site.label()))
                }
                Err(errors) => Response::html(400, sites_page(admin, csrf, None, &errors)),
            }
        }
        "/sites/toggle" => {
            if id == crate::sites::DEFAULT_ID {
                return error_page(400, "既定サイトは無効にできません。");
            }
            let mut sites = crate::sites::list();
            let Some(site) = sites.iter_mut().find(|s| s.id == id) else {
                return error_page(404, "サイトが見つかりません。");
            };
            site.enabled = !site.enabled;
            let label = site.label();
            let enabled = site.enabled;
            match crate::sites::save_and_apply(sites) {
                Ok(()) => {
                    admin.event(format!(
                        "サイトを{}: {label}",
                        if enabled { "有効化" } else { "無効化" }
                    ));
                    redirect_msg(format!(
                        "サイト「{label}」を{}にしました",
                        if enabled { "有効" } else { "無効" }
                    ))
                }
                Err(errors) => Response::html(400, sites_page(admin, csrf, None, &errors)),
            }
        }
        "/sites/delete" => {
            if id == crate::sites::DEFAULT_ID {
                return error_page(400, "既定サイトは削除できません。");
            }
            let keep_files = form_get(form, "keep_files").is_some();
            let mut sites = crate::sites::list();
            let Some(pos) = sites.iter().position(|s| s.id == id) else {
                return error_page(404, "サイトが見つかりません。");
            };
            let removed = sites.remove(pos);
            if let Err(errors) = crate::sites::save_and_apply(sites) {
                return Response::html(400, sites_page(admin, csrf, None, &errors));
            }
            if !keep_files {
                let _ = std::fs::remove_dir_all(crate::sites::docroot_for(&id));
                let _ = std::fs::remove_dir_all(crate::sites::data_dir_for(&id));
                crate::sys::sync_disks();
            }
            admin.event(format!("サイトを削除: {}", removed.label()));
            redirect_msg(format!(
                "サイト「{}」を削除しました{}",
                removed.label(),
                if keep_files { "（ファイルは残しました）" } else { "（ファイルも削除しました）" }
            ))
        }
        "/sites/cert/regenerate" => {
            if crate::sites::get(&id).is_none() {
                return error_page(404, "サイトが見つかりません。");
            }
            match crate::tls::regenerate_for(&id) {
                Ok(info) => {
                    admin.event(format!("自己署名証明書を再生成 [{}]", id));
                    redirect_msg(format!(
                        "自己署名証明書を再生成しました [{}] (SHA-256: {})",
                        id, info.fingerprint
                    ))
                }
                Err(e) => Response::html(500, sites_page(admin, csrf, None, &[e])),
            }
        }
        "/sites/acme/obtain" => match crate::acme::obtain_async(&id) {
            Ok(()) => {
                admin.event(format!("ACME証明書の取得を開始 [{}]", id));
                redirect_msg(format!(
                    "ACME証明書の取得を開始しました [{}]。数十秒後にこのページを再読み込みしてください",
                    id
                ))
            }
            Err(e) => Response::html(400, sites_page(admin, csrf, None, &[e])),
        },
        _ => error_page(404, "ページが見つかりません。"),
    }
}

// -------------------------------------------------------- settings UI ----

fn text_input(name: &str, value: &str, size: u32) -> String {
    format!(
        r#"<input type="text" name="{name}" value="{}" size="{size}">"#,
        esc(value)
    )
}

fn num_input(name: &str, value: u32, min: u32, max: u32) -> String {
    format!(
        r#"<input type="number" name="{name}" value="{value}" min="{min}" max="{max}" style="width:90px">"#
    )
}

fn checkbox(name: &str, on: bool, label: &str) -> String {
    format!(
        r#"<label><input type="checkbox" name="{name}" value="1"{}> {label}</label>"#,
        if on { " checked" } else { "" }
    )
}

fn select_input(name: &str, options: &[(&str, &str)], current: &str) -> String {
    let mut out = format!(r#"<select name="{name}">"#);
    for (value, label) in options {
        out.push_str(&format!(
            r#"<option value="{}"{}>{}</option>"#,
            esc(value),
            if *value == current { " selected" } else { "" },
            esc(label)
        ));
    }
    out.push_str("</select>");
    out
}

fn row(label: &str, control: String, note: &str) -> String {
    format!(
        r#"<tr><td style="width:230px">{label}</td><td>{control}</td><td class="small">{note}</td></tr>"#
    )
}

fn acme_kind(directory: &str) -> &'static str {
    match directory {
        "production" => "production",
        "staging" => "staging",
        _ => "custom",
    }
}

fn settings_page(admin: &Admin, csrf: &str, msg: Option<&str>, errors: &[String]) -> String {
    let s = crate::settings::get();
    let pool = crate::fastcgi::status();
    let cert = crate::tls::cert_info();
    let ntp = crate::ntp::status();
    let load_warnings = crate::settings::load_warnings();

    let msg_html = msg
        .map(|m| format!(r#"<div class="msg">{}</div>"#, esc(m)))
        .unwrap_or_default();
    let err_html = if errors.is_empty() {
        String::new()
    } else {
        format!(
            r#"<div class="warn"><b>設定を保存できませんでした:</b><br>{}</div>"#,
            errors.iter().map(|e| esc(e)).collect::<Vec<_>>().join("<br>")
        )
    };
    let warn_html = if load_warnings.is_empty() {
        String::new()
    } else {
        format!(
            r#"<div class="warn"><b>起動時の設定警告:</b><br>{}</div>"#,
            load_warnings.iter().map(|e| esc(e)).collect::<Vec<_>>().join("<br>")
        )
    };
    let pool_warn = pool
        .warning
        .as_ref()
        .map(|w| format!(r#"<div class="warn">{}</div>"#, esc(w)))
        .unwrap_or_default();
    let tls_warn = crate::tls::warning()
        .map(|w| format!(r#"<div class="warn">{}</div>"#, esc(&w)))
        .unwrap_or_default();

    let cert_rows = match &cert {
        Some(c) => format!(
            "{}{}{}{}{}",
            row("証明書の種類", esc(if c.self_signed { "自己署名証明書" } else { "インポート済み証明書" }), if c.self_signed { "ブラウザで警告が出ます。本番では実証明書をインポートしてください" } else { "" }),
            row("サブジェクト", esc(&c.subject), ""),
            row("発行者", esc(&c.issuer), ""),
            row("有効期限", format!("{} 〜 {}", crate::state::fmt_unix_local(c.not_before), crate::state::fmt_unix_local(c.not_after)), ""),
            row("SHA-256指紋", format!("<span class=\"small\">{}</span>", esc(&c.fingerprint)), "GUIのシステム/設定ページにも表示されます"),
        ),
        None => row("証明書", "未生成".to_string(), ""),
    };
    let cert_sans = cert
        .as_ref()
        .map(|c| c.sans.join(", "))
        .unwrap_or_default();

    let ntp_text = match (&ntp.last_sync_unix, &ntp.last_error) {
        (Some(t), _) => format!(
            "同期済み {} (ずれ {} ms, {}回)",
            crate::state::fmt_unix_local(*t),
            ntp.last_offset_ms.unwrap_or(0),
            ntp.sync_count
        ),
        (None, Some(e)) => format!("未同期: {}", esc(e)),
        _ => "未同期".to_string(),
    };

    let php_log = crate::state::php_log_tail();
    let php_log_html = if php_log.is_empty() {
        "<p class=\"small\">(PHPのエラーログはまだありません)</p>".to_string()
    } else {
        format!(
            "<pre style=\"background:#fff;border:2px inset #fff;padding:8px;overflow:auto;max-height:220px;font-size:12px\">{}</pre>",
            esc(&php_log.join("\n"))
        )
    };

    let tz_options: Vec<(&str, &str)> = crate::settings::TIMEZONES
        .iter()
        .map(|(n, _)| (*n, *n))
        .collect();

    let inner = format!(
        r##"<div class="menu">
<a href="/">ファイル</a><a href="/sites">サイト管理</a><a href="/stats">統計</a><a href="/logs">ログ</a><a href="/backups">バックアップ</a><a href="/update">アップデート</a><a href="/settings">設定</a>
<span style="flex:1"></span>
<form class="inline" method="post" action="/logout">{csrf}<button type="submit">ログアウト</button></form>
</div>
<div class="body">
{msg_html}{err_html}{warn_html}{pool_warn}{tls_warn}

<fieldset><legend>現在の状態</legend>
<table>
{status_rows}
</table>
<p>
<form class="inline" method="post" action="/settings/preset">{csrf}
<input type="hidden" name="preset" value="production">
<button type="submit">本番モードにする</button></form>
<form class="inline" method="post" action="/settings/preset">{csrf}
<input type="hidden" name="preset" value="development">
<button type="submit">開発モードにする</button></form>
<span class="small">本番: HTTPS+リダイレクト+HSTS+管理画面HTTPS有効、エラー表示オフ / 開発: エラー表示オン、リダイレクト・HSTS・管理画面HTTPSオフ</span>
</p>
</fieldset>

<form method="post" action="/settings/save">
{csrf}
<fieldset><legend>サーバー</legend>
<table>
{server_rows}
</table>
</fieldset>

<fieldset><legend>ネットワーク（再起動で反映）</legend>
<table>
{network_rows}
</table>
<div class="warn">固定IPを間違えると再起動後に接続できなくなることがあります。ルーターのDHCP予約（MACアドレス固定）も安全な方法です。固定IPにする場合は、ゲートウェイとDNSも正しく入れてください。</div>
</fieldset>

<fieldset><legend>ポート（再起動で反映）</legend>
<table>
{port_rows}
</table>
<p class="small">実機では公開ページ=80、HTTPS=443、管理画面=8080 が標準です。インターネット公開時はルーターで 80/443 だけを転送し、管理画面ポートは絶対に転送しないでください。</p>
</fieldset>

<fieldset><legend>HTTPS</legend>
<table>
{https_rows}
</table>
</fieldset>

<fieldset><legend>PHP</legend>
<table>
{php_rows}
</table>
<p class="small">FastCGIはPHPを常駐させて高速化します（OPcacheも効きます）。CGIはリクエストごとにPHPを起動する従来方式です。FastCGIが起動できない場合は自動でCGIに切り替わります。</p>
</fieldset>

<fieldset><legend>サイト / 管理画面 / 時刻 / その他</legend>
<table>
{misc_rows}
</table>
</fieldset>

<fieldset><legend>表示高速化（gzip / keep-alive / キャッシュ）</legend>
<table>
{speed_rows}
</table>
<p class="small">gzipはテキスト系（HTML/CSS/JS/JSON/SVG等）の応答を圧縮します。keep-aliveは1つの接続で複数リクエストを処理します。静的ファイルにはETag/Last-Modifiedが付き、変わっていなければ304で返ります。</p>
</fieldset>

<fieldset><legend>自動バックアップ / ログ</legend>
<table>
{backup_rows}
</table>
<p class="small">フルバックアップ（全サイト＋設定＋証明書。秘密鍵を含むため取扱注意）は「バックアップ」ページで一覧・復元できます。自動分のみ保持数で古いものから削除されます。</p>
</fieldset>

<fieldset><legend>Let's Encrypt (ACME自動取得・自動更新)</legend>
<table>
{acme_rows}
</table>
<div class="warn">まず <b>staging</b> で試してください（staging証明書はブラウザで警告が出ますが、流れの確認用です）。本番はレート制限があり、失敗を繰り返すと数時間〜数日発行できなくなります。前提: ドメインのDNSがこのマシンを指し、ルーターで80番と443番が転送されていること。サイトごとの取得は「サイト管理」ページから行います。</div>
</fieldset>

<fieldset><legend>インストーラー（内蔵ディスクへインストール）</legend>
<p class="small">SabaOSを内蔵ディスクへインストールするには、SabaOS本体の画面（GUI）で <b>ツール &gt; インストーラー</b>、またはデスクトップの「インストーラー」アイコンを開いてください。誤消去防止のため、インストーラーは物理画面でのみ操作できます（管理画面からは実行できません）。インストール先ディスクの全データが消去されます。事前にバックアップを取ってください。</p>
</fieldset>

<p><button type="submit">設定を保存して適用</button>
<span class="small">ポートとネットワーク以外は即時反映されます。設定は /data/settings.conf に保存されます。</span></p>
</form>

<fieldset><legend>HTTPS証明書</legend>
<table>
{cert_rows}
{cert_sans_row}
</table>
<p>
<form class="inline" method="post" action="/settings/cert/regenerate"
 onsubmit="return confirm('自己署名証明書を作り直しますか？ブラウザの警告で表示される指紋が変わります。')">{csrf}
<button type="submit">自己署名証明書を再生成</button></form>
</p>
<p class="small">これは既定サイトの証明書です。サイトごとの証明書（自己署名/インポート/Let's Encrypt ACME自動取得）は「サイト管理」ページで設定します。実証明書をインポートする場合は、証明書チェーンPEMと秘密鍵PEMを貼るかファイルを選んでください。鍵が証明書と一致しない場合は拒否されます。</p>
<form method="post" action="/settings/cert/import" enctype="multipart/form-data">
{csrf}
<p>証明書PEM:<br><textarea name="cert_pem" style="height:110px" placeholder="-----BEGIN CERTIFICATE-----"></textarea><br>
またはファイル: <input type="file" name="cert_file"></p>
<p>秘密鍵PEM:<br><textarea name="key_pem" style="height:110px" placeholder="-----BEGIN PRIVATE KEY-----"></textarea><br>
またはファイル: <input type="file" name="key_file"></p>
<p><button type="submit">証明書をインポート</button></p>
</form>
</fieldset>

<fieldset><legend>時刻同期 (NTP)</legend>
<table>
{ntp_rows}
</table>
<p><form class="inline" method="post" action="/settings/ntp/sync">{csrf}
<button type="submit">今すぐ同期</button></form></p>
</fieldset>

<fieldset><legend>PHPエラーログ（直近）</legend>
{php_log_html}
</fieldset>
</div>"##,
        csrf = csrf_field(csrf),
        status_rows = format!(
            "{}{}{}{}{}{}",
            row("モード", format!("<b>{}</b>", s.mode_label()), ""),
            row("PHP実行方式", format!("設定: {} / 実際: {} (ワーカー {}/{} 稼働, {}件処理)",
                esc(&pool.engine_setting), esc(&pool.effective),
                pool.workers_alive, pool.workers_total, pool.requests_served), ""),
            row("HTTPS", if s.https_enabled {
                if crate::tls::listening() { format!("有効・待受中 (ポート {})", s.https_port) }
                else { "有効・待受開始中".to_string() }
            } else { "無効".to_string() }, ""),
            row("管理画面", if admin.enabled() { format!("有効 ({} ポート {})", if s.admin_https { "HTTPS" } else { "HTTP" }, admin.port()) } else { "無効".to_string() }, "LAN内専用。転送しないこと"),
            row("サイト数", format!("{}件（既定＋名前付き）", crate::sites::list().len()), "サイト管理ページで編集"),
            row("NTP", ntp_text.clone(), ""),
        ),
        server_rows = format!(
            "{}",
            row("ホスト名", text_input("hostname", &s.hostname, 24), "英小文字・数字・ハイフン。自己署名証明書の名前にも使われます"),
        ),
        network_rows = format!(
            "{}{}{}{}{}",
            row("方式", select_input("network_mode", &[("dhcp", "DHCP（自動）"), ("static", "固定IP")], &s.network_mode), "再起動で反映"),
            row("固定IPアドレス", text_input("static_ip", &s.static_ip, 18), "例: 192.168.1.100"),
            row("プレフィックス長", num_input("static_prefix", s.static_prefix, 1, 32), "通常は24"),
            row("ゲートウェイ", text_input("static_gateway", &s.static_gateway, 18), "例: 192.168.1.1"),
            row("DNSサーバー", text_input("static_dns", &s.static_dns, 18), "例: 1.1.1.1"),
        ),
        port_rows = format!(
            "{}{}{}",
            row("HTTPポート", num_input("http_port", s.http_port as u32, 1, 65535), "標準80。再起動で反映"),
            row("HTTPSポート", num_input("https_port", s.https_port as u32, 1, 65535), "標準443。再起動で反映"),
            row("管理画面ポート", num_input("admin_port", s.admin_port as u32, 1, 65535), "標準8080。再起動で反映。公開しないこと"),
        ),
        https_rows = format!(
            "{}{}{}",
            row("HTTPS", checkbox("https_enabled", s.https_enabled, "HTTPSを有効にする"), "即時反映"),
            row("リダイレクト", checkbox("redirect_https", s.redirect_https, "HTTPをHTTPSへ301リダイレクト"), "本番モードで有効。自己署名証明書だと警告ページに飛びます"),
            row("HSTS", checkbox("hsts", s.hsts, "HSTSヘッダーを送る"), "HTTPS有効時のみ。証明書が正しい本番でのみ推奨"),
        ),
        php_rows = format!(
            "{}{}{}{}{}{}{}",
            row("実行方式", select_input("php_engine", &[("fastcgi", "FastCGI（常駐・高速）"), ("cgi", "CGI（都度起動）")], &s.php_engine), "即時反映（ワーカー再起動）"),
            row("ワーカー数", num_input("php_workers", s.php_workers, 1, 16), "同時実行できるPHPリクエスト数"),
            row("再起動間隔", num_input("php_recycle", s.php_recycle, 0, 100000), "リクエスト数。0=無制限"),
            row("タイムアウト", format!("{} 秒", num_input("php_timeout", s.php_timeout, 1, 600)), "超えたワーカーは強制終了して再起動"),
            row("最大リクエスト", format!("{} MB", num_input("max_body_mb", s.max_body_mb, 1, 64)), "POST/アップロード上限"),
            row("エラー表示", checkbox("error_display", s.error_display, "PHPエラーを画面に表示する"), "本番ではオフ推奨（ログには残ります）"),
            row("OPcache", checkbox("opcache", s.opcache, "OPcacheを有効にする"), "FastCGIで効果大。編集は即時反映されます"),
        ),
        misc_rows = format!(
            "{}{}{}{}{}{}{}{}",
            row("インデックス", text_input("index_files", &s.index_files, 32), "カンマ区切り。例: index.php,index.html"),
            row("アクセスログ", checkbox("access_log", s.access_log, "アクセスログを記録する"), "GUI表示とコンソール出力"),
            row("管理画面", checkbox("admin_enabled", s.admin_enabled, "管理画面を有効にする"), "無効化するとこの画面も開けなくなります（GUIで再有効化可）"),
            row("管理画面HTTPS", checkbox("admin_https", s.admin_https, "管理画面をHTTPS化する（推奨）"), "自己署名証明書。指紋はGUIで確認。切替は即時反映（URLのhttps/httpが変わります）"),
            row("セッション", format!("{} 分", num_input("admin_session_minutes", s.admin_session_minutes, 5, 1440)), "管理画面ログインの有効時間"),
            row("タイムゾーン", select_input("timezone", &tz_options, &s.timezone), "PHPと画面時計に反映"),
            row("画面減光", format!("{} 分", num_input("gui_dim_minutes", s.gui_dim_minutes, 0, 120)), "無操作で減光。0=減光しない"),
            row("バックアップ保持", format!("{} 件", num_input("backup_retention", s.backup_retention, 1, 100)), ""),
        ) + &format!(
            "{}{}",
            row("NTP同期", checkbox("ntp_enabled", s.ntp_enabled, "NTPで時刻同期する"), "証明書の有効期限判定に必要"),
            row("NTPサーバー", text_input("ntp_server", &s.ntp_server, 24), "例: ntp.nict.jp"),
        ),
        cert_sans_row = row("SAN (対象名)", esc(&cert_sans), "")
            + &row(
                "管理画面証明書",
                match crate::tls::admin_cert_info() {
                    Some(c) => format!(
                        "自己署名 / 有効期限 {}<br><span class=\"small\">SHA-256: {}</span>",
                        crate::state::fmt_unix_local(c.not_after),
                        esc(&c.fingerprint)
                    ),
                    None => "未生成".to_string(),
                },
                "管理画面HTTPSの警告で表示される指紋と一致するか確認してください",
            ),
        speed_rows = format!(
            "{}{}{}{}{}{}",
            row("gzip圧縮", checkbox("gzip_enabled", s.gzip_enabled, "テキスト系応答をgzip圧縮する"), "Accept-Encoding対応クライアントのみ"),
            row("gzip最小サイズ", format!("{} バイト", num_input("gzip_min_bytes", s.gzip_min_bytes, 0, 1048576)), "これ未満は圧縮しません"),
            row("keep-alive", checkbox("keepalive_enabled", s.keepalive_enabled, "接続を使い回す"), "表示高速化"),
            row("keep-alive待機", format!("{} 秒", num_input("keepalive_timeout_secs", s.keepalive_timeout_secs, 1, 120)), "次のリクエスト待ち時間"),
            row("keep-alive上限", format!("{} 件/接続", num_input("keepalive_max_requests", s.keepalive_max_requests, 1, 1000)), ""),
            row("静的キャッシュ", format!("{} 秒", num_input("static_cache_max_age", s.static_cache_max_age, 0, 31536000)), "Cache-Control max-age。0=no-cache"),
        ),
        backup_rows = format!(
            "{}{}{}{}{}",
            row("自動バックアップ", checkbox("auto_backup_enabled", s.auto_backup_enabled, "毎日自動でフルバックアップする"), ""),
            row("実行時刻", text_input("auto_backup_time", &s.auto_backup_time, 8), "HH:MM（現地時刻）。既定 03:00"),
            row("実行間隔", format!("{} 分", num_input("auto_backup_interval_minutes", s.auto_backup_interval_minutes, 0, 10080)), "0=毎日指定時刻。1以上でその間隔ごと（テスト用）"),
            row("ログ保持", format!("{} 日", num_input("log_retention_days", s.log_retention_days, 1, 365)), "アクセスログ/エラーログの保持日数"),
            row("ログ最大サイズ", format!("{} MB", num_input("log_max_mb", s.log_max_mb, 1, 256)), "超えるとローテーションします"),
        ),
        acme_rows = format!(
            "{}{}{}{}",
            row("メールアドレス", text_input("acme_email", &s.acme_email, 32), "Let's Encryptアカウント登録用（期限切れ警告の宛先）。空欄でも取得できます"),
            row("ディレクトリ", select_input("acme_directory_kind", &[("production", "production（本番）"), ("staging", "staging（テスト・推奨で最初に試す）"), ("custom", "カスタムURL")], acme_kind(&s.acme_directory)), "staging証明書はブラウザで警告が出ます"),
            row("カスタムURL", text_input("acme_directory_custom", if acme_kind(&s.acme_directory) == "custom" { &s.acme_directory } else { "" }, 48), "ディレクトリでカスタムURLを選んだ場合のみ"),
            row("自動更新", checkbox("acme_auto_renew", s.acme_auto_renew, "有効期限30日前を切ったら自動更新する"), "起動時と6時間ごとに確認"),
        ),
        ntp_rows = format!(
            "{}{}",
            row("状態", ntp_text, ""),
            row("サーバー", esc(&s.ntp_server), "下の設定保存で変更できます"),
        ),
    );
    page_shell("設定", &inner, &format!("モード: {}", s.mode_label()))
}

fn settings_post(admin: &Admin, path: &str, form: &[(String, String)], csrf: &str) -> Response {
    match path {
        "/settings/preset" => {
            let preset = form_get(form, "preset").unwrap_or("");
            let mut s = crate::settings::get();
            s.apply_preset(preset);
            match crate::settings::save_and_apply(s) {
                Ok(_) => {
                    let label = if preset == "production" { "本番モード" } else { "開発モード" };
                    admin.event(format!("{label}に切り替えました"));
                    Response::redirect(&format!(
                        "/settings?msg={}",
                        percent_encode(&format!("{label}に切り替えました"))
                    ))
                }
                Err(errors) => Response::html(400, settings_page(admin, csrf, None, &errors)),
            }
        }
        "/settings/cert/regenerate" => match crate::tls::regenerate() {
            Ok(info) => {
                admin.event("自己署名証明書を再生成しました".to_string());
                Response::redirect(&format!(
                    "/settings?msg={}",
                    percent_encode(&format!(
                        "自己署名証明書を再生成しました (SHA-256: {})",
                        info.fingerprint
                    ))
                ))
            }
            Err(e) => Response::html(500, settings_page(admin, csrf, None, &[e])),
        },
        "/settings/ntp/sync" => {
            crate::ntp::kick();
            Response::redirect(&format!(
                "/settings?msg={}",
                percent_encode("NTP同期を開始しました。数秒後に再読み込みしてください")
            ))
        }
        "/settings/save" => {
            let mut errors: Vec<String> = Vec::new();
            let get = |name: &str| form_get(form, name).unwrap_or("").trim().to_string();
            let mut num = |name: &str, label: &str| -> u32 {
                match get(name).parse::<u32>() {
                    Ok(v) => v,
                    Err(_) => {
                        errors.push(format!("{label}は数値で入力してください"));
                        0
                    }
                }
            };
            let check = |name: &str| form_get(form, name).is_some();
            let mut s = crate::settings::get();
            s.hostname = get("hostname");
            s.network_mode = get("network_mode");
            s.static_ip = get("static_ip");
            s.static_prefix = num("static_prefix", "プレフィックス長");
            s.static_gateway = get("static_gateway");
            s.static_dns = get("static_dns");
            s.http_port = num("http_port", "HTTPポート") as u16;
            s.https_port = num("https_port", "HTTPSポート") as u16;
            s.admin_port = num("admin_port", "管理画面ポート") as u16;
            s.https_enabled = check("https_enabled");
            s.redirect_https = check("redirect_https");
            s.hsts = check("hsts");
            s.php_engine = get("php_engine");
            s.php_workers = num("php_workers", "PHPワーカー数");
            s.php_recycle = num("php_recycle", "再起動間隔");
            s.php_timeout = num("php_timeout", "PHPタイムアウト");
            s.max_body_mb = num("max_body_mb", "最大リクエストサイズ");
            s.error_display = check("error_display");
            s.opcache = check("opcache");
            s.index_files = get("index_files");
            s.access_log = check("access_log");
            s.admin_enabled = check("admin_enabled");
            if form_get(form, "acme_email").is_some() {
                s.acme_email = get("acme_email");
                s.acme_auto_renew = check("acme_auto_renew");
                s.acme_directory = match get("acme_directory_kind").as_str() {
                    "staging" => "staging".to_string(),
                    "custom" => get("acme_directory_custom"),
                    _ => "production".to_string(),
                };
            }
            // admin_https checkbox lives in the same form; only
            // honour it when the form actually carries the ACME
            // section too (full settings save), so partial posts
            // cannot silently flip it.
            if form_get(form, "acme_email").is_some() {
                s.admin_https = check("admin_https");
            }
            s.admin_session_minutes = num("admin_session_minutes", "セッション時間");
            s.timezone = get("timezone");
            s.gui_dim_minutes = num("gui_dim_minutes", "画面減光");
            s.backup_retention = num("backup_retention", "バックアップ保持数");
            if form_get(form, "gzip_min_bytes").is_some() {
                s.gzip_enabled = check("gzip_enabled");
                s.gzip_min_bytes = num("gzip_min_bytes", "gzip最小サイズ");
                s.keepalive_enabled = check("keepalive_enabled");
                s.keepalive_timeout_secs = num("keepalive_timeout_secs", "keep-alive待機");
                s.keepalive_max_requests = num("keepalive_max_requests", "keep-alive上限");
                s.static_cache_max_age = num("static_cache_max_age", "静的キャッシュ");
                s.auto_backup_enabled = check("auto_backup_enabled");
                s.auto_backup_time = get("auto_backup_time");
                s.auto_backup_interval_minutes =
                    num("auto_backup_interval_minutes", "自動バックアップ間隔");
                s.log_retention_days = num("log_retention_days", "ログ保持日数");
                s.log_max_mb = num("log_max_mb", "ログ最大サイズ");
            }
            // NTP fields live in the same save (kept from current
            // values when the form does not carry them).
            if form_get(form, "ntp_server").is_some() {
                s.ntp_server = get("ntp_server");
                s.ntp_enabled = check("ntp_enabled");
            }
            // Mode follows the preset-controlled fields.
            s.mode = if s.https_enabled && s.redirect_https && s.hsts && !s.error_display && s.admin_https {
                "production".to_string()
            } else if !s.redirect_https && !s.hsts && s.error_display && !s.admin_https {
                "development".to_string()
            } else {
                "custom".to_string()
            };
            if !errors.is_empty() {
                return Response::html(400, settings_page(admin, csrf, None, &errors));
            }
            match crate::settings::save_and_apply(s) {
                Ok(restart) => {
                    admin.event("設定を保存しました".to_string());
                    let mut msg = "設定を保存して適用しました".to_string();
                    if !restart.is_empty() {
                        msg.push_str(&format!(
                            "。{}は再起動後に反映されます",
                            restart.join("・")
                        ));
                    }
                    Response::redirect(&format!("/settings?msg={}", percent_encode(&msg)))
                }
                Err(errors) => Response::html(400, settings_page(admin, csrf, None, &errors)),
            }
        }
        _ => error_page(404, "ページが見つかりません。"),
    }
}

// ------------------------------------------- stats / logs / backup / update (v0.7.0) ----

fn menu_bar(csrf: &str) -> String {
    format!(
        r##"<div class="menu">
<a href="/">ファイル</a><a href="/sites">サイト管理</a><a href="/stats">統計</a><a href="/logs">ログ</a><a href="/backups">バックアップ</a><a href="/update">アップデート</a><a href="/settings">設定</a>
<span style="flex:1"></span>
<form class="inline" method="post" action="/logout">{csrf}<button type="submit">ログアウト</button></form>
</div>"##,
        csrf = csrf_field(csrf)
    )
}

fn svg_bars(series: &[(String, u64, u64)], use_bytes: bool, color: &str) -> String {
    let w = 920;
    let h = 180;
    let max = series
        .iter()
        .map(|(_, r, b)| if use_bytes { *b } else { *r })
        .max()
        .unwrap_or(0)
        .max(1);
    let n = series.len().max(1);
    let bw = (w as f64) / (n as f64);
    let mut out = format!(
        r##"<svg width="100%" viewBox="0 0 {w} {h}" style="background:#fff;border:2px inset #fff" role="img">"##
    );
    for (i, (label, req, bytes)) in series.iter().enumerate() {
        let v = if use_bytes { *bytes } else { *req };
        let bh = ((v as f64) / (max as f64) * ((h - 34) as f64)).max(if v > 0 { 2.0 } else { 0.0 });
        let x = i as f64 * bw;
        let y = (h - 18) as f64 - bh;
        out.push_str(&format!(
            r##"<rect x="{x:.1}" y="{y:.1}" width="{:.1}" height="{bh:.1}" fill="{color}"><title>{} : {}件 / {}</title></rect>"##,
            (bw - 2.0).max(1.0),
            esc(label),
            req,
            fmt_bytes(*bytes)
        ));
        if n <= 31 && (i % 2 == 0 || n <= 14) {
            out.push_str(&format!(
                r##"<text x="{:.1}" y="{}" font-size="10" text-anchor="middle">{}</text>"##,
                x + bw / 2.0,
                h - 4,
                esc(label)
            ));
        }
    }
    out.push_str("</svg>");
    out
}

fn stats_page(_admin: &Admin, csrf: &str, req: &Request) -> String {
    let st = crate::stats::snapshot();
    let site = req.query_get("site").unwrap_or("*").to_string();
    let period = req.query_get("period").unwrap_or("hour").to_string();
    let agg = if site == "*" {
        st.total.clone()
    } else {
        st.sites.get(&site).cloned().unwrap_or_default()
    };
    let mut site_options = String::new();
    for (value, label) in std::iter::once(("*".to_string(), "全サイト合計".to_string()))
        .chain(crate::sites::list().into_iter().map(|s| (s.id.clone(), s.label())))
    {
        site_options.push_str(&format!(
            r#"<option value="{}"{}>{}</option>"#,
            esc(&value),
            if value == site { " selected" } else { "" },
            esc(&label)
        ));
    }
    let (series, period_label) = if period == "day" {
        (crate::stats::daily_series(&st, &site, 30), "過去30日（日ごと）")
    } else {
        (crate::stats::hourly_series(&st, &site, 48), "過去48時間（1時間ごと）")
    };
    let graph_req = svg_bars(&series, false, "#2e5a7c");
    let graph_bytes = svg_bars(&series, true, "#3a7c2e");
    let top_paths = crate::stats::top_paths(&st, &site, 15);
    let mut path_rows = String::new();
    for (path, count, bytes) in &top_paths {
        path_rows.push_str(&format!(
            "<tr><td>{}</td><td>{count}</td><td>{}</td></tr>",
            esc(path),
            fmt_bytes(*bytes)
        ));
    }
    if path_rows.is_empty() {
        path_rows = "<tr><td colspan=\"3\">まだアクセスがありません</td></tr>".to_string();
    }
    let mut ref_rows = String::new();
    for (host, count) in crate::stats::top_referrers(&st, &site, 10) {
        ref_rows.push_str(&format!("<tr><td>{}</td><td>{count}</td></tr>", esc(&host)));
    }
    if ref_rows.is_empty() {
        ref_rows = "<tr><td colspan=\"2\">（なし）</td></tr>".to_string();
    }
    let mut ua_rows = String::new();
    for (family, count) in crate::stats::top_user_agents(&st, &site, 10) {
        ua_rows.push_str(&format!("<tr><td>{}</td><td>{count}</td></tr>", esc(&family)));
    }
    if ua_rows.is_empty() {
        ua_rows = "<tr><td colspan=\"2\">（なし）</td></tr>".to_string();
    }
    let inner = format!(
        r##"{menu}
<div class="body">
<form method="get" action="/stats">
サイト: <select name="site">{site_options}</select>
期間: <select name="period">
<option value="hour"{hour_sel}>過去48時間</option>
<option value="day"{day_sel}>過去30日</option>
</select>
<button type="submit">表示</button>
<span class="small">統計は集計のみ保存します（IPアドレスは保存しません）。再起動しても残ります。</span>
</form>
<fieldset><legend>合計</legend>
<table>
<tr><th>リクエスト</th><th>転送量</th><th>2xx</th><th>3xx</th><th>4xx</th><th>5xx</th><th>PHPエラー</th></tr>
<tr><td>{req}</td><td>{bytes}</td><td>{s2}</td><td>{s3}</td><td>{s4}</td><td>{s5}</td><td>{php}</td></tr>
</table>
</fieldset>
<fieldset><legend>リクエスト数（{period_label}）</legend>{graph_req}</fieldset>
<fieldset><legend>転送量（{period_label}）</legend>{graph_bytes}</fieldset>
<fieldset><legend>人気ページ</legend>
<table><tr><th>パス</th><th>件数</th><th>転送量</th></tr>{path_rows}</table>
</fieldset>
<fieldset><legend>参照元ホスト</legend>
<table><tr><th>ホスト</th><th>件数</th></tr>{ref_rows}</table>
</fieldset>
<fieldset><legend>ブラウザ種別</legend>
<table><tr><th>種別</th><th>件数</th></tr>{ua_rows}</table>
</fieldset>
</div>"##,
        menu = menu_bar(csrf),
        hour_sel = if period != "day" { " selected" } else { "" },
        day_sel = if period == "day" { " selected" } else { "" },
        req = agg.requests,
        bytes = fmt_bytes(agg.bytes),
        s2 = agg.s2xx,
        s3 = agg.s3xx,
        s4 = agg.s4xx,
        s5 = agg.s5xx,
        php = st.total.php_errors,
    );
    page_shell("統計", &inner, "統計")
}

fn logs_page(_admin: &Admin, csrf: &str, req: &Request) -> String {
    let files = crate::stats::list_log_files();
    let file = req
        .query_get("file")
        .map(|s| s.to_string())
        .unwrap_or_else(|| "access.log".to_string());
    let site_filter = req.query_get("site").unwrap_or("").to_string();
    let status_filter = req.query_get("status").unwrap_or("").to_string();
    let q = req.query_get("q").unwrap_or("").to_string();
    let mut file_options = String::new();
    for (name, size, _mtime) in &files {
        file_options.push_str(&format!(
            r#"<option value="{}"{}>{} ({})</option>"#,
            esc(name),
            if *name == file { " selected" } else { "" },
            esc(name),
            fmt_bytes(*size)
        ));
    }
    let lines = crate::stats::read_log_tail(&file, 2000).unwrap_or_default();
    let filtered: Vec<&String> = lines
        .iter()
        .filter(|line| {
            (site_filter.is_empty() || line.contains(&format!("[{site_filter}]")))
                && (status_filter.is_empty()
                    || line.split_whitespace().any(|tok| tok == status_filter))
                && (q.is_empty() || line.contains(&q))
        })
        .collect();
    let shown: Vec<&&String> = filtered.iter().rev().take(300).collect();
    let mut log_text = String::new();
    for line in shown.iter().rev() {
        log_text.push_str(&esc(line));
        log_text.push('\n');
    }
    if log_text.is_empty() {
        log_text = "（該当するログ行がありません）".to_string();
    }
    let settings = crate::settings::get();
    let inner = format!(
        r##"{menu}
<div class="body">
<form method="get" action="/logs">
ファイル: <select name="file">{file_options}</select>
サイトID: <input type="text" name="site" value="{site_filter}" size="12">
ステータス: <input type="text" name="status" value="{status_filter}" size="6">
検索: <input type="text" name="q" value="{q}" size="20">
<button type="submit">表示</button>
<a href="/logs/download?file={file_enc}">ダウンロード</a>
</form>
<p class="small">最新300行まで表示（全{total}行中{filtered}行が条件一致）。ログは /data/logs に保存され、{retention}日保持・{maxmb}MBでローテーションします。Webからは公開されません。</p>
<pre style="background:#fff;border:2px inset #fff;padding:8px;overflow:auto;max-height:60vh;font-size:12px">{log_text}</pre>
</div>"##,
        menu = menu_bar(csrf),
        site_filter = esc(&site_filter),
        status_filter = esc(&status_filter),
        q = esc(&q),
        file_enc = percent_encode(&file),
        total = lines.len(),
        filtered = filtered.len(),
        retention = settings.log_retention_days,
        maxmb = settings.log_max_mb,
    );
    page_shell("ログ", &inner, "ログ")
}

fn backups_page(_admin: &Admin, csrf: &str, msg: Option<&str>, error: Option<&str>) -> String {
    let status = crate::backup::status();
    let backups = crate::backup::list_full();
    let settings = crate::settings::get();
    let msg_html = msg
        .map(|m| format!(r#"<div class="msg">{}</div>"#, esc(m)))
        .unwrap_or_default();
    let err_html = error
        .map(|e| format!(r#"<div class="warn">{}</div>"#, esc(e)))
        .unwrap_or_default();
    let mut rows = String::new();
    for b in &backups {
        let kind_label = match b.kind.as_str() {
            "auto" => "自動",
            "before-restore" => "復元前（安全用）",
            _ => "手動",
        };
        rows.push_str(&format!(
            r##"<tr><td>{name}</td><td>{kind}</td><td>{when}</td><td>{size}</td>
<td><a href="/backups/download?name={name_enc}">ダウンロード</a></td>
<td><form class="inline" method="post" action="/backups/restore" onsubmit="return confirm('このバックアップから復元しますか？現在の状態は復元前バックアップとして保存されます。')">{csrf}<input type="hidden" name="name" value="{name}"><button type="submit">復元</button></form>
<form class="inline" method="post" action="/backups/delete" onsubmit="return confirm('このバックアップを削除しますか？')">{csrf}<input type="hidden" name="name" value="{name}"><button type="submit">削除</button></form></td></tr>"##,
            name = esc(&b.name),
            name_enc = percent_encode(&b.name),
            kind = kind_label,
            when = crate::state::fmt_unix_local(b.mtime),
            size = fmt_bytes(b.size),
            csrf = csrf_field(csrf),
        ));
    }
    if rows.is_empty() {
        rows = "<tr><td colspan=\"6\">フルバックアップはまだありません</td></tr>".to_string();
    }
    let last_text = match (&status.last_name, status.last_time) {
        (Some(name), Some(t)) => {
            format!("{}（{}）", esc(name), crate::state::fmt_unix_local(t))
        }
        _ => "まだありません".to_string(),
    };
    let inner = format!(
        r##"{menu}
<div class="body">
{msg_html}{err_html}
<fieldset><legend>フルバックアップ（全サイト＋設定＋証明書）</legend>
<table>
<tr><th>最終バックアップ</th><td>{last_text}</td></tr>
<tr><th>自動バックアップ</th><td>{auto_text}（次回: {next}）</td></tr>
<tr><th>保持数</th><td>自動分は最新{retention}件まで（手動・復元前は削除されません）</td></tr>
<tr><th>状態</th><td>{running}</td></tr>
</table>
<p><form class="inline" method="post" action="/backups/create">{csrf}
<button type="submit">今すぐフルバックアップ</button></form>
<span class="small">サイトごとのバックアップはファイル画面からも作れます。</span></p>
<div class="warn">フルバックアップにはHTTPS証明書とLet's Encryptアカウントの<b>秘密鍵</b>が含まれます。ダウンロードしたファイルはパスワードと同様に扱ってください。</div>
</fieldset>
<fieldset><legend>バックアップ一覧</legend>
<table><tr><th>名前</th><th>種別</th><th>日時</th><th>サイズ</th><th></th><th>操作</th></tr>
{rows}
</table>
</fieldset>
</div>"##,
        menu = menu_bar(csrf),
        auto_text = if settings.auto_backup_enabled {
            "有効"
        } else {
            "無効（設定ページで有効化できます）"
        },
        next = esc(&status.next_scheduled),
        retention = settings.backup_retention,
        running = if status.running {
            "実行中…"
        } else if let Some(e) = &status.last_error {
            // leaked via format below; keep simple text
            let _ = e;
            "待機中（前回エラーあり）"
        } else {
            "待機中"
        },
        csrf = csrf_field(csrf),
    );
    page_shell("バックアップ", &inner, "バックアップ")
}

fn update_page(
    _admin: &Admin,
    csrf: &str,
    msg: Option<&str>,
    error: Option<&str>,
    show_reboot: bool,
) -> String {
    let st = crate::update::refresh_status();
    let msg_html = msg
        .map(|m| format!(r#"<div class="msg">{}</div>"#, esc(m)))
        .unwrap_or_default();
    let err_html = error
        .map(|e| format!(r#"<div class="warn">{}</div>"#, esc(e)))
        .unwrap_or_default();
    let slot_label = |slot: &str, version: &str| -> String {
        if version.is_empty() {
            format!("スロット{}（空）", slot.to_ascii_uppercase())
        } else {
            format!("スロット{} v{}", slot.to_ascii_uppercase(), esc(version))
        }
    };
    let pending_text = if st.pending_slot.is_empty() {
        "なし".to_string()
    } else {
        format!(
            "スロット{}（次回起動で適用、試行{}回）",
            st.pending_slot.to_ascii_uppercase(),
            st.tries
        )
    };
    let reboot_html = if show_reboot || !st.pending_slot.is_empty() {
        format!(
            r##"<p><form class="inline" method="post" action="/update/reboot" onsubmit="return confirm('再起動しますか？PINは変わります。')">{csrf}<button type="submit">今すぐ再起動して適用</button></form></p>"##,
            csrf = csrf_field(csrf)
        )
    } else {
        String::new()
    };
    let history = if st.history.is_empty() {
        "（履歴はまだありません）".to_string()
    } else {
        st.history
            .iter()
            .map(|l| esc(l))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let layout_note = if st.legacy_layout {
        "<div class=\"warn\">現在のESPは旧レイアウト（A/Bスロットなし）です。最初のアップデート適用時に自動でA/Bスロットへ移行します。</div>"
    } else {
        ""
    };
    let inner = format!(
        r##"{menu}
<div class="body">
{msg_html}{err_html}{layout_note}
<fieldset><legend>現在のバージョン</legend>
<table>
<tr><th>実行中</th><td><b>SabaOS v{ver}</b>（スロット{booted}）</td></tr>
<tr><th>スロットA</th><td>{slot_a}</td></tr>
<tr><th>スロットB</th><td>{slot_b}</td></tr>
<tr><th>適用待ち</th><td>{pending}</td></tr>
<tr><th>前回結果</th><td>{last}</td></tr>
</table>
{reboot_html}
<p><form class="inline" method="post" action="/update/rollback" onsubmit="return confirm('前のバージョンへロールバックするよう設定しますか？')">{csrf}
<button type="submit">前のバージョンへロールバック</button></form>
<span class="small">サイト・データ・設定・証明書はアップデートでもロールバックでも変わりません。</span></p>
</fieldset>
<fieldset><legend>アップデートパッケージを適用</legend>
<form method="post" action="/update/apply" enctype="multipart/form-data">
{csrf}
<p>パッケージ（sabaos-vX.Y.Z-update.zip）: <input type="file" name="package" required></p>
<p><label><input type="checkbox" name="force" value="1"> ダウングレード（古いバージョン）でも適用する</label></p>
<p><button type="submit">検証して適用（次回起動から有効）</button></p>
</form>
<p class="small">パッケージは空きスロットへ書き込まれ、SHA-256で検証されます。起動に2回失敗すると自動で前のスロットへ戻ります（カーネルが起動する前の失敗はブートメニューから前のスロットを選んでください）。</p>
</fieldset>
<fieldset><legend>アップデート履歴</legend>
<pre style="background:#fff;border:2px inset #fff;padding:8px;overflow:auto;max-height:200px;font-size:12px">{history}</pre>
</fieldset>
</div>"##,
        menu = menu_bar(csrf),
        ver = esc(&st.running_version),
        booted = esc(&st.booted_slot.to_ascii_uppercase()),
        slot_a = slot_label("a", &st.version_a),
        slot_b = slot_label("b", &st.version_b),
        pending = pending_text,
        last = esc(&st.last_result),
        csrf = csrf_field(csrf),
    );
    page_shell("アップデート", &inner, "アップデート")
}

fn update_apply(admin: &Admin, req: &Request, csrf: &str) -> Response {
    let ct = req.header("content-type").unwrap_or("");
    let parts = match parse_multipart(&req.body, ct) {
        Ok(p) => p,
        Err(e) => return error_page(400, &e),
    };
    let field = |name: &str| {
        parts
            .iter()
            .find(|p| p.name == name && p.filename.is_none())
            .map(|p| String::from_utf8_lossy(&p.data).into_owned())
    };
    if !csrf_ok(admin, req, field("_csrf").as_deref()) {
        return error_page(403, "CSRFトークンが不正です。ページを再読み込みしてください。");
    }
    let force = field("force").is_some();
    let Some(pkg_part) = parts.iter().find(|p| p.name == "package" && p.filename.is_some())
    else {
        return Response::html(
            400,
            update_page(admin, csrf, None, Some("パッケージファイルが選ばれていません。"), false),
        );
    };
    let pkg = match crate::update::parse_package(&pkg_part.data, force) {
        Ok(p) => p,
        Err(e) => {
            let msg = e.strip_prefix("DOWNGRADE: ").map(|rest| {
                format!("{rest}。適用する場合は「ダウングレードでも適用する」にチェックして再度送信してください。")
            });
            return Response::html(
                400,
                update_page(
                    admin,
                    csrf,
                    None,
                    Some(msg.as_deref().unwrap_or(&e)),
                    false,
                ),
            );
        }
    };
    match crate::update::apply_package(&pkg) {
        Ok(msg) => {
            admin.event(format!("OSアップデート v{} を適用しました", pkg.version));
            Response::html(200, update_page(admin, csrf, Some(&msg), None, true))
        }
        Err(e) => Response::html(500, update_page(admin, csrf, None, Some(&e), false)),
    }
}

fn cert_import(admin: &Admin, req: &Request, from_sites: Option<&str>) -> Response {
    let ct = req.header("content-type").unwrap_or("");
    let parts = match parse_multipart(&req.body, ct) {
        Ok(p) => p,
        Err(e) => return error_page(400, &e),
    };
    let field = |name: &str| {
        parts
            .iter()
            .find(|p| p.name == name && p.filename.is_none())
            .map(|p| String::from_utf8_lossy(&p.data).into_owned())
            .unwrap_or_default()
    };
    let file_field = |name: &str| {
        parts
            .iter()
            .find(|p| p.name == name && p.filename.is_some() && !p.data.is_empty())
            .map(|p| String::from_utf8_lossy(&p.data).into_owned())
    };
    if !csrf_ok(admin, req, Some(&field("_csrf"))) {
        return error_page(403, "CSRFトークンが不正です。ページを再読み込みしてください。");
    }
    let cert_pem = file_field("cert_file").unwrap_or_else(|| field("cert_pem"));
    let key_pem = file_field("key_file").unwrap_or_else(|| field("key_pem"));
    if cert_pem.trim().is_empty() || key_pem.trim().is_empty() {
        return error_page(400, "証明書PEMと秘密鍵PEMの両方が必要です。");
    }
    let slot = if from_sites.is_some() {
        let id = field("site");
        if id.is_empty() {
            crate::sites::DEFAULT_ID.to_string()
        } else if crate::sites::get(&id).is_some() {
            id
        } else {
            return error_page(400, &format!("サイト「{id}」が見つかりません"));
        }
    } else {
        crate::sites::DEFAULT_ID.to_string()
    };
    match crate::tls::import_for(&slot, &cert_pem, &key_pem) {
        Ok(info) => {
            admin.event(format!(
                "証明書をインポートしました [{}] ({})",
                slot, info.subject
            ));
            let back = if from_sites.is_some() { "/sites" } else { "/settings" };
            Response::redirect(&format!(
                "{back}?msg={}",
                percent_encode(&format!(
                    "証明書をインポートしました [{}]: {} (有効期限 {})",
                    slot,
                    info.subject,
                    crate::state::fmt_unix_local(info.not_after)
                ))
            ))
        }
        Err(e) => error_page(400, &format!("証明書をインポートできません: {e}")),
    }
}
