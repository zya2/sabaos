//! FastCGI resident PHP pools (v0.5.0, per-site pools v0.6.0).
//!
//! Instead of spawning php-cgi for every request (CGI), php-cgi
//! workers stay resident (`php-cgi -b 127.0.0.1:<port>`) and our
//! server speaks the FastCGI protocol to them. That skips PHP
//! interpreter + extension startup per request and lets OPcache
//! persist between requests. Workers run as nobody, are supervised
//! (crash/timeout -> kill + respawn), recycled after N requests
//! (PHP_FCGI_MAX_REQUESTS), and requests queue with backpressure
//! when every worker is busy.
//!
//! v0.6.0: one pool PER SITE. Per-request PHP_ADMIN_VALUE
//! open_basedir is NOT reliably reset between requests on a shared
//! php-cgi FastCGI worker (verified in QEMU: a later request could
//! inherit the previous site's basedir), so isolation is baked into
//! each pool's worker command line instead:
//! `-d open_basedir=<docroot>:<data>:/tmp -d session.save_path=...`.
//! The default site gets `php_workers` workers; each named site
//! gets half that (1..=4). Pools are rebuilt when settings or the
//! site list change.
//!
//! If a pool cannot start at all, execute() reports Unavailable
//! and the HTTP layer falls back to per-request CGI (with the same
//! per-site -d isolation) plus a warning in GUI/admin — the server
//! must never die because PHP did.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const BASE_PORT: u16 = 19000;

#[derive(Debug)]
pub enum PhpError {
    /// Pool not usable; caller should fall back to CGI.
    Unavailable(String),
    /// All workers busy for too long (backpressure).
    Busy,
    /// Worker exceeded the PHP timeout; it was killed + respawned.
    Timeout,
    /// Worker died / protocol error mid-request.
    Failed(String),
}

#[derive(Clone, Debug)]
pub struct PoolStatus {
    pub engine_setting: String,
    /// "fastcgi" | "cgi" | "cgi (FastCGI fallback)"
    pub effective: String,
    pub workers_total: usize,
    pub workers_alive: usize,
    pub workers_busy: usize,
    pub requests_served: u64,
    pub warning: Option<String>,
}

struct Worker {
    site_id: String,
    slot: usize,
    port: u16,
    child: Option<Child>,
    pid: u32,
    busy: bool,
    served: u64,
    spawned_at: Instant,
    rapid_failures: u32,
    next_spawn_after: Instant,
}

struct SitePool {
    docroot: PathBuf,
    data_dir: PathBuf,
    workers: Vec<Worker>,
}

struct Pool {
    php_cgi: PathBuf,
    root: PathBuf,
    pools: HashMap<String, SitePool>,
    warning: Option<String>,
    requests_served: u64,
    started: bool,
}

static POOL: OnceLock<Mutex<Pool>> = OnceLock::new();
static POOL_CV: Condvar = Condvar::new();

fn pool() -> &'static Mutex<Pool> {
    POOL.get_or_init(|| {
        Mutex::new(Pool {
            php_cgi: PathBuf::from("/usr/bin/php-cgi"),
            root: PathBuf::from("/www"),
            pools: HashMap::new(),
            warning: None,
            requests_served: 0,
            started: false,
        })
    })
}

/// php.ini overrides shared by FastCGI workers and CGI spawns, from
/// settings. OPcache revalidate_freq=0 = check the file timestamp on
/// every request, so admin edits/deploys reflect immediately while
/// unchanged files still hit the cache.
pub fn php_ini_args(s: &crate::settings::Settings) -> Vec<String> {
    let on_off = |v: bool| if v { "On" } else { "Off" };
    vec![
        "-d".into(),
        format!("display_errors={}", on_off(s.error_display)),
        "-d".into(),
        format!("display_startup_errors={}", on_off(s.error_display)),
        "-d".into(),
        "log_errors=On".into(),
        "-d".into(),
        "error_log=/dev/stderr".into(),
        "-d".into(),
        format!("opcache.enable={}", if s.opcache { 1 } else { 0 }),
        "-d".into(),
        "opcache.revalidate_freq=0".into(),
        "-d".into(),
        "opcache.validate_timestamps=1".into(),
        "-d".into(),
        format!("max_execution_time={}", s.php_timeout),
        "-d".into(),
        format!("post_max_size={}M", s.max_body_mb),
        "-d".into(),
        format!("upload_max_filesize={}M", s.max_body_mb),
        "-d".into(),
        format!("date.timezone={}", s.timezone),
    ]
}

/// Per-site isolation ini overrides: the site's PHP may only touch
/// its own docroot, its own data dir and /tmp, with its own session
/// directory. Passed on the worker/CGI command line (admin-level,
/// scripts cannot widen it).
pub fn site_ini_args(docroot: &std::path::Path, data_dir: &std::path::Path) -> Vec<String> {
    vec![
        "-d".into(),
        format!(
            "open_basedir={}:{}:/tmp",
            docroot.display(),
            data_dir.display()
        ),
        "-d".into(),
        format!("session.save_path={}", data_dir.join("sessions").display()),
    ]
}

pub fn init(php_cgi: PathBuf, root: PathBuf) {
    {
        let mut p = pool().lock().unwrap();
        p.php_cgi = php_cgi;
        p.root = root;
        p.started = true;
    }
    reconfigure();
    // Supervisor: respawn dead workers (crash, recycle exit, kill).
    std::thread::spawn(|| loop {
        std::thread::sleep(Duration::from_millis(400));
        supervise();
    });
}

/// (Re)build all site pools from current settings + site list.
/// Called at boot, when PHP settings change, and when sites change.
pub fn reconfigure() {
    let s = crate::settings::get();
    let sites = crate::sites::list();
    let mut p = pool().lock().unwrap();
    if !p.started {
        return;
    }
    // Kill existing workers; in-flight requests on them will fail
    // and surface as 502 (settings/site changes are operator actions).
    for sp in p.pools.values_mut() {
        for w in sp.workers.iter_mut() {
            if let Some(mut child) = w.child.take() {
                crate::sys::kill_pid(child.id(), 9);
                let _ = child.wait();
            }
        }
    }
    p.pools.clear();
    p.warning = None;
    if s.php_engine != "fastcgi" {
        println!("[php] engine=cgi (per-request php-cgi)");
        POOL_CV.notify_all();
        return;
    }
    let mut port = BASE_PORT;
    let mut total_spawned = 0usize;
    let mut summary: Vec<String> = Vec::new();
    for site in &sites {
        if !site.enabled || !site.php_enabled {
            continue;
        }
        let Some(resolved) = crate::sites::resolved_by_id(&site.id) else {
            continue;
        };
        let count = if site.is_default() {
            s.php_workers as usize
        } else {
            ((s.php_workers as usize) / 2).clamp(1, 4)
        };
        let mut sp = SitePool {
            docroot: resolved.docroot.clone(),
            data_dir: resolved.data_dir.clone(),
            workers: Vec::new(),
        };
        let mut spawned = 0;
        for slot in 0..count {
            let mut w = Worker {
                site_id: site.id.clone(),
                slot,
                port,
                child: None,
                pid: 0,
                busy: false,
                served: 0,
                spawned_at: Instant::now(),
                rapid_failures: 0,
                next_spawn_after: Instant::now(),
            };
            port += 1;
            if spawn_worker(&p.php_cgi, &sp.docroot, &sp.data_dir, &s, &mut w) {
                spawned += 1;
            }
            sp.workers.push(w);
        }
        total_spawned += spawned;
        summary.push(format!("{}:{spawned}", site.id));
        p.pools.insert(site.id.clone(), sp);
    }
    if total_spawned == 0 {
        p.warning = Some(
            "FastCGIワーカーを起動できませんでした。CGI方式で動作しています".to_string(),
        );
        eprintln!("[php] FastCGI pools failed to start; falling back to CGI");
    } else {
        println!(
            "[php] engine=fastcgi pools=[{}] recycle={} opcache={}",
            summary.join(", "),
            s.php_recycle,
            s.opcache
        );
    }
    POOL_CV.notify_all();
}

fn spawn_worker(
    php_cgi: &PathBuf,
    docroot: &PathBuf,
    data_dir: &PathBuf,
    s: &crate::settings::Settings,
    w: &mut Worker,
) -> bool {
    let mut cmd = Command::new(php_cgi);
    cmd.arg("-b")
        .arg(format!("127.0.0.1:{}", w.port))
        .args(php_ini_args(s))
        .args(site_ini_args(docroot, data_dir))
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TZ", &s.timezone)
        .env("PHP_FCGI_CHILDREN", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .current_dir(docroot);
    if s.php_recycle > 0 {
        cmd.env("PHP_FCGI_MAX_REQUESTS", s.php_recycle.to_string());
    }
    if crate::sys::is_root() {
        cmd.uid(65534).gid(65534);
    }
    match cmd.spawn() {
        Ok(mut child) => {
            w.pid = child.id();
            w.spawned_at = Instant::now();
            w.served = 0;
            if let Some(stderr) = child.stderr.take() {
                let label = format!("{}#{}", w.site_id, w.slot);
                std::thread::spawn(move || {
                    let reader = BufReader::new(stderr);
                    for line in reader.lines() {
                        match line {
                            Ok(line) => {
                                if !line.trim().is_empty() {
                                    crate::state::php_log_push(&format!("(worker {label}) {line}"));
                                }
                            }
                            Err(_) => break,
                        }
                    }
                });
            }
            w.child = Some(child);
            true
        }
        Err(e) => {
            eprintln!("[php] cannot spawn FastCGI worker {}#{}: {e}", w.site_id, w.slot);
            w.child = None;
            w.pid = 0;
            w.rapid_failures += 1;
            w.next_spawn_after = Instant::now() + Duration::from_secs(5);
            false
        }
    }
}

fn worker_alive(w: &mut Worker) -> bool {
    match w.child.as_mut() {
        None => false,
        Some(child) => match child.try_wait() {
            Ok(None) => true,
            // Exited, or already reaped by the PID 1 reaper thread.
            Ok(Some(_)) | Err(_) => false,
        },
    }
}

fn supervise() {
    let s = crate::settings::get();
    if s.php_engine != "fastcgi" {
        return;
    }
    let mut p = pool().lock().unwrap();
    if !p.started || p.pools.is_empty() {
        return;
    }
    let php_cgi = p.php_cgi.clone();
    let mut any_alive = false;
    for sp in p.pools.values_mut() {
        let docroot = sp.docroot.clone();
        let data_dir = sp.data_dir.clone();
        for i in 0..sp.workers.len() {
            let alive = worker_alive(&mut sp.workers[i]);
            if alive {
                any_alive = true;
                if sp.workers[i].spawned_at.elapsed() > Duration::from_secs(10) {
                    sp.workers[i].rapid_failures = 0;
                }
                continue;
            }
            if sp.workers[i].child.is_some() {
                let lived = sp.workers[i].spawned_at.elapsed();
                println!(
                    "[php] FastCGI worker {}#{} exited after {} requests ({:.1}s); respawning",
                    sp.workers[i].site_id,
                    sp.workers[i].slot,
                    sp.workers[i].served,
                    lived.as_secs_f32()
                );
                sp.workers[i].child = None;
                sp.workers[i].busy = false;
                if lived < Duration::from_secs(2) {
                    sp.workers[i].rapid_failures += 1;
                    let backoff = (1u64 << sp.workers[i].rapid_failures.min(4)).min(15);
                    sp.workers[i].next_spawn_after =
                        Instant::now() + Duration::from_secs(backoff);
                }
            }
            if Instant::now() >= sp.workers[i].next_spawn_after {
                if spawn_worker(&php_cgi, &docroot, &data_dir, &s, &mut sp.workers[i]) {
                    any_alive = true;
                }
            }
        }
    }
    if any_alive {
        if p.warning.is_some() {
            p.warning = None;
            println!("[php] FastCGI pools recovered");
        }
    } else if p.warning.is_none() {
        p.warning = Some(
            "FastCGIワーカーが全て停止しています。CGI方式で動作しています".to_string(),
        );
        eprintln!("[php] all FastCGI workers down; falling back to CGI");
    }
    POOL_CV.notify_all();
}

pub fn status() -> PoolStatus {
    let s = crate::settings::get();
    let mut p = pool().lock().unwrap();
    let mut total = 0;
    let mut alive = 0;
    let mut busy = 0;
    for sp in p.pools.values_mut() {
        for w in sp.workers.iter_mut() {
            total += 1;
            if worker_alive(w) {
                alive += 1;
                if w.busy {
                    busy += 1;
                }
            }
        }
    }
    let effective = if s.php_engine != "fastcgi" {
        "cgi".to_string()
    } else if alive > 0 {
        "fastcgi".to_string()
    } else {
        "cgi (FastCGI fallback)".to_string()
    };
    PoolStatus {
        engine_setting: s.php_engine.clone(),
        effective,
        workers_total: total,
        workers_alive: alive,
        workers_busy: busy,
        requests_served: p.requests_served,
        warning: p.warning.clone(),
    }
}

/// Execute one PHP request through the site's pool. `params` are the
/// CGI environment (REQUEST_METHOD, SCRIPT_FILENAME, HTTP_*, ...).
/// Returns the raw CGI output (headers + body) like php-cgi stdout.
pub fn execute(
    site_id: &str,
    params: &[(String, String)],
    body: &[u8],
) -> Result<Vec<u8>, PhpError> {
    let s = crate::settings::get();
    if s.php_engine != "fastcgi" {
        return Err(PhpError::Unavailable("engine=cgi".into()));
    }
    // Up to three attempts: an attempt may hit a worker that just
    // recycled/exited (connect refused, or connection dropped before
    // any response record). Those retry on another worker.
    let mut last_err = PhpError::Unavailable("no worker".into());
    for _attempt in 0..3 {
        let (slot, port, pid) = acquire(site_id, &s)?;
        match fcgi_exchange(port, params, body, &s) {
            Ok(out) => {
                release(site_id, slot, true);
                return Ok(out);
            }
            Err(ExchangeError::ConnectRefused) | Err(ExchangeError::NoResponse) => {
                // Worker likely recycled between acquire and exchange.
                mark_dead(site_id, slot, pid, false);
                last_err = PhpError::Unavailable("worker recycled".into());
                continue;
            }
            Err(ExchangeError::Timeout) => {
                mark_dead(site_id, slot, pid, true);
                return Err(PhpError::Timeout);
            }
            Err(ExchangeError::Failed(msg)) => {
                mark_dead(site_id, slot, pid, true);
                return Err(PhpError::Failed(msg));
            }
        }
    }
    Err(last_err)
}

/// Wait for an idle alive worker in the site's pool (backpressure).
fn acquire(site_id: &str, s: &crate::settings::Settings) -> Result<(usize, u16, u32), PhpError> {
    let deadline = Instant::now() + Duration::from_secs((s.php_timeout as u64).clamp(5, 60));
    let mut p = pool().lock().unwrap();
    loop {
        let mut any_alive = false;
        let mut pool_exists = false;
        if let Some(sp) = p.pools.get_mut(site_id) {
            pool_exists = true;
            for i in 0..sp.workers.len() {
                if worker_alive(&mut sp.workers[i]) {
                    any_alive = true;
                    if !sp.workers[i].busy {
                        sp.workers[i].busy = true;
                        return Ok((
                            sp.workers[i].slot,
                            sp.workers[i].port,
                            sp.workers[i].pid,
                        ));
                    }
                }
            }
        }
        if !pool_exists {
            return Err(PhpError::Unavailable(format!(
                "no FastCGI pool for site {site_id}"
            )));
        }
        if !any_alive {
            return Err(PhpError::Unavailable(
                "FastCGI workers are down".into(),
            ));
        }
        if Instant::now() >= deadline {
            return Err(PhpError::Busy);
        }
        let (guard, _) = POOL_CV
            .wait_timeout(p, Duration::from_millis(250))
            .unwrap();
        p = guard;
    }
}

fn release(site_id: &str, slot: usize, served: bool) {
    let mut p = pool().lock().unwrap();
    if served {
        p.requests_served += 1;
    }
    if let Some(sp) = p.pools.get_mut(site_id) {
        if let Some(w) = sp.workers.iter_mut().find(|w| w.slot == slot) {
            w.busy = false;
            if served {
                w.served += 1;
            }
        }
    }
    POOL_CV.notify_all();
}

/// Mark a worker dead after timeout/failure; kill it if asked so a
/// hung PHP cannot linger. The supervisor respawns the slot.
fn mark_dead(site_id: &str, slot: usize, pid: u32, kill: bool) {
    if kill && pid > 0 {
        crate::sys::kill_pid(pid, 9);
    }
    let mut p = pool().lock().unwrap();
    if let Some(sp) = p.pools.get_mut(site_id) {
        if let Some(w) = sp.workers.iter_mut().find(|w| w.slot == slot) {
            w.busy = false;
            if kill {
                w.child = None;
                w.next_spawn_after = Instant::now();
            }
        }
    }
    POOL_CV.notify_all();
    drop(p);
    std::thread::spawn(supervise);
}

// -------------------------------------------------------- FCGI protocol ----

const FCGI_BEGIN_REQUEST: u8 = 1;
const FCGI_END_REQUEST: u8 = 3;
const FCGI_PARAMS: u8 = 4;
const FCGI_STDIN: u8 = 5;
const FCGI_STDOUT: u8 = 6;
const FCGI_STDERR: u8 = 7;
const FCGI_RESPONDER: u16 = 1;

enum ExchangeError {
    ConnectRefused,
    /// Connection died before any response record arrived: the worker
    /// recycled (PHP_FCGI_MAX_REQUESTS) or crashed before processing.
    /// Safe to retry on another worker (same approach as
    /// mod_proxy_fcgi); a worker that dies mid-response is Failed.
    NoResponse,
    Timeout,
    Failed(String),
}

fn record(out: &mut Vec<u8>, rec_type: u8, content: &[u8]) {
    // Split into <=65535-byte records.
    if content.is_empty() {
        out.extend_from_slice(&[1, rec_type, 0, 1, 0, 0, 0, 0]);
        return;
    }
    for chunk in content.chunks(65535) {
        let pad = (8 - chunk.len() % 8) % 8;
        out.push(1); // version
        out.push(rec_type);
        out.extend_from_slice(&1u16.to_be_bytes()); // request id
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.push(pad as u8);
        out.push(0);
        out.extend_from_slice(chunk);
        out.extend(std::iter::repeat(0u8).take(pad));
    }
}

fn name_value(out: &mut Vec<u8>, name: &str, value: &str) {
    let push_len = |out: &mut Vec<u8>, len: usize| {
        if len < 128 {
            out.push(len as u8);
        } else {
            out.extend_from_slice(&((len as u32) | 0x8000_0000).to_be_bytes());
        }
    };
    push_len(out, name.len());
    push_len(out, value.len());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn fcgi_exchange(
    port: u16,
    params: &[(String, String)],
    body: &[u8],
    s: &crate::settings::Settings,
) -> Result<Vec<u8>, ExchangeError> {
    // Connect with a short retry: a just-spawned worker may need a
    // moment to bind/listen.
    let mut stream = None;
    for i in 0..10 {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(st) => {
                stream = Some(st);
                break;
            }
            Err(e) => {
                if i == 9 {
                    return Err(if e.kind() == io::ErrorKind::ConnectionRefused {
                        ExchangeError::ConnectRefused
                    } else {
                        ExchangeError::Failed(format!("connect: {e}"))
                    });
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    let mut stream = stream.unwrap();
    let timeout = Duration::from_secs(s.php_timeout as u64 + 5);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_nodelay(true);

    let mut req = Vec::with_capacity(body.len() + 4096);
    let mut begin = Vec::new();
    begin.extend_from_slice(&FCGI_RESPONDER.to_be_bytes());
    begin.push(0); // flags: close connection after request
    begin.extend_from_slice(&[0; 5]);
    record(&mut req, FCGI_BEGIN_REQUEST, &begin);
    let mut param_bytes = Vec::new();
    for (k, v) in params {
        name_value(&mut param_bytes, k, v);
    }
    record(&mut req, FCGI_PARAMS, &param_bytes);
    record(&mut req, FCGI_PARAMS, &[]);
    if !body.is_empty() {
        record(&mut req, FCGI_STDIN, body);
    }
    record(&mut req, FCGI_STDIN, &[]);
    stream.write_all(&req).map_err(|e| {
        if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut {
            ExchangeError::Timeout
        } else if matches!(
            e.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
        ) {
            ExchangeError::NoResponse
        } else {
            ExchangeError::Failed(format!("write: {e}"))
        }
    })?;

    let mut out = Vec::new();
    let mut header = [0u8; 8];
    let mut records_read = 0u32;
    loop {
        stream.read_exact(&mut header).map_err(|e| {
            if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut {
                ExchangeError::Timeout
            } else if records_read == 0
                && matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                )
            {
                ExchangeError::NoResponse
            } else {
                ExchangeError::Failed(format!("read: {e}"))
            }
        })?;
        records_read += 1;
        let rec_type = header[1];
        let content_len = u16::from_be_bytes([header[4], header[5]]) as usize;
        let padding_len = header[6] as usize;
        let mut content = vec![0u8; content_len + padding_len];
        stream.read_exact(&mut content).map_err(|e| {
            if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut {
                ExchangeError::Timeout
            } else {
                ExchangeError::Failed(format!("read: {e}"))
            }
        })?;
        content.truncate(content_len);
        match rec_type {
            FCGI_STDOUT => {
                out.extend_from_slice(&content);
                if out.len() > 32 * 1024 * 1024 {
                    return Err(ExchangeError::Failed("PHP output too large".into()));
                }
            }
            FCGI_STDERR => {
                for line in String::from_utf8_lossy(&content).lines() {
                    crate::state::php_log_push(line);
                }
            }
            FCGI_END_REQUEST => {
                // appStatus(4) + protocolStatus(1): 0 = request complete.
                if content.len() >= 5 && content[4] != 0 {
                    return Err(ExchangeError::Failed(format!(
                        "FastCGI protocol status {}",
                        content[4]
                    )));
                }
                return Ok(out);
            }
            _ => {}
        }
    }
}
