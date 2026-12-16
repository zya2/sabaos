//! Shared live state between the HTTP server threads and the GUI thread.
//!
//! The server only ever touches atomics and a short-lived log mutex, so
//! the GUI can never slow down or block request handling. The GUI reads
//! snapshots from here; if the GUI dies, the server keeps serving.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub struct LogEntry {
    pub time: String, // HH:MM:SS JST
    pub method: String,
    pub path: String,
    pub status: u16,
    pub ms: u128,
    pub peer: String,
}

const LOG_CAP: usize = 64;
const BUCKETS: usize = 120; // one bucket per second, two minutes

/// DHCP lease details shown by the GUI's network-information dialog.
#[derive(Clone, Debug)]
pub struct LeaseInfo {
    pub addr: String,
    pub mask: String,
    pub gateway: Option<String>,
    pub dns: Vec<String>,
    pub lease_secs: u32,
    /// Unix time the lease was obtained (for remaining-time display).
    pub obtained_unix: i64,
}

pub struct Shared {
    pub started: Instant,
    pub port: AtomicU64,
    pub listening: AtomicBool,
    pub ip: Mutex<Option<String>>,
    pub iface: Mutex<Option<String>>,
    pub php_version: Mutex<String>,
    pub persistence: Mutex<(bool, bool)>, // (www on disk, data on disk)
    pub requests_total: AtomicU64,
    pub bytes_total: AtomicU64,
    pub errors_total: AtomicU64,
    /// Milliseconds since `started` of the most recent request (for the
    /// GUI's dim-after-idle / wake-on-request behaviour).
    pub last_request_ms: AtomicU64,
    pub lease: Mutex<Option<LeaseInfo>>,
    /// True while a DHCP exchange (boot / renewal / GUI manual renew)
    /// is in flight, so two exchanges never run concurrently.
    pub dhcp_busy: AtomicBool,
    log: Mutex<VecDeque<LogEntry>>,
    buckets: Mutex<Buckets>,
}

struct Buckets {
    counts: [u32; BUCKETS],
    /// Unix second that counts[head] corresponds to.
    head_sec: i64,
    head: usize,
}

impl Shared {
    fn new() -> Shared {
        Shared {
            started: Instant::now(),
            port: AtomicU64::new(80),
            listening: AtomicBool::new(false),
            ip: Mutex::new(None),
            iface: Mutex::new(None),
            php_version: Mutex::new("PHP (cgi)".to_string()),
            persistence: Mutex::new((false, false)),
            requests_total: AtomicU64::new(0),
            bytes_total: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            last_request_ms: AtomicU64::new(0),
            lease: Mutex::new(None),
            dhcp_busy: AtomicBool::new(false),
            log: Mutex::new(VecDeque::new()),
            buckets: Mutex::new(Buckets {
                counts: [0; BUCKETS],
                head_sec: unix_now(),
                head: 0,
            }),
        }
    }

    pub fn record(&self, method: &str, path: &str, status: u16, bytes: usize, ms: u128, peer: &str) {
        self.record_logged(method, path, status, bytes, ms, peer, true);
    }

    /// Like record(), but `log=false` (access_log setting off) skips
    /// the log ring while keeping counters/graph/dim-wake working.
    pub fn record_logged(
        &self,
        method: &str,
        path: &str,
        status: u16,
        bytes: usize,
        ms: u128,
        peer: &str,
        log: bool,
    ) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        self.bytes_total.fetch_add(bytes as u64, Ordering::Relaxed);
        if status >= 400 {
            self.errors_total.fetch_add(1, Ordering::Relaxed);
        }
        self.last_request_ms
            .store(self.started.elapsed().as_millis() as u64, Ordering::Relaxed);
        {
            let mut buckets = self.buckets.lock().unwrap();
            let now = unix_now();
            let advance = (now - buckets.head_sec).clamp(0, BUCKETS as i64);
            for _ in 0..advance {
                buckets.head = (buckets.head + 1) % BUCKETS;
                let head = buckets.head;
                buckets.counts[head] = 0;
            }
            if advance > 0 {
                buckets.head_sec = now;
            }
            let head = buckets.head;
            buckets.counts[head] += 1;
        }
        if !log {
            return;
        }
        let mut log = self.log.lock().unwrap();
        if log.len() >= LOG_CAP {
            log.pop_front();
        }
        log.push_back(LogEntry {
            time: jst_hms(),
            method: method.to_string(),
            path: percent_decode_lossy(path).chars().take(80).collect(),
            status,
            ms,
            peer: peer.to_string(),
        });
    }

    /// Requests per second for the last `n` seconds, oldest first.
    pub fn req_history(&self, n: usize) -> Vec<u32> {
        let mut buckets = self.buckets.lock().unwrap();
        let now = unix_now();
        let advance = (now - buckets.head_sec).clamp(0, BUCKETS as i64);
        for _ in 0..advance {
            buckets.head = (buckets.head + 1) % BUCKETS;
            let head = buckets.head;
            buckets.counts[head] = 0;
        }
        if advance > 0 {
            buckets.head_sec = now;
        }
        let n = n.min(BUCKETS);
        (0..n)
            .map(|i| {
                let back = n - 1 - i;
                buckets.counts[(buckets.head + BUCKETS - back) % BUCKETS]
            })
            .collect()
    }

    /// Clear the access-log ring buffer (GUI: 表示 > アクセスログをクリア).
    pub fn clear_log(&self) {
        self.log.lock().unwrap().clear();
    }

    /// Reset request counters and the req/s graph history
    /// (GUI: 表示 > 統計をリセット). The access log is kept; it has
    /// its own clear action. Safe against concurrent record() calls:
    /// atomics are stored, buckets are reset under their mutex.
    pub fn reset_stats(&self) {
        self.requests_total.store(0, Ordering::Relaxed);
        self.bytes_total.store(0, Ordering::Relaxed);
        self.errors_total.store(0, Ordering::Relaxed);
        let mut buckets = self.buckets.lock().unwrap();
        buckets.counts = [0; BUCKETS];
        buckets.head_sec = unix_now();
    }

    pub fn log_tail(&self, n: usize) -> Vec<(String, String, String, u16, u128, String)> {
        let log = self.log.lock().unwrap();
        log.iter()
            .rev()
            .take(n)
            .map(|e| {
                (
                    e.time.clone(),
                    e.method.clone(),
                    e.path.clone(),
                    e.status,
                    e.ms,
                    e.peer.clone(),
                )
            })
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }
}

pub fn shared() -> &'static Arc<Shared> {
    static SHARED: OnceLock<Arc<Shared>> = OnceLock::new();
    SHARED.get_or_init(|| Arc::new(Shared::new()))
}

/// Display timezone offset (minutes east of UTC), from settings.
/// Default Asia/Tokyo (+540). PHP gets the full zone name separately.
static TZ_OFFSET_MINUTES: AtomicI64 = AtomicI64::new(540);

pub fn set_tz_offset_minutes(minutes: i32) {
    TZ_OFFSET_MINUTES.store(minutes as i64, Ordering::Relaxed);
}

pub fn tz_offset_minutes() -> i64 {
    TZ_OFFSET_MINUTES.load(Ordering::Relaxed)
}

/// Recent PHP stderr lines (errors/warnings), newest last. Shown in
/// the admin 設定/状態 page; never sent to site visitors.
static PHP_LOG: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

pub fn php_log_push(line: &str) {
    let line = line.trim_end();
    if line.is_empty() {
        return;
    }
    eprintln!("[php] {line}");
    // Persistent error log + statistics (v0.7.0).
    crate::stats::log_error(format!("{} [php] {}", fmt_unix_local(unix_now()), line));
    if line.contains("PHP Warning")
        || line.contains("PHP Fatal")
        || line.contains("PHP Parse")
        || line.contains("PHP Notice")
        || line.contains("PHP Deprecated")
    {
        crate::stats::record_php_error();
    }
    let mut log = PHP_LOG.lock().unwrap();
    if log.len() >= 50 {
        log.pop_front();
    }
    log.push_back(format!("{} {}", jst_hms(), line.chars().take(300).collect::<String>()));
}

pub fn php_log_tail() -> Vec<String> {
    PHP_LOG.lock().unwrap().iter().cloned().collect()
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// (year, month, day, hour, minute, second) in the configured
/// display timezone (default JST, UTC+9; DST not modelled).
/// Name kept from v0.4.0; semantics are "local time" now.
pub fn jst_now() -> (i64, u32, u32, u32, u32, u32) {
    local_from_unix(unix_now())
}

pub fn local_from_unix(unix: i64) -> (i64, u32, u32, u32, u32, u32) {
    let t = unix + tz_offset_minutes() * 60;
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // Civil-from-days algorithm (Howard Hinnant).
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
    (
        year,
        m,
        d,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
    )
}

pub fn jst_hms() -> String {
    let (_, _, _, h, m, s) = jst_now();
    format!("{h:02}:{m:02}:{s:02}")
}

/// "2026-12-15 22:04" in the display timezone.
pub fn fmt_unix_local(unix: i64) -> String {
    let (y, mo, d, h, mi, _) = local_from_unix(unix);
    format!("{y}-{mo:02}-{d:02} {h:02}:{mi:02}")
}

/// Short zone label for clocks, e.g. "JST" for +540, else "UTC+9".
pub fn tz_label() -> String {
    match tz_offset_minutes() {
        540 => "JST".to_string(),
        0 => "UTC".to_string(),
        m if m % 60 == 0 => format!("UTC{:+}", m / 60),
        m => format!("UTC{:+}:{:02}", m / 60, (m % 60).abs()),
    }
}

fn percent_decode_lossy(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
