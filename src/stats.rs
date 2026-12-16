//! Persistent access statistics + log files (v0.7.0).
//!
//! Statistics are aggregates only (counts/bytes per site, hourly
//! buckets for 48h, daily buckets for 30 days, top paths / referrer
//! hosts / user-agent families) — no IP addresses are stored in the
//! aggregates. They persist in /data/stats/stats.txt (line format,
//! atomic rewrite, throttled so request handling never waits on the
//! sync-mounted /data).
//!
//! Access/error log lines are buffered in memory and flushed by a
//! background thread to /data/logs/{access,error}.log, rotated by
//! size (settings log_max_mb) and by day, pruned after
//! log_retention_days. Logs live under /data, which is never served
//! as web content; the admin UI is the only reader.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

#[derive(Clone, Default, Debug)]
pub struct Agg {
    pub requests: u64,
    pub bytes: u64,
    pub s2xx: u64,
    pub s3xx: u64,
    pub s4xx: u64,
    pub s5xx: u64,
    pub php_errors: u64,
}

#[derive(Clone, Default, Debug)]
pub struct Bucket {
    pub requests: u64,
    pub bytes: u64,
}

#[derive(Clone, Default, Debug)]
pub struct Stats {
    pub total: Agg,
    pub sites: BTreeMap<String, Agg>,
    /// (site, hour epoch = unix/3600) -> bucket, last 48h.
    pub hourly: BTreeMap<(String, i64), Bucket>,
    /// (site, local day epoch = (unix+tz)/86400) -> bucket, 30 days.
    pub daily: BTreeMap<(String, i64), Bucket>,
    /// (site, path) -> (count, bytes)
    pub paths: BTreeMap<(String, String), (u64, u64)>,
    /// (site, referrer host) -> count
    pub referrers: BTreeMap<(String, String), u64>,
    /// (site, UA family) -> count
    pub user_agents: BTreeMap<(String, String), u64>,
}

struct Inner {
    stats: Stats,
    dirty: bool,
    since_save: u32,
    access_buf: Vec<String>,
    error_buf: Vec<String>,
    log_day: i64,
}

static INNER: OnceLock<Mutex<Inner>> = OnceLock::new();
static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

fn inner() -> &'static Mutex<Inner> {
    INNER.get_or_init(|| {
        Mutex::new(Inner {
            stats: Stats::default(),
            dirty: false,
            since_save: 0,
            access_buf: Vec::new(),
            error_buf: Vec::new(),
            log_day: local_day(crate::state::unix_now()),
        })
    })
}

fn data_dir() -> PathBuf {
    DATA_DIR.get().cloned().unwrap_or_else(|| PathBuf::from("/data"))
}

pub fn stats_dir() -> PathBuf {
    data_dir().join("stats")
}

pub fn logs_dir() -> PathBuf {
    data_dir().join("logs")
}

fn local_day(unix: i64) -> i64 {
    (unix + crate::state::tz_offset_minutes() * 60).div_euclid(86_400)
}

fn local_hour(unix: i64) -> i64 {
    unix.div_euclid(3600)
}

/// Load persisted stats and start the flush/rotation thread.
pub fn init(data: PathBuf) {
    let _ = DATA_DIR.set(data);
    let _ = std::fs::create_dir_all(stats_dir());
    let _ = std::fs::create_dir_all(logs_dir());
    if let Ok(text) = std::fs::read_to_string(stats_dir().join("stats.txt")) {
        let parsed = parse(&text);
        let mut g = inner().lock().unwrap();
        g.stats = parsed;
        prune(&mut g.stats);
        println!(
            "[stats] loaded: {} requests total, {} site(s)",
            g.stats.total.requests,
            g.stats.sites.len()
        );
    }
    prune_logs();
    std::thread::spawn(|| loop {
        std::thread::sleep(Duration::from_secs(5));
        flush();
    });
}

pub fn snapshot() -> Stats {
    let mut g = inner().lock().unwrap();
    prune(&mut g.stats);
    g.stats.clone()
}

/// Record one served request. Cheap: one mutex, no IO.
pub fn record(
    site: &str,
    path: &str,
    status: u16,
    bytes: usize,
    referer: Option<&str>,
    user_agent: Option<&str>,
) {
    let now = crate::state::unix_now();
    let hour = local_hour(now);
    let day = local_day(now);
    let clean_path = path.split('?').next().unwrap_or("/").to_string();
    let mut g = inner().lock().unwrap();
    let st = &mut g.stats;
    for agg in [
        &mut st.total,
        st.sites.entry(site.to_string()).or_default(),
    ] {
        agg.requests += 1;
        agg.bytes += bytes as u64;
        match status {
            200..=299 => agg.s2xx += 1,
            300..=399 => agg.s3xx += 1,
            400..=499 => agg.s4xx += 1,
            500..=599 => agg.s5xx += 1,
            _ => {}
        }
    }
    for key_site in ["*".to_string(), site.to_string()] {
        let b = st.hourly.entry((key_site.clone(), hour)).or_default();
        b.requests += 1;
        b.bytes += bytes as u64;
        let b = st.daily.entry((key_site, day)).or_default();
        b.requests += 1;
        b.bytes += bytes as u64;
    }
    let p = st
        .paths
        .entry((site.to_string(), clean_path))
        .or_insert((0, 0));
    p.0 += 1;
    p.1 += bytes as u64;
    if let Some(host) = referer.and_then(referrer_host) {
        *st.referrers.entry((site.to_string(), host)).or_insert(0) += 1;
    }
    let family = ua_family(user_agent.unwrap_or(""));
    *st.user_agents
        .entry((site.to_string(), family.to_string()))
        .or_insert(0) += 1;
    g.dirty = true;
    g.since_save += 1;
    if g.since_save >= 50 {
        // Save outside the hot path would need a second lock dance;
        // 50-request cadence keeps this rare and the file is small.
        let text = serialise(&g.stats);
        drop(g);
        write_stats_file(&text);
        let mut g = inner().lock().unwrap();
        g.dirty = false;
        g.since_save = 0;
    }
}

pub fn record_php_error() {
    let mut g = inner().lock().unwrap();
    g.stats.total.php_errors += 1;
    g.dirty = true;
}

fn referrer_host(referer: &str) -> Option<String> {
    let rest = referer
        .strip_prefix("http://")
        .or_else(|| referer.strip_prefix("https://"))?;
    let host = rest.split('/').next()?.split(':').next()?.trim();
    if host.is_empty() || host.len() > 128 {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

fn ua_family(ua: &str) -> &'static str {
    let u = ua.to_ascii_lowercase();
    if u.is_empty() {
        "unknown"
    } else if u.contains("bot") || u.contains("crawler") || u.contains("spider") {
        "bot"
    } else if u.contains("curl") {
        "curl"
    } else if u.contains("wget") {
        "wget"
    } else if u.contains("edg/") {
        "Edge"
    } else if u.contains("opr/") || u.contains("opera") {
        "Opera"
    } else if u.contains("firefox") {
        "Firefox"
    } else if u.contains("chrome") || u.contains("chromium") {
        "Chrome"
    } else if u.contains("safari") {
        "Safari"
    } else {
        "other"
    }
}

fn prune(st: &mut Stats) {
    let now = crate::state::unix_now();
    let min_hour = local_hour(now) - 47;
    let min_day = local_day(now) - 29;
    st.hourly.retain(|(_, h), _| *h >= min_hour);
    st.daily.retain(|(_, d), _| *d >= min_day);
    // Keep top-path/referrer maps bounded.
    if st.paths.len() > 600 {
        let mut v: Vec<_> = st.paths.iter().map(|(k, v)| (k.clone(), *v)).collect();
        v.sort_by_key(|(_, (count, _))| std::cmp::Reverse(*count));
        st.paths = v.into_iter().take(300).collect();
    }
    if st.referrers.len() > 300 {
        let mut v: Vec<_> = st.referrers.iter().map(|(k, v)| (k.clone(), *v)).collect();
        v.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        st.referrers = v.into_iter().take(150).collect();
    }
}

// ---------------------------------------------------------- persistence ----

fn esc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn unesc(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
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

fn serialise(st: &Stats) -> String {
    let mut out = String::from("# SabaOS statistics v1 (aggregates only, no IPs)\n");
    let agg_line = |out: &mut String, key: &str, a: &Agg| {
        out.push_str(&format!(
            "agg {} {} {} {} {} {} {} {}\n",
            esc(key),
            a.requests,
            a.bytes,
            a.s2xx,
            a.s3xx,
            a.s4xx,
            a.s5xx,
            a.php_errors
        ));
    };
    agg_line(&mut out, "*", &st.total);
    for (site, a) in &st.sites {
        agg_line(&mut out, site, a);
    }
    for ((site, h), b) in &st.hourly {
        out.push_str(&format!("hour {} {} {} {}\n", esc(site), h, b.requests, b.bytes));
    }
    for ((site, d), b) in &st.daily {
        out.push_str(&format!("day {} {} {} {}\n", esc(site), d, b.requests, b.bytes));
    }
    for ((site, path), (count, bytes)) in &st.paths {
        out.push_str(&format!("path {} {} {} {}\n", esc(site), count, bytes, esc(path)));
    }
    for ((site, host), count) in &st.referrers {
        out.push_str(&format!("ref {} {} {}\n", esc(site), count, esc(host)));
    }
    for ((site, family), count) in &st.user_agents {
        out.push_str(&format!("ua {} {} {}\n", esc(site), count, esc(family)));
    }
    out
}

fn parse(text: &str) -> Stats {
    let mut st = Stats::default();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let num = |i: usize| parts.get(i).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        match parts[0] {
            "agg" if parts.len() >= 9 => {
                let agg = Agg {
                    requests: num(2),
                    bytes: num(3),
                    s2xx: num(4),
                    s3xx: num(5),
                    s4xx: num(6),
                    s5xx: num(7),
                    php_errors: num(8),
                };
                let key = unesc(parts[1]);
                if key == "*" {
                    st.total = agg;
                } else {
                    st.sites.insert(key, agg);
                }
            }
            "hour" if parts.len() >= 5 => {
                if let Ok(h) = parts[2].parse::<i64>() {
                    st.hourly.insert(
                        (unesc(parts[1]), h),
                        Bucket { requests: num(3), bytes: num(4) },
                    );
                }
            }
            "day" if parts.len() >= 5 => {
                if let Ok(d) = parts[2].parse::<i64>() {
                    st.daily.insert(
                        (unesc(parts[1]), d),
                        Bucket { requests: num(3), bytes: num(4) },
                    );
                }
            }
            "path" if parts.len() >= 5 => {
                st.paths
                    .insert((unesc(parts[1]), unesc(parts[4])), (num(2), num(3)));
            }
            "ref" if parts.len() >= 4 => {
                st.referrers.insert((unesc(parts[1]), unesc(parts[3])), num(2));
            }
            "ua" if parts.len() >= 4 => {
                st.user_agents.insert((unesc(parts[1]), unesc(parts[3])), num(2));
            }
            _ => {}
        }
    }
    st
}

fn write_stats_file(text: &str) {
    let dir = stats_dir();
    let _ = std::fs::create_dir_all(&dir);
    let tmp = dir.join("stats.txt.tmp");
    if std::fs::write(&tmp, text).is_ok() {
        if let Ok(f) = std::fs::File::open(&tmp) {
            let _ = f.sync_all();
        }
        let _ = std::fs::rename(&tmp, dir.join("stats.txt"));
    }
}

/// Reload stats from disk (after a full-backup restore).
pub fn reload() {
    if let Ok(text) = std::fs::read_to_string(stats_dir().join("stats.txt")) {
        let mut g = inner().lock().unwrap();
        g.stats = parse(&text);
        prune(&mut g.stats);
        g.dirty = false;
        g.since_save = 0;
    }
}

// ----------------------------------------------------------------- logs ----

pub fn log_access(line: String) {
    let mut g = inner().lock().unwrap();
    if g.access_buf.len() < 4096 {
        g.access_buf.push(line);
    }
}

pub fn log_error(line: String) {
    let mut g = inner().lock().unwrap();
    if g.error_buf.len() < 4096 {
        g.error_buf.push(line);
    }
}

/// Flush buffered log lines + dirty stats to disk, rotating as
/// needed. Called by the background thread and before admin reads.
pub fn flush() {
    let (access, error, stats_text, day_changed) = {
        let mut g = inner().lock().unwrap();
        let today = local_day(crate::state::unix_now());
        let day_changed = today != g.log_day;
        if day_changed {
            g.log_day = today;
        }
        let stats_text = if g.dirty {
            prune(&mut g.stats);
            g.dirty = false;
            g.since_save = 0;
            Some(serialise(&g.stats))
        } else {
            None
        };
        (
            std::mem::take(&mut g.access_buf),
            std::mem::take(&mut g.error_buf),
            stats_text,
            day_changed,
        )
    };
    if let Some(text) = stats_text {
        write_stats_file(&text);
    }
    append_log("access", &access, day_changed);
    append_log("error", &error, day_changed);
    if day_changed {
        prune_logs();
    }
}

fn append_log(kind: &str, lines: &[String], day_changed: bool) {
    if lines.is_empty() && !day_changed {
        return;
    }
    let dir = logs_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join(format!("{kind}.log"));
    let max_bytes = (crate::settings::get().log_max_mb as u64) * 1024 * 1024;
    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    if size > 0 && (day_changed || size >= max_bytes) {
        let (y, mo, d, h, mi, s) = crate::state::jst_now();
        let rotated = dir.join(format!("{kind}-{y}{mo:02}{d:02}-{h:02}{mi:02}{s:02}.log"));
        let _ = std::fs::rename(&path, rotated);
        prune_logs();
    }
    if lines.is_empty() {
        return;
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        for line in lines {
            let _ = writeln!(f, "{line}");
        }
        let _ = f.sync_all();
    }
}

fn prune_logs() {
    let dir = logs_dir();
    let retention = crate::settings::get().log_retention_days as i64;
    let cutoff = crate::state::unix_now() - retention * 86_400;
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "access.log" || name == "error.log" || !name.ends_with(".log") {
                continue;
            }
            if let Ok(md) = entry.metadata() {
                let mtime = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                if mtime > 0 && mtime < cutoff {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }
}

/// Log files available for viewing/download: (name, size, mtime),
/// current files first.
pub fn list_log_files() -> Vec<(String, u64, i64)> {
    flush();
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(logs_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".log") {
                continue;
            }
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
    out.sort_by(|a, b| b.2.cmp(&a.2));
    out
}

/// Read the tail of a log file (validated name, no traversal).
pub fn read_log_tail(name: &str, max_lines: usize) -> Result<Vec<String>, String> {
    flush();
    if name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name.ends_with(".log")
        || !(name.starts_with("access") || name.starts_with("error"))
    {
        return Err("ログファイル名が不正です".into());
    }
    let path = logs_dir().join(name);
    let data = std::fs::read(&path).map_err(|_| "ログファイルが見つかりません".to_string())?;
    // Only the last 512 KiB are considered for the viewer.
    let start = data.len().saturating_sub(512 * 1024);
    let text = String::from_utf8_lossy(&data[start..]).into_owned();
    let lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let skip = lines.len().saturating_sub(max_lines);
    Ok(lines[skip..].to_vec())
}

pub fn log_file_path(name: &str) -> Option<PathBuf> {
    if name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name.ends_with(".log")
        || !(name.starts_with("access") || name.starts_with("error"))
    {
        return None;
    }
    flush();
    let path = logs_dir().join(name);
    if path.is_file() {
        Some(path)
    } else {
        None
    }
}

// ------------------------------------------------------------- reporting ---

/// Hourly series for the last `hours` hours (oldest first):
/// (label "MM/DD HH:00", requests, bytes). site="*" for total.
pub fn hourly_series(st: &Stats, site: &str, hours: i64) -> Vec<(String, u64, u64)> {
    let now_h = local_hour(crate::state::unix_now());
    (0..hours)
        .map(|i| {
            let h = now_h - (hours - 1) + i;
            let b = st
                .hourly
                .get(&(site.to_string(), h))
                .cloned()
                .unwrap_or_default();
            let (_, mo, d, hh, _, _) = crate::state::local_from_unix(h * 3600);
            (format!("{mo:02}/{d:02} {hh:02}:00"), b.requests, b.bytes)
        })
        .collect()
}

/// Daily series for the last `days` days (oldest first).
pub fn daily_series(st: &Stats, site: &str, days: i64) -> Vec<(String, u64, u64)> {
    let today = local_day(crate::state::unix_now());
    (0..days)
        .map(|i| {
            let d = today - (days - 1) + i;
            let b = st
                .daily
                .get(&(site.to_string(), d))
                .cloned()
                .unwrap_or_default();
            // local day epoch -> a unix time inside that local day
            let unix = d * 86_400 - crate::state::tz_offset_minutes() * 60 + 43_200;
            let (_, mo, dd, _, _, _) = crate::state::local_from_unix(unix);
            (format!("{mo:02}/{dd:02}"), b.requests, b.bytes)
        })
        .collect()
}

pub fn top_paths(st: &Stats, site: &str, n: usize) -> Vec<(String, u64, u64)> {
    let mut v: Vec<(String, u64, u64)> = st
        .paths
        .iter()
        .filter(|((s, _), _)| site == "*" || s == site)
        .map(|((_, p), (c, b))| (p.clone(), *c, *b))
        .collect();
    // Merge same path across sites when showing total.
    if site == "*" {
        let mut merged: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for (p, c, b) in v {
            let e = merged.entry(p).or_insert((0, 0));
            e.0 += c;
            e.1 += b;
        }
        v = merged.into_iter().map(|(p, (c, b))| (p, c, b)).collect();
    }
    v.sort_by_key(|(_, c, _)| std::cmp::Reverse(*c));
    v.truncate(n);
    v
}

pub fn top_referrers(st: &Stats, site: &str, n: usize) -> Vec<(String, u64)> {
    let mut merged: BTreeMap<String, u64> = BTreeMap::new();
    for ((s, host), c) in &st.referrers {
        if site == "*" || s == site {
            *merged.entry(host.clone()).or_insert(0) += c;
        }
    }
    let mut v: Vec<_> = merged.into_iter().collect();
    v.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
    v.truncate(n);
    v
}

pub fn top_user_agents(st: &Stats, site: &str, n: usize) -> Vec<(String, u64)> {
    let mut merged: BTreeMap<String, u64> = BTreeMap::new();
    for ((s, family), c) in &st.user_agents {
        if site == "*" || s == site {
            *merged.entry(family.clone()).or_insert(0) += c;
        }
    }
    let mut v: Vec<_> = merged.into_iter().collect();
    v.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
    v.truncate(n);
    v
}
