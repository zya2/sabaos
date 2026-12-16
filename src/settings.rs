//! Detailed settings (v0.5.0): persisted to /data/settings.conf as
//! human-readable key=value, editable from the web admin 設定 page,
//! the GUI console (key toggles + presets), or by hand while the OS
//! is stopped. Invalid values never brick boot: the offending key
//! falls back to its default and a warning is shown in admin/GUI.
//!
//! Most settings apply immediately (PHP pool restart, HTTPS listener
//! start/stop, per-request reads). Ports and static-IP network
//! settings are restart-required and are labelled as such in the UI.

use std::path::PathBuf;
use std::sync::{Mutex, OnceLock, RwLock};

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    /// "production" | "development" | "custom"
    pub mode: String,
    pub hostname: String,
    // Network (restart-required)
    pub network_mode: String, // "dhcp" | "static"
    pub static_ip: String,
    pub static_prefix: u32,
    pub static_gateway: String,
    pub static_dns: String,
    // Ports (restart-required)
    pub http_port: u16,
    pub https_port: u16,
    pub admin_port: u16,
    // HTTPS
    pub https_enabled: bool,
    pub redirect_https: bool,
    pub hsts: bool,
    // PHP
    pub php_engine: String, // "fastcgi" | "cgi"
    pub php_workers: u32,
    pub php_recycle: u32, // requests per worker, 0 = unlimited
    pub php_timeout: u32, // seconds
    pub max_body_mb: u32,
    pub error_display: bool,
    pub opcache: bool,
    // Site
    pub index_files: String, // comma separated
    pub access_log: bool,
    // Admin
    pub admin_enabled: bool,
    pub admin_session_minutes: u32,
    /// Admin UI over HTTPS (own self-signed cert). Default ON since
    /// v0.6.0; production preset forces it on, development off.
    pub admin_https: bool,
    // ACME / Let's Encrypt (v0.6.0)
    pub acme_email: String,
    /// "production" | "staging" | custom directory URL (http/https)
    pub acme_directory: String,
    pub acme_auto_renew: bool,
    // Time
    pub timezone: String,
    pub ntp_enabled: bool,
    pub ntp_server: String,
    // Misc
    pub gui_dim_minutes: u32, // 0 = never dim
    pub backup_retention: u32,
    // Display speedup (v0.7.0)
    pub gzip_enabled: bool,
    pub gzip_min_bytes: u32,
    pub keepalive_enabled: bool,
    pub keepalive_timeout_secs: u32,
    pub keepalive_max_requests: u32,
    pub static_cache_max_age: u32, // seconds, 0 = no-cache
    // Automatic full backup (v0.7.0)
    pub auto_backup_enabled: bool,
    pub auto_backup_time: String, // "HH:MM" local time
    /// 0 = daily at auto_backup_time; >0 = every N minutes
    /// (small values are handy for testing the scheduler).
    pub auto_backup_interval_minutes: u32,
    // Log files (v0.7.0)
    pub log_retention_days: u32,
    pub log_max_mb: u32,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            mode: "custom".to_string(),
            hostname: "sabaos".to_string(),
            network_mode: "dhcp".to_string(),
            static_ip: "192.168.1.100".to_string(),
            static_prefix: 24,
            static_gateway: "192.168.1.1".to_string(),
            static_dns: "1.1.1.1".to_string(),
            http_port: 80,
            https_port: 443,
            admin_port: 8080,
            https_enabled: true,
            redirect_https: false,
            hsts: false,
            php_engine: "fastcgi".to_string(),
            php_workers: 4,
            php_recycle: 500,
            php_timeout: 30,
            max_body_mb: 8,
            error_display: false, // production-safe default
            opcache: true,
            index_files: "index.php,index.html".to_string(),
            access_log: true,
            admin_enabled: true,
            admin_session_minutes: 60,
            admin_https: true,
            acme_email: String::new(),
            acme_directory: "production".to_string(),
            acme_auto_renew: true,
            timezone: "Asia/Tokyo".to_string(),
            ntp_enabled: true,
            ntp_server: "ntp.nict.jp".to_string(),
            gui_dim_minutes: 3,
            backup_retention: 7,
            gzip_enabled: true,
            gzip_min_bytes: 1024,
            keepalive_enabled: true,
            keepalive_timeout_secs: 5,
            keepalive_max_requests: 100,
            static_cache_max_age: 3600,
            auto_backup_enabled: true,
            auto_backup_time: "03:00".to_string(),
            auto_backup_interval_minutes: 0,
            log_retention_days: 14,
            log_max_mb: 8,
        }
    }
}

/// Timezones offered in the UI: (name, standard-time offset minutes).
/// The name is passed to PHP (date.timezone, full tzdata rules); the
/// offset drives the GUI/admin clock display (DST not modelled there).
pub const TIMEZONES: &[(&str, i32)] = &[
    ("Asia/Tokyo", 540),
    ("Asia/Seoul", 540),
    ("Asia/Shanghai", 480),
    ("Asia/Taipei", 480),
    ("Asia/Singapore", 480),
    ("Asia/Bangkok", 420),
    ("Asia/Kolkata", 330),
    ("Asia/Dubai", 240),
    ("Europe/London", 0),
    ("Europe/Paris", 60),
    ("Europe/Berlin", 60),
    ("America/New_York", -300),
    ("America/Chicago", -360),
    ("America/Denver", -420),
    ("America/Los_Angeles", -480),
    ("Australia/Sydney", 600),
    ("Pacific/Auckland", 720),
    ("UTC", 0),
];

pub fn tz_offset_minutes(name: &str) -> i32 {
    TIMEZONES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, o)| *o)
        .unwrap_or(540)
}

impl Settings {
    pub fn index_list(&self) -> Vec<String> {
        self.index_files
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    pub fn mode_label(&self) -> &'static str {
        match self.mode.as_str() {
            "production" => "本番モード",
            "development" => "開発モード",
            _ => "カスタム",
        }
    }

    /// Apply a preset in place. Production: HTTPS + redirect + HSTS
    /// on, error display off. Development: error display on,
    /// redirect/HSTS off (HTTPS stays available).
    pub fn apply_preset(&mut self, preset: &str) {
        match preset {
            "production" => {
                self.mode = "production".to_string();
                self.https_enabled = true;
                self.redirect_https = true;
                self.hsts = true;
                self.error_display = false;
                self.admin_https = true;
            }
            "development" => {
                self.mode = "development".to_string();
                self.redirect_https = false;
                self.hsts = false;
                self.error_display = true;
                self.admin_https = false;
            }
            _ => {}
        }
    }

    /// Validate everything; returns Japanese error messages (empty =
    /// valid). Used by the admin form and by config-file loading
    /// (per-key there, whole-struct here).
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if !valid_hostname(&self.hostname) {
            errors.push("ホスト名は英小文字・数字・ハイフンで1〜63文字にしてください".into());
        }
        if self.network_mode != "dhcp" && self.network_mode != "static" {
            errors.push("ネットワーク方式が不正です".into());
        }
        if self.network_mode == "static" {
            if parse_ipv4(&self.static_ip).is_none() {
                errors.push("固定IPアドレスが不正です".into());
            }
            if !(1..=32).contains(&self.static_prefix) {
                errors.push("プレフィックス長は1〜32にしてください".into());
            }
            if !self.static_gateway.is_empty() && parse_ipv4(&self.static_gateway).is_none() {
                errors.push("ゲートウェイが不正です".into());
            }
            if !self.static_dns.is_empty() && parse_ipv4(&self.static_dns).is_none() {
                errors.push("DNSサーバーが不正です".into());
            }
            if let (Some(ip), true) = (parse_ipv4(&self.static_ip), self.static_prefix <= 30) {
                let mask = prefix_mask(self.static_prefix);
                let host = u32::from_be_bytes(ip) & !mask;
                if host == 0 || host == !mask {
                    errors.push("固定IPがネットワーク/ブロードキャストアドレスになっています".into());
                }
            }
        }
        for (label, port) in [
            ("HTTPポート", self.http_port),
            ("HTTPSポート", self.https_port),
            ("管理画面ポート", self.admin_port),
        ] {
            if port == 0 {
                errors.push(format!("{label}が不正です"));
            }
        }
        if self.http_port == self.https_port
            || self.http_port == self.admin_port
            || self.https_port == self.admin_port
        {
            errors.push("HTTP/HTTPS/管理画面のポートは互いに違う番号にしてください".into());
        }
        if self.php_engine != "fastcgi" && self.php_engine != "cgi" {
            errors.push("PHP実行方式が不正です".into());
        }
        if !(1..=16).contains(&self.php_workers) {
            errors.push("PHPワーカー数は1〜16にしてください".into());
        }
        if self.php_recycle > 100_000 {
            errors.push("ワーカー再起動間隔は0〜100000にしてください".into());
        }
        if !(1..=600).contains(&self.php_timeout) {
            errors.push("PHPタイムアウトは1〜600秒にしてください".into());
        }
        if !(1..=64).contains(&self.max_body_mb) {
            errors.push("最大リクエストサイズは1〜64MBにしてください".into());
        }
        let indexes = self.index_list();
        if indexes.is_empty()
            || indexes.iter().any(|n| {
                n.contains('/') || n.contains('\\') || n.starts_with('.') || n.len() > 64
            })
        {
            errors.push("インデックスファイル名が不正です (カンマ区切り、ファイル名のみ)".into());
        }
        if !self.acme_email.is_empty()
            && !(self.acme_email.contains('@')
                && self.acme_email.len() <= 254
                && !self.acme_email.contains(char::is_whitespace))
        {
            errors.push("ACME用メールアドレスが不正です".into());
        }
        if !(self.acme_directory == "production"
            || self.acme_directory == "staging"
            || self.acme_directory.starts_with("https://")
            || self.acme_directory.starts_with("http://"))
            || self.acme_directory.len() > 512
        {
            errors.push("ACMEディレクトリ指定が不正です".into());
        }
        if !(5..=1440).contains(&self.admin_session_minutes) {
            errors.push("管理画面セッションは5〜1440分にしてください".into());
        }
        if !TIMEZONES.iter().any(|(n, _)| *n == self.timezone) {
            errors.push("タイムゾーンが不正です".into());
        }
        if self.ntp_server.is_empty()
            || self.ntp_server.len() > 128
            || !self
                .ntp_server
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            errors.push("NTPサーバー名が不正です".into());
        }
        if self.gui_dim_minutes > 120 {
            errors.push("画面減光は0〜120分にしてください (0=減光しない)".into());
        }
        if !(1..=100).contains(&self.backup_retention) {
            errors.push("バックアップ保持数は1〜100にしてください".into());
        }
        if self.gzip_min_bytes > 1_048_576 {
            errors.push("gzip最小サイズは0〜1048576バイトにしてください".into());
        }
        if !(1..=120).contains(&self.keepalive_timeout_secs) {
            errors.push("keep-aliveタイムアウトは1〜120秒にしてください".into());
        }
        if !(1..=1000).contains(&self.keepalive_max_requests) {
            errors.push("keep-alive最大リクエスト数は1〜1000にしてください".into());
        }
        if self.static_cache_max_age > 31_536_000 {
            errors.push("静的キャッシュ期間は0〜31536000秒にしてください".into());
        }
        if parse_hhmm(&self.auto_backup_time).is_none() {
            errors.push("自動バックアップ時刻は HH:MM 形式にしてください".into());
        }
        if self.auto_backup_interval_minutes > 10_080 {
            errors.push("自動バックアップ間隔は0〜10080分にしてください (0=毎日指定時刻)".into());
        }
        if !(1..=365).contains(&self.log_retention_days) {
            errors.push("ログ保持日数は1〜365日にしてください".into());
        }
        if !(1..=256).contains(&self.log_max_mb) {
            errors.push("ログ最大サイズは1〜256MBにしてください".into());
        }
        errors
    }

    fn to_conf(&self) -> String {
        let b = |v: bool| if v { "1" } else { "0" };
        format!(
            "# SabaOS settings (v{ver})\n\
             # 管理画面の「設定」ページから編集できます。手で編集した場合は再起動で反映されます。\n\
             # ポートと固定IPは再起動が必要です。それ以外は管理画面からの変更で即時反映されます。\n\
             mode={mode}\n\
             hostname={hostname}\n\
             network_mode={network_mode}\n\
             static_ip={static_ip}\n\
             static_prefix={static_prefix}\n\
             static_gateway={static_gateway}\n\
             static_dns={static_dns}\n\
             http_port={http_port}\n\
             https_port={https_port}\n\
             admin_port={admin_port}\n\
             https_enabled={https_enabled}\n\
             redirect_https={redirect_https}\n\
             hsts={hsts}\n\
             php_engine={php_engine}\n\
             php_workers={php_workers}\n\
             php_recycle={php_recycle}\n\
             php_timeout={php_timeout}\n\
             max_body_mb={max_body_mb}\n\
             error_display={error_display}\n\
             opcache={opcache}\n\
             index_files={index_files}\n\
             access_log={access_log}\n\
             admin_enabled={admin_enabled}\n\
             admin_session_minutes={admin_session_minutes}\n\
             admin_https={admin_https}\n\
             acme_email={acme_email}\n\
             acme_directory={acme_directory}\n\
             acme_auto_renew={acme_auto_renew}\n\
             timezone={timezone}\n\
             ntp_enabled={ntp_enabled}\n\
             ntp_server={ntp_server}\n\
             gui_dim_minutes={gui_dim_minutes}\n\
             backup_retention={backup_retention}\n\
             gzip_enabled={gzip_enabled}\n\
             gzip_min_bytes={gzip_min_bytes}\n\
             keepalive_enabled={keepalive_enabled}\n\
             keepalive_timeout_secs={keepalive_timeout_secs}\n\
             keepalive_max_requests={keepalive_max_requests}\n\
             static_cache_max_age={static_cache_max_age}\n\
             auto_backup_enabled={auto_backup_enabled}\n\
             auto_backup_time={auto_backup_time}\n\
             auto_backup_interval_minutes={auto_backup_interval_minutes}\n\
             log_retention_days={log_retention_days}\n\
             log_max_mb={log_max_mb}\n",
            ver = crate::http::VERSION,
            mode = self.mode,
            hostname = self.hostname,
            network_mode = self.network_mode,
            static_ip = self.static_ip,
            static_prefix = self.static_prefix,
            static_gateway = self.static_gateway,
            static_dns = self.static_dns,
            http_port = self.http_port,
            https_port = self.https_port,
            admin_port = self.admin_port,
            https_enabled = b(self.https_enabled),
            redirect_https = b(self.redirect_https),
            hsts = b(self.hsts),
            php_engine = self.php_engine,
            php_workers = self.php_workers,
            php_recycle = self.php_recycle,
            php_timeout = self.php_timeout,
            max_body_mb = self.max_body_mb,
            error_display = b(self.error_display),
            opcache = b(self.opcache),
            index_files = self.index_files,
            access_log = b(self.access_log),
            admin_enabled = b(self.admin_enabled),
            admin_session_minutes = self.admin_session_minutes,
            admin_https = b(self.admin_https),
            acme_email = self.acme_email,
            acme_directory = self.acme_directory,
            acme_auto_renew = b(self.acme_auto_renew),
            timezone = self.timezone,
            ntp_enabled = b(self.ntp_enabled),
            ntp_server = self.ntp_server,
            gui_dim_minutes = self.gui_dim_minutes,
            backup_retention = self.backup_retention,
            gzip_enabled = b(self.gzip_enabled),
            gzip_min_bytes = self.gzip_min_bytes,
            keepalive_enabled = b(self.keepalive_enabled),
            keepalive_timeout_secs = self.keepalive_timeout_secs,
            keepalive_max_requests = self.keepalive_max_requests,
            static_cache_max_age = self.static_cache_max_age,
            auto_backup_enabled = b(self.auto_backup_enabled),
            auto_backup_time = self.auto_backup_time,
            auto_backup_interval_minutes = self.auto_backup_interval_minutes,
            log_retention_days = self.log_retention_days,
            log_max_mb = self.log_max_mb,
        )
    }

    /// Parse key=value text over the defaults. Bad lines/values keep
    /// the default for that key and are reported as warnings.
    fn from_conf(text: &str) -> (Settings, Vec<String>) {
        let mut s = Settings::default();
        let mut warnings = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                warnings.push(format!("settings.conf {}行目を無視しました", i + 1));
                continue;
            };
            let (key, value) = (key.trim(), value.trim());
            let mut bad = false;
            macro_rules! set_num {
                ($field:ident, $ty:ty) => {
                    match value.parse::<$ty>() {
                        Ok(v) => s.$field = v,
                        Err(_) => bad = true,
                    }
                };
            }
            macro_rules! set_bool {
                ($field:ident) => {
                    match value {
                        "1" | "true" | "on" | "yes" => s.$field = true,
                        "0" | "false" | "off" | "no" => s.$field = false,
                        _ => bad = true,
                    }
                };
            }
            match key {
                "mode" => s.mode = value.to_string(),
                "hostname" => s.hostname = value.to_string(),
                "network_mode" => s.network_mode = value.to_string(),
                "static_ip" => s.static_ip = value.to_string(),
                "static_prefix" => set_num!(static_prefix, u32),
                "static_gateway" => s.static_gateway = value.to_string(),
                "static_dns" => s.static_dns = value.to_string(),
                "http_port" => set_num!(http_port, u16),
                "https_port" => set_num!(https_port, u16),
                "admin_port" => set_num!(admin_port, u16),
                "https_enabled" => set_bool!(https_enabled),
                "redirect_https" => set_bool!(redirect_https),
                "hsts" => set_bool!(hsts),
                "php_engine" => s.php_engine = value.to_string(),
                "php_workers" => set_num!(php_workers, u32),
                "php_recycle" => set_num!(php_recycle, u32),
                "php_timeout" => set_num!(php_timeout, u32),
                "max_body_mb" => set_num!(max_body_mb, u32),
                "error_display" => set_bool!(error_display),
                "opcache" => set_bool!(opcache),
                "index_files" => s.index_files = value.to_string(),
                "access_log" => set_bool!(access_log),
                "admin_enabled" => set_bool!(admin_enabled),
                "admin_session_minutes" => set_num!(admin_session_minutes, u32),
                "admin_https" => set_bool!(admin_https),
                "acme_email" => s.acme_email = value.to_string(),
                "acme_directory" => s.acme_directory = value.to_string(),
                "acme_auto_renew" => set_bool!(acme_auto_renew),
                "timezone" => s.timezone = value.to_string(),
                "ntp_enabled" => set_bool!(ntp_enabled),
                "ntp_server" => s.ntp_server = value.to_string(),
                "gui_dim_minutes" => set_num!(gui_dim_minutes, u32),
                "backup_retention" => set_num!(backup_retention, u32),
                "gzip_enabled" => set_bool!(gzip_enabled),
                "gzip_min_bytes" => set_num!(gzip_min_bytes, u32),
                "keepalive_enabled" => set_bool!(keepalive_enabled),
                "keepalive_timeout_secs" => set_num!(keepalive_timeout_secs, u32),
                "keepalive_max_requests" => set_num!(keepalive_max_requests, u32),
                "static_cache_max_age" => set_num!(static_cache_max_age, u32),
                "auto_backup_enabled" => set_bool!(auto_backup_enabled),
                "auto_backup_time" => s.auto_backup_time = value.to_string(),
                "auto_backup_interval_minutes" => {
                    set_num!(auto_backup_interval_minutes, u32)
                }
                "log_retention_days" => set_num!(log_retention_days, u32),
                "log_max_mb" => set_num!(log_max_mb, u32),
                _ => warnings.push(format!("settings.conf: 不明なキー {key} を無視しました")),
            }
            if bad {
                warnings.push(format!("settings.conf: {key} の値が不正なため既定値を使います"));
            }
        }
        // Whole-struct validation: if the combination is invalid
        // (e.g. duplicate ports), fall back to defaults entirely
        // rather than booting into a broken state.
        let errors = s.validate();
        if !errors.is_empty() {
            warnings.push(format!(
                "settings.conf が不正なため既定値で起動しました: {}",
                errors.join(" / ")
            ));
            return (Settings::default(), warnings);
        }
        (s, warnings)
    }
}

/// Parse "HH:MM" (24h) into (hour, minute).
pub fn parse_hhmm(s: &str) -> Option<(u32, u32)> {
    let (h, m) = s.trim().split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let h: u32 = h.parse().ok()?;
    let m: u32 = m.parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some((h, m))
}

pub fn valid_hostname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 3 || !p.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        out[i] = p.parse().ok()?;
    }
    Some(out)
}

pub fn prefix_mask(prefix: u32) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32))
    }
}

// ------------------------------------------------------------- global -----

static CURRENT: OnceLock<RwLock<Settings>> = OnceLock::new();
static CONF_PATH: OnceLock<Mutex<PathBuf>> = OnceLock::new();
static LOAD_WARNINGS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

fn current_lock() -> &'static RwLock<Settings> {
    CURRENT.get_or_init(|| RwLock::new(Settings::default()))
}

pub fn get() -> Settings {
    current_lock().read().unwrap().clone()
}

pub fn load_warnings() -> Vec<String> {
    LOAD_WARNINGS
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap()
        .clone()
}

/// Load /data/settings.conf (called once at boot, after persistence
/// is mounted). Migrates the v0.4.0 admin.conf enable flag when no
/// settings.conf exists yet. Returns the loaded settings.
pub fn load(data_dir: &std::path::Path) -> Settings {
    let path = data_dir.join("settings.conf");
    let _ = CONF_PATH.set(Mutex::new(path.clone()));
    let (settings, warnings) = match std::fs::read_to_string(&path) {
        Ok(text) => Settings::from_conf(&text),
        Err(_) => {
            let mut s = Settings::default();
            // v0.4.0 migration: admin.conf held only enabled=0/1.
            if let Ok(old) = std::fs::read_to_string(data_dir.join("admin.conf")) {
                if old.contains("enabled=0") {
                    s.admin_enabled = false;
                }
            }
            (s, Vec::new())
        }
    };
    for w in &warnings {
        eprintln!("[settings] {w}");
    }
    *LOAD_WARNINGS.get_or_init(|| Mutex::new(Vec::new())).lock().unwrap() = warnings;
    *current_lock().write().unwrap() = settings.clone();
    // Materialise settings.conf on first boot so backups always
    // contain it and users can inspect/edit the effective settings.
    if !path.exists() {
        if let Err(e) = save_to_disk(&settings) {
            eprintln!("[settings] could not write initial settings.conf: {e}");
        }
    }
    crate::state::set_tz_offset_minutes(tz_offset_minutes(&settings.timezone));
    println!(
        "[settings] mode={} https={} redirect={} engine={} workers={} http={} https_port={} admin={}",
        settings.mode,
        settings.https_enabled,
        settings.redirect_https,
        settings.php_engine,
        settings.php_workers,
        settings.http_port,
        settings.https_port,
        settings.admin_port
    );
    settings
}

fn conf_path() -> PathBuf {
    CONF_PATH
        .get()
        .map(|p| p.lock().unwrap().clone())
        .unwrap_or_else(|| PathBuf::from("/data/settings.conf"))
}

fn save_to_disk(settings: &Settings) -> Result<(), String> {
    let path = conf_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = path.with_extension("conf.tmp");
    std::fs::write(&tmp, settings.to_conf())
        .map_err(|e| format!("設定を保存できません: {e}"))?;
    if let Ok(f) = std::fs::File::open(&tmp) {
        let _ = f.sync_all();
    }
    std::fs::rename(&tmp, &path).map_err(|e| format!("設定を保存できません: {e}"))?;
    crate::sys::sync_disks();
    Ok(())
}

/// Which changed keys need a reboot to take effect.
pub fn restart_required(old: &Settings, new: &Settings) -> Vec<&'static str> {
    let mut out = Vec::new();
    if old.http_port != new.http_port {
        out.push("HTTPポート");
    }
    if old.https_port != new.https_port {
        out.push("HTTPSポート");
    }
    if old.admin_port != new.admin_port {
        out.push("管理画面ポート");
    }
    if old.network_mode != new.network_mode
        || old.static_ip != new.static_ip
        || old.static_prefix != new.static_prefix
        || old.static_gateway != new.static_gateway
        || old.static_dns != new.static_dns
    {
        out.push("ネットワーク設定");
    }
    out
}

/// Validate, persist and apply a new settings set immediately where
/// possible. Returns the restart-required labels (possibly empty).
pub fn save_and_apply(new: Settings) -> Result<Vec<&'static str>, Vec<String>> {
    let errors = new.validate();
    if !errors.is_empty() {
        return Err(errors);
    }
    let old = get();
    save_to_disk(&new).map_err(|e| vec![e])?;
    *current_lock().write().unwrap() = new.clone();
    crate::state::set_tz_offset_minutes(tz_offset_minutes(&new.timezone));

    // Immediate applies.
    if old.hostname != new.hostname {
        crate::sys::set_hostname(&new.hostname);
    }
    let php_changed = old.php_engine != new.php_engine
        || old.php_workers != new.php_workers
        || old.php_recycle != new.php_recycle
        || old.php_timeout != new.php_timeout
        || old.error_display != new.error_display
        || old.opcache != new.opcache
        || old.max_body_mb != new.max_body_mb
        || old.timezone != new.timezone;
    if php_changed {
        crate::fastcgi::reconfigure();
    }
    if old.https_enabled != new.https_enabled {
        crate::tls::reconfigure();
    }
    if let Some(admin) = crate::admin::admin() {
        if admin.enabled() != new.admin_enabled {
            admin.set_enabled_from_settings(new.admin_enabled);
        }
    }
    if old.ntp_server != new.ntp_server || old.ntp_enabled != new.ntp_enabled {
        crate::ntp::kick();
    }
    println!(
        "[settings] applied mode={} https={} redirect={} hsts={} engine={} workers={} error_display={}",
        new.mode, new.https_enabled, new.redirect_https, new.hsts, new.php_engine,
        new.php_workers, new.error_display
    );
    Ok(restart_required(&old, &new))
}
