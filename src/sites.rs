//! Virtual hosts / multiple sites (v0.6.0).
//!
//! The default site is exactly the v0.5.0 behaviour: document root
//! /www, data /data, catch-all for any Host header. Named sites get
//! docroot /www/sites/<id>/ (FAT-safe id) and data /data/sites/<id>/,
//! are routed by Host header (port stripped, case-insensitive), and
//! get their own TLS certificate selected by SNI (src/tls.rs) plus a
//! per-site PHP open_basedir so one site's PHP cannot read another
//! site's files or data.
//!
//! Configuration persists to /data/sites.conf, one site per line:
//!   site <id> hostnames=a.example,b.example enabled=1 php=1
//!        https=inherit redirect=inherit hsts=inherit
//! https mode: inherit | off | self-signed | import | acme
//! redirect/hsts: inherit | on | off (inherit = global settings)
//! A missing/broken file boots as just the default site; invalid
//! lines are skipped with a warning, never bricking boot.

use std::path::PathBuf;
use std::sync::{Mutex, OnceLock, RwLock};

pub const DEFAULT_ID: &str = "default";

#[derive(Clone, Debug, PartialEq)]
pub struct Site {
    pub id: String,
    pub hostnames: Vec<String>,
    pub enabled: bool,
    pub php_enabled: bool,
    /// "inherit" | "off" | "self-signed" | "import" | "acme"
    pub https_mode: String,
    /// "inherit" | "on" | "off"
    pub redirect: String,
    pub hsts: String,
}

impl Site {
    pub fn is_default(&self) -> bool {
        self.id == DEFAULT_ID
    }
    pub fn default_site() -> Site {
        Site {
            id: DEFAULT_ID.to_string(),
            hostnames: Vec::new(),
            enabled: true,
            php_enabled: true,
            https_mode: "inherit".to_string(),
            redirect: "inherit".to_string(),
            hsts: "inherit".to_string(),
        }
    }
    /// Display label for GUI/admin lists.
    pub fn label(&self) -> String {
        if self.is_default() {
            if self.hostnames.is_empty() {
                "default（既定サイト）".to_string()
            } else {
                format!("default（{}）", self.hostnames.join(", "))
            }
        } else if self.hostnames.is_empty() {
            self.id.clone()
        } else {
            format!("{}（{}）", self.id, self.hostnames.join(", "))
        }
    }
    pub fn https_mode_label(&self) -> &'static str {
        match self.https_mode.as_str() {
            "off" => "HTTPS無効",
            "self-signed" => "自己署名証明書",
            "import" => "インポート証明書",
            "acme" => "Let's Encrypt (ACME)",
            _ => "全体設定に従う",
        }
    }
}

/// A site resolved for one request / admin operation, with paths.
#[derive(Clone, Debug)]
pub struct ResolvedSite {
    pub site: Site,
    pub docroot: PathBuf,
    pub data_dir: PathBuf,
    /// True when the Host header matched this site by name (named
    /// sites), false for the catch-all default.
    pub matched: bool,
}

struct SitesState {
    www_root: PathBuf,
    data_dir: PathBuf,
    sites: Vec<Site>,
    warnings: Vec<String>,
}

static STATE: OnceLock<RwLock<SitesState>> = OnceLock::new();
static INIT_DONE: Mutex<bool> = Mutex::new(false);

fn state() -> &'static RwLock<SitesState> {
    STATE.get_or_init(|| {
        RwLock::new(SitesState {
            www_root: PathBuf::from("/www"),
            data_dir: PathBuf::from("/data"),
            sites: vec![Site::default_site()],
            warnings: Vec::new(),
        })
    })
}

pub fn www_root() -> PathBuf {
    state().read().unwrap().www_root.clone()
}

pub fn data_root() -> PathBuf {
    state().read().unwrap().data_dir.clone()
}

pub fn docroot_for(id: &str) -> PathBuf {
    let st = state().read().unwrap();
    if id == DEFAULT_ID {
        st.www_root.clone()
    } else {
        st.www_root.join("sites").join(id)
    }
}

pub fn data_dir_for(id: &str) -> PathBuf {
    let st = state().read().unwrap();
    if id == DEFAULT_ID {
        st.data_dir.clone()
    } else {
        st.data_dir.join("sites").join(id)
    }
}

fn resolved(site: Site, matched: bool) -> ResolvedSite {
    let docroot = docroot_for(&site.id);
    let data_dir = data_dir_for(&site.id);
    ResolvedSite { site, docroot, data_dir, matched }
}

pub fn list() -> Vec<Site> {
    state().read().unwrap().sites.clone()
}

pub fn get(id: &str) -> Option<Site> {
    state().read().unwrap().sites.iter().find(|s| s.id == id).cloned()
}

pub fn resolved_by_id(id: &str) -> Option<ResolvedSite> {
    get(id).map(|s| { let matched = !s.is_default(); resolved(s, matched) })
}

pub fn default_resolved() -> ResolvedSite {
    let site = get(DEFAULT_ID).unwrap_or_else(Site::default_site);
    resolved(site, false)
}

pub fn warnings() -> Vec<String> {
    state().read().unwrap().warnings.clone()
}

/// Normalise a Host header value: strip port, lowercase, trim dot.
pub fn normalise_host(host: &str) -> String {
    let h = host.trim();
    let h = if let Some(rest) = h.strip_prefix('[') {
        // IPv6 literal [::1]:8080
        rest.split(']').next().unwrap_or(rest)
    } else {
        h.rsplit_once(':').map(|(name, _)| name).unwrap_or(h)
    };
    h.trim_end_matches('.').to_ascii_lowercase()
}

/// Route a request by Host header. Named-site match wins (even when
/// disabled, so the caller can answer 503 instead of silently
/// serving the default site); anything else is the default site.
pub fn resolve_host(host: Option<&str>) -> ResolvedSite {
    let host = host.map(normalise_host).unwrap_or_default();
    if !host.is_empty() {
        let sites = list();
        for site in &sites {
            if site.is_default() {
                continue;
            }
            if site.hostnames.iter().any(|h| h == &host) {
                return resolved(site.clone(), true);
            }
        }
        // The default site may also claim hostnames (for ACME); a
        // match still counts as matched for cert/redirect purposes.
        if let Some(site) = sites.iter().find(|s| s.is_default()) {
            if site.hostnames.iter().any(|h| h == &host) {
                return resolved(site.clone(), true);
            }
        }
    }
    default_resolved()
}

pub fn valid_site_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id != DEFAULT_ID
        && id != "sites"
        && !id.starts_with('-')
        && !id.ends_with('-')
        && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// FQDN-ish hostname for a site (labels of letters/digits/hyphens).
/// IP addresses are rejected: ACME needs a name, and Host routing by
/// IP would shadow the default site.
pub fn valid_site_hostname(name: &str) -> bool {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 || !name.contains('.') {
        return false;
    }
    if crate::settings::parse_ipv4(name).is_some() {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    })
}

pub fn parse_hostnames(text: &str) -> Vec<String> {
    text.split(',')
        .map(|h| normalise_host(h))
        .filter(|h| !h.is_empty())
        .collect()
}

/// Validate a whole site list; Japanese errors (empty = valid).
pub fn validate(sites: &[Site]) -> Vec<String> {
    let mut errors = Vec::new();
    let mut ids: Vec<&str> = Vec::new();
    let mut hosts: Vec<&str> = Vec::new();
    for site in sites {
        if !site.is_default() && !valid_site_id(&site.id) {
            errors.push(format!(
                "サイトID「{}」が不正です（英小文字・数字・ハイフン、32文字まで、default/sites不可）",
                site.id
            ));
        }
        if ids.contains(&site.id.as_str()) {
            errors.push(format!("サイトID「{}」が重複しています", site.id));
        }
        ids.push(&site.id);
        if !site.is_default() && site.hostnames.is_empty() {
            errors.push(format!("サイト「{}」にホスト名がありません", site.id));
        }
        for host in &site.hostnames {
            if !valid_site_hostname(host) {
                errors.push(format!(
                    "ホスト名「{host}」が不正です（例: blog.example.com）"
                ));
            }
            if hosts.contains(&host.as_str()) {
                errors.push(format!("ホスト名「{host}」が複数のサイトで重複しています"));
            }
            hosts.push(host);
        }
        if !matches!(
            site.https_mode.as_str(),
            "inherit" | "off" | "self-signed" | "import" | "acme"
        ) {
            errors.push(format!("サイト「{}」のHTTPS方式が不正です", site.id));
        }
        if site.https_mode == "acme" && site.hostnames.is_empty() {
            errors.push(format!(
                "サイト「{}」はACME利用時にホスト名（ドメイン）が必要です",
                site.id
            ));
        }
        for (label, v) in [("リダイレクト", &site.redirect), ("HSTS", &site.hsts)] {
            if !matches!(v.as_str(), "inherit" | "on" | "off") {
                errors.push(format!("サイト「{}」の{label}設定が不正です", site.id));
            }
        }
    }
    errors
}

fn to_conf(sites: &[Site]) -> String {
    let b = |v: bool| if v { "1" } else { "0" };
    let mut out = String::from(
        "# SabaOS sites (v0.6.0) - 管理画面の「サイト管理」から編集できます。\n\
         # 書式: site <id> hostnames=a.example,b.example enabled=1 php=1 https=inherit redirect=inherit hsts=inherit\n\
         # https: inherit|off|self-signed|import|acme   redirect/hsts: inherit|on|off\n\
         # default は既定サイト (www直下)。名前付きサイトは www/sites/<id>/ がドキュメントルートです。\n",
    );
    for s in sites {
        out.push_str(&format!(
            "site {} hostnames={} enabled={} php={} https={} redirect={} hsts={}\n",
            s.id,
            s.hostnames.join(","),
            b(s.enabled),
            b(s.php_enabled),
            s.https_mode,
            s.redirect,
            s.hsts
        ));
    }
    out
}

fn from_conf(text: &str) -> (Vec<Site>, Vec<String>) {
    let mut sites: Vec<Site> = Vec::new();
    let mut warnings = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        if parts.next() != Some("site") {
            warnings.push(format!("sites.conf {}行目を無視しました", i + 1));
            continue;
        }
        let Some(id) = parts.next() else {
            warnings.push(format!("sites.conf {}行目を無視しました", i + 1));
            continue;
        };
        let mut site = Site {
            id: id.to_string(),
            hostnames: Vec::new(),
            enabled: true,
            php_enabled: true,
            https_mode: "inherit".to_string(),
            redirect: "inherit".to_string(),
            hsts: "inherit".to_string(),
        };
        for token in parts {
            let Some((key, value)) = token.split_once('=') else { continue };
            match key {
                "hostnames" => site.hostnames = parse_hostnames(value),
                "enabled" => site.enabled = value != "0",
                "php" => site.php_enabled = value != "0",
                "https" => site.https_mode = value.to_string(),
                "redirect" => site.redirect = value.to_string(),
                "hsts" => site.hsts = value.to_string(),
                _ => warnings.push(format!("sites.conf: 不明なキー {key} を無視しました")),
            }
        }
        sites.push(site);
    }
    // The default site always exists and comes first.
    if let Some(pos) = sites.iter().position(|s| s.is_default()) {
        let default = sites.remove(pos);
        sites.insert(0, default);
    } else {
        sites.insert(0, Site::default_site());
    }
    let errors = validate(&sites);
    if !errors.is_empty() {
        warnings.push(format!(
            "sites.conf が不正なため既定サイトのみで起動しました: {}",
            errors.join(" / ")
        ));
        return (vec![Site::default_site()], warnings);
    }
    (sites, warnings)
}

/// Create docroot/data/session dirs for a site (idempotent). Data and
/// session dirs are chowned to nobody so PHP can write its flat files.
pub fn ensure_site_dirs(site: &Site) {
    let docroot = docroot_for(&site.id);
    let data = data_dir_for(&site.id);
    let _ = std::fs::create_dir_all(&docroot);
    let _ = std::fs::create_dir_all(&data);
    let sessions = data.join("sessions");
    let _ = std::fs::create_dir_all(&sessions);
    if crate::sys::is_root() {
        crate::sys::chown_path(&data.to_string_lossy(), 65534, 65534);
        crate::sys::chown_path(&sessions.to_string_lossy(), 65534, 65534);
    }
    if !site.is_default() {
        // Seed a placeholder page so a fresh site answers something
        // recognisable instead of 404 (only when completely empty).
        let has_index = docroot.join("index.php").exists() || docroot.join("index.html").exists();
        let empty = std::fs::read_dir(&docroot).map(|mut d| d.next().is_none()).unwrap_or(true);
        if !has_index && empty {
            let host = site.hostnames.first().cloned().unwrap_or_else(|| site.id.clone());
            let html = format!(
                "<!doctype html><html lang=\"ja\"><meta charset=\"utf-8\">\
                 <title>{host} - SabaOS</title>\
                 <h1>{host}</h1><p>SabaOS の新しいサイトです。管理画面の「サイト管理」からファイルをアップロードしてください。</p>\n"
            );
            let _ = std::fs::write(docroot.join("index.html"), html);
        }
    }
}

/// Re-read sites.conf live (after a full-backup restore).
pub fn reload() {
    let conf = data_root().join("sites.conf");
    let (sites, warnings) = match std::fs::read_to_string(&conf) {
        Ok(text) => from_conf(&text),
        Err(_) => (vec![Site::default_site()], Vec::new()),
    };
    {
        let mut st = state().write().unwrap();
        st.sites = sites.clone();
        st.warnings = warnings;
    }
    for site in &sites {
        ensure_site_dirs(site);
    }
    println!("[sites] reloaded {} site(s)", sites.len());
}

/// Load sites.conf at boot (after persistence + settings).
pub fn init(www_root: PathBuf, data_dir: PathBuf) {
    {
        let mut done = INIT_DONE.lock().unwrap();
        if *done {
            return;
        }
        *done = true;
    }
    let conf = data_dir.join("sites.conf");
    let (sites, warnings) = match std::fs::read_to_string(&conf) {
        Ok(text) => from_conf(&text),
        Err(_) => (vec![Site::default_site()], Vec::new()),
    };
    for w in &warnings {
        eprintln!("[sites] {w}");
    }
    {
        let mut st = state().write().unwrap();
        st.www_root = www_root;
        st.data_dir = data_dir;
        st.sites = sites.clone();
        st.warnings = warnings;
    }
    for site in &sites {
        ensure_site_dirs(site);
    }
    println!(
        "[sites] {} site(s): {}",
        sites.len(),
        sites.iter().map(|s| s.id.as_str()).collect::<Vec<_>>().join(", ")
    );
}

fn conf_path() -> PathBuf {
    data_root().join("sites.conf")
}

/// Validate, persist and apply a new site list. Creates dirs for new
/// sites and reloads TLS certificates (SNI map) so changes are live.
pub fn save_and_apply(sites: Vec<Site>) -> Result<(), Vec<String>> {
    let errors = validate(&sites);
    if !errors.is_empty() {
        return Err(errors);
    }
    let path = conf_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let tmp = path.with_extension("conf.tmp");
    std::fs::write(&tmp, to_conf(&sites))
        .map_err(|e| vec![format!("sites.conf を保存できません: {e}")])?;
    if let Ok(f) = std::fs::File::open(&tmp) {
        let _ = f.sync_all();
    }
    std::fs::rename(&tmp, &path)
        .map_err(|e| vec![format!("sites.conf を保存できません: {e}")])?;
    crate::sys::sync_disks();
    {
        let mut st = state().write().unwrap();
        st.sites = sites.clone();
    }
    for site in &sites {
        ensure_site_dirs(site);
    }
    crate::tls::reload();
    crate::fastcgi::reconfigure();
    println!(
        "[sites] applied {} site(s): {}",
        sites.len(),
        sites.iter().map(|s| s.id.as_str()).collect::<Vec<_>>().join(", ")
    );
    Ok(())
}

/// Effective HTTP->HTTPS redirect for a site.
pub fn effective_redirect(site: &Site, s: &crate::settings::Settings) -> bool {
    match site.redirect.as_str() {
        "on" => true,
        "off" => false,
        _ => s.redirect_https,
    }
}

pub fn effective_hsts(site: &Site, s: &crate::settings::Settings) -> bool {
    match site.hsts.as_str() {
        "on" => true,
        "off" => false,
        _ => s.hsts,
    }
}

/// Whether HTTPS should be served for this site at all.
pub fn https_available(site: &Site, s: &crate::settings::Settings) -> bool {
    match site.https_mode.as_str() {
        "off" => false,
        "self-signed" | "import" | "acme" => true,
        _ => s.https_enabled,
    }
}

/// Whether the HTTPS listener should bind at all.
pub fn https_wanted() -> bool {
    let s = crate::settings::get();
    if s.https_enabled {
        return true;
    }
    list().iter().any(|site| {
        site.enabled && matches!(site.https_mode.as_str(), "self-signed" | "import" | "acme")
    })
}
