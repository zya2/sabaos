//! Automatic full backup (v0.7.0).
//!
//! A full backup is one zip in /data/backups/full/ containing every
//! site's www files, the whole /data tree except backups/ and logs/
//! (settings.conf, sites.conf, per-site data, TLS certificates and
//! the ACME account key — marked sensitive in the manifest — and
//! the statistics file). The scheduler runs daily at the configured
//! local time (default 03:00) or every N minutes when an interval
//! is set (handy for testing); manual backups can be started from
//! the admin UI or the GUI. Retention pruning only removes old
//! *auto* backups; manual and pre-restore safety backups are kept
//! until the user deletes them.
//!
//! Restore verifies the zip first, takes a safety backup of the
//! current state, then replaces www + data and reloads settings /
//! sites / certificates / stats live. Per-site backups from the
//! file manager (v0.4.0+) are separate and unchanged.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

static ROOT: OnceLock<PathBuf> = OnceLock::new();
static DATA: OnceLock<PathBuf> = OnceLock::new();
static RUNNING: AtomicBool = AtomicBool::new(false);
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);
static LAST_DONE: Mutex<Option<String>> = Mutex::new(None);

fn root() -> PathBuf {
    ROOT.get().cloned().unwrap_or_else(|| PathBuf::from("/www"))
}

fn data() -> PathBuf {
    DATA.get().cloned().unwrap_or_else(|| PathBuf::from("/data"))
}

pub fn full_dir() -> PathBuf {
    data().join("backups/full")
}

#[derive(Clone, Debug)]
pub struct FullBackup {
    pub name: String,
    pub size: u64,
    pub mtime: i64,
    /// "auto" | "manual" | "before-restore"
    pub kind: String,
}

#[derive(Clone, Debug, Default)]
pub struct BackupStatus {
    pub running: bool,
    pub last_name: Option<String>,
    pub last_time: Option<i64>,
    pub last_kind: Option<String>,
    pub next_scheduled: String,
    pub last_error: Option<String>,
    pub count: usize,
}

pub fn init(www_root: PathBuf, data_dir: PathBuf) {
    let _ = ROOT.set(www_root);
    let _ = DATA.set(data_dir);
    let _ = std::fs::create_dir_all(full_dir());
    std::thread::spawn(scheduler);
}

fn timestamp() -> String {
    let (y, mo, d, h, mi, s) = crate::state::jst_now();
    format!("{y}{mo:02}{d:02}-{h:02}{mi:02}{s:02}")
}

fn dos_now() -> (u16, u16) {
    let (y, mo, d, h, mi, s) = crate::state::jst_now();
    crate::zip::dos_datetime(y, mo, d, h, mi, s)
}

pub fn list_full() -> Vec<FullBackup> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(full_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("full-") || !name.ends_with(".zip") {
                continue;
            }
            let kind = if name.ends_with("-auto.zip") {
                "auto"
            } else if name.ends_with("-before-restore.zip") {
                "before-restore"
            } else {
                "manual"
            }
            .to_string();
            if let Ok(md) = entry.metadata() {
                let mtime = md
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                out.push(FullBackup { name, size: md.len(), mtime, kind });
            }
        }
    }
    out.sort_by(|a, b| b.name.cmp(&a.name)); // newest first
    out
}

fn collect_data_files() -> Vec<(String, PathBuf)> {
    fn walk(dir: &Path, prefix: &str, out: &mut Vec<(String, PathBuf)>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        let mut items: Vec<_> = entries.flatten().collect();
        items.sort_by_key(|e| e.file_name());
        for entry in items {
            let name = entry.file_name().to_string_lossy().into_owned();
            if prefix.is_empty() && (name == "backups" || name == "logs") {
                continue;
            }
            if name.starts_with(".deploy-")
                || name.starts_with(".download-")
                || name.starts_with(".tmp-")
                || name.starts_with(".sabaos-tmp-")
                || name == "lost+found"
                || name.ends_with(".tmp")
            {
                continue;
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_dir() {
                walk(&entry.path(), &rel, out);
            } else if ft.is_file() {
                out.push((format!("data/{rel}"), entry.path()));
            }
        }
    }
    let mut out = Vec::new();
    walk(&data(), "", &mut out);
    out
}

/// Create a full backup now. kind: "auto" | "manual" | "before-restore".
pub fn create_full(kind: &str) -> Result<String, String> {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return Err("バックアップが既に実行中です".into());
    }
    let result = create_full_inner(kind);
    RUNNING.store(false, Ordering::SeqCst);
    match &result {
        Ok(name) => {
            *LAST_DONE.lock().unwrap() = Some(name.clone());
            *LAST_ERROR.lock().unwrap() = None;
            println!("[backup] created {name} ({kind})");
        }
        Err(e) => {
            *LAST_ERROR.lock().unwrap() = Some(e.clone());
            eprintln!("[backup] failed ({kind}): {e}");
        }
    }
    result
}

fn create_full_inner(kind: &str) -> Result<String, String> {
    // Flush stats/logs first so the snapshot is current.
    crate::stats::flush();
    let dir = full_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("バックアップフォルダを作成できません: {e}"))?;
    let mut name = format!("full-{}-{kind}.zip", timestamp());
    let mut n = 2;
    while dir.join(&name).exists() {
        name = format!("full-{}-{kind}-{n}.zip", timestamp());
        n += 1;
    }
    // Manifest (also warns that certs/ACME keys are inside).
    let (y, mo, d, h, mi, s) = crate::state::jst_now();
    let manifest = format!(
        "SabaOS full backup\nversion={}\ncreated={y}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} {}\nkind={kind}\n\
         contents=www/ (all sites), data/ (settings, sites, site data, stats)\n\
         sensitive=data/tls/ and data/acme/ contain private keys (秘密鍵). Handle this file like a password.\n",
        crate::http::VERSION,
        crate::state::tz_label()
    );
    let manifest_path = dir.join(format!(".manifest-{}", std::process::id()));
    std::fs::write(&manifest_path, &manifest)
        .map_err(|e| format!("バックアップを作成できません: {e}"))?;

    let mut files: Vec<(String, PathBuf)> = vec![("manifest.txt".to_string(), manifest_path.clone())];
    for (rel, path) in crate::zip::collect_files(&root()) {
        files.push((format!("www/{rel}"), path));
    }
    files.extend(collect_data_files());

    let tmp = dir.join(format!(".tmp-{}-{kind}", std::process::id()));
    let write_result = (|| -> Result<(), String> {
        let mut out = std::fs::File::create(&tmp)
            .map_err(|e| format!("バックアップを作成できません: {e}"))?;
        let (dd, dt) = dos_now();
        crate::zip::write_zip_files(&mut out, &files, dd, dt)
            .map_err(|e| format!("バックアップを作成できません: {e}"))?;
        out.sync_all().ok();
        Ok(())
    })();
    let _ = std::fs::remove_file(&manifest_path);
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, dir.join(&name))
        .map_err(|e| format!("バックアップを作成できません: {e}"))?;
    crate::sys::sync_disks();
    if kind == "auto" {
        prune_auto();
    }
    Ok(name)
}

/// Prune old auto backups beyond the retention count. Manual and
/// safety backups are never pruned automatically.
fn prune_auto() {
    let retention = crate::settings::get().backup_retention as usize;
    let mut autos: Vec<FullBackup> =
        list_full().into_iter().filter(|b| b.kind == "auto").collect();
    autos.sort_by(|a, b| a.name.cmp(&b.name)); // oldest first
    while autos.len() > retention {
        let old = autos.remove(0);
        let _ = std::fs::remove_file(full_dir().join(&old.name));
        println!("[backup] pruned old auto backup {}", old.name);
    }
    crate::sys::sync_disks();
}

pub fn delete_full(name: &str) -> Result<(), String> {
    validate_name(name)?;
    std::fs::remove_file(full_dir().join(name))
        .map_err(|_| "バックアップが見つかりません".to_string())?;
    crate::sys::sync_disks();
    Ok(())
}

pub fn full_path(name: &str) -> Option<PathBuf> {
    validate_name(name).ok()?;
    let path = full_dir().join(name);
    if path.is_file() {
        Some(path)
    } else {
        None
    }
}

fn validate_name(name: &str) -> Result<(), String> {
    if name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name.starts_with("full-")
        || !name.ends_with(".zip")
    {
        return Err("バックアップ名が不正です".into());
    }
    Ok(())
}

/// Restore a full backup: verify, safety-backup current state,
/// replace www + data, reload everything live.
pub fn restore_full(name: &str) -> Result<String, String> {
    validate_name(name)?;
    let path = full_dir().join(name);
    let bytes = std::fs::read(&path).map_err(|_| "バックアップが見つかりません".to_string())?;
    let entries = crate::zip::read_zip(&bytes, 20000, 1024 * 1024 * 1024, 512 * 1024 * 1024)?;
    // Validate every path before touching anything.
    let mut www_files: Vec<(Vec<String>, Vec<u8>)> = Vec::new();
    let mut data_files: Vec<(Vec<String>, Vec<u8>)> = Vec::new();
    let mut saw_manifest = false;
    for entry in entries {
        if entry.is_symlink {
            return Err(format!("シンボリックリンクは含められません: {}", entry.name));
        }
        let normalized = entry.name.replace('\\', "/");
        if normalized == "manifest.txt" {
            saw_manifest = true;
            continue;
        }
        let Some((top, rest)) = normalized.split_once('/') else {
            return Err(format!("不正なパスです: {}", entry.name));
        };
        if entry.is_dir {
            continue;
        }
        let segs: Vec<String> = rest.split('/').map(|s| s.to_string()).collect();
        if segs.iter().any(|s| s.is_empty() || s == ".." || s == ".") {
            return Err(format!("不正なパスです: {}", entry.name));
        }
        match top {
            "www" => www_files.push((segs, entry.data)),
            "data" => {
                if segs.first().map(|s| s == "backups" || s == "logs").unwrap_or(false) {
                    return Err(format!("復元対象外のパスです: {}", entry.name));
                }
                data_files.push((segs, entry.data));
            }
            _ => return Err(format!("不正なパスです: {}", entry.name)),
        }
    }
    if !saw_manifest {
        return Err("manifest.txt がありません。SabaOSのフルバックアップではないようです".into());
    }
    if www_files.is_empty() {
        return Err("バックアップ内に www ファイルがありません".into());
    }

    // Safety backup of the current state first (kept, not pruned).
    let safety = create_full("before-restore")
        .map_err(|e| format!("復元前バックアップに失敗したため中止しました: {e}"))?;

    // Replace www.
    clear_dir(&root());
    for (segs, data_bytes) in &www_files {
        write_file(&join_segs(&root(), segs), data_bytes)?;
    }
    // Replace data (except backups/ and logs/).
    if let Ok(entries) = std::fs::read_dir(data()) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "backups" || name == "logs" || name == "lost+found" {
                continue;
            }
            let p = entry.path();
            if p.is_dir() {
                let _ = std::fs::remove_dir_all(&p);
            } else {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    for (segs, data_bytes) in &data_files {
        write_file(&join_segs(&data(), segs), data_bytes)?;
    }
    fix_data_permissions();
    crate::sys::sync_disks();

    // Reload live state from the restored files.
    let restored = crate::settings::load(&data());
    crate::sites::reload();
    crate::tls::reload();
    crate::stats::reload();
    crate::fastcgi::reconfigure();
    if let Some(admin) = crate::admin::admin() {
        admin.set_enabled_from_settings(restored.admin_enabled);
    }
    println!("[backup] restored {name} (safety backup {safety})");
    Ok(format!(
        "「{name}」から復元しました（復元前の状態は {safety} に保存）。設定・サイト・証明書を再読み込みしました"
    ))
}

fn join_segs(base: &Path, segs: &[String]) -> PathBuf {
    let mut p = base.to_path_buf();
    for s in segs {
        p.push(s);
    }
    p
}

fn clear_dir(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let _ = std::fs::remove_dir_all(&p);
            } else {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

fn write_file(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("復元できません: {e}"))?;
    }
    let tmp = path.with_extension("sabaos-restore-tmp");
    std::fs::write(&tmp, data).map_err(|e| format!("復元できません: {e}"))?;
    if let Ok(f) = std::fs::File::open(&tmp) {
        let _ = f.sync_all();
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("復元できません: {e}"))
}

/// After restore: PHP data belongs to nobody, keys/settings to root.
fn fix_data_permissions() {
    fn walk(dir: &Path, rel: &str) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            let p = entry.path();
            let root_owned = rel.starts_with("tls")
                || rel.starts_with("acme")
                || rel == "settings.conf"
                || rel == "sites.conf"
                || rel == "admin.conf";
            if p.is_dir() {
                if root_owned {
                    crate::sys::chown_path(&p.to_string_lossy(), 0, 0);
                } else if !rel.starts_with("backups") && !rel.starts_with("logs") {
                    crate::sys::chown_path(&p.to_string_lossy(), 65534, 65534);
                }
                walk(&p, &rel);
            } else if root_owned {
                crate::sys::chown_path(&p.to_string_lossy(), 0, 0);
                if rel.contains("key") || rel.ends_with(".key") {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &p,
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
            } else if !rel.starts_with("backups") && !rel.starts_with("logs") {
                crate::sys::chown_path(&p.to_string_lossy(), 65534, 65534);
            }
        }
    }
    walk(&data(), "");
    crate::sys::chown_path(&data().to_string_lossy(), 65534, 65534);
}

// ------------------------------------------------------------- scheduler ---

fn last_auto() -> Option<FullBackup> {
    list_full().into_iter().find(|b| b.kind == "auto")
}

pub fn status() -> BackupStatus {
    let all = list_full();
    let last = all.first();
    BackupStatus {
        running: RUNNING.load(Ordering::Relaxed),
        last_name: last.map(|b| b.name.clone()),
        last_time: last.map(|b| b.mtime),
        last_kind: last.map(|b| b.kind.clone()),
        next_scheduled: next_scheduled_text(),
        last_error: LAST_ERROR.lock().unwrap().clone(),
        count: all.len(),
    }
}

fn next_scheduled_text() -> String {
    let s = crate::settings::get();
    if !s.auto_backup_enabled {
        return "無効".to_string();
    }
    if s.auto_backup_interval_minutes > 0 {
        return format!("{}分ごと", s.auto_backup_interval_minutes);
    }
    format!("毎日 {}", s.auto_backup_time)
}

/// Start a manual backup in the background (GUI button).
pub fn start_manual() {
    std::thread::spawn(|| {
        let _ = create_full("manual");
    });
}

fn scheduler() {
    let boot_unix = crate::state::unix_now();
    let mut last_interval_run = boot_unix;
    loop {
        std::thread::sleep(Duration::from_secs(10));
        let s = crate::settings::get();
        if !s.auto_backup_enabled || RUNNING.load(Ordering::Relaxed) {
            continue;
        }
        let now = crate::state::unix_now();
        let due = if s.auto_backup_interval_minutes > 0 {
            now - last_interval_run >= (s.auto_backup_interval_minutes as i64) * 60
        } else {
            // Daily at HH:MM local; run once per day, including a
            // catch-up run if the machine was off at the scheduled
            // time (no auto backup with today's date yet).
            let Some((hh, mm)) = crate::settings::parse_hhmm(&s.auto_backup_time) else {
                continue;
            };
            let (_, _, _, cur_h, cur_m, _) = crate::state::jst_now();
            let past = (cur_h, cur_m) >= (hh, mm);
            if !past {
                false
            } else {
                let (y, mo, d, _, _, _) = crate::state::jst_now();
                let today = format!("full-{y}{mo:02}{d:02}-");
                !list_full()
                    .iter()
                    .any(|b| b.kind == "auto" && b.name.starts_with(&today))
            }
        };
        if due {
            last_interval_run = now;
            println!("[backup] scheduled auto backup starting");
            let _ = create_full("auto");
        }
    }
}
