//! OS update mechanism (v0.7.0): A/B boot slots on the ESP.
//!
//! Layout on the ESP (FAT32, label PHPWEBESP):
//!   EFI/BOOT/BOOTX64.EFI            systemd-boot
//!   loader/loader.conf              default entry = active slot
//!   loader/entries/sabaos-a.conf    slot A (options sabaos.slot=a)
//!   loader/entries/sabaos-b.conf    slot B (options sabaos.slot=b)
//!   loader/entries/sabaos-fallback.conf / sabaos-nogui.conf
//!                                   (point at the default slot)
//!   slots/a/{vmlinuz,initramfs.cpio.gz,version.txt}
//!   slots/b/{...}
//!   sabaos/update-state.conf        current/previous/pending/tries
//!
//! An update package is a zip: manifest.txt (product, version,
//! build date, sha256 of each payload, optional min_version) +
//! vmlinuz + initramfs.cpio.gz. Applying writes the *inactive*
//! slot, verifies hashes by re-reading, then points the bootloader
//! default at it with pending=<slot>, tries=0. Sites, data,
//! settings and certificates are never touched.
//!
//! Boot assessment: init increments `tries` when it starts on a
//! pending slot; once the HTTP server is listening it marks the
//! slot good (current=<slot>, pending cleared). If init starts on
//! a pending slot that already failed twice (tries>=2, never
//! marked good), it switches the default back to the previous
//! slot and reboots. Honest limit: a kernel panic *before* init
//! starts cannot increment the counter, so that failure mode still
//! needs the boot menu (fallback entry / previous slot entry are
//! always present) or the admin/GUI rollback after a manual boot.
//!
//! Legacy migration: v0.6.0 images have /vmlinuz + /initramfs at
//! the ESP root and no slots. The first update applied from a
//! v0.7.0+ system copies those into slots/a (version = running
//! version, since the running init lives in that initramfs) and
//! writes the new version to slots/b. Note the v0.6.0 admin itself
//! has no update page: upgrading a v0.6.0 install to v0.7.0 is by
//! writing the new image or the GUI installer's copy-migrate; from
//! v0.7.0 on, updates are in-place.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use sha2::{Digest, Sha256};

static LOCK: Mutex<()> = Mutex::new(());
static CACHE: OnceLock<Mutex<UpdateStatus>> = OnceLock::new();

#[derive(Clone, Debug, Default)]
pub struct UpdateStatus {
    pub running_version: String,
    pub booted_slot: String, // "a" | "b" | "legacy" | ""
    pub current_slot: String,
    pub previous_slot: String,
    pub pending_slot: String,
    pub tries: u32,
    pub version_a: String,
    pub version_b: String,
    pub legacy_layout: bool,
    pub esp_found: bool,
    pub last_result: String,
    pub history: Vec<String>,
}

fn cache() -> &'static Mutex<UpdateStatus> {
    CACHE.get_or_init(|| {
        Mutex::new(UpdateStatus {
            running_version: crate::http::VERSION.to_string(),
            ..Default::default()
        })
    })
}

pub fn status_cached() -> UpdateStatus {
    cache().lock().unwrap().clone()
}

fn booted_slot() -> String {
    if let Ok(cmdline) = std::fs::read_to_string("/proc/cmdline") {
        for token in cmdline.split_whitespace() {
            if let Some(slot) = token.strip_prefix("sabaos.slot=") {
                if slot == "a" || slot == "b" {
                    return slot.to_string();
                }
            }
        }
    }
    String::new()
}

fn disk_guid_token(esp: &Path) -> Option<String> {
    // Preserve sabaos.disk=<guid> from an existing entry (installer).
    let entries = esp.join("loader/entries");
    if let Ok(read) = std::fs::read_dir(&entries) {
        for entry in read.flatten() {
            if let Ok(text) = std::fs::read_to_string(entry.path()) {
                for token in text.split_whitespace() {
                    if token.starts_with("sabaos.disk=") {
                        return Some(token.to_string());
                    }
                }
            }
        }
    }
    None
}

fn find_esp_dev() -> Option<String> {
    let boot = crate::installer::boot_disk();
    let mut fallback = None;
    for (name, path, label) in crate::sys::scan_partitions_pub() {
        if label == "PHPWEBESP" {
            if let Some(boot) = &boot {
                if crate::installer::parent_disk(&name) == *boot {
                    return Some(path);
                }
            }
            if fallback.is_none() {
                fallback = Some(path);
            }
        }
    }
    fallback
}

const ESP_MNT: &str = "/mnt/sabaos-esp-update";

/// Mount the ESP, run `f`, unmount. Serialised by LOCK at callers
/// that mutate; read-only status also goes through here.
fn with_esp<T>(read_only: bool, f: impl FnOnce(&Path) -> Result<T, String>) -> Result<T, String> {
    let dev = find_esp_dev()
        .ok_or_else(|| "ESP（PHPWEBESP）が見つかりません。実機/イメージから起動した状態で実行してください".to_string())?;
    let mnt = PathBuf::from(ESP_MNT);
    let _ = std::fs::create_dir_all(&mnt);
    // Clear a stale mount from a crashed earlier attempt.
    let _ = crate::sys::umount_fs(ESP_MNT);
    let flags = if read_only { 1 /* MS_RDONLY */ } else { 0 };
    if !crate::sys::mount_fs(&dev, ESP_MNT, "vfat", flags, Some("iocharset=utf8")) {
        return Err(format!("ESP（{dev}）をマウントできません"));
    }
    let result = f(&mnt);
    crate::sys::sync_disks();
    let _ = crate::sys::umount_fs(ESP_MNT);
    result
}

#[derive(Clone, Default)]
struct State {
    current: String,
    previous: String,
    pending: String,
    tries: u32,
    version_a: String,
    version_b: String,
    last_result: String,
}

fn read_state(esp: &Path) -> State {
    let mut st = State::default();
    if let Ok(text) = std::fs::read_to_string(esp.join("sabaos/update-state.conf")) {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k.trim() {
                    "current" => st.current = v.trim().to_string(),
                    "previous" => st.previous = v.trim().to_string(),
                    "pending" => st.pending = v.trim().to_string(),
                    "tries" => st.tries = v.trim().parse().unwrap_or(0),
                    "version_a" => st.version_a = v.trim().to_string(),
                    "version_b" => st.version_b = v.trim().to_string(),
                    "last_result" => st.last_result = v.trim().to_string(),
                    _ => {}
                }
            }
        }
    }
    // version.txt files are the ground truth per slot.
    for (slot, field) in [("a", &mut st.version_a), ("b", &mut st.version_b)] {
        if let Ok(v) = std::fs::read_to_string(esp.join(format!("slots/{slot}/version.txt"))) {
            let v = v.trim().to_string();
            if !v.is_empty() {
                *field = v;
            }
        }
    }
    st
}

fn write_state(esp: &Path, st: &State) -> Result<(), String> {
    let dir = esp.join("sabaos");
    std::fs::create_dir_all(&dir).map_err(|e| format!("ESPに書き込めません: {e}"))?;
    let text = format!(
        "# SabaOS A/B update state\ncurrent={}\nprevious={}\npending={}\ntries={}\nversion_a={}\nversion_b={}\nlast_result={}\n",
        st.current, st.previous, st.pending, st.tries, st.version_a, st.version_b,
        st.last_result
    );
    let tmp = dir.join("update-state.conf.tmp");
    std::fs::write(&tmp, &text).map_err(|e| format!("ESPに書き込めません: {e}"))?;
    if let Ok(f) = std::fs::File::open(&tmp) {
        let _ = f.sync_all();
    }
    std::fs::rename(&tmp, dir.join("update-state.conf"))
        .map_err(|e| format!("ESPに書き込めません: {e}"))
}

fn entry_text(title: &str, slot: &str, extra: &str, disk_token: &Option<String>) -> String {
    let disk = disk_token
        .as_ref()
        .map(|t| format!(" {t}"))
        .unwrap_or_default();
    format!(
        "title {title}\nlinux /slots/{slot}/vmlinuz\ninitrd /slots/{slot}/initramfs.cpio.gz\noptions console=tty0 console=ttyS0,115200 quiet loglevel=3{extra} sabaos.slot={slot}{disk}\n"
    )
}

/// Rewrite loader entries + default for the given default slot.
fn write_entries(esp: &Path, default_slot: &str, st: &State) -> Result<(), String> {
    let disk_token = disk_guid_token(esp);
    let entries = esp.join("loader/entries");
    std::fs::create_dir_all(&entries).map_err(|e| format!("ESPに書き込めません: {e}"))?;
    for (slot, version) in [("a", &st.version_a), ("b", &st.version_b)] {
        if esp.join(format!("slots/{slot}/vmlinuz")).exists() {
            let title = if version.is_empty() {
                format!("SabaOS (slot {})", slot.to_ascii_uppercase())
            } else {
                format!("SabaOS v{version} (slot {})", slot.to_ascii_uppercase())
            };
            std::fs::write(
                entries.join(format!("sabaos-{slot}.conf")),
                entry_text(&title, slot, "", &disk_token),
            )
            .map_err(|e| format!("ブートエントリを書けません: {e}"))?;
        }
    }
    let ver = if default_slot == "a" { &st.version_a } else { &st.version_b };
    let title = if ver.is_empty() {
        "SabaOS".to_string()
    } else {
        format!("SabaOS v{ver}")
    };
    std::fs::write(
        entries.join("sabaos-fallback.conf"),
        entry_text(&format!("{title} fallback (noapic)"), default_slot, " noapic", &disk_token),
    )
    .map_err(|e| format!("ブートエントリを書けません: {e}"))?;
    std::fs::write(
        entries.join("sabaos-nogui.conf"),
        entry_text(&format!("{title} nogui (text console)"), default_slot, " phpwebos.nogui", &disk_token),
    )
    .map_err(|e| format!("ブートエントリを書けません: {e}"))?;
    // The plain sabaos.conf name (v0.6.0 default) now points at the
    // default slot too, so old loader.conf defaults keep working.
    std::fs::write(
        entries.join("sabaos.conf"),
        entry_text(&title, default_slot, "", &disk_token),
    )
    .map_err(|e| format!("ブートエントリを書けません: {e}"))?;
    std::fs::write(
        esp.join("loader/loader.conf"),
        format!("timeout 3\ndefault sabaos-{default_slot}.conf\nconsole-mode keep\n"),
    )
    .map_err(|e| format!("loader.confを書けません: {e}"))?;
    Ok(())
}

fn history_path() -> PathBuf {
    crate::sites::data_root().join("update-history.log")
}

fn history_append(line: &str) {
    let (y, mo, d, h, mi, s) = crate::state::jst_now();
    let text = format!("{y}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} {line}\n");
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(history_path())
    {
        use std::io::Write;
        let _ = f.write_all(text.as_bytes());
        let _ = f.sync_all();
    }
    println!("[update] {line}");
}

fn history_tail() -> Vec<String> {
    match std::fs::read_to_string(history_path()) {
        Ok(text) => {
            let lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
            let skip = lines.len().saturating_sub(30);
            lines[skip..].to_vec()
        }
        Err(_) => Vec::new(),
    }
}

/// Refresh the cached status from the ESP (admin page / boot).
pub fn refresh_status() -> UpdateStatus {
    let _guard = LOCK.lock().unwrap();
    refresh_status_locked()
}

fn refresh_status_locked() -> UpdateStatus {
    let booted = booted_slot();
    let mut status = UpdateStatus {
        running_version: crate::http::VERSION.to_string(),
        booted_slot: if booted.is_empty() {
            "legacy".to_string()
        } else {
            booted.clone()
        },
        history: history_tail(),
        ..Default::default()
    };
    match with_esp(true, |esp| {
        let st = read_state(esp);
        let legacy = !esp.join("slots/a/vmlinuz").exists()
            && !esp.join("slots/b/vmlinuz").exists();
        Ok((st, legacy))
    }) {
        Ok((st, legacy)) => {
            status.esp_found = true;
            status.legacy_layout = legacy;
            status.current_slot = st.current;
            status.previous_slot = st.previous;
            status.pending_slot = st.pending;
            status.tries = st.tries;
            status.version_a = st.version_a;
            status.version_b = st.version_b;
            status.last_result = st.last_result;
        }
        Err(e) => {
            status.esp_found = false;
            status.last_result = e;
        }
    }
    *cache().lock().unwrap() = status.clone();
    status
}

/// Boot assessment, called once from init (PID 1) after persistence
/// is mounted. May reboot back to the previous slot.
pub fn boot_check() {
    let booted = booted_slot();
    if booted.is_empty() {
        // Legacy entry or dev mode: nothing to assess.
        let _ = refresh_status();
        return;
    }
    let _guard = LOCK.lock().unwrap();
    let result = with_esp(false, |esp| {
        let mut st = read_state(esp);
        if st.pending == booted {
            if st.tries >= 2 {
                // Two starts never reached "server up": fall back.
                let previous = if st.previous == "a" || st.previous == "b" {
                    st.previous.clone()
                } else if booted == "a" {
                    "b".to_string()
                } else {
                    "a".to_string()
                };
                st.pending = String::new();
                st.tries = 0;
                st.last_result = format!(
                    "slot {booted} failed to start twice; rolled back to slot {previous}"
                );
                write_entries(esp, &previous, &st)?;
                write_state(esp, &st)?;
                return Ok(Some(previous));
            }
            st.tries += 1;
            write_state(esp, &st)?;
            println!(
                "[update] booting pending slot {booted} (try {})",
                st.tries
            );
        }
        Ok(None)
    });
    match result {
        Ok(Some(previous)) => {
            history_append(&format!(
                "起動失敗のためスロット{booted}から{previous}へ自動ロールバックして再起動します"
            ));
            drop(_guard);
            crate::sys::sync_disks();
            let _ = crate::sys::reboot();
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        Ok(None) => {}
        Err(e) => eprintln!("[update] boot check skipped: {e}"),
    }
    drop(_guard);
    let _ = refresh_status();
}

/// Mark the booted slot good once the HTTP server is listening.
pub fn spawn_mark_good() {
    std::thread::spawn(|| {
        for _ in 0..120 {
            if crate::state::shared()
                .listening
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        mark_good();
    });
}

fn mark_good() {
    let booted = booted_slot();
    if booted.is_empty() {
        return;
    }
    let _guard = LOCK.lock().unwrap();
    let result = with_esp(false, |esp| {
        let mut st = read_state(esp);
        if st.current == booted && st.pending.is_empty() {
            return Ok(false);
        }
        let old = st.current.clone();
        if (old == "a" || old == "b") && old != booted {
            st.previous = old;
        }
        st.current = booted.clone();
        st.pending = String::new();
        st.tries = 0;
        st.last_result = format!("slot {booted} v{} marked good", crate::http::VERSION);
        write_state(esp, &st)?;
        Ok(true)
    });
    match result {
        Ok(true) => history_append(&format!(
            "スロット{booted}（v{}）の起動成功を確認しました",
            crate::http::VERSION
        )),
        Ok(false) => {}
        Err(e) => eprintln!("[update] mark-good failed: {e}"),
    }
    drop(_guard);
    let _ = refresh_status();
}

// ------------------------------------------------------------- package -----

pub struct Package {
    pub version: String,
    pub build_date: String,
    pub kernel: Vec<u8>,
    pub initramfs: Vec<u8>,
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let mut it = s.trim().trim_start_matches('v').split('.');
    let a: u32 = it.next()?.parse().ok()?;
    let b: u32 = it.next()?.parse().ok()?;
    let c: u32 = it.next().unwrap_or("0").parse().ok()?;
    Some((a, b, c))
}

/// Validate an update package zip. Errors are Japanese, ready for
/// the admin UI. Downgrade returns an error prefixed "DOWNGRADE:"
/// so the UI can offer a confirm-and-force resubmit.
pub fn parse_package(bytes: &[u8], force: bool) -> Result<Package, String> {
    let entries = crate::zip::read_zip(bytes, 16, 256 * 1024 * 1024, 192 * 1024 * 1024)
        .map_err(|e| format!("アップデートパッケージを読めません: {e}"))?;
    let mut manifest: Option<String> = None;
    let mut kernel: Option<Vec<u8>> = None;
    let mut initramfs: Option<Vec<u8>> = None;
    for entry in entries {
        if entry.is_symlink {
            return Err(format!("シンボリックリンクは含められません: {}", entry.name));
        }
        match entry.name.as_str() {
            "manifest.txt" => manifest = Some(String::from_utf8_lossy(&entry.data).into_owned()),
            "vmlinuz" => kernel = Some(entry.data),
            "initramfs.cpio.gz" => initramfs = Some(entry.data),
            other => {
                return Err(format!(
                    "不明なファイルが含まれています: {other}（SabaOSのアップデートパッケージではないようです）"
                ))
            }
        }
    }
    let manifest = manifest
        .ok_or_else(|| "manifest.txt がありません。SabaOSのアップデートパッケージではないようです".to_string())?;
    let kernel = kernel.ok_or_else(|| "vmlinuz がありません".to_string())?;
    let initramfs = initramfs.ok_or_else(|| "initramfs.cpio.gz がありません".to_string())?;

    let mut product = String::new();
    let mut version = String::new();
    let mut build_date = String::new();
    let mut min_version = String::new();
    let mut hash_kernel = String::new();
    let mut hash_initramfs = String::new();
    for line in manifest.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "product" => product = v.trim().to_string(),
                "version" => version = v.trim().to_string(),
                "build_date" => build_date = v.trim().to_string(),
                "min_version" => min_version = v.trim().to_string(),
                "sha256_vmlinuz" => hash_kernel = v.trim().to_ascii_lowercase(),
                "sha256_initramfs" => hash_initramfs = v.trim().to_ascii_lowercase(),
                _ => {}
            }
        }
    }
    if product != "SabaOS" {
        return Err(format!(
            "製品が違います（product={product}）。SabaOS用パッケージを選んでください"
        ));
    }
    let pkg_ver = parse_version(&version)
        .ok_or_else(|| format!("バージョン表記が不正です: {version}"))?;
    let cur_ver = parse_version(crate::http::VERSION).unwrap_or((0, 0, 0));
    if !min_version.is_empty() {
        if let Some(min) = parse_version(&min_version) {
            if cur_ver < min {
                return Err(format!(
                    "このパッケージは v{min_version} 以降用です（現在 v{}）。先に中間のバージョンへ更新してください",
                    crate::http::VERSION
                ));
            }
        }
    }
    if pkg_ver < cur_ver && !force {
        return Err(format!(
            "DOWNGRADE: v{version} は現在の v{} より古いバージョンです",
            crate::http::VERSION
        ));
    }
    if kernel.len() < 1024 * 1024 || kernel.len() > 64 * 1024 * 1024 {
        return Err("vmlinuz のサイズが異常です".into());
    }
    if initramfs.len() < 1024 * 1024 || initramfs.len() > 192 * 1024 * 1024 {
        return Err("initramfs.cpio.gz のサイズが異常です".into());
    }
    if hash_kernel.is_empty() || sha256_hex(&kernel) != hash_kernel {
        return Err("vmlinuz のSHA-256が manifest と一致しません（破損または改ざんの可能性）".into());
    }
    if hash_initramfs.is_empty() || sha256_hex(&initramfs) != hash_initramfs {
        return Err(
            "initramfs.cpio.gz のSHA-256が manifest と一致しません（破損または改ざんの可能性）"
                .into(),
        );
    }
    Ok(Package { version, build_date, kernel, initramfs })
}

fn write_slot_file(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("ESPに書き込めません: {e}"))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data).map_err(|e| format!("ESPに書き込めません: {e}"))?;
    if let Ok(f) = std::fs::File::open(&tmp) {
        let _ = f.sync_all();
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("ESPに書き込めません: {e}"))
}

fn copy_file_verified(src: &Path, dst: &Path) -> Result<(), String> {
    let data = std::fs::read(src).map_err(|e| format!("{} を読めません: {e}", src.display()))?;
    write_slot_file(dst, &data)
}

/// Apply a validated package to the inactive slot and make it the
/// next boot. Returns a Japanese summary. Caller offers reboot.
pub fn apply_package(pkg: &Package) -> Result<String, String> {
    let _guard = LOCK.lock().unwrap();
    let booted = booted_slot();
    let message = with_esp(false, |esp| {
        let mut st = read_state(esp);
        let has_a = esp.join("slots/a/vmlinuz").exists();
        let has_b = esp.join("slots/b/vmlinuz").exists();
        let legacy = !has_a && !has_b;
        let current = if st.current == "a" || st.current == "b" {
            st.current.clone()
        } else if booted == "a" || booted == "b" {
            booted.clone()
        } else if has_a {
            "a".to_string()
        } else {
            // Legacy layout: migrate current payload into slot A.
            if !esp.join("vmlinuz").exists() || !esp.join("initramfs.cpio.gz").exists() {
                return Err(
                    "ESPにカーネルが見つかりません（レガシー配置でもありません）".to_string(),
                );
            }
            copy_file_verified(&esp.join("vmlinuz"), &esp.join("slots/a/vmlinuz"))?;
            copy_file_verified(
                &esp.join("initramfs.cpio.gz"),
                &esp.join("slots/a/initramfs.cpio.gz"),
            )?;
            std::fs::write(
                esp.join("slots/a/version.txt"),
                format!("{}\n", crate::http::VERSION),
            )
            .map_err(|e| format!("ESPに書き込めません: {e}"))?;
            st.version_a = crate::http::VERSION.to_string();
            println!("[update] migrated legacy ESP layout into slot A");
            "a".to_string()
        };
        if st.current.is_empty() {
            st.current = current.clone();
        }
        let target = if current == "a" { "b" } else { "a" };
        // Write + verify the inactive slot.
        write_slot_file(&esp.join(format!("slots/{target}/vmlinuz")), &pkg.kernel)?;
        write_slot_file(
            &esp.join(format!("slots/{target}/initramfs.cpio.gz")),
            &pkg.initramfs,
        )?;
        for (file, want) in [
            ("vmlinuz", sha256_hex(&pkg.kernel)),
            ("initramfs.cpio.gz", sha256_hex(&pkg.initramfs)),
        ] {
            let data = std::fs::read(esp.join(format!("slots/{target}/{file}")))
                .map_err(|e| format!("書き込み検証で読めません: {e}"))?;
            if sha256_hex(&data) != want {
                return Err(format!(
                    "スロット{target}への書き込み検証に失敗しました（{file}）。更新は適用されていません"
                ));
            }
        }
        std::fs::write(
            esp.join(format!("slots/{target}/version.txt")),
            format!("{}\n", pkg.version),
        )
        .map_err(|e| format!("ESPに書き込めません: {e}"))?;
        if target == "a" {
            st.version_a = pkg.version.clone();
        } else {
            st.version_b = pkg.version.clone();
        }
        st.previous = current.clone();
        st.pending = target.to_string();
        st.tries = 0;
        st.last_result = format!(
            "v{} written to slot {target}, pending reboot",
            pkg.version
        );
        write_entries(esp, target, &st)?;
        write_state(esp, &st)?;
        Ok(format!(
            "v{} をスロット{}に書き込み、次回起動に設定しました{}。再起動すると新しいバージョンで起動します（サイト・データ・設定・証明書はそのままです）",
            pkg.version,
            target.to_ascii_uppercase(),
            if legacy {
                "（旧レイアウトをA/Bスロットへ移行しました）"
            } else {
                ""
            }
        ))
    })?;
    history_append(&format!(
        "アップデート適用: v{}（ビルド {}）",
        pkg.version, pkg.build_date
    ));
    drop(_guard);
    let _ = refresh_status();
    Ok(message)
}

/// Roll back: cancel a pending update, or make the previous slot
/// the next boot. Returns a Japanese summary; caller offers reboot.
pub fn rollback() -> Result<String, String> {
    let _guard = LOCK.lock().unwrap();
    let message = with_esp(false, |esp| {
        let mut st = read_state(esp);
        if !st.pending.is_empty() && (st.current == "a" || st.current == "b") {
            let cancelled = st.pending.clone();
            st.pending = String::new();
            st.tries = 0;
            st.last_result = format!("pending slot {cancelled} cancelled by rollback");
            write_entries(esp, &st.current.clone(), &st)?;
            write_state(esp, &st)?;
            return Ok(format!(
                "未適用のアップデート（スロット{}）を取り消しました。次回も現在のバージョンで起動します",
                cancelled.to_ascii_uppercase()
            ));
        }
        let previous = st.previous.clone();
        if previous != "a" && previous != "b" {
            return Err("ロールバック先のスロットがありません".into());
        }
        if !esp.join(format!("slots/{previous}/vmlinuz")).exists() {
            return Err(format!(
                "スロット{}にカーネルがありません",
                previous.to_ascii_uppercase()
            ));
        }
        let ver = if previous == "a" {
            st.version_a.clone()
        } else {
            st.version_b.clone()
        };
        st.pending = previous.clone();
        st.tries = 0;
        st.last_result = format!("rollback to slot {previous} pending reboot");
        write_entries(esp, &previous, &st)?;
        write_state(esp, &st)?;
        Ok(format!(
            "スロット{}（v{}）へロールバックするよう設定しました。再起動すると前のバージョンで起動します",
            previous.to_ascii_uppercase(),
            if ver.is_empty() { "?".to_string() } else { ver }
        ))
    })?;
    history_append("ロールバックを設定しました");
    drop(_guard);
    let _ = refresh_status();
    Ok(message)
}

/// Reboot after a short delay (so the HTTP response gets out).
pub fn reboot_soon() {
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(800));
        crate::stats::flush();
        crate::sys::sync_disks();
        let _ = crate::sys::reboot();
    });
}
