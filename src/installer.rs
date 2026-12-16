//! Real-hardware installer (v0.6.0): install SabaOS onto an
//! internal disk from the GUI wizard.
//!
//! Approach: GPT is written by hand here (protective MBR + primary
//! and backup GPT, CRC32 from zip.rs) so no sgdisk is needed;
//! FAT32/ext4 formatting uses the Alpine dosfstools + e2fsprogs
//! packages bundled by build.py (about 1.3 MiB installed) —
//! hand-rolling mkfs.ext4 correctly is not sane. Kernel,
//! initramfs, bootloader and entries are copied from the boot ESP;
//! www/data are copied when the user chooses, or seeded fresh.
//! The target is re-mounted read-only and verified (labels +
//! boot files + www index) before success is reported.
//!
//! Safety rules: the boot disk is never offered and re-checked
//! right before the GPT write; targets under 2 GiB or with any
//! mounted partition are refused; the GUI requires a checkbox plus
//! a 3-second press-and-hold. The installed loader entries carry
//! `sabaos.disk=<gpt-guid>` so sys::setup_persistence picks the
//! right partitions even while the USB boot disk is still attached.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const MIN_DISK_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const ESP_BYTES: u64 = 256 * 1024 * 1024;
const ALIGN: u64 = 1024 * 1024;

#[derive(Clone, Debug)]
pub struct DiskInfo {
    pub name: String, // "sda", "nvme0n1", ...
    pub model: String,
    pub size_bytes: u64,
    pub removable: bool,
    pub is_boot: bool,
    /// Some(reason) when this disk cannot be installed onto.
    pub blocked: Option<String>,
}

impl DiskInfo {
    pub fn eligible(&self) -> bool {
        self.blocked.is_none()
    }
    pub fn size_label(&self) -> String {
        fmt_size(self.size_bytes)
    }
}

pub fn fmt_size(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes as f64 >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB)
    } else {
        format!("{:.0} MiB", bytes as f64 / MIB)
    }
}

/// Parent whole-disk name for a partition device name.
pub fn parent_disk(part: &str) -> String {
    let name = part.trim_start_matches("/dev/");
    // nvme0n1p2 / mmcblk0p2: strip p<digits> when the base ends in a digit.
    if let Some(idx) = name.rfind('p') {
        let (base, tail) = name.split_at(idx);
        if base.chars().last().map(|c| c.is_ascii_digit()).unwrap_or(false)
            && tail[1..].chars().all(|c| c.is_ascii_digit())
            && !tail[1..].is_empty()
        {
            return base.to_string();
        }
    }
    // sda2 / vda2 / hda1: strip trailing digits.
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit());
    if base.is_empty() {
        name.to_string()
    } else {
        base.to_string()
    }
}

fn mounted_sources() -> Vec<(String, String)> {
    // (source device name, mountpoint)
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/proc/mounts") {
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            if let (Some(src), Some(mnt)) = (fields.next(), fields.next()) {
                if let Some(name) = src.strip_prefix("/dev/") {
                    out.push((name.to_string(), mnt.to_string()));
                }
            }
        }
    }
    out
}

/// The disk SabaOS booted from (holds /www and /data partitions),
/// if persistence is active.
pub fn boot_disk() -> Option<String> {
    for (src, mnt) in mounted_sources() {
        if mnt == "/www" || mnt == "/data" {
            return Some(parent_disk(&src));
        }
    }
    // Fallback: partition carrying the ESP label.
    for (name, _path, label) in crate::sys::scan_partitions_pub() {
        if label == "PHPWEBESP" {
            return Some(parent_disk(&name));
        }
    }
    None
}

pub fn list_disks() -> Vec<DiskInfo> {
    let boot = boot_disk();
    let mounts = mounted_sources();
    let mut disks = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/block") else {
        return disks;
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect();
    names.sort();
    for name in names {
        if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("dm-")
            || name.starts_with("zram") || name.starts_with("sr")
        {
            continue;
        }
        let sys = Path::new("/sys/class/block").join(&name);
        if sys.join("partition").exists() {
            continue; // whole disks only
        }
        let sectors: u64 = std::fs::read_to_string(sys.join("size"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let size_bytes = sectors * 512;
        if size_bytes == 0 {
            continue;
        }
        let model = std::fs::read_to_string(sys.join("device/model"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "(不明)".to_string());
        let removable = std::fs::read_to_string(sys.join("removable"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let is_boot = boot.as_deref() == Some(name.as_str());
        let mounted_here = mounts.iter().any(|(src, _)| parent_disk(src) == name);
        let blocked = if is_boot {
            Some("起動ディスクのため選択できません".to_string())
        } else if size_bytes < MIN_DISK_BYTES {
            Some(format!("容量不足（最低 {} 必要）", fmt_size(MIN_DISK_BYTES)))
        } else if mounted_here {
            Some("マウント中のパーティションがあります".to_string())
        } else if !Path::new("/dev").join(&name).exists() {
            Some("デバイスが見つかりません".to_string())
        } else {
            None
        };
        disks.push(DiskInfo {
            name,
            model: if model.is_empty() { "(不明)".into() } else { model },
            size_bytes,
            removable,
            is_boot,
            blocked,
        });
    }
    disks
}

// ------------------------------------------------------------ status -------

#[derive(Clone, Debug)]
pub struct InstallStatus {
    /// "idle" | "running" | "done" | "failed"
    pub phase: String,
    pub stage: String,
    pub percent: u32,
    pub message: String,
    pub log: Vec<String>,
    pub target: String,
}

impl Default for InstallStatus {
    fn default() -> Self {
        InstallStatus {
            phase: "idle".into(),
            stage: String::new(),
            percent: 0,
            message: String::new(),
            log: Vec::new(),
            target: String::new(),
        }
    }
}

static STATUS: OnceLock<Mutex<InstallStatus>> = OnceLock::new();

fn status_cell() -> &'static Mutex<InstallStatus> {
    STATUS.get_or_init(|| Mutex::new(InstallStatus::default()))
}

pub fn status() -> InstallStatus {
    status_cell().lock().unwrap().clone()
}

fn set_stage(stage: &str, percent: u32) {
    println!("[installer] {percent}% {stage}");
    let mut st = status_cell().lock().unwrap();
    st.stage = stage.to_string();
    st.percent = percent;
    st.log.push(format!("{stage}"));
    if st.log.len() > 40 {
        st.log.remove(0);
    }
}

fn log_line(line: String) {
    println!("[installer] {line}");
    let mut st = status_cell().lock().unwrap();
    st.log.push(line);
    if st.log.len() > 40 {
        st.log.remove(0);
    }
}

/// Start installing onto `disk_name` in a background thread.
/// Refuses boot disks, small disks and mounted targets.
pub fn start(disk_name: &str, copy_current: bool) -> Result<(), String> {
    {
        let st = status_cell().lock().unwrap();
        if st.phase == "running" {
            return Err("インストールが既に実行中です".into());
        }
    }
    let disk = list_disks()
        .into_iter()
        .find(|d| d.name == disk_name)
        .ok_or_else(|| format!("ディスク {disk_name} が見つかりません"))?;
    if let Some(reason) = &disk.blocked {
        return Err(format!("/dev/{} にはインストールできません: {reason}", disk.name));
    }
    {
        let mut st = status_cell().lock().unwrap();
        *st = InstallStatus {
            phase: "running".into(),
            stage: "開始しています...".into(),
            percent: 0,
            message: String::new(),
            log: Vec::new(),
            target: disk.name.clone(),
        };
    }
    let target = disk.name.clone();
    std::thread::spawn(move || {
        match install(&target, copy_current) {
            Ok(()) => {
                let mut st = status_cell().lock().unwrap();
                st.phase = "done".into();
                st.percent = 100;
                st.stage = "インストール完了".into();
                st.message =
                    "インストールが完了しました。再起動して、ブートメニューで内蔵ディスクを選んでください（USBは抜いても構いません）。Secure Bootはオフのままにしてください。"
                        .into();
                println!("[installer] done: /dev/{target}");
            }
            Err(e) => {
                let mut st = status_cell().lock().unwrap();
                st.phase = "failed".into();
                st.stage = "インストール失敗".into();
                st.message = format!(
                    "{e}\n起動ディスクには何も書き込んでいません。SabaOSはこのまま使い続けられます。"
                );
                eprintln!("[installer] failed: {e}");
            }
        }
    });
    Ok(())
}

// ------------------------------------------------------------ install ------

struct Layout {
    esp: (u64, u64),  // (start_byte, size_byte)
    www: (u64, u64),
    data: (u64, u64),
}

fn plan_layout(disk_bytes: u64) -> Layout {
    // ESP 256 MiB, www = 25% of the rest clamped [256 MiB, 8 GiB],
    // data = remainder. 1 MiB alignment throughout; leave 1 MiB at
    // the end for the backup GPT.
    let usable_end = disk_bytes - ALIGN;
    let esp_start = ALIGN;
    let esp_end = esp_start + ESP_BYTES;
    let rest = usable_end - esp_end;
    let mut www_size = rest / 4;
    www_size = www_size.clamp(256 * 1024 * 1024, 8 * 1024 * 1024 * 1024);
    www_size = www_size / ALIGN * ALIGN;
    let www_start = esp_end;
    let www_end = www_start + www_size;
    Layout {
        esp: (esp_start, ESP_BYTES),
        www: (www_start, www_size),
        data: (www_end, usable_end - www_end),
    }
}

pub fn layout_summary(disk_bytes: u64) -> String {
    let l = plan_layout(disk_bytes);
    format!(
        "ESP {} / www {} (FAT32) / data {} (ext4)",
        fmt_size(l.esp.1),
        fmt_size(l.www.1),
        fmt_size(l.data.1)
    )
}

fn part_dev(disk: &str, index: u32) -> String {
    if disk.chars().last().map(|c| c.is_ascii_digit()).unwrap_or(false) {
        format!("/dev/{disk}p{index}")
    } else {
        format!("/dev/{disk}{index}")
    }
}

fn install(target: &str, copy_current: bool) -> Result<(), String> {
    // Re-validate immediately before touching anything.
    let disk = list_disks()
        .into_iter()
        .find(|d| d.name == target)
        .ok_or_else(|| format!("ディスク {target} が見つかりません"))?;
    if let Some(reason) = &disk.blocked {
        return Err(format!("/dev/{target} にはインストールできません: {reason}"));
    }
    if boot_disk().as_deref() == Some(target) {
        return Err("起動ディスクにはインストールできません".into());
    }
    let dev_path = format!("/dev/{target}");
    let layout = plan_layout(disk.size_bytes);
    log_line(format!(
        "target {dev_path} ({}, {}) layout: {}",
        disk.model,
        disk.size_label(),
        layout_summary(disk.size_bytes)
    ));

    // Locate + mount the boot ESP (source of kernel/bootloader).
    set_stage("起動ESPを確認しています", 3);
    let esp_src = find_boot_esp()?;
    let esp_mnt = PathBuf::from("/mnt/sabaos-esp-src");
    let _ = std::fs::create_dir_all(&esp_mnt);
    mount_ok(&esp_src, &esp_mnt, "vfat", true)
        .map_err(|e| format!("起動ESPをマウントできません: {e}"))?;
    let result = install_inner(target, &dev_path, &layout, copy_current, &esp_mnt);
    let _ = crate::sys::umount_fs(&esp_mnt.to_string_lossy());
    result
}

fn find_boot_esp() -> Result<String, String> {
    for (name, path, label) in crate::sys::scan_partitions_pub() {
        if label == "PHPWEBESP" {
            // Prefer the ESP on the boot disk.
            if let Some(boot) = boot_disk() {
                if parent_disk(&name) == boot {
                    return Ok(path);
                }
            } else {
                return Ok(path);
            }
        }
    }
    // Second pass without the boot-disk preference.
    for (_name, path, label) in crate::sys::scan_partitions_pub() {
        if label == "PHPWEBESP" {
            return Ok(path);
        }
    }
    Err("起動ESP（PHPWEBESP）が見つかりません。USB/イメージから起動した状態で実行してください".into())
}

fn install_inner(
    target: &str,
    dev_path: &str,
    layout: &Layout,
    copy_current: bool,
    esp_mnt: &Path,
) -> Result<(), String> {
    if !esp_mnt.join("EFI/BOOT/BOOTX64.EFI").exists() {
        return Err("起動ESPに EFI/BOOT/BOOTX64.EFI がありません".into());
    }
    if !esp_has_payload(esp_mnt) {
        return Err("起動ESPにカーネル/initramfs（slots/a・slots/b または旧レイアウト）がありません".into());
    }

    set_stage("パーティションテーブル (GPT) を書き込んでいます", 8);
    let disk_guid = write_gpt(dev_path, layout)?;
    crate::sys::reread_partition_table(dev_path);
    let esp_dev = part_dev(target, 1);
    let www_dev = part_dev(target, 2);
    let data_dev = part_dev(target, 3);
    for dev in [&esp_dev, &www_dev, &data_dev] {
        wait_for_device(dev)?;
    }

    set_stage("ESPをフォーマットしています (FAT32)", 15);
    run_tool(
        &["/sbin/mkfs.fat", "/usr/sbin/mkfs.fat", "/sbin/mkfs.vfat"],
        &["-F", "32", "-n", "PHPWEBESP", &esp_dev],
    )?;
    set_stage("wwwパーティションをフォーマットしています (FAT32)", 25);
    run_tool(
        &["/sbin/mkfs.fat", "/usr/sbin/mkfs.fat", "/sbin/mkfs.vfat"],
        &["-F", "32", "-n", "PHPWEBWWW", &www_dev],
    )?;
    set_stage("dataパーティションをフォーマットしています (ext4)", 40);
    run_tool(
        &["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4"],
        &["-q", "-F", "-L", "PHPWEBDATA", &data_dev],
    )?;

    let esp_dst = PathBuf::from("/mnt/sabaos-install-esp");
    let www_dst = PathBuf::from("/mnt/sabaos-install-www");
    let data_dst = PathBuf::from("/mnt/sabaos-install-data");
    for d in [&esp_dst, &www_dst, &data_dst] {
        let _ = std::fs::create_dir_all(d);
    }
    let mount_all = (|| -> Result<(), String> {
        mount_ok(&esp_dev, &esp_dst, "vfat", false)
            .map_err(|e| format!("ESPをマウントできません: {e}"))?;
        mount_ok(&www_dev, &www_dst, "vfat", false)
            .map_err(|e| format!("wwwをマウントできません: {e}"))?;
        mount_ok(&data_dev, &data_dst, "ext4", false)
            .map_err(|e| format!("dataをマウントできません: {e}"))?;
        Ok(())
    })();
    if let Err(e) = mount_all {
        unmount_install(&esp_dst, &www_dst, &data_dst);
        return Err(e);
    }

    let copy_result = (|| -> Result<(), String> {
        set_stage("ブートローダーとカーネルをコピーしています", 55);
        copy_esp(esp_mnt, &esp_dst, &disk_guid)?;
        if copy_current {
            set_stage("サイト (www) をコピーしています", 70);
            copy_tree(Path::new("/www"), &www_dst)?;
            set_stage("設定・証明書・データ (data) をコピーしています", 85);
            copy_tree(Path::new("/data"), &data_dst)?;
        } else {
            set_stage("初期サイトを配置しています", 70);
            copy_tree(Path::new("/www-seed"), &www_dst)?;
            let _ = std::fs::write(
                data_dst.join("README.txt"),
                "SabaOS data partition (settings, certificates, site data).\n",
            );
        }
        set_stage("書き込みを確定しています (sync)", 92);
        crate::sys::sync_disks();
        Ok(())
    })();
    unmount_install(&esp_dst, &www_dst, &data_dst);
    copy_result?;

    set_stage("インストール結果を検証しています", 97);
    verify_install(&esp_dev, &www_dev, &data_dev, copy_current)?;
    crate::sys::sync_disks();
    set_stage("完了", 100);
    Ok(())
}

fn mount_ok(dev: &str, mnt: &Path, fstype: &str, readonly: bool) -> Result<(), String> {
    let flags = crate::sys::MS_NOSUID
        | crate::sys::MS_NODEV
        | crate::sys::MS_NOEXEC
        | if readonly { crate::sys::MS_RDONLY } else { crate::sys::MS_SYNCHRONOUS };
    let data = if fstype == "vfat" {
        Some("iocharset=utf8,umask=022")
    } else {
        None
    };
    if crate::sys::mount_fs(dev, &mnt.to_string_lossy(), fstype, flags, data) {
        Ok(())
    } else {
        Err(format!("mount {dev} ({fstype}) に失敗しました"))
    }
}

fn unmount_install(esp: &Path, www: &Path, data: &Path) {
    for d in [data, www, esp] {
        let _ = crate::sys::umount_fs(&d.to_string_lossy());
    }
}

fn wait_for_device(dev: &str) -> Result<(), String> {
    for _ in 0..50 {
        if Path::new(dev).exists() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    Err(format!("パーティション {dev} が現れませんでした"))
}

fn run_tool(candidates: &[&str], args: &[&str]) -> Result<(), String> {
    let program = candidates
        .iter()
        .find(|p| Path::new(p).exists())
        .ok_or_else(|| format!("フォーマットツールが見つかりません: {}", candidates.join(", ")))?;
    log_line(format!("run {program} {}", args.join(" ")));
    // We are PID 1: the reaper thread may collect this child before
    // wait() sees it (ECHILD). Redirect output to a file (no pipe
    // deadlock) and recover the exit code from the reaper's record.
    let log_path = format!("/tmp/sabaos-mkfs-{}.log", std::process::id());
    let log_file = std::fs::File::create(&log_path)
        .map_err(|e| format!("{program} のログを作れません: {e}"))?;
    let log_file2 = log_file
        .try_clone()
        .map_err(|e| format!("{program} のログを作れません: {e}"))?;
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdout(log_file)
        .stderr(log_file2)
        .spawn()
        .map_err(|e| format!("{program} を実行できません: {e}"))?;
    let pid = child.id() as i32;
    let exit_code: i32 = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(_) => {
                // Already reaped by the PID 1 reaper thread.
                let mut found = None;
                for _ in 0..50 {
                    if let Some(raw) = crate::sys::reaped_status(pid) {
                        found = Some(raw);
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                match found {
                    // WIFEXITED: low 7 bits zero; code in next byte.
                    Some(raw) if raw & 0x7f == 0 => break (raw >> 8) & 0xff,
                    Some(raw) => break -(raw & 0x7f),
                    None => {
                        return Err(format!(
                            "{program} の終了状態を確認できませんでした"
                        ))
                    }
                }
            }
        }
    };
    let output = std::fs::read_to_string(&log_path).unwrap_or_default();
    let _ = std::fs::remove_file(&log_path);
    for line in output.lines() {
        if !line.trim().is_empty() {
            log_line(line.trim().to_string());
        }
    }
    if exit_code != 0 {
        return Err(format!(
            "{} が失敗しました (exit {}): {}",
            program,
            exit_code,
            output.trim().chars().take(300).collect::<String>()
        ));
    }
    Ok(())
}

/// True when the ESP carries a bootable kernel+initramfs pair:
/// A/B slots (v0.7.0+) or the legacy root pair.
fn esp_has_payload(esp: &Path) -> bool {
    let pair = |dir: &Path| {
        dir.join("vmlinuz").exists() && dir.join("initramfs.cpio.gz").exists()
    };
    pair(&esp.join("slots/a")) || pair(&esp.join("slots/b")) || pair(esp)
}

fn copy_esp(src: &Path, dst: &Path, disk_guid: &str) -> Result<(), String> {
    copy_tree(&src.join("EFI"), &dst.join("EFI"))?;
    // A/B slots + update state (v0.7.0+), when present.
    for dir in ["slots", "sabaos"] {
        if src.join(dir).is_dir() {
            copy_tree(&src.join(dir), &dst.join(dir))?;
        }
    }
    for file in ["vmlinuz", "initramfs.cpio.gz", "README.txt"] {
        let from = src.join(file);
        if from.exists() {
            copy_file(&from, &dst.join(file))?;
        }
    }
    // Loader entries: same as the boot image, plus sabaos.disk=
    // so persistence picks this disk's partitions.
    let entries_dst = dst.join("loader/entries");
    std::fs::create_dir_all(&entries_dst).map_err(|e| format!("loaderフォルダ作成失敗: {e}"))?;
    let entries_src = src.join("loader/entries");
    let mut wrote = 0;
    if let Ok(read) = std::fs::read_dir(&entries_src) {
        for entry in read.filter_map(|e| e.ok()) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".conf") {
                continue;
            }
            let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
            let mut out = String::new();
            for line in text.lines() {
                if line.starts_with("options") {
                    // Replace any existing sabaos.disk= token (entries
                    // copied from an installed disk carry the old GUID).
                    let mut tokens: Vec<String> = line
                        .split_whitespace()
                        .filter(|tok| !tok.starts_with("sabaos.disk="))
                        .map(|tok| tok.to_string())
                        .collect();
                    tokens.push(format!("sabaos.disk={disk_guid}"));
                    out.push_str(&tokens.join(" "));
                    out.push('\n');
                } else {
                    out.push_str(line);
                    out.push('\n');
                }
            }
            std::fs::write(entries_dst.join(&name), out)
                .map_err(|e| format!("ブートエントリ書き込み失敗: {e}"))?;
            wrote += 1;
        }
    }
    if wrote == 0 {
        // Fallback entries if the source ESP had none readable.
        let (kernel, initrd, slot) = if src.join("slots/a/vmlinuz").exists() {
            ("/slots/a/vmlinuz", "/slots/a/initramfs.cpio.gz", " sabaos.slot=a")
        } else if src.join("slots/b/vmlinuz").exists() {
            ("/slots/b/vmlinuz", "/slots/b/initramfs.cpio.gz", " sabaos.slot=b")
        } else {
            ("/vmlinuz", "/initramfs.cpio.gz", "")
        };
        for (file, title, extra) in [
            ("sabaos.conf", "SabaOS", ""),
            ("sabaos-fallback.conf", "SabaOS (fallback, noapic)", " noapic"),
            ("sabaos-nogui.conf", "SabaOS (no GUI)", " phpwebos.nogui"),
        ] {
            let text = format!(
                "title {title}\nlinux {kernel}\ninitrd {initrd}\noptions console=tty0 console=ttyS0,115200 quiet loglevel=3{extra}{slot} sabaos.disk={disk_guid}\n"
            );
            std::fs::write(entries_dst.join(file), text)
                .map_err(|e| format!("ブートエントリ書き込み失敗: {e}"))?;
        }
    }
    let loader_conf = src.join("loader/loader.conf");
    if loader_conf.exists() {
        copy_file(&loader_conf, &dst.join("loader/loader.conf"))?;
    } else {
        let _ = std::fs::write(dst.join("loader/loader.conf"), "timeout 3\ndefault sabaos.conf\n");
    }
    Ok(())
}

fn copy_file(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("フォルダ作成失敗: {e}"))?;
    }
    let mut from = std::fs::File::open(src)
        .map_err(|e| format!("{} を開けません: {e}", src.display()))?;
    let mut to = std::fs::File::create(dst)
        .map_err(|e| format!("{} を作成できません: {e}", dst.display()))?;
    std::io::copy(&mut from, &mut to)
        .map_err(|e| format!("{} のコピー失敗: {e}", src.display()))?;
    to.sync_all().ok();
    Ok(())
}

/// Recursive copy; skips admin staging leftovers and special files.
fn copy_tree(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| format!("フォルダ作成失敗: {e}"))?;
    // Preserve ownership: PHP-written flat files under /data belong
    // to nobody and must stay writable after the install copy
    // (root-owned copies would silently break counters/sessions).
    // TLS/ACME keys stay root-owned the same way. No-op on FAT.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata(src) {
            crate::sys::chown_path(&dst.to_string_lossy(), meta.uid(), meta.gid());
        }
    }
    let entries = std::fs::read_dir(src)
        .map_err(|e| format!("{} を読めません: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("コピー失敗: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(".deploy-")
            || name.starts_with(".download-")
            || name.starts_with(".tmp-")
            || name.starts_with(".sabaos-tmp-")
            || name == "lost+found"
        {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        let meta = std::fs::symlink_metadata(&from)
            .map_err(|e| format!("{} の情報取得失敗: {e}", from.display()))?;
        if meta.is_dir() {
            copy_tree(&from, &to)?;
        } else if meta.is_file() {
            copy_file(&from, &to)?;
            // Preserve permissions + ownership best-effort
            // (TLS keys are 0600 root; PHP data files are nobody's).
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let mode = meta.permissions().mode() & 0o777;
                let _ = std::fs::set_permissions(&to, std::fs::Permissions::from_mode(mode));
                crate::sys::chown_path(&to.to_string_lossy(), meta.uid(), meta.gid());
            }
        }
        // Symlinks/special files are skipped (www is FAT; data has none).
    }
    Ok(())
}

fn verify_install(
    esp_dev: &str,
    www_dev: &str,
    data_dev: &str,
    copy_current: bool,
) -> Result<(), String> {
    // Labels first (read straight from the superblocks).
    for (dev, want) in [
        (esp_dev, "PHPWEBESP"),
        (www_dev, "PHPWEBWWW"),
        (data_dev, "PHPWEBDATA"),
    ] {
        let name = dev.trim_start_matches("/dev/");
        let label = crate::sys::partition_label_of(name);
        if label != want {
            return Err(format!("検証失敗: {dev} のラベルが {label:?}（期待 {want}）"));
        }
    }
    let mnt = PathBuf::from("/mnt/sabaos-verify");
    let _ = std::fs::create_dir_all(&mnt);
    let check = |dev: &str, fstype: &str, files: &[&str]| -> Result<(), String> {
        mount_ok(dev, &mnt, fstype, true)
            .map_err(|e| format!("検証用マウント失敗 ({dev}): {e}"))?;
        let mut result = Ok(());
        for file in files {
            if !mnt.join(file).exists() {
                result = Err(format!("検証失敗: {dev} に {file} がありません"));
                break;
            }
        }
        let _ = crate::sys::umount_fs(&mnt.to_string_lossy());
        result
    };
    check(esp_dev, "vfat", &["EFI/BOOT/BOOTX64.EFI"])?;
    // Kernel/initramfs: A/B slot pair or legacy pair.
    mount_ok(esp_dev, &mnt, "vfat", true)
        .map_err(|e| format!("検証用マウント失敗 ({esp_dev}): {e}"))?;
    let payload_ok = esp_has_payload(&mnt);
    let _ = crate::sys::umount_fs(&mnt.to_string_lossy());
    if !payload_ok {
        return Err(format!(
            "検証失敗: {esp_dev} にカーネル/initramfsがありません"
        ));
    }
    // www must have an index file (copied or seeded).
    mount_ok(www_dev, &mnt, "vfat", true)
        .map_err(|e| format!("検証用マウント失敗 ({www_dev}): {e}"))?;
    let has_index = ["index.php", "index.html", "index.htm"]
        .iter()
        .any(|f| mnt.join(f).exists());
    let _ = crate::sys::umount_fs(&mnt.to_string_lossy());
    if !has_index {
        return Err("検証失敗: wwwにindexファイルがありません".into());
    }
    if copy_current && Path::new("/data/settings.conf").exists() {
        check(data_dev, "ext4", &["settings.conf"])?;
    } else {
        check(data_dev, "ext4", &[])?;
    }
    log_line("verify ok: labels + boot files + www index".into());
    Ok(())
}

// ---------------------------------------------------------------- GPT ------

const GUID_ESP: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
const GUID_BASIC_DATA: &str = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
const GUID_LINUX_FS: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";

fn guid_bytes(text: &str) -> [u8; 16] {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    let raw: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect();
    // GPT stores the first three fields little-endian.
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&[raw[3], raw[2], raw[1], raw[0]]);
    out[4..6].copy_from_slice(&[raw[5], raw[4]]);
    out[6..8].copy_from_slice(&[raw[7], raw[6]]);
    out[8..16].copy_from_slice(&raw[8..16]);
    out
}

fn random_guid() -> ([u8; 16], String) {
    let mut bytes = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut bytes);
    } else {
        let t = crate::state::unix_now() as u64 ^ (std::process::id() as u64) << 32;
        bytes[..8].copy_from_slice(&t.to_le_bytes());
        bytes[8..].copy_from_slice(&(t ^ 0x9e3779b97f4a7c15).to_le_bytes());
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant
    // Text form uses the big-endian field order.
    let text = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[3], bytes[2], bytes[1], bytes[0],
        bytes[5], bytes[4],
        bytes[7], bytes[6],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    );
    (bytes, text)
}

/// Write protective MBR + GPT. Returns the disk GUID text form.
fn write_gpt(dev_path: &str, layout: &Layout) -> Result<String, String> {
    const SECTOR: u64 = 512;
    let mut dev = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dev_path)
        .map_err(|e| format!("{dev_path} を開けません: {e}"))?;
    let disk_bytes = dev
        .seek(SeekFrom::End(0))
        .map_err(|e| format!("ディスクサイズ取得失敗: {e}"))?;
    if disk_bytes < MIN_DISK_BYTES {
        return Err(format!(
            "ディスクが小さすぎます（{}、最低 {}）",
            fmt_size(disk_bytes),
            fmt_size(MIN_DISK_BYTES)
        ));
    }
    let total_sectors = disk_bytes / SECTOR;
    let (disk_guid_bytes, disk_guid_text) = random_guid();

    let parts: [(&str, (u64, u64), &str); 3] = [
        (GUID_ESP, layout.esp, "ESP"),
        (GUID_BASIC_DATA, layout.www, "www"),
        (GUID_LINUX_FS, layout.data, "data"),
    ];
    // Partition entries: 128 entries x 128 bytes.
    let mut entries = vec![0u8; 128 * 128];
    for (i, (type_guid, (start, size), name)) in parts.iter().enumerate() {
        let off = i * 128;
        entries[off..off + 16].copy_from_slice(&guid_bytes(type_guid));
        let (unique, _) = random_guid();
        entries[off + 16..off + 32].copy_from_slice(&unique);
        let first_lba = start / SECTOR;
        let last_lba = (start + size) / SECTOR - 1;
        entries[off + 32..off + 40].copy_from_slice(&first_lba.to_le_bytes());
        entries[off + 40..off + 48].copy_from_slice(&last_lba.to_le_bytes());
        // attributes = 0
        for (j, ch) in name.encode_utf16().enumerate() {
            entries[off + 56 + j * 2..off + 58 + j * 2].copy_from_slice(&ch.to_le_bytes());
        }
    }
    let entries_crc = crate::zip::crc32(&entries);

    let header = |current_lba: u64, backup_lba: u64, entries_lba: u64| -> Vec<u8> {
        let mut h = vec![0u8; SECTOR as usize];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x00010000u32.to_le_bytes()); // revision 1.0
        h[12..16].copy_from_slice(&92u32.to_le_bytes()); // header size
        // CRC at 16..20 filled below
        h[24..32].copy_from_slice(&current_lba.to_le_bytes());
        h[32..40].copy_from_slice(&backup_lba.to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes()); // first usable
        h[48..56].copy_from_slice(&(total_sectors - 34).to_le_bytes()); // last usable
        h[56..72].copy_from_slice(&disk_guid_bytes);
        h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let crc = crate::zip::crc32(&h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        h
    };

    // Protective MBR.
    let mut mbr = vec![0u8; SECTOR as usize];
    mbr[446 + 4] = 0xEE; // GPT protective
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    let mbr_size = (total_sectors - 1).min(0xFFFF_FFFF) as u32;
    mbr[446 + 12..446 + 16].copy_from_slice(&mbr_size.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    let write_at = |dev: &mut std::fs::File, offset: u64, data: &[u8]| -> Result<(), String> {
        dev.seek(SeekFrom::Start(offset))
            .and_then(|_| dev.write_all(data))
            .map_err(|e| format!("GPT書き込み失敗: {e}"))
    };
    write_at(&mut dev, 0, &mbr)?;
    write_at(&mut dev, SECTOR, &header(1, total_sectors - 1, 2))?;
    write_at(&mut dev, 2 * SECTOR, &entries)?;
    // Backup: entries then header at the end.
    write_at(&mut dev, (total_sectors - 33) * SECTOR, &entries)?;
    write_at(
        &mut dev,
        (total_sectors - 1) * SECTOR,
        &header(total_sectors - 1, 1, total_sectors - 33),
    )?;
    dev.sync_all().map_err(|e| format!("GPT同期失敗: {e}"))?;
    log_line(format!("GPT written, disk guid {disk_guid_text}"));
    Ok(disk_guid_text)
}
