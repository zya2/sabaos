//! Low-level system setup for PID 1: mounts, kernel-module loading,
//! interface configuration (ioctl) and a raw-packet DHCP client.
//!
//! Everything here is std-only. The handful of libc functions we need are
//! declared directly as FFI (the binary is statically linked against musl,
//! so these symbols are always present). No external crates.

use std::ffi::CString;
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::Duration;

// ---------------------------------------------------------------- FFI ----

#[allow(non_camel_case_types)]
type c_int = i32;
#[allow(non_camel_case_types)]
type c_uint = u32;
#[allow(non_camel_case_types)]
type c_ulong = u64;
#[allow(non_camel_case_types)]
type c_void = std::ffi::c_void;

extern "C" {
    fn mount(
        source: *const u8,
        target: *const u8,
        fstype: *const u8,
        flags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, len: c_uint) -> c_int;
    fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        addr: *const c_void,
        addrlen: c_uint,
    ) -> isize;
    fn recvfrom(
        fd: c_int,
        buf: *mut c_void,
        len: usize,
        flags: c_int,
        addr: *mut c_void,
        addrlen: *mut c_uint,
    ) -> isize;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        name: c_int,
        val: *const c_void,
        len: c_uint,
    ) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn chown(path: *const u8, uid: c_uint, gid: c_uint) -> c_int;
    fn sethostname(name: *const u8, len: usize) -> c_int;
    fn sync();
    fn umount2(target: *const u8, flags: c_int) -> c_int;
    fn syscall(num: c_ulong, ...) -> isize;
}

fn errno() -> io::Error {
    io::Error::last_os_error()
}

fn cstr(s: &str) -> CString {
    CString::new(s).unwrap_or_else(|_| CString::new("").unwrap())
}

// --------------------------------------------------------------- mounts ----

pub fn mount_fs(source: &str, target: &str, fstype: &str, flags: u64, data: Option<&str>) -> bool {
    let _ = std::fs::create_dir_all(target);
    let (s, t, f) = (cstr(source), cstr(target), cstr(fstype));
    let d = data.map(cstr);
    let dptr = d.as_ref().map(|d| d.as_ptr() as *const c_void).unwrap_or(std::ptr::null());
    let rc = unsafe { mount(s.as_ptr() as *const u8, t.as_ptr() as *const u8, f.as_ptr() as *const u8, flags, dptr) };
    if rc != 0 {
        eprintln!("[init] mount {fstype} on {target} failed: {}", errno());
        false
    } else {
        true
    }
}

pub const MS_RDONLY: u64 = 1;
pub const MS_SYNCHRONOUS: u64 = 16;

/// Unmount (installer cleanup / verification). MNT_DETACH fallback
/// is deliberately not used: a busy mount is a real error here.
pub fn umount_fs(target: &str) -> Result<(), String> {
    let t = cstr(target);
    let rc = unsafe { umount2(t.as_ptr() as *const u8, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("umount {target}: {}", errno()))
    }
}

/// Ask the kernel to re-read a disk's partition table (BLKRRPART)
/// after the installer writes a new GPT.
pub fn reread_partition_table(dev_path: &str) {
    use std::os::unix::io::AsRawFd;
    if let Ok(file) = std::fs::OpenOptions::new().read(true).write(true).open(dev_path) {
        let rc = unsafe { ioctl(file.as_raw_fd(), 0x125f) };
        if rc != 0 {
            eprintln!("[init] BLKRRPART {dev_path}: {}", errno());
        }
    }
}
pub const MS_NOSUID: u64 = 2;
pub const MS_NODEV: u64 = 4;
pub const MS_NOEXEC: u64 = 8;
pub const MS_REMOUNT: u64 = 32;
pub const MS_BIND: u64 = 4096;

pub fn setup_filesystems() {
    mount_fs("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, None);
    mount_fs("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, None);
    mount_fs("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, Some("mode=755"));
    mount_fs("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, Some("mode=1777,size=64m"));
    mount_fs("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, Some("mode=755,size=16m"));
    for d in ["/data", "/www", "/www-seed", "/etc"] {
        let _ = std::fs::create_dir_all(d);
    }
    // /data ownership is set in setup_persistence(), after the real
    // partition (or the RAM fallback) has been mounted there.
    set_hostname("sabaos");
}

/// Set the kernel hostname (settings hostname; applied at boot and
/// immediately when changed in admin/GUI).
pub fn set_hostname(name: &str) {
    let host = cstr(name);
    unsafe { sethostname(host.as_ptr() as *const u8, name.len()) };
    let _ = std::fs::write("/etc/hostname", format!("{name}\n"));
    let _ = std::fs::write(
        "/etc/hosts",
        format!("127.0.0.1 localhost {name}\n::1 localhost\n"),
    );
}

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

extern "C" {
    fn clock_settime(clk: c_int, ts: *const Timespec) -> c_int;
    fn getuid() -> u32;
}

pub fn is_root() -> bool {
    (unsafe { getuid() }) == 0
}

/// Set the system clock (NTP sync). Needs root; silently no-ops in
/// developer mode.
pub fn set_system_time(unix_secs: i64, nanos: i64) -> io::Result<()> {
    let ts = Timespec { tv_sec: unix_secs, tv_nsec: nanos };
    let rc = unsafe { clock_settime(0, &ts) }; // CLOCK_REALTIME
    if rc == 0 {
        Ok(())
    } else {
        Err(errno())
    }
}

pub fn chown_path(path: &str, uid: u32, gid: u32) {
    let p = cstr(path);
    unsafe { chown(p.as_ptr() as *const u8, uid, gid) };
}

// ---------------------------------------------------------- kernel mods ----

const SYS_FINIT_MODULE: u64 = 313;

/// Load a .ko file with finit_module(2). Already-loaded (EEXIST) is fine.
pub fn load_module(path: &Path) -> io::Result<()> {
    let file = std::fs::File::open(path)?;
    let empty = cstr("");
    let rc = unsafe { syscall(SYS_FINIT_MODULE, file.as_raw_fd(), empty.as_ptr(), 0 as c_int) };
    if rc == 0 {
        Ok(())
    } else {
        let e = errno();
        if e.raw_os_error() == Some(17) {
            Ok(()) // EEXIST: already loaded
        } else {
            Err(e)
        }
    }
}

/// Kernel-module database parsed from modules.dep / modules.alias as
/// shipped in the initramfs (filtered by build.py to the drivers we carry:
/// common storage, filesystems and wired NICs, plus their dependencies).
struct ModuleDb {
    /// normalised name -> path of the decompressed .ko
    paths: std::collections::HashMap<String, std::path::PathBuf>,
    /// normalised name -> normalised dependency names
    deps: std::collections::HashMap<String, Vec<String>>,
    /// (modalias glob pattern, normalised module name)
    aliases: Vec<(String, String)>,
}

fn norm_module(name: &str) -> String {
    name.trim_end_matches(".ko").replace('-', "_")
}

fn module_db() -> &'static ModuleDb {
    static DB: std::sync::OnceLock<ModuleDb> = std::sync::OnceLock::new();
    DB.get_or_init(|| {
        let mut db = ModuleDb {
            paths: std::collections::HashMap::new(),
            deps: std::collections::HashMap::new(),
            aliases: Vec::new(),
        };
        // /lib/modules/<kernel-version>/modules.dep
        let mut dir = None;
        if let Ok(entries) = std::fs::read_dir("/lib/modules") {
            for e in entries.flatten() {
                let candidate = e.path();
                if candidate.join("modules.dep").exists() {
                    dir = Some(candidate);
                    break;
                }
            }
        }
        let Some(dir) = dir else {
            eprintln!("[init] no /lib/modules/*/modules.dep found");
            return db;
        };
        if let Ok(text) = std::fs::read_to_string(dir.join("modules.dep")) {
            for line in text.lines() {
                let Some((path, deps)) = line.split_once(':') else { continue };
                let path = path.trim();
                let base = path.rsplit('/').next().unwrap_or(path);
                let name = norm_module(base);
                db.paths.insert(name.clone(), dir.join(path));
                db.deps.insert(
                    name,
                    deps.split_whitespace()
                        .map(|d| norm_module(d.rsplit('/').next().unwrap_or(d)))
                        .collect(),
                );
            }
        }
        if let Ok(text) = std::fs::read_to_string(dir.join("modules.alias")) {
            for line in text.lines() {
                let mut parts = line.split_whitespace();
                if parts.next() == Some("alias") {
                    if let (Some(pattern), Some(module)) = (parts.next(), parts.next()) {
                        db.aliases.push((pattern.to_string(), norm_module(module)));
                    }
                }
            }
        }
        println!(
            "[init] module database: {} drivers available",
            db.paths.len()
        );
        db
    })
}

fn loaded_set() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    static LOADED: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<String>>,
    > = std::sync::OnceLock::new();
    LOADED.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

/// Load a module by name, dependencies first (from modules.dep).
/// Returns true if it is loaded afterwards (already-loaded counts).
pub fn load_module_named(name: &str) -> bool {
    fn inner(name: &str, depth: usize) -> bool {
        let name = norm_module(name);
        if depth > 16 {
            return false;
        }
        {
            let loaded = loaded_set().lock().unwrap();
            if loaded.contains(&name) {
                return true;
            }
        }
        let db = module_db();
        let Some(path) = db.paths.get(&name).cloned() else {
            return false; // not shipped in this image; not an error
        };
        if let Some(deps) = db.deps.get(&name).cloned() {
            for dep in deps {
                inner(&dep, depth + 1);
            }
        }
        match load_module(&path) {
            Ok(()) => {
                loaded_set().lock().unwrap().insert(name);
                true
            }
            Err(e) => {
                eprintln!("[init] module {name} failed: {e}");
                false
            }
        }
    }
    inner(name, 0)
}

/// Drivers we always want, regardless of modalias matching: filesystems,
/// block layer, USB host/storage (so devices can enumerate at all),
/// virtio transport, DHCP packet socket, USB keyboard, entropy.
pub fn load_core_modules() {
    let names = [
        "af_packet",     // raw packet socket for the DHCP client
        "virtio_pci",    // QEMU virtio-blk / virtio-net transport
        "xhci_pci", "ehci_pci", "uhci_hcd", "ohci_pci", // USB host controllers
        "usb_storage", "uas", // USB disks
        "ahci", "ata_piix", "ata_generic", "sata_nv", "sata_sil", "sata_via",
        "pata_amd", "pata_via", "nvme", "virtio_blk", "virtio_scsi",
        "sd_mod", "sr_mod", "mmc_block", "sdhci_pci",
        "vfat", "ext4", "nls_cp437", "nls_iso8859_1", "nls_utf8",
        "crc32c_cryptoapi", "usbhid", "hid_generic", "virtio_rng",
        "evdev", "psmouse", "mousedev", // GUI keyboard/mouse input
    ];
    let mut ok = 0;
    for name in names {
        if load_module_named(name) {
            ok += 1;
        }
    }
    println!("[init] core modules loaded ({ok}/{})", names.len());
}

/// Simple glob match ('*' and '?'), as used by modalias patterns.
fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut retry) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = pi;
            retry = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            retry += 1;
            ti = retry;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Scan every bus for device modaliases and load the matching drivers
/// (NICs, storage controllers, USB devices...). This is what makes the
/// image work on arbitrary PCs instead of only QEMU's default hardware.
/// Returns how many modules were newly loaded.
pub fn autoload_modalias() -> usize {
    let db = module_db();
    let before = loaded_set().lock().unwrap().len();
    let mut modaliases: Vec<String> = Vec::new();
    if let Ok(buses) = std::fs::read_dir("/sys/bus") {
        for bus in buses.flatten() {
            let devices = bus.path().join("devices");
            if let Ok(entries) = std::fs::read_dir(&devices) {
                for entry in entries.flatten() {
                    if let Ok(text) = std::fs::read_to_string(entry.path().join("modalias")) {
                        modaliases.push(text.trim().to_string());
                    }
                }
            }
        }
    }
    for modalias in &modaliases {
        for (pattern, module) in &db.aliases {
            // Cheap prefix filter before the full glob match.
            let prefix_len = pattern.find('*').unwrap_or(pattern.len()).min(12);
            if modalias.len() < prefix_len
                || !modalias[..prefix_len].eq_ignore_ascii_case(&pattern[..prefix_len])
            {
                continue;
            }
            if glob_match(&pattern.to_ascii_lowercase(), &modalias.to_ascii_lowercase()) {
                let already = loaded_set().lock().unwrap().contains(module);
                if !already && load_module_named(module) {
                    println!("[init] driver {module} loaded for {modalias}");
                }
            }
        }
    }
    loaded_set().lock().unwrap().len() - before
}

// ---------------------------------------------------------- persistence ----

pub const WWW_LABEL: &str = "PHPWEBWWW";
pub const DATA_LABEL: &str = "PHPWEBDATA";

pub struct Persistence {
    pub www: bool,
    pub data: bool,
}

/// Read a partition's filesystem label directly from its superblock
/// (no udev/blkid in this OS). Returns (label, fstype).
fn partition_label(dev: &Path) -> Option<(String, &'static str)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(dev).ok()?;
    let mut head = [0u8; 2048];
    let n = file.read(&mut head).ok()?;
    if n >= 512 {
        // FAT32: signature at 82, volume label at 71 (11 bytes)
        if &head[82..90] == b"FAT32   " {
            let label = String::from_utf8_lossy(&head[71..82]).trim().to_string();
            return Some((label, "vfat"));
        }
        // FAT16/FAT12: signature at 54, label at 43
        if &head[54..62] == b"FAT16   " || &head[54..62] == b"FAT12   " {
            let label = String::from_utf8_lossy(&head[43..54]).trim().to_string();
            return Some((label, "vfat"));
        }
    }
    // ext2/3/4: superblock at offset 1024, magic 0xEF53 at +56,
    // volume label at +120 (16 bytes, NUL-terminated)
    if n < 2048 {
        let _ = file.seek(SeekFrom::Start(1024));
        let _ = file.read(&mut head[1024..2048]);
    }
    if head[1024 + 56] == 0x53 && head[1024 + 57] == 0xef {
        let raw = &head[1024 + 120..1024 + 136];
        let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
        let label = String::from_utf8_lossy(&raw[..end]).trim().to_string();
        return Some((label, "ext4"));
    }
    None
}

fn scan_partitions() -> Vec<(std::path::PathBuf, String, &'static str)> {
    let mut found = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/block") {
        for entry in entries.flatten() {
            if !entry.path().join("partition").exists() {
                continue; // partitions only, not whole disks
            }
            let dev = Path::new("/dev").join(entry.file_name());
            if let Some((label, fstype)) = partition_label(&dev) {
                if !label.is_empty() {
                    found.push((dev, label, fstype));
                }
            }
        }
    }
    found
}

/// Installer-facing partition scan: (device name, /dev path, label).
pub fn scan_partitions_pub() -> Vec<(String, String, String)> {
    scan_partitions()
        .into_iter()
        .map(|(dev, label, _)| {
            (
                dev.file_name().unwrap_or_default().to_string_lossy().into_owned(),
                dev.to_string_lossy().into_owned(),
                label,
            )
        })
        .collect()
}

/// Filesystem label of /dev/<name>, or "" when unreadable.
pub fn partition_label_of(name: &str) -> String {
    partition_label(&Path::new("/dev").join(name))
        .map(|(label, _)| label)
        .unwrap_or_default()
}

/// GPT disk GUID (text form) of a whole disk, read from LBA1.
fn disk_guid_text(disk_name: &str) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(Path::new("/dev").join(disk_name)).ok()?;
    file.seek(SeekFrom::Start(512)).ok()?;
    let mut header = [0u8; 512];
    file.read_exact(&mut header).ok()?;
    if &header[0..8] != b"EFI PART" {
        return None;
    }
    let b = &header[56..72];
    Some(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

/// `sabaos.disk=<guid>` kernel option written by the installer into
/// the installed loader entries, so the right www/data partitions
/// are chosen even while the USB boot disk is still attached.
fn wanted_disk_guid() -> Option<String> {
    let cmdline = std::fs::read_to_string("/proc/cmdline").ok()?;
    for token in cmdline.split_whitespace() {
        if let Some(guid) = token.strip_prefix("sabaos.disk=") {
            return Some(guid.to_ascii_lowercase());
        }
    }
    None
}

fn copy_tree(src: &Path, dst: &Path) {
    let _ = std::fs::create_dir_all(dst);
    if let Ok(entries) = std::fs::read_dir(src) {
        for entry in entries.flatten() {
            let target = dst.join(entry.file_name());
            let path = entry.path();
            if path.is_dir() {
                copy_tree(&path, &target);
            } else if !target.exists() {
                let _ = std::fs::copy(&path, &target);
            }
        }
    }
}

/// Mount the persistent partitions from the boot disk, found by filesystem
/// label (never by fixed device name, so USB/SATA/NVMe/virtio all work):
///   PHPWEBWWW  (FAT32) -> /www  read-write + sync; editable from
///                                 Windows offline and from the web
///                                 admin (port 8080) while running
///   PHPWEBDATA (ext4)  -> /data read-write, sync-mounted so flat-file
///                                 writes (and flock) survive power loss
/// Anything not found falls back to RAM with a loud console warning, and
/// existing data is never wiped: the sample site is only seeded into an
/// empty www partition.
pub fn setup_persistence() -> Persistence {
    // Storage/USB enumeration can take a few seconds on real hardware.
    let deadline = std::time::Instant::now() + Duration::from_secs(12);
    let wanted_guid = wanted_disk_guid();
    let (mut www_dev, mut data_dev) = (None, None);
    loop {
        let mut www_candidates = Vec::new();
        let mut data_candidates = Vec::new();
        for (dev, label, _fstype) in scan_partitions() {
            if label == WWW_LABEL {
                www_candidates.push(dev);
            } else if label == DATA_LABEL {
                data_candidates.push(dev);
            }
        }
        // Prefer partitions on the disk named by sabaos.disk= (set
        // by the installer); otherwise first match wins as before.
        let pick = |candidates: &[std::path::PathBuf]| -> Option<std::path::PathBuf> {
            if let Some(guid) = &wanted_guid {
                for dev in candidates {
                    let name = dev.file_name().unwrap_or_default().to_string_lossy();
                    let parent = crate::installer::parent_disk(&name);
                    if disk_guid_text(&parent).as_deref() == Some(guid.as_str()) {
                        return Some(dev.clone());
                    }
                }
            }
            candidates.first().cloned()
        };
        www_dev = pick(&www_candidates);
        data_dev = pick(&data_candidates);
        let satisfied = if wanted_guid.is_some() {
            // Wait for the named disk specifically (until deadline).
            let on_wanted = |dev: &Option<std::path::PathBuf>| match dev {
                Some(dev) => {
                    let name = dev.file_name().unwrap_or_default().to_string_lossy();
                    disk_guid_text(&crate::installer::parent_disk(&name)).as_deref()
                        == wanted_guid.as_deref()
                }
                None => false,
            };
            on_wanted(&www_dev) && on_wanted(&data_dev)
        } else {
            www_dev.is_some() && data_dev.is_some()
        };
        if satisfied || std::time::Instant::now() > deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    if let Some(guid) = &wanted_guid {
        println!("[init] persistence: preferring disk {guid} (sabaos.disk)");
    }

    let mut result = Persistence { www: false, data: false };

    match &www_dev {
        Some(dev) => {
            let dev = dev.to_string_lossy().into_owned();
            // Read-write + sync since v0.4.0: the web admin edits the
            // live site. umask=022 keeps files world-readable for
            // php-cgi (nobody); sync makes admin writes survive a
            // power cut like /data writes do.
            let flags = MS_NOSUID | MS_NODEV | MS_NOEXEC;
            let mounted = mount_fs(&dev, "/www", "vfat", flags, Some("iocharset=utf8,umask=022,sync"))
                || mount_fs(&dev, "/www", "vfat", flags, Some("umask=022,sync"))
                || mount_fs(&dev, "/www", "vfat", flags, Some("iocharset=utf8,umask=022"));
            if mounted {
                result.www = true;
                println!("[init] www: {dev} ({WWW_LABEL}) mounted read-write (sync) on /www");
                if !Path::new("/www/index.php").exists() && !Path::new("/www/index.html").exists() {
                    println!("[init] www partition is empty; seeding the sample site");
                    copy_tree(Path::new("/www-seed"), Path::new("/www"));
                    unsafe { sync() };
                }
            }
        }
        None => {}
    }
    if !result.www {
        eprintln!("[init] WARNING: no {WWW_LABEL} partition found; serving the sample site from RAM (edits will not persist)");
        mount_fs("/www-seed", "/www", "", MS_BIND, None);
    }

    match &data_dev {
        Some(dev) => {
            let dev = dev.to_string_lossy().into_owned();
            let flags = MS_NOSUID | MS_NODEV | MS_NOEXEC;
            if mount_fs(&dev, "/data", "ext4", flags, Some("sync")) {
                result.data = true;
                println!("[init] data: {dev} ({DATA_LABEL}) mounted on /data (persistent)");
            }
        }
        None => {}
    }
    if !result.data {
        eprintln!("[init] WARNING: no {DATA_LABEL} partition found; /data is RAM only (counter resets on reboot)");
        mount_fs("tmpfs", "/data", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, Some("mode=755,size=64m"));
    }
    // PHP runs as nobody; /data is its only writable persistent place.
    chown_path("/data", 65534, 65534);
    let _ = std::fs::set_permissions("/data", std::os::unix::fs::PermissionsExt::from_mode(0o755));
    result
}

// -------------------------------------------------------------- ifreq ------

const SIOCGIFFLAGS: u64 = 0x8913;
const SIOCSIFFLAGS: u64 = 0x8914;
const SIOCSIFADDR: u64 = 0x8916;
const SIOCSIFNETMASK: u64 = 0x891c;
const SIOCGIFHWADDR: u64 = 0x8927;
const SIOCGIFINDEX: u64 = 0x8933;
const SIOCADDRT: u64 = 0x890b;
const IFF_UP: i16 = 0x1;
const IFF_RUNNING: i16 = 0x40;

fn udp_socket() -> io::Result<i32> {
    let fd = unsafe { socket(2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0) };
    if fd < 0 {
        Err(errno())
    } else {
        Ok(fd)
    }
}

fn ifreq(iface: &str) -> [u8; 40] {
    let mut req = [0u8; 40];
    let name = iface.as_bytes();
    let n = name.len().min(15);
    req[..n].copy_from_slice(&name[..n]);
    req
}

fn ioctl_ifreq(fd: i32, request: u64, req: &mut [u8; 40]) -> io::Result<()> {
    let rc = unsafe { ioctl(fd, request, req.as_mut_ptr()) };
    if rc < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn iface_up(iface: &str) -> io::Result<()> {
    let fd = udp_socket()?;
    let mut req = ifreq(iface);
    let r = (|| {
        ioctl_ifreq(fd, SIOCGIFFLAGS, &mut req)?;
        let flags = i16::from_ne_bytes([req[16], req[17]]) | IFF_UP | IFF_RUNNING;
        req[16..18].copy_from_slice(&flags.to_ne_bytes());
        ioctl_ifreq(fd, SIOCSIFFLAGS, &mut req)
    })();
    unsafe { close(fd) };
    r
}

pub fn iface_mac(iface: &str) -> io::Result<[u8; 6]> {
    let fd = udp_socket()?;
    let mut req = ifreq(iface);
    let r = ioctl_ifreq(fd, SIOCGIFHWADDR, &mut req);
    unsafe { close(fd) };
    r?;
    Ok(req[18..24].try_into().unwrap())
}

pub fn iface_index(iface: &str) -> io::Result<i32> {
    let fd = udp_socket()?;
    let mut req = ifreq(iface);
    let r = ioctl_ifreq(fd, SIOCGIFINDEX, &mut req);
    unsafe { close(fd) };
    r?;
    Ok(i32::from_ne_bytes(req[16..20].try_into().unwrap()))
}

fn set_iface_addr(iface: &str, request: u64, addr: [u8; 4]) -> io::Result<()> {
    let fd = udp_socket()?;
    let mut req = ifreq(iface);
    // sockaddr_in at offset 16: family(2) port(2) addr(4)
    req[16..18].copy_from_slice(&2u16.to_ne_bytes());
    req[20..24].copy_from_slice(&addr);
    let r = ioctl_ifreq(fd, request, &mut req);
    unsafe { close(fd) };
    r
}

/// Bring up loopback (127.0.0.1/8). Required for the FastCGI workers,
/// which listen on 127.0.0.1; without it bind fails with EADDRNOTAVAIL.
pub fn loopback_up() {
    let r = (|| -> io::Result<()> {
        set_iface_addr("lo", SIOCSIFADDR, [127, 0, 0, 1])?;
        set_iface_addr("lo", SIOCSIFNETMASK, [255, 0, 0, 0])?;
        iface_up("lo")
    })();
    match r {
        Ok(()) => println!("[net] loopback lo is up (127.0.0.1)"),
        Err(e) => eprintln!("[net] loopback bring-up failed: {e} (FastCGI may fall back to CGI)"),
    }
}

pub fn add_default_route(iface: &str, gateway: [u8; 4]) -> io::Result<()> {
    // struct rtentry (x86_64): see <linux/route.h>. 120 bytes.
    let mut rt = [0u8; 120];
    let put_sockaddr = |rt: &mut [u8; 120], off: usize, addr: [u8; 4]| {
        rt[off..off + 2].copy_from_slice(&2u16.to_ne_bytes()); // AF_INET
        rt[off + 4..off + 8].copy_from_slice(&addr);
    };
    put_sockaddr(&mut rt, 8, [0, 0, 0, 0]); // rt_dst
    put_sockaddr(&mut rt, 24, gateway); // rt_gateway
    put_sockaddr(&mut rt, 40, [0, 0, 0, 0]); // rt_genmask
    let flags: u16 = 0x0001 | 0x0002; // RTF_UP | RTF_GATEWAY
    rt[56..58].copy_from_slice(&flags.to_ne_bytes());
    let dev = cstr(iface);
    rt[88..96].copy_from_slice(&(dev.as_ptr() as u64).to_ne_bytes()); // rt_dev
    let fd = udp_socket()?;
    let rc = unsafe { ioctl(fd, SIOCADDRT, rt.as_mut_ptr()) };
    let r = if rc < 0 { Err(errno()) } else { Ok(()) };
    unsafe { close(fd) };
    // EEXIST (route already there, e.g. after DHCP renewal) is fine.
    match r {
        Err(e) if e.raw_os_error() == Some(17) => Ok(()),
        other => other,
    }
}

#[derive(Debug, Clone)]
pub struct Lease {
    pub addr: [u8; 4],
    pub mask: [u8; 4],
    pub gateway: Option<[u8; 4]>,
    pub dns: Vec<[u8; 4]>,
    pub lease_secs: u32,
}

pub fn apply_lease(iface: &str, lease: &Lease) -> io::Result<()> {
    set_iface_addr(iface, SIOCSIFADDR, lease.addr)?;
    set_iface_addr(iface, SIOCSIFNETMASK, lease.mask)?;
    iface_up(iface)?;
    if let Some(gw) = lease.gateway {
        if let Err(e) = add_default_route(iface, gw) {
            eprintln!("[net] default route via {} failed: {e}", fmt_ip(gw));
        }
    }
    if !lease.dns.is_empty() {
        let mut text = String::new();
        for d in &lease.dns {
            text.push_str(&format!("nameserver {}\n", fmt_ip(*d)));
        }
        let _ = std::fs::write("/etc/resolv.conf", text);
    }
    Ok(())
}

pub fn fmt_ip(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

pub fn list_interfaces() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n != "lo")
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// Choose the interface to serve on: wait for drivers/USB NICs to appear,
/// bring everything up, then prefer an interface that actually has link
/// (carrier) over e.g. an unplugged onboard port. Falls back to the first.
pub fn find_interface() -> Option<String> {
    let mut names = Vec::new();
    for _ in 0..100 {
        names = list_interfaces();
        if !names.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if names.is_empty() {
        return None;
    }
    if names.len() > 1 {
        println!("[net] interfaces found: {}", names.join(", "));
        for name in &names {
            let _ = iface_up(name);
        }
        // Give autonegotiation a moment, then look for carrier.
        std::thread::sleep(Duration::from_millis(1200));
        for name in &names {
            let carrier = std::fs::read_to_string(format!("/sys/class/net/{name}/carrier"))
                .map(|s| s.trim() == "1")
                .unwrap_or(false);
            if carrier {
                println!("[net] {name} has link; using it");
                return Some(name.clone());
            }
        }
        println!("[net] no interface reports link yet; using {}", names[0]);
    }
    names.into_iter().next()
}

// ---------------------------------------------------------------- DHCP -----

const ETH_P_IP: u16 = 0x0800;

#[repr(C)]
struct SockaddrLl {
    family: u16,
    protocol: u16, // network byte order
    ifindex: i32,
    hatype: u16,
    pkttype: u8,
    halen: u8,
    addr: [u8; 8],
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn dhcp_packet(mac: [u8; 6], xid: u32, msg_type: u8, requested: Option<[u8; 4]>, server: Option<[u8; 4]>) -> Vec<u8> {
    // BOOTP/DHCP payload, 300 bytes minimum-ish
    let mut p = vec![0u8; 300];
    p[0] = 1; // op: BOOTREQUEST
    p[1] = 1; // htype: Ethernet
    p[2] = 6; // hlen
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast flag
    p[28..34].copy_from_slice(&mac);
    p[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie
    let mut o = 240;
    let opt = |p: &mut Vec<u8>, o: &mut usize, code: u8, data: &[u8]| {
        p[*o] = code;
        p[*o + 1] = data.len() as u8;
        p[*o + 2..*o + 2 + data.len()].copy_from_slice(data);
        *o += 2 + data.len();
    };
    opt(&mut p, &mut o, 53, &[msg_type]); // DHCP message type
    opt(&mut p, &mut o, 61, &[1, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]]); // client id
    if let Some(ip) = requested {
        opt(&mut p, &mut o, 50, &ip); // requested IP
    }
    if let Some(srv) = server {
        opt(&mut p, &mut o, 54, &srv); // server identifier
    }
    // parameter request list: mask, router, DNS, lease time
    opt(&mut p, &mut o, 55, &[1, 3, 6, 51]);
    opt(&mut p, &mut o, 12, b"sabaos"); // hostname
    p[o] = 255; // end
    p.truncate(o + 1);
    if p.len() < 300 {
        p.resize(300, 0);
    }
    p
}

fn build_frame(mac: [u8; 6], payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let ip_len = 20 + udp_len;
    let mut f = Vec::with_capacity(14 + ip_len);
    f.extend_from_slice(&[0xff; 6]); // dst broadcast
    f.extend_from_slice(&mac);
    f.extend_from_slice(&ETH_P_IP.to_be_bytes());
    let ip_start = f.len();
    f.extend_from_slice(&[0x45, 0]); // version/IHL, TOS
    f.extend_from_slice(&(ip_len as u16).to_be_bytes());
    f.extend_from_slice(&[0, 0, 0x40, 0]); // id, flags DF
    f.extend_from_slice(&[64, 17]); // TTL, UDP
    f.extend_from_slice(&[0, 0]); // checksum placeholder
    f.extend_from_slice(&[0, 0, 0, 0]); // src 0.0.0.0
    f.extend_from_slice(&[255, 255, 255, 255]); // dst broadcast
    let csum = checksum(&f[ip_start..ip_start + 20]);
    f[ip_start + 10..ip_start + 12].copy_from_slice(&csum.to_be_bytes());
    f.extend_from_slice(&68u16.to_be_bytes()); // UDP src port
    f.extend_from_slice(&67u16.to_be_bytes()); // UDP dst port
    f.extend_from_slice(&(udp_len as u16).to_be_bytes());
    f.extend_from_slice(&[0, 0]); // UDP checksum 0 = unused (legal for IPv4)
    f.extend_from_slice(payload);
    f
}

struct DhcpReply {
    msg_type: u8,
    yiaddr: [u8; 4],
    mask: [u8; 4],
    gateway: Option<[u8; 4]>,
    dns: Vec<[u8; 4]>,
    server: Option<[u8; 4]>,
    lease_secs: u32,
}

fn parse_frame(frame: &[u8], xid: u32) -> Option<DhcpReply> {
    if frame.len() < 14 + 20 + 8 + 240 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETH_P_IP {
        return None;
    }
    let ip = &frame[14..];
    if ip[0] >> 4 != 4 || ip[9] != 17 {
        return None;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ip.len() < ihl + 8 {
        return None;
    }
    let udp = &ip[ihl..];
    if u16::from_be_bytes([udp[2], udp[3]]) != 68 {
        return None;
    }
    let p = &udp[8..];
    if p.len() < 240 || p[0] != 2 {
        return None; // BOOTREPLY only
    }
    if u32::from_be_bytes(p[4..8].try_into().unwrap()) != xid {
        return None;
    }
    if p[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let mut reply = DhcpReply {
        msg_type: 0,
        yiaddr: p[16..20].try_into().unwrap(),
        mask: [255, 255, 255, 0],
        gateway: None,
        dns: Vec::new(),
        server: None,
        lease_secs: 3600,
    };
    let mut o = 240;
    while o + 1 < p.len() {
        let code = p[o];
        if code == 255 {
            break;
        }
        if code == 0 {
            o += 1;
            continue;
        }
        let len = p[o + 1] as usize;
        if o + 2 + len > p.len() {
            break;
        }
        let data = &p[o + 2..o + 2 + len];
        match code {
            53 if len >= 1 => reply.msg_type = data[0],
            1 if len >= 4 => reply.mask = data[..4].try_into().unwrap(),
            3 if len >= 4 => reply.gateway = Some(data[..4].try_into().unwrap()),
            6 => {
                for chunk in data.chunks_exact(4) {
                    reply.dns.push(chunk.try_into().unwrap());
                }
            }
            51 if len >= 4 => reply.lease_secs = u32::from_be_bytes(data[..4].try_into().unwrap()),
            54 if len >= 4 => reply.server = Some(data[..4].try_into().unwrap()),
            _ => {}
        }
        o += 2 + len;
    }
    Some(reply)
}

/// One full DISCOVER/OFFER/REQUEST/ACK exchange over a raw packet socket.
/// Raw frames are required because we have no IP address yet.
pub fn dhcp_acquire(iface: &str, timeout: Duration) -> io::Result<Lease> {
    let mac = iface_mac(iface)?;
    let ifindex = iface_index(iface)?;
    iface_up(iface)?;

    let fd = unsafe { socket(17 /* AF_PACKET */, 3 /* SOCK_RAW */, ETH_P_IP.to_be() as c_int) };
    if fd < 0 {
        return Err(errno());
    }
    let result = dhcp_exchange(fd, mac, ifindex, timeout);
    unsafe { close(fd) };
    result
}

fn dhcp_exchange(fd: i32, mac: [u8; 6], ifindex: i32, timeout: Duration) -> io::Result<Lease> {
    let bind_addr = SockaddrLl {
        family: 17,
        protocol: ETH_P_IP.to_be(),
        ifindex,
        hatype: 0,
        pkttype: 0,
        halen: 6,
        addr: [mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0, 0],
    };
    if unsafe { bind(fd, &bind_addr as *const _ as *const c_void, std::mem::size_of::<SockaddrLl>() as u32) } < 0 {
        return Err(errno());
    }
    // SO_RCVTIMEO
    let tv = [timeout.as_secs() as i64, timeout.subsec_micros() as i64];
    unsafe {
        setsockopt(fd, 1 /* SOL_SOCKET */, 20 /* SO_RCVTIMEO */, tv.as_ptr() as *const c_void, 16);
    }

    let xid = {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u32)
            .unwrap_or(0x1234_5678);
        t ^ (std::process::id() << 16) ^ 0x7068_7000 // "php\0"
    };

    let send = |msg_type: u8, requested: Option<[u8; 4]>, server: Option<[u8; 4]>| -> io::Result<()> {
        let payload = dhcp_packet(mac, xid, msg_type, requested, server);
        let frame = build_frame(mac, &payload);
        let dest = SockaddrLl {
            family: 17,
            protocol: ETH_P_IP.to_be(),
            ifindex,
            hatype: 0,
            pkttype: 0,
            halen: 6,
            addr: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0],
        };
        let rc = unsafe {
            sendto(
                fd,
                frame.as_ptr() as *const c_void,
                frame.len(),
                0,
                &dest as *const _ as *const c_void,
                std::mem::size_of::<SockaddrLl>() as u32,
            )
        };
        if rc < 0 {
            Err(errno())
        } else {
            Ok(())
        }
    };

    let wait_for = |want: u8| -> io::Result<DhcpReply> {
        let deadline = std::time::Instant::now() + timeout;
        let mut buf = vec![0u8; 2048];
        loop {
            let rc = unsafe {
                recvfrom(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0, std::ptr::null_mut(), std::ptr::null_mut())
            };
            if rc < 0 {
                return Err(errno());
            }
            if let Some(reply) = parse_frame(&buf[..rc as usize], xid) {
                if reply.msg_type == want {
                    return Ok(reply);
                }
                if reply.msg_type == 6 {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "DHCP NAK"));
                }
            }
            if std::time::Instant::now() > deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "DHCP timeout"));
            }
        }
    };

    send(1, None, None)?; // DISCOVER
    let offer = wait_for(2)?; // OFFER
    send(3, Some(offer.yiaddr), offer.server)?; // REQUEST
    let ack = wait_for(5)?; // ACK
    Ok(Lease {
        addr: ack.yiaddr,
        mask: ack.mask,
        gateway: ack.gateway.or(offer.gateway),
        dns: if ack.dns.is_empty() { offer.dns } else { ack.dns },
        lease_secs: ack.lease_secs,
    })
}

// ------------------------------------------------------------- misc --------

pub fn kill_pid(pid: u32, sig: i32) {
    unsafe { kill(pid as c_int, sig) };
}

/// Exit statuses of children the reaper collected before their owner
/// could wait() on them (pid -> raw wait status). The installer needs
/// the real mkfs exit code, so it looks here on ECHILD.
static REAPED: std::sync::Mutex<Option<std::collections::HashMap<i32, i32>>> =
    std::sync::Mutex::new(None);

pub fn reaped_status(pid: i32) -> Option<i32> {
    REAPED.lock().unwrap().as_mut()?.remove(&pid)
}

/// PID 1 must reap orphaned grandchildren (PHP may fork). Children we spawn
/// ourselves are also reaped here; the HTTP code tolerates wait() failing.
pub fn spawn_reaper() {
    std::thread::spawn(|| loop {
        let mut status: c_int = 0;
        let rc = unsafe { waitpid(-1, &mut status, 0) };
        if rc <= 0 {
            std::thread::sleep(Duration::from_millis(200));
        } else {
            let mut guard = REAPED.lock().unwrap();
            let map = guard.get_or_insert_with(Default::default);
            if map.len() > 256 {
                map.clear();
            }
            map.insert(rc, status);
        }
    });
}


// ------------------------------------------------------- power actions ----

const SYS_REBOOT: u64 = 169;
const LINUX_REBOOT_MAGIC1: u64 = 0xfee1_dead;
const LINUX_REBOOT_MAGIC2: u64 = 672274793;
const RB_AUTOBOOT: u64 = 0x0123_4567;
const RB_POWER_OFF: u64 = 0x4321_fedc;

pub fn sync_disks() {
    unsafe { sync() };
}

/// Reboot via reboot(2). Only returns on failure.
pub fn reboot() -> io::Error {
    unsafe {
        syscall(
            SYS_REBOOT,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            RB_AUTOBOOT,
            0 as *const c_void,
        );
    }
    errno()
}

/// Power off via reboot(2). Only returns on failure.
pub fn poweroff() -> io::Error {
    unsafe {
        syscall(
            SYS_REBOOT,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            RB_POWER_OFF,
            0 as *const c_void,
        );
    }
    errno()
}
