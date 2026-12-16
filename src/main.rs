//! SabaOS (鯖OS): a web-server-only custom OS.
//!
//! This single Rust binary is the entire userland: it runs as PID 1
//! (mounts, kernel modules, DHCP/static network, NTP) and then
//! serves HTTP on port 80 and HTTPS on port 443, executing .php
//! files with the real php-cgi binary via a FastCGI resident pool
//! (or classic CGI). Multiple sites (virtual hosts) route by Host
//! header with per-site certificates (self-signed / imported /
//! Let's Encrypt via ACME, src/acme.rs); a web admin on port 8080
//! (HTTPS by default) changes sites and the detailed settings
//! (/data/settings.conf), and a GUI installer (src/installer.rs)
//! installs onto an internal disk. There is no shell,
//! no systemd, no nginx/apache and no database.
//!
//! Borrowed parts: the Linux kernel (drivers), PHP itself (real
//! compatibility), and rustls/ring for TLS. Everything else is
//! written here.

mod acme;
mod admin;
mod backup;
mod fastcgi;
mod font;
mod gui;
mod http;
mod installer;
mod jpfont;
mod ntp;
mod settings;
mod sites;
mod state;
mod stats;
mod sys;
mod tls;
mod update;
mod zip;

use std::path::PathBuf;
use std::time::Duration;

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .or_else(|_| std::env::var(key.replacen("SABAOS_", "PHP_WEB_OS_", 1)))
        .unwrap_or_else(|_| default.to_string())
}

fn env_port(key: &str) -> Option<u16> {
    std::env::var(key)
        .or_else(|_| std::env::var(key.replacen("SABAOS_", "PHP_WEB_OS_", 1)))
        .ok()
        .and_then(|v| v.parse().ok())
}

fn main() {
    let pid = std::process::id();
    let is_init = pid == 1;
    println!();
    println!("==================================================");
    println!(" SabaOS (鯖OS) v{} - web server only OS", http::VERSION);
    println!(" custom Rust init + HTTP/HTTPS server, real PHP (FastCGI)");
    println!(" no shell / no systemd / no database");
    println!("==================================================");

    let root = PathBuf::from(env_or("SABAOS_ROOT", "/www"));
    let php_cgi = PathBuf::from(env_or("SABAOS_PHP_CGI", "/usr/bin/php-cgi"));
    let data_dir = PathBuf::from(env_or("SABAOS_DATA", "/data"));

    if is_init {
        sys::setup_filesystems();
        sys::spawn_reaper();
        sys::load_core_modules();
        sys::autoload_modalias();
        let persistence = sys::setup_persistence();
        *state::shared().persistence.lock().unwrap() = (persistence.www, persistence.data);
        println!(
            "[init] persistence: www={} data={}",
            if persistence.www { "disk" } else { "RAM" },
            if persistence.data { "disk" } else { "RAM" }
        );
        sys::autoload_modalias();
    } else {
        println!("[init] not PID 1 (pid {pid}): skipping mounts/modules/DHCP");
        let _ = std::fs::create_dir_all(&data_dir);
    }

    // Detailed settings (/data/settings.conf). Loaded before the
    // network so static-IP / hostname apply at boot.
    let loaded = settings::load(&data_dir);
    if is_init {
        sys::set_hostname(&loaded.hostname);
        bring_up_network(&loaded);
    }

    // Ports: settings values, with env overrides for developer mode
    // and tests. Changing ports in settings needs a reboot.
    let http_port = env_port("SABAOS_PORT").unwrap_or(loaded.http_port);
    let https_port = env_port("SABAOS_HTTPS_PORT").unwrap_or(loaded.https_port);
    let admin_port = env_port("SABAOS_ADMIN_PORT").unwrap_or(loaded.admin_port);

    // Virtual hosts (/data/sites.conf); default site = v0.5.0
    // behaviour when the file is absent.
    sites::init(root.clone(), data_dir.clone());

    // Statistics + log files, automatic full backup, OS update
    // A/B boot assessment (v0.7.0).
    stats::init(data_dir.clone());
    backup::init(root.clone(), data_dir.clone());
    if is_init {
        update::boot_check();
    }

    // TLS certificates per site + admin (SNI selection).
    tls::init(data_dir.clone());

    detect_php_version(&php_cgi);

    // FastCGI resident pool (falls back to CGI if it cannot start).
    fastcgi::init(php_cgi.clone(), root.clone());

    // Web admin: change the page + detailed settings from the LAN.
    admin::spawn(admin::AdminConfig {
        root: root.clone(),
        data: data_dir.clone(),
        port: admin_port,
    });

    // NTP time sync (cert validity / logs / PHP date()).
    ntp::spawn();

    // Let's Encrypt auto-renewal (boot check + every 6 hours).
    acme::spawn_renewal(data_dir.clone());

    // Mark this A/B slot good once HTTP is listening (v0.7.0).
    if is_init {
        update::spawn_mark_good();
    }

    println!("[init] document root: {}", root.display());
    println!("[init] php-cgi:       {}", php_cgi.display());
    println!(
        "[init] site http://<ip>:{http_port}/  https://<ip>:{https_port}/  admin {}://<ip>:{admin_port}/",
        if loaded.admin_https { "https" } else { "http" }
    );
    println!("[init] sites: {}", sites::list().len());
    if is_init {
        spawn_gui();
    }

    let config = http::Config {
        root,
        php_cgi,
        port: http_port,
        https_port,
    };
    http::spawn_https(config.clone());
    if let Err(e) = http::serve(config) {
        eprintln!("[init] HTTP server stopped: {e}");
        if is_init {
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        std::process::exit(1);
    }
}

fn bring_up_network(s: &settings::Settings) {
    sys::loopback_up();
    let Some(iface) = sys::find_interface() else {
        eprintln!("[net] no network interface found (virtio-net / e1000 expected)");
        return;
    };
    println!("[net] interface {iface}");
    *state::shared().iface.lock().unwrap() = Some(iface.clone());
    if let Ok(mac) = sys::iface_mac(&iface) {
        println!(
            "[net] MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
    }

    // Static IP from settings (restart-required setting). If the
    // static config is somehow unusable, fall back to DHCP rather
    // than booting unreachable.
    if s.network_mode == "static" {
        if let Some(lease) = static_lease(s) {
            println!(
                "[net] static IP {} prefix {} gateway {} dns {}",
                sys::fmt_ip(lease.addr),
                s.static_prefix,
                lease.gateway.map(sys::fmt_ip).unwrap_or_else(|| "-".into()),
                lease.dns.iter().map(|d| sys::fmt_ip(*d)).collect::<Vec<_>>().join(",")
            );
            store_lease(&lease);
            match sys::apply_lease(&iface, &lease) {
                Ok(()) => {
                    println!("[net] {} is up: http://{}/", iface, sys::fmt_ip(lease.addr));
                    return;
                }
                Err(e) => {
                    eprintln!("[net] static address failed ({e}); falling back to DHCP");
                }
            }
        } else {
            eprintln!("[net] static IP settings invalid; falling back to DHCP");
        }
    }

    let mut lease = None;
    for attempt in 1..=5 {
        match sys::dhcp_acquire(&iface, Duration::from_secs(3)) {
            Ok(l) => {
                lease = Some(l);
                break;
            }
            Err(e) => {
                eprintln!("[net] DHCP attempt {attempt} failed: {e}");
                std::thread::sleep(Duration::from_millis(500 * attempt));
            }
        }
    }

    let lease = match lease {
        Some(l) => {
            println!(
                "[net] DHCP lease {} mask {} gateway {} dns {} ({} s)",
                sys::fmt_ip(l.addr),
                sys::fmt_ip(l.mask),
                l.gateway.map(sys::fmt_ip).unwrap_or_else(|| "-".into()),
                l.dns.iter().map(|d| sys::fmt_ip(*d)).collect::<Vec<_>>().join(","),
                l.lease_secs
            );
            l
        }
        None => {
            eprintln!("[net] DHCP failed; falling back to QEMU user-net static address 10.0.2.15");
            sys::Lease {
                addr: [10, 0, 2, 15],
                mask: [255, 255, 255, 0],
                gateway: Some([10, 0, 2, 2]),
                dns: vec![[10, 0, 2, 3]],
                lease_secs: 0,
            }
        }
    };

    store_lease(&lease);
    match sys::apply_lease(&iface, &lease) {
        Ok(()) => println!("[net] {} is up: http://{}/", iface, sys::fmt_ip(lease.addr)),
        Err(e) => eprintln!("[net] applying address failed: {e}"),
    }

    if lease.lease_secs > 60 {
        std::thread::spawn(move || {
            let mut current = lease;
            loop {
                std::thread::sleep(Duration::from_secs((current.lease_secs / 2).max(30) as u64));
                // Static mode may have been selected meanwhile; it
                // applies at next boot, so stop renewing then.
                if settings::get().network_mode == "static" {
                    continue;
                }
                if state::shared()
                    .dhcp_busy
                    .swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    continue;
                }
                let result = sys::dhcp_acquire(&iface, Duration::from_secs(5));
                state::shared()
                    .dhcp_busy
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                match result {
                    Ok(new) => {
                        println!("[net] DHCP renewed: {}", sys::fmt_ip(new.addr));
                        let _ = sys::apply_lease(&iface, &new);
                        store_lease(&new);
                        current = new;
                    }
                    Err(e) => eprintln!("[net] DHCP renewal failed: {e} (keeping current address)"),
                }
            }
        });
    }
}

fn static_lease(s: &settings::Settings) -> Option<sys::Lease> {
    let addr = settings::parse_ipv4(&s.static_ip)?;
    let mask_u32 = settings::prefix_mask(s.static_prefix);
    Some(sys::Lease {
        addr,
        mask: mask_u32.to_be_bytes(),
        gateway: if s.static_gateway.is_empty() {
            None
        } else {
            settings::parse_ipv4(&s.static_gateway)
        },
        dns: if s.static_dns.is_empty() {
            Vec::new()
        } else {
            vec![settings::parse_ipv4(&s.static_dns)?]
        },
        lease_secs: 0,
    })
}

fn store_lease(lease: &sys::Lease) {
    let shared = state::shared();
    *shared.ip.lock().unwrap() = Some(sys::fmt_ip(lease.addr));
    *shared.lease.lock().unwrap() = Some(state::LeaseInfo {
        addr: sys::fmt_ip(lease.addr),
        mask: sys::fmt_ip(lease.mask),
        gateway: lease.gateway.map(sys::fmt_ip),
        dns: lease.dns.iter().map(|d| sys::fmt_ip(*d)).collect(),
        lease_secs: lease.lease_secs,
        obtained_unix: state::unix_now(),
    });
}

fn detect_php_version(php_cgi: &std::path::Path) {
    // Retry: the PID 1 reaper thread can reap this child first
    // (ECHILD), especially once FastCGI workers exist.
    for _ in 0..5 {
        if detect_php_version_once(php_cgi) {
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    eprintln!("[init] could not detect PHP version from {}", php_cgi.display());
}

fn detect_php_version_once(php_cgi: &std::path::Path) -> bool {
    if let Ok(out) = std::process::Command::new(php_cgi).arg("-v").output() {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(line) = text.lines().next() {
            let version: String = line
                .split_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" ");
            if version.starts_with("PHP ") {
                println!("[init] {version}");
                *state::shared().php_version.lock().unwrap() = version;
                return true;
            }
        }
    }
    false
}

fn spawn_gui() {
    let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
    if cmdline.split_whitespace().any(|a| a == "phpwebos.nogui")
        || (std::env::var_os("SABAOS_NOGUI").is_some()
            || std::env::var_os("PHP_WEB_OS_NOGUI").is_some())
    {
        println!("[gui] disabled by kernel cmdline (phpwebos.nogui); text console only");
        return;
    }
    std::thread::spawn(|| {
        if let Err(e) = gui::run() {
            eprintln!("[gui] dashboard unavailable ({e}); text console only, server unaffected");
        }
    });
}
