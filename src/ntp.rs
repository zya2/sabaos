//! SNTP time sync (v0.5.0): keeps the clock right on real hardware
//! so TLS certificate validity, logs and PHP date() are correct.
//! Simple NTP client (RFC 4330): one UDP packet to port 123,
//! offset from the four timestamps, clock_settime when the offset
//! is over a second (root only; developer mode just reports).

use std::net::{ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Default)]
pub struct NtpStatus {
    pub server: String,
    pub last_sync_unix: Option<i64>,
    pub last_offset_ms: Option<i64>,
    pub last_error: Option<String>,
    pub sync_count: u64,
}

static STATUS: OnceLock<Mutex<NtpStatus>> = OnceLock::new();
static KICK: AtomicBool = AtomicBool::new(false);

fn status_lock() -> &'static Mutex<NtpStatus> {
    STATUS.get_or_init(|| Mutex::new(NtpStatus::default()))
}

pub fn status() -> NtpStatus {
    status_lock().lock().unwrap().clone()
}

/// Ask the sync thread to sync now (settings change / admin button).
pub fn kick() {
    KICK.store(true, Ordering::Relaxed);
}

pub fn spawn() {
    std::thread::spawn(|| {
        // First sync soon after network-up, then hourly; kick()
        // forces an immediate attempt.
        let mut next = Instant::now() + Duration::from_secs(2);
        loop {
            std::thread::sleep(Duration::from_millis(500));
            let kicked = KICK.swap(false, Ordering::Relaxed);
            if !kicked && Instant::now() < next {
                continue;
            }
            let s = crate::settings::get();
            if !s.ntp_enabled {
                next = Instant::now() + Duration::from_secs(3600);
                continue;
            }
            match sync_once(&s.ntp_server) {
                Ok(offset_ms) => {
                    let mut st = status_lock().lock().unwrap();
                    st.server = s.ntp_server.clone();
                    st.last_sync_unix = Some(crate::state::unix_now());
                    st.last_offset_ms = Some(offset_ms);
                    st.last_error = None;
                    st.sync_count += 1;
                    println!(
                        "[ntp] synced with {} (offset {} ms)",
                        s.ntp_server, offset_ms
                    );
                    next = Instant::now() + Duration::from_secs(3600);
                }
                Err(e) => {
                    let mut st = status_lock().lock().unwrap();
                    st.server = s.ntp_server.clone();
                    st.last_error = Some(e.clone());
                    eprintln!("[ntp] sync with {} failed: {e}", s.ntp_server);
                    next = Instant::now() + Duration::from_secs(300);
                }
            }
        }
    });
}

const NTP_EPOCH_OFFSET: i64 = 2_208_988_800; // 1900 -> 1970

fn unix_now_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn write_ts(buf: &mut [u8], off: usize, unix: f64) {
    let ntp = unix + NTP_EPOCH_OFFSET as f64;
    let secs = ntp.floor() as u32;
    let frac = ((ntp - secs as f64) * 4_294_967_296.0) as u32;
    buf[off..off + 4].copy_from_slice(&secs.to_be_bytes());
    buf[off + 4..off + 8].copy_from_slice(&frac.to_be_bytes());
}

fn read_ts(buf: &[u8], off: usize) -> f64 {
    let secs = u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()) as f64;
    let frac = u32::from_be_bytes(buf[off + 4..off + 8].try_into().unwrap()) as f64;
    secs + frac / 4_294_967_296.0 - NTP_EPOCH_OFFSET as f64
}

/// One SNTP exchange. Returns the measured clock offset in ms
/// (positive = local clock was behind). Sets the system clock when
/// running as root and the offset is significant.
pub fn sync_once(server: &str) -> Result<i64, String> {
    let addr = (server, 123)
        .to_socket_addrs()
        .map_err(|e| format!("名前解決失敗: {e}"))?
        .find(|a| a.is_ipv4())
        .ok_or("IPv4アドレスが見つかりません")?;
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("UDP: {e}"))?;
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    socket.connect(addr).map_err(|e| format!("接続失敗: {e}"))?;

    let mut packet = [0u8; 48];
    packet[0] = 0x23; // LI=0, VN=4, Mode=3 (client)
    let t1 = unix_now_f64();
    write_ts(&mut packet, 40, t1);
    socket.send(&packet).map_err(|e| format!("送信失敗: {e}"))?;

    let mut reply = [0u8; 48];
    let n = socket.recv(&mut reply).map_err(|e| format!("応答なし: {e}"))?;
    let t4 = unix_now_f64();
    if n < 48 {
        return Err("応答が短すぎます".into());
    }
    let mode = reply[0] & 0x07;
    let stratum = reply[1];
    if mode != 4 && mode != 5 {
        return Err(format!("不正な応答モード {mode}"));
    }
    if stratum == 0 || stratum >= 16 {
        return Err(format!("サーバーが同期していません (stratum {stratum})"));
    }
    let t2 = read_ts(&reply, 32); // server receive
    let t3 = read_ts(&reply, 40); // server transmit
    if t3 <= 0.0 {
        return Err("サーバー時刻が不正です".into());
    }
    // Standard NTP offset: ((t2-t1) + (t3-t4)) / 2
    let offset = ((t2 - t1) + (t3 - t4)) / 2.0;
    let offset_ms = (offset * 1000.0).round() as i64;

    if offset.abs() > 1.0 && crate::sys::is_root() {
        let corrected = t4 + offset;
        let secs = corrected.floor() as i64;
        let nanos = ((corrected - secs as f64) * 1e9) as i64;
        crate::sys::set_system_time(secs, nanos)
            .map_err(|e| format!("時計設定失敗: {e}"))?;
        println!("[ntp] system clock adjusted by {offset_ms} ms");
    }
    Ok(offset_ms)
}
