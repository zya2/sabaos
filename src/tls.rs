//! HTTPS / TLS termination via rustls (ring provider): TLS 1.2 + 1.3.
//!
//! v0.6.0: per-site certificates with SNI selection. The default
//! site keeps the legacy location /data/tls/{cert,key,source} so
//! v0.5.0 images upgrade in place; named sites use
//! /data/tls/<site-id>/ and the admin UI has its own self-signed
//! cert in /data/tls/admin/. Keys are mode 0600 root-owned: PHP runs
//! as nobody and per-site open_basedir excludes /data/tls anyway.
//!
//! Certificate sources per site (sites.conf https=...):
//!   inherit     -> global setting + default site's certificate
//!   off         -> no HTTPS for this site (403 on the TLS port)
//!   self-signed -> generated here (SANs = site hostnames)
//!   import      -> operator PEM via admin サイト管理 page
//!   acme        -> Let's Encrypt via src/acme.rs (auto-renew)
//! Reloading builds a fresh rustls ServerConfig with an SNI
//! resolver and swaps it in; the listener picks it up per
//! connection, so cert changes are hot (no restart).

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug)]
pub struct CertInfo {
    /// "self-signed" | "imported" | "acme"
    pub source: String,
    pub subject: String,
    pub issuer: String,
    pub sans: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub fingerprint: String, // SHA-256, colon hex
    pub self_signed: bool,
}

impl CertInfo {
    pub fn source_label(&self) -> &'static str {
        match self.source.as_str() {
            "acme" => "Let's Encrypt (ACME)",
            "imported" => "インポート証明書",
            _ => "自己署名証明書",
        }
    }
    pub fn days_left(&self) -> i64 {
        (self.not_after - crate::state::unix_now()) / 86_400
    }
}

struct Slot {
    info: CertInfo,
    key: Arc<CertifiedKey>,
}

struct TlsState {
    data_dir: PathBuf,
    /// slot key: "default" | site id | "admin"
    slots: HashMap<String, Slot>,
    config: Option<Arc<rustls::ServerConfig>>,
    admin_config: Option<Arc<rustls::ServerConfig>>,
    warning: Option<String>,
}

static STATE: OnceLock<Mutex<TlsState>> = OnceLock::new();
static LISTENING: AtomicBool = AtomicBool::new(false);

fn state() -> &'static Mutex<TlsState> {
    STATE.get_or_init(|| {
        Mutex::new(TlsState {
            data_dir: PathBuf::from("/data"),
            slots: HashMap::new(),
            config: None,
            admin_config: None,
            warning: None,
        })
    })
}

/// SNI resolver: exact hostname match, else the default site cert.
struct SniResolver {
    map: HashMap<String, Arc<CertifiedKey>>,
    default: Arc<CertifiedKey>,
}

impl std::fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SniResolver({} names)", self.map.len())
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(name) = client_hello.server_name() {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if let Some(key) = self.map.get(&name) {
                return Some(key.clone());
            }
        }
        Some(self.default.clone())
    }
}

fn slot_dir(data_dir: &Path, slot: &str) -> PathBuf {
    if slot == crate::sites::DEFAULT_ID {
        data_dir.join("tls")
    } else {
        data_dir.join("tls").join(slot)
    }
}

/// Load/generate all certificates and build configs. Called at boot
/// (after sites::init) and whenever sites/certs change.
pub fn init(data_dir: PathBuf) {
    {
        let mut st = state().lock().unwrap();
        st.data_dir = data_dir;
    }
    reload();
}

pub fn reload() {
    let data_dir = state().lock().unwrap().data_dir.clone();
    let mut slots: HashMap<String, Slot> = HashMap::new();
    let mut warnings: Vec<String> = Vec::new();

    // Default site certificate (legacy location, generated if absent).
    match load_or_generate(&data_dir, crate::sites::DEFAULT_ID, &default_sans(), &default_cn()) {
        Ok(slot) => {
            println!(
                "[tls] default certificate: {} subject={} expires={} sha256={}",
                slot.info.source,
                slot.info.subject,
                crate::state::fmt_unix_local(slot.info.not_after),
                slot.info.fingerprint
            );
            slots.insert(crate::sites::DEFAULT_ID.to_string(), slot);
        }
        Err(e) => warnings.push(format!("既定サイトの証明書を準備できません: {e}")),
    }

    // Named sites with their own certificate mode.
    for site in crate::sites::list() {
        if site.is_default() {
            continue;
        }
        if !matches!(site.https_mode.as_str(), "self-signed" | "import" | "acme") {
            continue;
        }
        let sans = if site.hostnames.is_empty() {
            vec![site.id.clone()]
        } else {
            site.hostnames.clone()
        };
        let cn = sans.first().cloned().unwrap_or_else(|| site.id.clone());
        // import/acme slots must already exist (created by the import
        // / ACME flow); if missing, fall back to self-signed so HTTPS
        // still answers, and say so.
        match load_or_generate(&data_dir, &site.id, &sans, &cn) {
            Ok(slot) => {
                if (site.https_mode == "import" || site.https_mode == "acme")
                    && slot.info.source == "self-signed"
                {
                    warnings.push(format!(
                        "サイト「{}」の証明書がまだ無いため自己署名で代用しています",
                        site.id
                    ));
                }
                println!(
                    "[tls] site {} certificate: {} expires={}",
                    site.id,
                    slot.info.source,
                    crate::state::fmt_unix_local(slot.info.not_after)
                );
                slots.insert(site.id.clone(), slot);
            }
            Err(e) => warnings.push(format!("サイト「{}」の証明書エラー: {e}", site.id)),
        }
    }

    // Admin UI certificate (own self-signed, always available).
    match load_or_generate(&data_dir, "admin", &default_sans(), &default_cn()) {
        Ok(slot) => {
            println!(
                "[tls] admin certificate: sha256={} expires={}",
                slot.info.fingerprint,
                crate::state::fmt_unix_local(slot.info.not_after)
            );
            slots.insert("admin".to_string(), slot);
        }
        Err(e) => warnings.push(format!("管理画面の証明書を準備できません: {e}")),
    }

    // Build the SNI resolver config + admin config.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = None;
    let mut admin_config = None;
    if let Some(default_slot) = slots.get(crate::sites::DEFAULT_ID) {
        let mut map: HashMap<String, Arc<CertifiedKey>> = HashMap::new();
        for site in crate::sites::list() {
            let key = if site.is_default() {
                Some(default_slot.key.clone())
            } else {
                slots.get(&site.id).map(|s| s.key.clone())
            };
            if let Some(key) = key {
                for host in &site.hostnames {
                    map.insert(host.clone(), key.clone());
                }
            }
        }
        let resolver = Arc::new(SniResolver { map, default: default_slot.key.clone() });
        match rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        {
            Ok(builder) => {
                config = Some(Arc::new(
                    builder.with_no_client_auth().with_cert_resolver(resolver),
                ));
            }
            Err(e) => warnings.push(format!("TLS設定エラー: {e}")),
        }
    }
    if let Some(admin_slot) = slots.get("admin") {
        let resolver = Arc::new(SniResolver {
            map: HashMap::new(),
            default: admin_slot.key.clone(),
        });
        if let Ok(builder) = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        {
            admin_config = Some(Arc::new(
                builder.with_no_client_auth().with_cert_resolver(resolver),
            ));
        }
    }

    let mut st = state().lock().unwrap();
    st.slots = slots;
    if config.is_some() {
        st.config = config;
    }
    if admin_config.is_some() {
        st.admin_config = admin_config;
    }
    st.warning = if warnings.is_empty() {
        None
    } else {
        for w in &warnings {
            eprintln!("[tls] {w}");
        }
        Some(warnings.join(" / "))
    };
}

fn default_cn() -> String {
    crate::settings::get().hostname
}

fn default_sans() -> Vec<String> {
    let s = crate::settings::get();
    let mut sans = vec![
        s.hostname.clone(),
        "sabaos".to_string(),
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ];
    // Default site hostnames belong on its certificate too.
    if let Some(site) = crate::sites::get(crate::sites::DEFAULT_ID) {
        for host in site.hostnames {
            if !sans.contains(&host) {
                sans.push(host);
            }
        }
    }
    if let Some(ip) = crate::state::shared().ip.lock().unwrap().clone() {
        if !sans.contains(&ip) {
            sans.push(ip);
        }
    }
    sans
}

/// HTTPS on/off toggled in settings: the listener thread polls, so
/// this only logs (kept as a hook for clarity).
pub fn reconfigure() {
    let s = crate::settings::get();
    println!(
        "[tls] https {} (port {})",
        if s.https_enabled { "enabled" } else { "disabled" },
        s.https_port
    );
    reload();
}

pub fn server_config() -> Option<Arc<rustls::ServerConfig>> {
    state().lock().unwrap().config.clone()
}

pub fn admin_server_config() -> Option<Arc<rustls::ServerConfig>> {
    state().lock().unwrap().admin_config.clone()
}

/// Default site certificate info (legacy callers).
pub fn cert_info() -> Option<CertInfo> {
    cert_info_for(crate::sites::DEFAULT_ID)
}

pub fn cert_info_for(slot: &str) -> Option<CertInfo> {
    state().lock().unwrap().slots.get(slot).map(|s| s.info.clone())
}

pub fn admin_cert_info() -> Option<CertInfo> {
    cert_info_for("admin")
}

pub fn warning() -> Option<String> {
    state().lock().unwrap().warning.clone()
}

pub fn set_listening(on: bool) {
    LISTENING.store(on, Ordering::Relaxed);
}

pub fn listening() -> bool {
    LISTENING.load(Ordering::Relaxed)
}

/// Regenerate a self-signed certificate for a slot ("default", a
/// site id, or "admin"). Browsers will see a new fingerprint.
pub fn regenerate_for(slot: &str) -> Result<CertInfo, String> {
    let data_dir = state().lock().unwrap().data_dir.clone();
    let (sans, cn) = if slot == crate::sites::DEFAULT_ID || slot == "admin" {
        (default_sans(), default_cn())
    } else {
        let site = crate::sites::get(slot).ok_or("サイトが見つかりません")?;
        let sans = if site.hostnames.is_empty() {
            vec![site.id.clone()]
        } else {
            site.hostnames.clone()
        };
        let cn = sans.first().cloned().unwrap_or_else(|| site.id.clone());
        (sans, cn)
    };
    let (cert_pem, key_pem) = generate_self_signed(&sans, &cn)?;
    store(&data_dir, slot, &cert_pem, &key_pem, "self-signed")?;
    reload();
    println!("[tls] self-signed certificate regenerated for {slot}");
    cert_info_for(slot).ok_or_else(|| "証明書の再生成に失敗しました".to_string())
}

/// Legacy: regenerate the default site certificate.
pub fn regenerate() -> Result<CertInfo, String> {
    regenerate_for(crate::sites::DEFAULT_ID)
}

/// Import an operator-provided cert chain + key (PEM) for a slot.
/// Validates PEM structure and that the key matches the leaf cert.
/// Rejects anything else without touching the current certificate.
pub fn import_for(slot: &str, cert_pem: &str, key_pem: &str) -> Result<CertInfo, String> {
    // Validate first (parse + key match), then store + hot-swap.
    let _ = build_slot(cert_pem, key_pem, "imported")?;
    let data_dir = state().lock().unwrap().data_dir.clone();
    store(&data_dir, slot, cert_pem, key_pem, "imported")?;
    reload();
    let info = cert_info_for(slot).ok_or("証明書の取り込みに失敗しました")?;
    println!(
        "[tls] certificate imported for {slot} subject={} expires={}",
        info.subject,
        crate::state::fmt_unix_local(info.not_after)
    );
    Ok(info)
}

/// Legacy: import for the default site.
pub fn import(cert_pem: &str, key_pem: &str) -> Result<CertInfo, String> {
    import_for(crate::sites::DEFAULT_ID, cert_pem, key_pem)
}

/// Install an ACME-issued chain + key for a site (hot-swap).
pub fn install_acme(site_id: &str, cert_pem: &str, key_pem: &str) -> Result<CertInfo, String> {
    let _ = build_slot(cert_pem, key_pem, "acme")?;
    let data_dir = state().lock().unwrap().data_dir.clone();
    store(&data_dir, site_id, cert_pem, key_pem, "acme")?;
    reload();
    let info = cert_info_for(site_id).ok_or("ACME証明書の設置に失敗しました")?;
    println!(
        "[tls] ACME certificate installed for {site_id} expires={} sha256={}",
        crate::state::fmt_unix_local(info.not_after),
        info.fingerprint
    );
    Ok(info)
}

fn load_or_generate(
    data_dir: &Path,
    slot: &str,
    sans: &[String],
    cn: &str,
) -> Result<Slot, String> {
    let dir = slot_dir(data_dir, slot);
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    if cert_path.exists() && key_path.exists() {
        let cert_pem = std::fs::read_to_string(&cert_path)
            .map_err(|e| format!("cert.pem を読めません: {e}"))?;
        let key_pem =
            std::fs::read_to_string(&key_path).map_err(|e| format!("key.pem を読めません: {e}"))?;
        let source = std::fs::read_to_string(dir.join("source.txt"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "self-signed".to_string());
        match build_slot(&cert_pem, &key_pem, &source) {
            Ok(slot) => return Ok(slot),
            Err(e) => {
                eprintln!("[tls] stored certificate for {slot} invalid ({e}); generating self-signed");
            }
        }
    }
    let (cert_pem, key_pem) = generate_self_signed(sans, cn)?;
    store(data_dir, slot, &cert_pem, &key_pem, "self-signed")?;
    build_slot(&cert_pem, &key_pem, "self-signed")
}

fn store(
    data_dir: &Path,
    slot: &str,
    cert_pem: &str,
    key_pem: &str,
    source: &str,
) -> Result<(), String> {
    let dir = slot_dir(data_dir, slot);
    std::fs::create_dir_all(&dir).map_err(|e| format!("tlsフォルダを作成できません: {e}"))?;
    write_atomic(&dir.join("cert.pem"), cert_pem.as_bytes(), 0o644)?;
    write_atomic(&dir.join("key.pem"), key_pem.as_bytes(), 0o600)?;
    write_atomic(&dir.join("source.txt"), format!("{source}\n").as_bytes(), 0o644)?;
    crate::sys::sync_disks();
    Ok(())
}

fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    let tmp = path.with_extension("pem.tmp");
    {
        let mut f =
            std::fs::File::create(&tmp).map_err(|e| format!("保存できません: {e}"))?;
        f.write_all(data).map_err(|e| format!("保存できません: {e}"))?;
        f.sync_all().ok();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode));
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("保存できません: {e}"))
}

pub fn generate_self_signed(sans: &[String], cn: &str) -> Result<(String, String), String> {
    let mut params = rcgen::CertificateParams::new(sans.to_vec())
        .map_err(|e| format!("証明書パラメータ不正: {e}"))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn.to_string());
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "SabaOS");
    let now = crate::state::unix_now();
    params.not_before =
        time::OffsetDateTime::from_unix_timestamp(now - 86_400).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    params.not_after = time::OffsetDateTime::from_unix_timestamp(now + 825 * 86_400)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    let key_pair = rcgen::KeyPair::generate().map_err(|e| format!("鍵生成失敗: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("自己署名証明書の生成失敗: {e}"))?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

/// Parse PEM cert chain + key, verify the pair matches, and extract
/// display info from the leaf certificate.
fn build_slot(cert_pem: &str, key_pem: &str, source: &str) -> Result<Slot, String> {
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile_certs(cert_pem).ok_or("証明書PEMを読み取れません (-----BEGIN CERTIFICATE----- 形式で貼ってください)")?;
    if certs.is_empty() {
        return Err("証明書が含まれていません".into());
    }
    let key: PrivateKeyDer<'static> = rustls_pemfile_key(key_pem)
        .ok_or("秘密鍵PEMを読み取れません (-----BEGIN PRIVATE KEY----- 等の形式で貼ってください)")?;

    let provider = rustls::crypto::ring::default_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| format!("秘密鍵を読み込めません（対応していない鍵形式）: {e}"))?;

    // Key must match the leaf certificate's public key.
    let (_, leaf) = x509_parser::parse_x509_certificate(&certs[0])
        .map_err(|e| format!("証明書を解析できません: {e}"))?;
    // rustls SigningKey::public_key() returns the full SPKI DER, so
    // compare against the certificate's raw SPKI, not the BIT STRING.
    let cert_pubkey = leaf.public_key().raw;
    match signing_key.public_key() {
        Some(pk) if pk.as_ref() == cert_pubkey => {}
        _ => {
            return Err(
                "証明書と秘密鍵が一致しません（ペアを確認してください）".into(),
            )
        }
    }

    let info = cert_info_from_der(&certs[0], source)?;
    Ok(Slot {
        info,
        key: Arc::new(CertifiedKey::new(certs, signing_key)),
    })
}

fn cert_info_from_der(der: &[u8], source: &str) -> Result<CertInfo, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| format!("証明書を解析できません: {e}"))?;
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let mut sans = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            sans.push(format!("{name:?}"));
        }
    }
    let sans: Vec<String> = sans
        .iter()
        .map(|s| {
            s.trim_start_matches("DNSName(\"")
                .trim_start_matches("IPAddress(")
                .trim_end_matches("\")")
                .trim_end_matches(')')
                .trim_matches('"')
                .to_string()
        })
        .collect();
    let fingerprint = Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    Ok(CertInfo {
        source: source.to_string(),
        self_signed: subject == issuer,
        subject,
        issuer,
        sans,
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        fingerprint,
    })
}

// Minimal PEM decoding (the format is simple and we validate strictly).
fn pem_blocks(pem: &str, label: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut rest = pem;
    while let Some(start) = rest.find(&begin) {
        let after = &rest[start + begin.len()..];
        let Some(stop) = after.find(&end) else { break };
        let b64: String = after[..stop].chars().filter(|c| !c.is_whitespace()).collect();
        if let Some(der) = base64_decode(&b64) {
            out.push(der);
        }
        rest = &after[stop + end.len()..];
    }
    out
}

pub fn pem_first_block(pem: &str, label: &str) -> Option<Vec<u8>> {
    pem_blocks(pem, label).into_iter().next()
}

fn rustls_pemfile_certs(pem: &str) -> Option<Vec<CertificateDer<'static>>> {
    let blocks = pem_blocks(pem, "CERTIFICATE");
    if blocks.is_empty() {
        None
    } else {
        Some(blocks.into_iter().map(CertificateDer::from).collect())
    }
}

fn rustls_pemfile_key(pem: &str) -> Option<PrivateKeyDer<'static>> {
    use rustls::pki_types::{PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
    if let Some(der) = pem_blocks(pem, "PRIVATE KEY").into_iter().next() {
        return Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)));
    }
    if let Some(der) = pem_blocks(pem, "RSA PRIVATE KEY").into_iter().next() {
        return Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)));
    }
    if let Some(der) = pem_blocks(pem, "EC PRIVATE KEY").into_iter().next() {
        return Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)));
    }
    None
}

pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut nbits = 0;
    for &c in bytes {
        if c == b'=' {
            break;
        }
        acc = (acc << 6) | val(c)?;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
    }
    Some(out)
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { TABLE[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[n as usize & 63] as char } else { '=' });
    }
    out
}

/// URL-safe base64 without padding (JWS / ACME).
pub fn base64url_encode(data: &[u8]) -> String {
    base64_encode(data)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}
