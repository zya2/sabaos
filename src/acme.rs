//! ACME / Let's Encrypt client (v0.6.0): RFC 8555 subset,
//! HTTP-01 challenge, ES256 account key.
//!
//! Why hand-rolled instead of instant-acme: that crate needs an
//! async runtime (tokio + hyper) in an otherwise synchronous,
//! thread-per-connection codebase. The subset we need is small:
//! directory -> nonce -> account -> order -> authorizations ->
//! HTTP-01 challenges -> finalize (CSR via rcgen) -> certificate
//! download. JWS signing uses ring (already linked for rustls);
//! the HTTPS client is rustls + webpki-roots. JSON is a minimal
//! parser below (ACME responses only).
//!
//! Flow per site with https=acme: account key persisted at
//! /data/acme/account.key (0600), challenge tokens served by the
//! HTTP server at /.well-known/acme-challenge/<token> (exempt from
//! the HTTPS redirect), issued chain installed via
//! tls::install_acme (hot-swap, no restart). A background thread
//! checks at boot and every 6 hours and renews certificates with
//! <30 days left (settings acme_auto_renew), with backoff after
//! failures so Let's Encrypt rate limits are not hammered.
//!
//! Prerequisites (README): the domain's DNS must point at this
//! machine and the router must forward ports 80+443. Try the
//! staging directory first (settings acme_directory=staging) —
//! staging certificates are not browser-trusted but prove the
//! whole flow without burning production rate limits.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use sha2::{Digest, Sha256};

pub const DIRECTORY_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const DIRECTORY_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
const RENEW_BEFORE_DAYS: i64 = 30;
const USER_AGENT: &str = "SabaOS/0.6.0 ACME client";

#[derive(Clone, Debug, Default)]
pub struct AcmeStatus {
    /// "idle" | "running" | "ok" | "error"
    pub state: String,
    pub message: String,
    pub last_attempt_unix: Option<i64>,
    pub last_success_unix: Option<i64>,
    pub directory: String,
}

static STATUSES: OnceLock<Mutex<HashMap<String, AcmeStatus>>> = OnceLock::new();
static CHALLENGES: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
static DATA_DIR: OnceLock<Mutex<PathBuf>> = OnceLock::new();

fn statuses() -> &'static Mutex<HashMap<String, AcmeStatus>> {
    STATUSES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn challenges() -> &'static Mutex<HashMap<String, String>> {
    CHALLENGES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn data_dir() -> PathBuf {
    DATA_DIR
        .get()
        .map(|d| d.lock().unwrap().clone())
        .unwrap_or_else(|| PathBuf::from("/data"))
}

pub fn directory_url(setting: &str) -> String {
    match setting {
        "production" => DIRECTORY_PRODUCTION.to_string(),
        "staging" => DIRECTORY_STAGING.to_string(),
        other => other.to_string(),
    }
}

pub fn status(site_id: &str) -> AcmeStatus {
    if let Some(s) = statuses().lock().unwrap().get(site_id) {
        return s.clone();
    }
    // Restore last attempt/error persisted across reboots.
    let mut st = AcmeStatus {
        state: "idle".to_string(),
        ..Default::default()
    };
    if let Ok(text) = std::fs::read_to_string(state_path(site_id)) {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k {
                    "last_attempt" => st.last_attempt_unix = v.parse().ok(),
                    "last_success" => st.last_success_unix = v.parse().ok(),
                    "message" => st.message = v.to_string(),
                    "state" => st.state = v.to_string(),
                    "directory" => st.directory = v.to_string(),
                    _ => {}
                }
            }
        }
        if st.state == "running" {
            st.state = "idle".to_string(); // interrupted by reboot
        }
    }
    st
}

fn state_path(site_id: &str) -> PathBuf {
    data_dir().join("acme").join(format!("{site_id}.state"))
}

fn set_status(site_id: &str, st: AcmeStatus) {
    let dir = data_dir().join("acme");
    let _ = std::fs::create_dir_all(&dir);
    let text = format!(
        "state={}\nmessage={}\nlast_attempt={}\nlast_success={}\ndirectory={}\n",
        st.state,
        st.message.replace('\n', " "),
        st.last_attempt_unix.map(|t| t.to_string()).unwrap_or_default(),
        st.last_success_unix.map(|t| t.to_string()).unwrap_or_default(),
        st.directory
    );
    let tmp = dir.join(format!(".{site_id}.state.tmp"));
    if std::fs::write(&tmp, text).is_ok() {
        let _ = std::fs::rename(&tmp, state_path(site_id));
        crate::sys::sync_disks();
    }
    statuses().lock().unwrap().insert(site_id.to_string(), st);
}

/// HTTP-01 challenge response for the HTTP server, if a validation
/// for this token is currently in flight.
pub fn challenge_response(token: &str) -> Option<String> {
    challenges().lock().unwrap().get(token).cloned()
}

/// Start an obtain/renew for a site in the background (admin/GUI
/// button + auto-renew). Returns Err when already running or the
/// site is not ACME-configured.
pub fn obtain_async(site_id: &str) -> Result<(), String> {
    let site = crate::sites::get(site_id).ok_or("サイトが見つかりません")?;
    if site.https_mode != "acme" {
        return Err("このサイトはACME方式になっていません（サイト管理でHTTPS方式をACMEにしてください）".into());
    }
    if site.hostnames.is_empty() {
        return Err("ACMEにはホスト名（ドメイン）が必要です".into());
    }
    if status(site_id).state == "running" {
        return Err("証明書の取得が既に実行中です".into());
    }
    let site_id = site_id.to_string();
    std::thread::spawn(move || {
        let _ = obtain_blocking(&site_id);
    });
    Ok(())
}

/// Background renewal: first check shortly after boot (network is
/// up by then), then every 6 hours. Renews ACME sites whose cert
/// is missing/not-ACME or expires within 30 days, with a 6-hour
/// backoff after a failed attempt.
pub fn spawn_renewal(data: PathBuf) {
    let _ = DATA_DIR.set(Mutex::new(data));
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(45));
        loop {
            check_renewals();
            std::thread::sleep(Duration::from_secs(6 * 3600));
        }
    });
}

fn check_renewals() {
    let s = crate::settings::get();
    if !s.acme_auto_renew {
        return;
    }
    for site in crate::sites::list() {
        if !site.enabled || site.https_mode != "acme" || site.hostnames.is_empty() {
            continue;
        }
        let cert = crate::tls::cert_info_for(&site.id);
        let due = match &cert {
            None => true,
            Some(c) => c.source != "acme" || c.days_left() < RENEW_BEFORE_DAYS,
        };
        if !due {
            continue;
        }
        let st = status(&site.id);
        if st.state == "running" {
            continue;
        }
        if let Some(last) = st.last_attempt_unix {
            if crate::state::unix_now() - last < 6 * 3600 && st.state == "error" {
                continue; // backoff after failure (rate limits)
            }
        }
        println!("[acme] auto-renew check: site {} needs a certificate", site.id);
        let _ = obtain_async(&site.id);
    }
}

/// Next renewal time (expiry - 30 days) for display, if known.
pub fn next_renewal_unix(site_id: &str) -> Option<i64> {
    crate::tls::cert_info_for(site_id)
        .map(|c| c.not_after - RENEW_BEFORE_DAYS * 86_400)
}

// ------------------------------------------------------------ obtain -------

fn obtain_blocking(site_id: &str) -> Result<(), String> {
    let settings = crate::settings::get();
    let directory = directory_url(&settings.acme_directory);
    let prev = status(site_id);
    let mut st = AcmeStatus {
        state: "running".to_string(),
        message: "証明書を取得中...".to_string(),
        last_attempt_unix: Some(crate::state::unix_now()),
        last_success_unix: prev.last_success_unix,
        directory: directory.clone(),
    };
    set_status(site_id, st.clone());
    println!("[acme] obtaining certificate for site {site_id} via {directory}");

    let result = obtain_inner(site_id, &settings, &directory);
    match result {
        Ok(info) => {
            st.state = "ok".to_string();
            st.message = format!(
                "取得完了（有効期限 {}）",
                crate::state::fmt_unix_local(info.not_after)
            );
            st.last_success_unix = Some(crate::state::unix_now());
            set_status(site_id, st);
            println!("[acme] site {site_id}: certificate obtained, expires {}",
                crate::state::fmt_unix_local(info.not_after));
            Ok(())
        }
        Err(e) => {
            st.state = "error".to_string();
            st.message = e.clone();
            set_status(site_id, st);
            eprintln!("[acme] site {site_id}: failed: {e}");
            Err(e)
        }
    }
}

fn obtain_inner(
    site_id: &str,
    settings: &crate::settings::Settings,
    directory: &str,
) -> Result<crate::tls::CertInfo, String> {
    let site = crate::sites::get(site_id).ok_or("サイトが見つかりません")?;
    if site.hostnames.is_empty() {
        return Err("ホスト名（ドメイン）が設定されていません".into());
    }
    let mut client = AcmeClient::new(directory)?;
    client.ensure_account(&settings.acme_email)?;

    // New order for all hostnames.
    let identifiers: Vec<String> = site
        .hostnames
        .iter()
        .map(|h| format!("{{\"type\":\"dns\",\"value\":{}}}", json_str(h)))
        .collect();
    let order_payload = format!("{{\"identifiers\":[{}]}}", identifiers.join(","));
    let (order_url, mut order) = client.post(&client.new_order.clone(), Some(&order_payload))?;
    let order_url = order_url.ok_or("注文URLを取得できませんでした")?;

    // Authorizations + HTTP-01 challenges.
    let authz_urls = order
        .get("authorizations")
        .and_then(|a| a.as_arr())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect::<Vec<_>>())
        .unwrap_or_default();
    if authz_urls.is_empty() {
        return Err("認証情報（authorizations）を取得できませんでした".into());
    }
    let mut tokens: Vec<String> = Vec::new();
    let cleanup = |tokens: &[String]| {
        let mut map = challenges().lock().unwrap();
        for t in tokens {
            map.remove(t);
        }
    };
    let flow = (|| -> Result<crate::tls::CertInfo, String> {
        for authz_url in &authz_urls {
            let (_, authz) = client.post(authz_url, None)?;
            let status = authz.get("status").and_then(|v| v.as_str()).unwrap_or("");
            if status == "valid" {
                continue;
            }
            let domain = authz
                .get("identifier")
                .and_then(|i| i.get("value"))
                .and_then(|v| v.as_str())
                .unwrap_or("?")
                .to_string();
            let challenge = authz
                .get("challenges")
                .and_then(|c| c.as_arr())
                .and_then(|arr| {
                    arr.iter()
                        .find(|c| c.get("type").and_then(|t| t.as_str()) == Some("http-01"))
                        .cloned()
                })
                .ok_or_else(|| format!("{domain}: HTTP-01チャレンジが提示されませんでした"))?;
            let token = challenge
                .get("token")
                .and_then(|v| v.as_str())
                .ok_or("チャレンジトークンがありません")?
                .to_string();
            let challenge_url = challenge
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or("チャレンジURLがありません")?
                .to_string();
            let key_auth = format!("{}.{}", token, client.thumbprint());
            challenges().lock().unwrap().insert(token.clone(), key_auth);
            tokens.push(token);
            println!("[acme] HTTP-01 challenge for {domain} (token served on port 80)");
            // Tell the CA to validate.
            client.post(&challenge_url, Some("{}"))?;
            // Poll the authorization.
            let deadline = std::time::Instant::now() + Duration::from_secs(180);
            loop {
                std::thread::sleep(Duration::from_secs(3));
                let (_, authz) = client.post(authz_url, None)?;
                match authz.get("status").and_then(|v| v.as_str()).unwrap_or("") {
                    "valid" => break,
                    "invalid" => {
                        let detail = acme_error_detail(&authz);
                        return Err(format!(
                            "{domain} のドメイン認証に失敗しました。DNSがこのマシンを指しているか、ルーターで80番ポートが転送されているか確認してください。{detail}"
                        ));
                    }
                    _ => {
                        if std::time::Instant::now() > deadline {
                            return Err(format!(
                                "{domain} のドメイン認証がタイムアウトしました。DNSと80番ポートの転送を確認してください"
                            ));
                        }
                    }
                }
            }
        }

        // Finalize with a CSR for all hostnames.
        let finalize_url = order
            .get("finalize")
            .and_then(|v| v.as_str())
            .ok_or("finalize URLがありません")?
            .to_string();
        let (csr_der, key_pem) = make_csr(&site.hostnames)?;
        let payload = format!(
            "{{\"csr\":{}}}",
            json_str(&crate::tls::base64url_encode(&csr_der))
        );
        let (_, finalized) = client.post(&finalize_url, Some(&payload))?;
        order = finalized;

        // Poll the order until valid, then download the chain.
        let deadline = std::time::Instant::now() + Duration::from_secs(180);
        let cert_url = loop {
            match order.get("status").and_then(|v| v.as_str()).unwrap_or("") {
                "valid" => {
                    break order
                        .get("certificate")
                        .and_then(|v| v.as_str())
                        .ok_or("証明書URLがありません")?
                        .to_string()
                }
                "invalid" => {
                    return Err(format!(
                        "証明書の発行に失敗しました。{}",
                        acme_error_detail(&order)
                    ))
                }
                _ => {
                    if std::time::Instant::now() > deadline {
                        return Err("証明書発行がタイムアウトしました".into());
                    }
                    std::thread::sleep(Duration::from_secs(3));
                    let (_, polled) = client.post(&order_url, None)?;
                    order = polled;
                }
            }
        };
        let chain_pem = client.post_pem(&cert_url)?;
        crate::tls::install_acme(site_id, &chain_pem, &key_pem)
    })();
    cleanup(&tokens);
    flow
}

fn acme_error_detail(obj: &Json) -> String {
    // Order/authz error object, or challenge error inside authz.
    let mut parts = Vec::new();
    if let Some(err) = obj.get("error") {
        if let Some(d) = err.get("detail").and_then(|v| v.as_str()) {
            parts.push(d.to_string());
        }
        if let Some(t) = err.get("type").and_then(|v| v.as_str()) {
            parts.push(format!("({t})"));
        }
    }
    if let Some(challenges) = obj.get("challenges").and_then(|c| c.as_arr()) {
        for c in challenges {
            if let Some(err) = c.get("error") {
                if let Some(d) = err.get("detail").and_then(|v| v.as_str()) {
                    parts.push(d.to_string());
                }
            }
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("サーバー応答: {}", parts.join(" "))
    }
}

fn make_csr(hostnames: &[String]) -> Result<(Vec<u8>, String), String> {
    let mut params = rcgen::CertificateParams::new(hostnames.to_vec())
        .map_err(|e| format!("CSRパラメータ不正: {e}"))?;
    if let Some(cn) = hostnames.first() {
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn.clone());
    }
    let key_pair = rcgen::KeyPair::generate().map_err(|e| format!("鍵生成失敗: {e}"))?;
    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| format!("CSR生成失敗: {e}"))?;
    Ok((csr.der().to_vec(), key_pair.serialize_pem()))
}

// ------------------------------------------------------------- client ------

struct AcmeClient {
    directory_url: String,
    new_nonce: String,
    new_account: String,
    new_order: String,
    nonce: Option<String>,
    account_url: Option<String>,
    key_pair: EcdsaKeyPair,
    public_xy: (Vec<u8>, Vec<u8>),
}

impl AcmeClient {
    fn new(directory_url: &str) -> Result<AcmeClient, String> {
        let (key_pair, public_xy) = load_or_create_account_key()?;
        let resp = http_request("GET", directory_url, &[], None)
            .map_err(|e| format!("ACMEディレクトリに接続できません ({directory_url}): {e}"))?;
        if resp.status != 200 {
            return Err(format!(
                "ACMEディレクトリ取得失敗: HTTP {} {}",
                resp.status,
                String::from_utf8_lossy(&resp.body).chars().take(200).collect::<String>()
            ));
        }
        let dir = Json::parse(&String::from_utf8_lossy(&resp.body))
            .map_err(|e| format!("ACMEディレクトリの解析失敗: {e}"))?;
        let get = |k: &str| {
            dir.get(k)
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("ACMEディレクトリに {k} がありません"))
        };
        Ok(AcmeClient {
            directory_url: directory_url.to_string(),
            new_nonce: get("newNonce")?,
            new_account: get("newAccount")?,
            new_order: get("newOrder")?,
            nonce: resp.header("replay-nonce").map(|s| s.to_string()),
            account_url: None,
            key_pair,
            public_xy,
        })
    }

    fn jwk_json(&self) -> String {
        format!(
            "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":{},\"y\":{}}}",
            json_str(&crate::tls::base64url_encode(&self.public_xy.0)),
            json_str(&crate::tls::base64url_encode(&self.public_xy.1))
        )
    }

    fn thumbprint(&self) -> String {
        // RFC 7638: required members in lexicographic order.
        let canonical = self.jwk_json();
        crate::tls::base64url_encode(&Sha256::digest(canonical.as_bytes()))
    }

    fn ensure_account(&mut self, email: &str) -> Result<(), String> {
        // Reuse the persisted account URL for this directory when
        // present; the CA also returns the existing account when we
        // re-register with the same key.
        let account_file = account_url_path(&self.directory_url);
        if let Ok(url) = std::fs::read_to_string(&account_file) {
            let url = url.trim().to_string();
            if url.starts_with("http") {
                self.account_url = Some(url);
                return Ok(());
            }
        }
        let contact = if email.is_empty() {
            String::new()
        } else {
            format!(",\"contact\":[{}]", json_str(&format!("mailto:{email}")))
        };
        let payload = format!("{{\"termsOfServiceAgreed\":true{contact}}}");
        let (location, _account) = self.post(&self.new_account.clone(), Some(&payload))?;
        let url = location.ok_or("アカウントURLを取得できませんでした")?;
        let dir = data_dir().join("acme");
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(&account_file, format!("{url}\n"));
        crate::sys::sync_disks();
        self.account_url = Some(url);
        println!("[acme] account ready");
        Ok(())
    }

    fn fresh_nonce(&mut self) -> Result<String, String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let resp = http_request("HEAD", &self.new_nonce.clone(), &[], None)
            .map_err(|e| format!("nonce取得失敗: {e}"))?;
        resp.header("replay-nonce")
            .map(|s| s.to_string())
            .ok_or_else(|| "nonceを取得できませんでした".to_string())
    }

    /// Signed POST. payload None = POST-as-GET. Returns
    /// (Location header, parsed JSON body). Retries once on badNonce.
    fn post(&mut self, url: &str, payload: Option<&str>) -> Result<(Option<String>, Json), String> {
        for attempt in 0..2 {
            let nonce = self.fresh_nonce()?;
            let protected = if let Some(kid) = &self.account_url {
                format!(
                    "{{\"alg\":\"ES256\",\"kid\":{},\"nonce\":{},\"url\":{}}}",
                    json_str(kid),
                    json_str(&nonce),
                    json_str(url)
                )
            } else {
                format!(
                    "{{\"alg\":\"ES256\",\"jwk\":{},\"nonce\":{},\"url\":{}}}",
                    self.jwk_json(),
                    json_str(&nonce),
                    json_str(url)
                )
            };
            let payload_b64 = payload
                .map(|p| crate::tls::base64url_encode(p.as_bytes()))
                .unwrap_or_default();
            let protected_b64 = crate::tls::base64url_encode(protected.as_bytes());
            let signing_input = format!("{protected_b64}.{payload_b64}");
            let rng = SystemRandom::new();
            let signature = self
                .key_pair
                .sign(&rng, signing_input.as_bytes())
                .map_err(|_| "JWS署名に失敗しました".to_string())?;
            let body = format!(
                "{{\"protected\":{},\"payload\":{},\"signature\":{}}}",
                json_str(&protected_b64),
                json_str(&payload_b64),
                json_str(&crate::tls::base64url_encode(signature.as_ref()))
            );
            let resp = http_request(
                "POST",
                url,
                &[("Content-Type", "application/jose+json")],
                Some(body.as_bytes()),
            )
            .map_err(|e| format!("ACMEサーバー通信失敗: {e}"))?;
            if let Some(n) = resp.header("replay-nonce") {
                self.nonce = Some(n.to_string());
            }
            let text = String::from_utf8_lossy(&resp.body).into_owned();
            if resp.status >= 400 {
                if text.contains("badNonce") && attempt == 0 {
                    self.nonce = None;
                    continue;
                }
                return Err(acme_http_error(resp.status, &text));
            }
            let json = if text.trim().is_empty() {
                Json::Obj(Vec::new())
            } else {
                Json::parse(&text).map_err(|e| format!("ACME応答の解析失敗: {e}"))?
            };
            return Ok((resp.header("location").map(|s| s.to_string()), json));
        }
        Err("ACME通信に失敗しました（nonce）".into())
    }

    /// POST-as-GET expecting a PEM body (certificate download).
    fn post_pem(&mut self, url: &str) -> Result<String, String> {
        // Reuse post() plumbing but the body is PEM, not JSON: do a
        // signed request manually via a raw variant.
        for attempt in 0..2 {
            let nonce = self.fresh_nonce()?;
            let kid = self.account_url.clone().ok_or("アカウント未登録")?;
            let protected = format!(
                "{{\"alg\":\"ES256\",\"kid\":{},\"nonce\":{},\"url\":{}}}",
                json_str(&kid),
                json_str(&nonce),
                json_str(url)
            );
            let protected_b64 = crate::tls::base64url_encode(protected.as_bytes());
            let signing_input = format!("{protected_b64}.");
            let rng = SystemRandom::new();
            let signature = self
                .key_pair
                .sign(&rng, signing_input.as_bytes())
                .map_err(|_| "JWS署名に失敗しました".to_string())?;
            let body = format!(
                "{{\"protected\":{},\"payload\":\"\",\"signature\":{}}}",
                json_str(&protected_b64),
                json_str(&crate::tls::base64url_encode(signature.as_ref()))
            );
            let resp = http_request(
                "POST",
                url,
                &[
                    ("Content-Type", "application/jose+json"),
                    ("Accept", "application/pem-certificate-chain"),
                ],
                Some(body.as_bytes()),
            )
            .map_err(|e| format!("証明書ダウンロード失敗: {e}"))?;
            if let Some(n) = resp.header("replay-nonce") {
                self.nonce = Some(n.to_string());
            }
            let text = String::from_utf8_lossy(&resp.body).into_owned();
            if resp.status >= 400 {
                if text.contains("badNonce") && attempt == 0 {
                    self.nonce = None;
                    continue;
                }
                return Err(acme_http_error(resp.status, &text));
            }
            if !text.contains("BEGIN CERTIFICATE") {
                return Err("ダウンロードした証明書チェーンが不正です".into());
            }
            return Ok(text);
        }
        Err("証明書ダウンロードに失敗しました".into())
    }
}

fn acme_http_error(status: u16, body: &str) -> String {
    let detail = Json::parse(body)
        .ok()
        .and_then(|j| {
            let d = j.get("detail").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let t = j.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if d.is_empty() && t.is_empty() {
                None
            } else {
                Some(format!("{d} ({t})"))
            }
        })
        .unwrap_or_else(|| body.chars().take(300).collect());
    if status == 429 || detail.contains("rateLimited") || detail.contains("rate limit") {
        format!("Let's Encryptのレート制限に達しました。しばらく待ってから再試行してください（stagingでの事前確認がおすすめです）: {detail}")
    } else {
        format!("ACMEエラー HTTP {status}: {detail}")
    }
}

fn account_url_path(directory_url: &str) -> PathBuf {
    let hash = Sha256::digest(directory_url.as_bytes());
    let short: String = hash.iter().take(6).map(|b| format!("{b:02x}")).collect();
    data_dir().join("acme").join(format!("account-{short}.url"))
}

fn load_or_create_account_key() -> Result<(EcdsaKeyPair, (Vec<u8>, Vec<u8>)), String> {
    let dir = data_dir().join("acme");
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("account.key");
    let rng = SystemRandom::new();
    let der: Vec<u8> = if let Ok(existing) = std::fs::read(&path) {
        existing
    } else {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "アカウント鍵の生成に失敗しました".to_string())?;
        let der = pkcs8.as_ref().to_vec();
        let tmp = dir.join(".account.key.tmp");
        std::fs::write(&tmp, &der).map_err(|e| format!("アカウント鍵を保存できません: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, &path).map_err(|e| format!("アカウント鍵を保存できません: {e}"))?;
        crate::sys::sync_disks();
        der
    };
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng)
        .map_err(|_| "アカウント鍵を読み込めません".to_string())?;
    let public = key_pair.public_key().as_ref().to_vec();
    if public.len() != 65 || public[0] != 0x04 {
        return Err("アカウント公開鍵の形式が不正です".into());
    }
    Ok((key_pair, (public[1..33].to_vec(), public[33..65].to_vec())))
}

// -------------------------------------------------------- HTTP client ------

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Minimal HTTP/1.1 client for the ACME API (http for local test
/// servers, https with webpki roots for Let's Encrypt). Follows up
/// to 3 redirects for GET/HEAD.
fn http_request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<HttpResponse, String> {
    let mut url = url.to_string();
    for redirect in 0..=3 {
        let resp = http_request_once(method, &url, headers, body)?;
        if matches!(resp.status, 301 | 302 | 307 | 308) && method != "POST" && redirect < 3 {
            if let Some(loc) = resp.header("location") {
                url = resolve_redirect(&url, loc);
                continue;
            }
        }
        return Ok(resp);
    }
    Err("リダイレクトが多すぎます".into())
}

fn resolve_redirect(base: &str, loc: &str) -> String {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return loc.to_string();
    }
    if let Some((scheme, rest)) = base.split_once("://") {
        let authority = rest.split('/').next().unwrap_or("");
        if let Some(path) = loc.strip_prefix('/') {
            return format!("{scheme}://{authority}/{path}");
        }
        let dir = rest.rsplit_once('/').map(|(d, _)| d).unwrap_or(authority);
        return format!("{scheme}://{dir}/{loc}");
    }
    loc.to_string()
}

fn parse_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("対応していないURLです: {url}"));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, tail) = stripped.split_once(']').ok_or("URLが不正です")?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(if https { 443 } else { 80 });
        (h.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse().map_err(|_| "URLのポートが不正です")?)
    } else {
        (authority.to_string(), if https { 443 } else { 80 })
    };
    Ok((https, host, port, path))
}

fn http_request_once(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<HttpResponse, String> {
    let (https, host, port, path) = parse_url(url)?;
    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("名前解決失敗 ({host}): {e}。DNS設定を確認してください"))?
        .find(|a| a.is_ipv4())
        .ok_or_else(|| format!("{host} のIPv4アドレスが見つかりません"))?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(15))
        .map_err(|e| format!("接続失敗 ({host}:{port}): {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(30)));
    let _ = tcp.set_nodelay(true);

    trait ReadWrite: Read + Write {}
    impl<T: Read + Write> ReadWrite for T {}
    let mut stream: Box<dyn ReadWrite> = if https {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("TLS設定エラー: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| format!("サーバー名が不正です: {host}"))?;
        let conn = rustls::ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| format!("TLS接続設定失敗: {e}"))?;
        Box::new(rustls::StreamOwned::new(conn, tcp))
    } else {
        Box::new(tcp)
    };

    let host_header = if (https && port == 443) || (!https && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {USER_AGENT}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    for (name, value) in headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .and_then(|_| {
            if let Some(b) = body {
                stream.write_all(b)
            } else {
                Ok(())
            }
        })
        .and_then(|_| stream.flush())
        .map_err(|e| format!("送信失敗: {e}"))?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 4 * 1024 * 1024 {
                    return Err("ACME応答が大きすぎます".into());
                }
            }
            Err(e) => {
                if raw.is_empty() {
                    return Err(format!("受信失敗: {e}"));
                }
                break;
            }
        }
    }
    parse_http_response(&raw, method == "HEAD")
}

fn parse_http_response(raw: &[u8], head_only: bool) -> Result<HttpResponse, String> {
    let header_end = find_bytes(raw, b"\r\n\r\n")
        .map(|p| p + 4)
        .or_else(|| find_bytes(raw, b"\n\n").map(|p| p + 2))
        .ok_or("HTTP応答が不正です")?;
    let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let mut lines = head.lines();
    let status_line = lines.next().ok_or("HTTP応答が不正です")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("HTTPステータスを読み取れません")?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    let mut body = raw[header_end..].to_vec();
    if head_only {
        body.clear();
    } else if headers
        .iter()
        .any(|(n, v)| n == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"))
    {
        body = decode_chunked(&body).ok_or("chunked応答の解析失敗")?;
    } else if let Some(len) = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok())
    {
        body.truncate(len);
    }
    Ok(HttpResponse { status, headers, body })
}

fn decode_chunked(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let line_end = find_bytes(&data[pos..], b"\r\n")? + pos;
        let size_str = String::from_utf8_lossy(&data[pos..line_end]).into_owned();
        let size = usize::from_str_radix(size_str.trim().split(';').next()?, 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            break;
        }
        if pos + size > data.len() {
            return None;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2; // chunk + CRLF
    }
    Some(out)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------- JSON -----

#[derive(Clone, Debug)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&Vec<Json>> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }

    pub fn parse(text: &str) -> Result<Json, String> {
        let bytes = text.as_bytes();
        let mut pos = 0;
        let value = parse_value(bytes, &mut pos)?;
        skip_ws(bytes, &mut pos);
        if pos != bytes.len() {
            return Err("JSON末尾に余分なデータがあります".into());
        }
        Ok(value)
    }
}

fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && matches!(b[*pos], b' ' | b'\t' | b'\n' | b'\r') {
        *pos += 1;
    }
}

fn parse_value(b: &[u8], pos: &mut usize) -> Result<Json, String> {
    skip_ws(b, pos);
    match b.get(*pos) {
        Some(b'{') => {
            *pos += 1;
            let mut pairs = Vec::new();
            skip_ws(b, pos);
            if b.get(*pos) == Some(&b'}') {
                *pos += 1;
                return Ok(Json::Obj(pairs));
            }
            loop {
                skip_ws(b, pos);
                let key = match parse_value(b, pos)? {
                    Json::Str(s) => s,
                    _ => return Err("JSONオブジェクトのキーが文字列ではありません".into()),
                };
                skip_ws(b, pos);
                if b.get(*pos) != Some(&b':') {
                    return Err("JSONの ':' がありません".into());
                }
                *pos += 1;
                let value = parse_value(b, pos)?;
                pairs.push((key, value));
                skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b'}') => {
                        *pos += 1;
                        return Ok(Json::Obj(pairs));
                    }
                    _ => return Err("JSONオブジェクトが閉じていません".into()),
                }
            }
        }
        Some(b'[') => {
            *pos += 1;
            let mut items = Vec::new();
            skip_ws(b, pos);
            if b.get(*pos) == Some(&b']') {
                *pos += 1;
                return Ok(Json::Arr(items));
            }
            loop {
                items.push(parse_value(b, pos)?);
                skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b']') => {
                        *pos += 1;
                        return Ok(Json::Arr(items));
                    }
                    _ => return Err("JSON配列が閉じていません".into()),
                }
            }
        }
        Some(b'"') => Ok(Json::Str(parse_string(b, pos)?)),
        Some(b't') => expect_lit(b, pos, "true", Json::Bool(true)),
        Some(b'f') => expect_lit(b, pos, "false", Json::Bool(false)),
        Some(b'n') => expect_lit(b, pos, "null", Json::Null),
        Some(c) if *c == b'-' || c.is_ascii_digit() => {
            let start = *pos;
            while *pos < b.len()
                && matches!(b[*pos], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
            {
                *pos += 1;
            }
            let text = std::str::from_utf8(&b[start..*pos]).unwrap_or("0");
            text.parse::<f64>()
                .map(Json::Num)
                .map_err(|_| "JSON数値が不正です".to_string())
        }
        _ => Err("JSONの値が不正です".into()),
    }
}

fn expect_lit(b: &[u8], pos: &mut usize, lit: &str, value: Json) -> Result<Json, String> {
    if b[*pos..].starts_with(lit.as_bytes()) {
        *pos += lit.len();
        Ok(value)
    } else {
        Err("JSONリテラルが不正です".into())
    }
}

fn parse_string(b: &[u8], pos: &mut usize) -> Result<String, String> {
    if b.get(*pos) != Some(&b'"') {
        return Err("JSON文字列が不正です".into());
    }
    *pos += 1;
    let mut out = String::new();
    loop {
        let c = *b.get(*pos).ok_or("JSON文字列が閉じていません")?;
        *pos += 1;
        match c {
            b'"' => return Ok(out),
            b'\\' => {
                let esc = *b.get(*pos).ok_or("JSONエスケープが不正です")?;
                *pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = |b: &[u8], pos: &mut usize| -> Result<u32, String> {
                            if *pos + 4 > b.len() {
                                return Err("JSON \\u が不正です".into());
                            }
                            let s = std::str::from_utf8(&b[*pos..*pos + 4])
                                .map_err(|_| "JSON \\u が不正です".to_string())?;
                            *pos += 4;
                            u32::from_str_radix(s, 16)
                                .map_err(|_| "JSON \\u が不正です".to_string())
                        };
                        let mut code = hex(b, pos)?;
                        if (0xD800..0xDC00).contains(&code)
                            && b.get(*pos) == Some(&b'\\')
                            && b.get(*pos + 1) == Some(&b'u')
                        {
                            *pos += 2;
                            let low = hex(b, pos)?;
                            code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                        }
                        out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                    }
                    _ => return Err("JSONエスケープが不正です".into()),
                }
            }
            _ => {
                // Copy the full UTF-8 sequence.
                let start = *pos - 1;
                let mut end = *pos;
                while end < b.len() && (b[end] & 0xC0) == 0x80 {
                    end += 1;
                }
                out.push_str(&String::from_utf8_lossy(&b[start..end]));
                *pos = end;
            }
        }
    }
}

/// JSON string literal with escaping.
pub fn json_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
