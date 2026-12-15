//! Pure-Rust (rustls) Xiaomi Cloud QR login, STS redirect token capture,
//! RC4-drop1024 request signing, and BLE Mesh / MiBeacon bundle extraction.

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use protocols_core::cloud_rc4::{
    decrypt_b64, encrypt_b64, encrypt_params, sign_nonce, sign_nonce_bytes, signature,
};
use rand::RngCore;
use reqwest::blocking::Client;
use reqwest::header::{COOKIE, LOCATION, SET_COOKIE, USER_AGENT};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

pub use protocols_core::cloud_rc4::{
    decrypt_b64 as cloud_decrypt_b64, encrypt_b64 as cloud_encrypt_b64,
    encrypt_params as cloud_encrypt_params, sign_nonce as cloud_sign_nonce,
    sign_nonce_bytes as cloud_sign_nonce_bytes, signature as cloud_signature,
};

pub fn cloud_rc4_crypt(signed_nonce_b64: &str, data: &[u8]) -> Result<Vec<u8>> {
    let key = B64.decode(signed_nonce_b64.trim())?;
    Ok(mesh_core::crypto::rc4_drop(&key, 1024, data))
}

pub const CLOUD_REGIONS: &[&str] = &["cn", "de", "us", "ru", "sg", "in", "i2", "tw"];
pub const SID: &str = "xiaomiio";
pub const STS_CALLBACK: &str = "https://sts.api.io.mi.com/sts";
pub const ACCOUNT_BASE: &str = "https://account.xiaomi.com";
const JSON_PREFIX: &str = "&&&START&&&";
const MAX_QR_BYTES: usize = 256 * 1024;
const MAX_RESP_BYTES: usize = 2 * 1024 * 1024;
const MAX_CLOUD_URL_LEN: usize = 2048;
const MAX_STS_HOPS: usize = 6;

const ALLOWED_CLOUD_HOSTS: &[&str] = &[
    "account.xiaomi.com",
    "lp.account.xiaomi.com",
    "id.mi.com",
    "sts.api.io.mi.com",
    "api.io.mi.com",
    "de.api.io.mi.com",
    "us.api.io.mi.com",
    "ru.api.io.mi.com",
    "sg.api.io.mi.com",
    "in.api.io.mi.com",
    "i2.api.io.mi.com",
    "tw.api.io.mi.com",
];

const ALLOWED_CLOUD_SUFFIXES: &[&str] = &[
    "account.xiaomi.com",
    "id.mi.com",
    "api.io.mi.com",
    "fds.api.xiaomi.com",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionEndpoints {
    pub region: String,
    pub account_base: String,
    pub api_base: String,
}

impl RegionEndpoints {
    pub fn for_region(
        region: &str,
        account_base: Option<&str>,
        api_base: Option<&str>,
    ) -> Result<Self> {
        let r = region.trim().to_ascii_lowercase();
        let r = if r.is_empty() { "cn".to_string() } else { r };
        if !CLOUD_REGIONS.contains(&r.as_str()) {
            bail!("unsupported region {r}");
        }
        let default_api = if r == "cn" {
            "https://api.io.mi.com/app".to_string()
        } else {
            format!("https://{r}.api.io.mi.com/app")
        };
        Ok(Self {
            region: r,
            account_base: account_base.unwrap_or(ACCOUNT_BASE).trim_end_matches('/').to_string(),
            api_base: api_base.unwrap_or(&default_api).trim_end_matches('/').to_string(),
        })
    }

    pub fn allowed_origins(&self) -> Vec<(String, String, u16)> {
        let mut out = Vec::new();
        if self.account_base != ACCOUNT_BASE {
            if let Some(o) = origin_tuple(&self.account_base) {
                out.push(o);
            }
        }
        let def_api = if self.region == "cn" {
            "https://api.io.mi.com/app".to_string()
        } else {
            format!("https://{}.api.io.mi.com/app", self.region)
        };
        if self.api_base != def_api {
            if let Some(o) = origin_tuple(&self.api_base) {
                out.push(o);
            }
        }
        out
    }
}

pub fn origin_tuple(raw_url: &str) -> Option<(String, String, u16)> {
    let u = Url::parse(raw_url).ok()?;
    let scheme = u.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = u.host_str()?.trim().to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let port = u.port_or_known_default()?;
    Some((scheme, host, port))
}

fn valid_dns_label(lbl: &str) -> bool {
    let b = lbl.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    if !b[0].is_ascii_alphanumeric() || !b[b.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

pub fn is_allowed_cloud_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 || h.starts_with('.') || h.ends_with('.') {
        return false;
    }
    let stripped = h.trim_start_matches('[').trim_end_matches(']');
    if stripped.parse::<IpAddr>().is_ok() {
        return false;
    }
    if !h.split('.').all(valid_dns_label) {
        return false;
    }
    ALLOWED_CLOUD_HOSTS.contains(&h.as_str())
        || ALLOWED_CLOUD_SUFFIXES
            .iter()
            .any(|sfx| h == *sfx || h.ends_with(&format!(".{sfx}")))
}

pub fn validate_cloud_url(
    raw_url: &str,
    allowed_origins: &[(String, String, u16)],
) -> Result<String> {
    if raw_url.trim().is_empty() || raw_url.len() > MAX_CLOUD_URL_LEN {
        bail!("invalid or oversized cloud URL");
    }
    let parsed = Url::parse(raw_url).context("invalid cloud URL syntax")?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("blocked URL containing userinfo credentials");
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    let host = parsed.host_str().unwrap_or("").trim().to_ascii_lowercase();
    let port = parsed.port_or_known_default();
    if let (Some(eff_port), false) = (port, allowed_origins.is_empty()) {
        if (scheme == "http" || scheme == "https")
            && !host.is_empty()
            && allowed_origins
                .iter()
                .any(|(s, h, p)| s == &scheme && h == &host && *p == eff_port)
        {
            return Ok(raw_url.to_string());
        }
    }
    if scheme != "https" || (parsed.port().is_some() && parsed.port() != Some(443)) || !is_allowed_cloud_host(&host) {
        bail!("blocked untrusted Xiaomi cloud host: {host}");
    }
    Ok(raw_url.to_string())
}

pub fn make_nonce() -> String {
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mins = ((now_s / 60) as u32).to_be_bytes();
    let mut buf = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut buf[..8]);
    buf[8..12].copy_from_slice(&mins);
    B64.encode(buf)
}

pub fn random_mihome_user_agent() -> String {
    let mut rng = rand::thread_rng();
    let mut lower = [0u8; 12];
    rng.fill_bytes(&mut lower);
    let mut upper = [0u8; 13];
    rng.fill_bytes(&mut upper);
    let s1: String = lower.iter().map(|b| (b'a' + (b % 26)) as char).collect();
    let s2: String = upper.iter().map(|b| (b'A' + (b % 5)) as char).collect();
    format!("{s1}-{s2} APP/com.xiaomi.mihome APPV/10.5.201")
}

pub fn strip_json_prefix(text: &str) -> &str {
    let s = text.trim();
    s.strip_prefix(JSON_PREFIX).unwrap_or(s)
}

pub fn decrypt_response_json(signed_nonce: &str, raw_body: &[u8]) -> Result<Value> {
    let trimmed = std::str::from_utf8(raw_body)?.trim();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return Ok(serde_json::from_str(trimmed)?);
    }
    if let Some(stripped) = trimmed.strip_prefix(JSON_PREFIX) {
        return Ok(serde_json::from_str(stripped)?);
    }
    let plain = decrypt_b64(signed_nonce, trimmed.as_bytes())?;
    let plain_str = std::str::from_utf8(&plain)?;
    Ok(serde_json::from_str(strip_json_prefix(plain_str))?)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QrStartResult {
    pub region: String,
    pub endpoints: RegionEndpoints,
    pub user_agent: String,
    pub qr_image_url: String,
    pub qr_data_uri: String,
    pub login_url: String,
    pub lp: String,
}

fn build_http_client(timeout_secs: f64, no_redirect: bool) -> Result<Client> {
    let mut b = Client::builder()
        .timeout(Duration::from_secs_f64(timeout_secs.clamp(1.0, 60.0)))
        .cookie_store(true);
    if no_redirect {
        b = b.redirect(Policy::none());
    }
    Ok(b.build()?)
}

fn read_limited_bytes(mut resp: reqwest::blocking::Response, max_bytes: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = resp.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if out.len() + n > max_bytes {
            bail!("HTTP response size exceeded {max_bytes} bytes");
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

pub fn start_qr_login(
    region: &str,
    account_base: Option<&str>,
    api_base: Option<&str>,
) -> Result<QrStartResult> {
    let endpoints = RegionEndpoints::for_region(region, account_base, api_base)?;
    let ua = random_mihome_user_agent();
    let allowed = endpoints.allowed_origins();
    let dc_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut login_url_req = Url::parse(&format!("{}/longPolling/loginUrl", endpoints.account_base))?;
    login_url_req
        .query_pairs_mut()
        .append_pair("_qrsize", "240")
        .append_pair("qs", "%3Fsid%3Dxiaomiio%26_json%3Dtrue")
        .append_pair("callback", STS_CALLBACK)
        .append_pair("_hasLogo", "false")
        .append_pair("sid", SID)
        .append_pair("serviceParam", "")
        .append_pair("_locale", "zh_CN")
        .append_pair("_dc", &dc_ms.to_string());

    let client = build_http_client(12.0, false)?;
    let resp = client
        .get(login_url_req.as_str())
        .header(USER_AGENT, &ua)
        .send()?;
    if !resp.status().is_success() {
        bail!("HTTP {}", resp.status().as_u16());
    }
    let raw = read_limited_bytes(resp, MAX_RESP_BYTES)?;
    let txt = std::str::from_utf8(&raw)?;
    let body: Value = serde_json::from_str(strip_json_prefix(txt))?;
    let code = body.get("code").and_then(|v| v.as_i64()).unwrap_or(0);
    let lp_raw = body.get("lp").and_then(|v| v.as_str()).unwrap_or("");
    let login_raw = body.get("loginUrl").and_then(|v| v.as_str()).unwrap_or("");
    if code != 0 || lp_raw.is_empty() || login_raw.is_empty() {
        bail!("invalid loginUrl response code={code}");
    }

    let lp = validate_cloud_url(lp_raw, &allowed)?;
    let login_url = validate_cloud_url(login_raw, &allowed)?;

    let mut qr_image_url = body
        .get("qr")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut qr_data_uri = String::new();
    if !qr_image_url.is_empty() {
        if let Ok(valid_qr) = validate_cloud_url(&qr_image_url, &allowed) {
            qr_image_url = valid_qr.clone();
            if let Ok(qresp) = client
                .get(&valid_qr)
                .header(USER_AGENT, &ua)
                .timeout(Duration::from_secs(8))
                .send()
            {
                if qresp.status().is_success() {
                    if let Ok(img) = read_limited_bytes(qresp, MAX_QR_BYTES) {
                        if !img.is_empty() {
                            qr_data_uri = format!("data:image/png;base64,{}", B64.encode(img));
                        }
                    }
                }
            }
        } else {
            qr_image_url.clear();
        }
    }

    Ok(QrStartResult {
        region: endpoints.region.clone(),
        endpoints,
        user_agent: ua,
        qr_image_url,
        qr_data_uri,
        login_url,
        lp,
    })
}

fn valid_token_val(v: &str) -> bool {
    let s = v.trim().trim_matches('"');
    if s.len() < 4 {
        return false;
    }
    !matches!(s.to_ascii_lowercase().as_str(), "" | "expired" | "deleted" | "null" | "none")
}

fn extract_cookie_tokens_from_headers(headers: &reqwest::header::HeaderMap, source_host: &str, captured: &mut Vec<(String, String, String)>) {
    for val in headers.get_all(SET_COOKIE) {
        if let Ok(s) = val.to_str() {
            for part in s.split([';', ',']) {
                let p = part.trim();
                if let Some((name, raw_v)) = p.split_once('=') {
                    let n = name.trim();
                    let tv = raw_v.trim().trim_matches('"');
                    if (n == "serviceToken" || n == "yetAnotherServiceToken") && valid_token_val(tv) {
                        captured.push((source_host.to_string(), n.to_string(), tv.to_string()));
                    }
                }
            }
        }
    }
}

fn pick_best_service_token(captured: &[(String, String, String)], preferred_hosts: &[String]) -> Option<String> {
    let mut best: Option<(u8, usize, String)> = None;
    for (idx, (host, name, val)) in captured.iter().enumerate() {
        if !valid_token_val(val) {
            continue;
        }
        let h = host.trim().trim_start_matches('.').to_ascii_lowercase();
        let pref = preferred_hosts.iter().any(|p| !p.is_empty() && (h == *p || h.ends_with(&format!(".{p}"))));
        let is_st = name == "serviceToken";
        let tier = match (pref, is_st) {
            (true, true) => 4,
            (true, false) => 3,
            (false, true) => 2,
            (false, false) => 1,
        };
        let key = (tier, idx);
        if best.as_ref().is_none_or(|b| key > (b.0, b.1)) {
            best = Some((tier, idx, val.clone()));
        }
    }
    best.map(|b| b.2)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StsTokenResult {
    pub service_token: String,
    pub cookies: HashMap<String, String>,
}

pub fn finish_sts(
    location: &str,
    user_agent: &str,
    allowed_origins: &[(String, String, u16)],
    preferred_hosts: &[String],
) -> Result<StsTokenResult> {
    let client = build_http_client(12.0, true)?;
    let mut captured: Vec<(String, String, String)> = Vec::new();
    let mut jar: HashMap<String, String> = HashMap::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut current_url = validate_cloud_url(location, allowed_origins)?;

    for _ in 0..=MAX_STS_HOPS {
        if !visited.insert(current_url.clone()) {
            break;
        }
        let mut req = client.get(&current_url).header(USER_AGENT, user_agent);
        if !jar.is_empty() {
            let ck: String = jar
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            req = req.header(COOKIE, ck);
        }
        let resp = req.send()?;
        let status = resp.status();
        let host = Url::parse(&current_url)
            .ok()
            .and_then(|u| u.host_str().map(ToString::to_string))
            .unwrap_or_default();
        for c in resp.cookies() {
            let n = c.name().to_string();
            let v = c.value().to_string();
            if valid_token_val(&v) || n == "userId" || n == "cUserId" {
                jar.insert(n.clone(), v.clone());
            }
            if (n == "serviceToken" || n == "yetAnotherServiceToken") && valid_token_val(&v) {
                let chost = c.domain().unwrap_or(&host).to_string();
                captured.push((chost, n, v));
            }
        }
        extract_cookie_tokens_from_headers(resp.headers(), &host, &mut captured);

        if status.is_redirection() {
            if let Some(loc_val) = resp.headers().get(LOCATION).and_then(|h| h.to_str().ok()) {
                let base = Url::parse(&current_url)?;
                let joined = base.join(loc_val)?;
                current_url = validate_cloud_url(joined.as_str(), allowed_origins)?;
                continue;
            }
        }
        if let Some(tok) = pick_best_service_token(&captured, preferred_hosts) {
            return Ok(StsTokenResult {
                service_token: tok,
                cookies: jar,
            });
        }
        if let Ok(parsed) = Url::parse(&current_url) {
            if let Some((_, skip)) = parsed.query_pairs().find(|(k, _)| k == "skipUrl" || k == "skip_url") {
                if !skip.trim().is_empty() {
                    let joined = parsed.join(skip.trim())?;
                    let nxt = validate_cloud_url(joined.as_str(), allowed_origins)?;
                    if !visited.contains(&nxt) {
                        current_url = nxt;
                        continue;
                    }
                }
            }
        }
        break;
    }

    if let Some(tok) = pick_best_service_token(&captured, preferred_hosts) {
        return Ok(StsTokenResult {
            service_token: tok,
            cookies: jar,
        });
    }
    bail!("STS callback did not return serviceToken")
}

pub fn api_post_rc4(
    endpoints: &RegionEndpoints,
    user_agent: &str,
    user_id: &str,
    c_user_id: &str,
    ssecurity: &str,
    service_token: &str,
    path: &str,
    payload_json: &str,
    timeout_secs: f64,
) -> Result<Value> {
    let nonce = make_nonce();
    let (wire_params, sn) = encrypt_params(
        "POST",
        path,
        ssecurity,
        &nonce,
        &[("data".to_string(), payload_json.to_string())],
    )?;

    let mut form_pairs: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in wire_params {
        form_pairs.insert(k, v);
    }

    let mut cookies = Vec::new();
    if !user_id.is_empty() {
        cookies.push(format!("userId={user_id}"));
    }
    if !c_user_id.is_empty() {
        cookies.push(format!("cUserId={c_user_id}"));
    }
    cookies.push(format!("yetAnotherServiceToken={service_token}"));
    cookies.push(format!("serviceToken={service_token}"));
    cookies.push("locale=zh_CN".to_string());
    cookies.push("timezone=GMT+08:00".to_string());
    cookies.push("is_daylight=0".to_string());
    cookies.push("dst_offset=0".to_string());
    cookies.push("channel=MI_APP_STORE".to_string());
    let cookie_hdr = cookies.join("; ");

    let url = format!("{}{}", endpoints.api_base, path);
    validate_cloud_url(&url, &endpoints.allowed_origins())?;

    let client = build_http_client(timeout_secs, false)?;
    let resp = client
        .post(&url)
        .header(USER_AGENT, user_agent)
        .header("Accept-Encoding", "identity")
        .header("x-xiaomi-protocal-flag-cli", "PROTOCAL-HTTP2")
        .header("MIOT-ENCRYPT-ALGORITHM", "ENCRYPT-RC4")
        .header(COOKIE, cookie_hdr)
        .form(&form_pairs)
        .send()?;
    if !resp.status().is_success() {
        bail!("{path}: HTTP {}", resp.status().as_u16());
    }
    let raw = read_limited_bytes(resp, MAX_RESP_BYTES)?;
    let body = decrypt_response_json(&sn, &raw)?;
    let obj = body
        .as_object()
        .ok_or_else(|| anyhow!("{path}: unexpected non-object response"))?;
    let code = obj.get("code").and_then(|v| v.as_i64()).unwrap_or(0);
    if code != 0 {
        let msg = obj.get("message").and_then(|v| v.as_str()).unwrap_or("");
        bail!("{path}: cloud error {code} {msg}");
    }
    Ok(obj.get("result").cloned().unwrap_or(Value::Null))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LpPollOutcome {
    pub state: String, // pending | confirmed | expired | error
    pub location: String,
    pub ssecurity: String,
    pub user_id: String,
    pub c_user_id: String,
    pub notification_url: String,
    pub error: String,
}

pub fn poll_lp_once(
    lp_url: &str,
    user_agent: &str,
    allowed_origins: &[(String, String, u16)],
    timeout_secs: f64,
) -> LpPollOutcome {
    let Ok(url) = validate_cloud_url(lp_url, allowed_origins) else {
        return LpPollOutcome {
            state: "error".into(),
            location: "".into(),
            ssecurity: "".into(),
            user_id: "".into(),
            c_user_id: "".into(),
            notification_url: "".into(),
            error: "invalid lp url".into(),
        };
    };
    let Ok(client) = build_http_client(timeout_secs, false) else {
        return LpPollOutcome {
            state: "pending".into(),
            location: "".into(),
            ssecurity: "".into(),
            user_id: "".into(),
            c_user_id: "".into(),
            notification_url: "".into(),
            error: "".into(),
        };
    };
    let resp = match client.get(&url).header(USER_AGENT, user_agent).send() {
        Ok(r) => r,
        Err(e) => {
            let msg_low = e.to_string().to_ascii_lowercase();
            let transient = e.is_timeout()
                || msg_low.contains("closed")
                || msg_low.contains("reset")
                || msg_low.contains("broken pipe")
                || msg_low.contains("eof")
                || msg_low.contains("incomplete")
                || msg_low.contains("connection")
                || msg_low.contains("timed out");
            if transient {
                return LpPollOutcome {
                    state: "pending".into(),
                    location: "".into(),
                    ssecurity: "".into(),
                    user_id: "".into(),
                    c_user_id: "".into(),
                    notification_url: "".into(),
                    error: "".into(),
                };
            }
            return LpPollOutcome {
                state: "error".into(),
                location: "".into(),
                ssecurity: "".into(),
                user_id: "".into(),
                c_user_id: "".into(),
                notification_url: "".into(),
                error: e.to_string(),
            };
        }
    };
    let status = resp.status().as_u16();
    if matches!(status, 404 | 410) {
        return LpPollOutcome {
            state: "expired".into(),
            location: "".into(),
            ssecurity: "".into(),
            user_id: "".into(),
            c_user_id: "".into(),
            notification_url: "".into(),
            error: format!("HTTP {status}"),
        };
    }
    if matches!(status, 408 | 502 | 504) {
        return LpPollOutcome {
            state: "pending".into(),
            location: "".into(),
            ssecurity: "".into(),
            user_id: "".into(),
            c_user_id: "".into(),
            notification_url: "".into(),
            error: "".into(),
        };
    }
    if status != 200 {
        return LpPollOutcome {
            state: "error".into(),
            location: "".into(),
            ssecurity: "".into(),
            user_id: "".into(),
            c_user_id: "".into(),
            notification_url: "".into(),
            error: format!("HTTP {status}"),
        };
    }
    let Ok(raw) = read_limited_bytes(resp, MAX_RESP_BYTES) else {
        return LpPollOutcome {
            state: "error".into(),
            location: "".into(),
            ssecurity: "".into(),
            user_id: "".into(),
            c_user_id: "".into(),
            notification_url: "".into(),
            error: "response too large".into(),
        };
    };
    let Ok(txt) = std::str::from_utf8(&raw) else {
        return LpPollOutcome {
            state: "error".into(),
            location: "".into(),
            ssecurity: "".into(),
            user_id: "".into(),
            c_user_id: "".into(),
            notification_url: "".into(),
            error: "invalid utf8".into(),
        };
    };
    let body: Value = match serde_json::from_str(strip_json_prefix(txt)) {
        Ok(v) => v,
        Err(e) => {
            return LpPollOutcome {
                state: "error".into(),
                location: "".into(),
                ssecurity: "".into(),
                user_id: "".into(),
                c_user_id: "".into(),
                notification_url: "".into(),
                error: e.to_string(),
            };
        }
    };
    let notif = body.get("notificationUrl").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if !notif.is_empty() {
        return LpPollOutcome {
            state: "error".into(),
            location: "".into(),
            ssecurity: "".into(),
            user_id: "".into(),
            c_user_id: "".into(),
            notification_url: notif.clone(),
            error: format!("小米账号触发安全验证，请先在浏览器打开链接完成验证或登录 account.xiaomi.com 解除风控后重试：{notif}"),
        };
    }
    let code = body.get("code").and_then(|v| v.as_i64()).unwrap_or(0);
    if code != 0 {
        let desc = body.get("desc").or_else(|| body.get("description")).and_then(|v| v.as_str()).unwrap_or("").trim();
        let low = desc.to_ascii_lowercase();
        let st = if matches!(code, 70016 | 87001 | 10002) || low.contains("timeout") || low.contains("expired") {
            "expired"
        } else {
            "error"
        };
        return LpPollOutcome {
            state: st.into(),
            location: "".into(),
            ssecurity: "".into(),
            user_id: "".into(),
            c_user_id: "".into(),
            notification_url: "".into(),
            error: format!("code={code} {desc}"),
        };
    }
    let loc = body.get("location").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let ssec = body.get("ssecurity").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if loc.is_empty() || ssec.is_empty() {
        return LpPollOutcome {
            state: "pending".into(),
            location: "".into(),
            ssecurity: "".into(),
            user_id: "".into(),
            c_user_id: "".into(),
            notification_url: "".into(),
            error: "".into(),
        };
    }
    let uid = body
        .get("userId")
        .map(|v| match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        })
        .unwrap_or_default();
    let cuid = body
        .get("cUserId")
        .map(|v| match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        })
        .unwrap_or_default();
    LpPollOutcome {
        state: "confirmed".into(),
        location: loc,
        ssecurity: ssec,
        user_id: uid,
        c_user_id: cuid,
        notification_url: "".into(),
        error: "".into(),
    }
}

pub fn encrypt_params_map(
    method: &str,
    path: &str,
    ssecurity: &str,
    nonce: &str,
    params: Vec<(String, String)>,
) -> Result<(BTreeMap<String, String>, String)> {
    let (vec_pairs, sn) = encrypt_params(method, path, ssecurity, nonce, &params)?;
    let mut map = BTreeMap::new();
    for (k, v) in vec_pairs {
        map.insert(k, v);
    }
    Ok((map, sn))
}

#[allow(dead_code)]
fn _keep_exports_used() {
    let _ = (sign_nonce, signature, encrypt_b64, sign_nonce_bytes, Map::new());
}
