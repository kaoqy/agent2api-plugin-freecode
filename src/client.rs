//! freecode 上游客户端：客户端标识头、DPoP 自证、access token 自动续期、
//! 401 刷新重试与 403 `device_verification_required` 设备登记重试。

use agent2api_wasm_sdk::{self as sdk, http, json, Error, Result, Value};

use crate::account;
use crate::config;
use crate::crypto::text;
use crate::dpop::Jwk;
use crate::errors;

pub struct SessionUser {
    pub user_id: String,
    pub name: String,
    pub email: String,
}

fn platform_defaults(platform: &str) -> (&'static str, &'static str) {
    match platform {
        "darwin" => ("arm64", "Free Code on macOS"),
        "linux" => ("x64", "Free Code on Linux"),
        _ => ("x64", "Free Code on Windows"),
    }
}

pub(crate) fn client_headers(
    secret: &Value,
    version: &str,
    surface: Option<&str>,
    conversation: Option<(&str, i64)>,
) -> Result<Value> {
    let platform = text(secret, &["platform"]);
    let platform = if matches!(platform.as_str(), "win32" | "darwin" | "linux") {
        platform
    } else {
        "win32".to_string()
    };
    let (default_arch, default_label) = platform_defaults(&platform);
    let arch = {
        let value = text(secret, &["arch"]);
        if matches!(value.as_str(), "x64" | "arm64" | "ia32") {
            value
        } else {
            default_arch.to_string()
        }
    };
    let label = {
        let value = text(secret, &["deviceLabel", "device_label"]);
        if value.is_empty() {
            default_label.to_string()
        } else {
            value
        }
    };
    let timezone = {
        let value = text(secret, &["timezone"]);
        if value.is_empty() {
            config::timezone()
        } else {
            value
        }
    };
    let install = text(secret, &["installId", "install_id"]);
    let identity = account::machine_identity(secret)?;
    let mut headers = json!({
        "user-agent": format!("FreeCode/{version}"),
        "x-freecode-version": version,
        "x-freecode-platform": platform,
        "x-freecode-architecture": arch,
        "x-freecode-device-label": label,
        "x-freecode-timezone": timezone,
        "x-freecode-installation": install,
        "x-freecode-machine-identity": identity,
        "accept": "application/json"
    });
    if let Some(surface) = surface {
        headers["x-freecode-surface"] = json!(surface);
    }
    if let Some((id, created_at)) = conversation {
        if !id.is_empty() && created_at > 0 {
            headers["x-freecode-conversation"] = json!(id);
            headers["x-freecode-conversation-created-at"] = json!(created_at.to_string());
        }
    }
    Ok(headers)
}

fn add_auth(headers: Value, secret: &Value, method: &str, url: &str) -> Result<Value> {
    let mut headers = headers;
    let access = account::access_token(secret);
    if access.is_empty() {
        return Err(Error::http(401, "FreeCode 账号缺少 access token，请重新登录"));
    }
    let proof = account::jwk(secret)?.proof(method, url, Some(&access))?;
    headers["authorization"] = json!(format!("DPoP {access}"));
    headers["dpop"] = json!(proof);
    Ok(headers)
}

fn auth_headers(
    secret: &Value,
    version: &str,
    method: &str,
    url: &str,
    surface: Option<&str>,
    conversation: Option<(&str, i64)>,
) -> Result<Value> {
    let headers = client_headers(secret, version, surface, conversation)?;
    add_auth(headers, secret, method, url)
}

pub(crate) fn form_value(value: &str) -> String {
    form_encode(value)
}

pub(crate) fn with_json_headers(mut headers: Value) -> Value {
    if let Some(object) = headers.as_object_mut() {
        object.insert("content-type".into(), json!("application/json"));
    }
    headers
}

pub(crate) fn public_headers(identity: &Value, version: &str) -> Result<Value> {
    client_headers(identity, version, None, None)
}

fn merge_headers(mut base: Value, extra: &Value) -> Value {
    if let (Some(base), Some(extra)) = (base.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            base.insert(key.to_ascii_lowercase(), value.clone());
        }
    }
    base
}

fn form_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn body_json(response: http::Response, limit: usize) -> Result<(u16, Value)> {
    let status = response.status;
    let bytes = response.bytes(limit)?;
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null)
    };
    Ok((status, value))
}

pub(crate) fn token_form_request(url: &str, form: &str, jwk: &Jwk, secret: &Value, version: &str) -> Result<http::Response> {
    let headers = client_headers(secret, version, None, None)?;
    let proof = jwk.proof("POST", url, None)?;
    let headers = merge_headers(
        headers,
        &json!({
            "content-type": "application/x-www-form-urlencoded",
            "accept": "application/json",
            "dpop": proof
        }),
    );
    http::open_raw_timeout("POST", url, headers, Some(form.as_bytes()), 30_000)
}

/// 用 refresh token 换一对新令牌（refresh token 会轮换）。纯网络操作，不写账号。
pub fn refresh_secret(secret: &Value, version: &str) -> Result<Value> {
    let refresh = account::refresh_token(secret)?;
    let jwk = account::jwk(secret)?;
    let form = format!(
        "grant_type={}&refresh_token={}&client_id={}",
        form_encode(config::GRANT_REFRESH),
        form_encode(&refresh),
        form_encode(config::CLIENT_ID)
    );
    let response = token_form_request(config::TOKEN_URL, &form, &jwk, secret, version)?;
    let (status, body) = body_json(response, 1024 * 1024)?;
    if !(200..300).contains(&status) {
        let (code, message) = errors::parse_body(&body);
        let message = errors::redact(message, &[&refresh]);
        if status == 401 || matches!(code.as_str(), "invalid_grant" | "invalid_token" | "invalid_dpop_proof" | "access_denied") {
            return Err(Error::http(401, "FreeCode 登录已失效（refresh token 被拒绝），请重新登录")
                .with_code("auth_expired"));
        }
        return Err(errors::operation("FreeCode token 续期", status, &code, &message));
    }
    let access = text(&body, &["access_token"]);
    if access.is_empty() || access.len() > 8192 || !access.is_ascii() {
        return Err(Error::http(502, "FreeCode token 续期响应缺少有效的 access_token"));
    }
    let rotated = {
        let value = text(&body, &["refresh_token"]);
        if value.is_empty() { refresh } else { value }
    };
    let expires_in = body["expires_in"]
        .as_i64()
        .or_else(|| body["expires_in"].as_str().and_then(|text| text.trim().parse().ok()))
        .unwrap_or(1800)
        .clamp(60, 86_400);
    let mut next = secret.clone();
    next["accessToken"] = json!(access);
    next["refreshToken"] = json!(rotated);
    next["expiresAt"] = json!(sdk::now().saturating_add(expires_in.saturating_mul(1000)));
    Ok(next)
}

fn fresh(secret: &Value, lead_ms: i64) -> bool {
    !account::access_token(secret).is_empty() && !account::expires_within(secret, lead_ms)
}

/// 确保当前账号有可用 access token；需要时在账号锁内续期并 CAS 写回。
pub fn ensure_account_access(force: bool) -> Result<Value> {
    let record = account::current()?;
    let secret = record["secret"].clone();
    if !force && fresh(&secret, 60_000) {
        return Ok(secret);
    }
    let _lock = sdk::AccountLock::acquire()?;
    let record = account::current()?;
    let latest = record["secret"].clone();
    if !force && fresh(&latest, 60_000) {
        return Ok(latest);
    }
    let version = config::client_version();
    let refreshed = match refresh_secret(&latest, &version) {
        Ok(value) => value,
        Err(error) => {
            if error.status == Some(401) || error.code.as_deref() == Some("auth_expired") {
                account::mark_relogin(&latest, "refresh token 已失效，请重新登录");
            }
            return Err(error);
        }
    };
    if account::update_secret(&latest, &refreshed)? {
        return Ok(refreshed);
    }
    // CAS 失败：另一个并发调用可能已经续期。只接受确实新鲜的最新凭据。
    let record = account::current()?;
    let current = record["secret"].clone();
    if fresh(&current, 30_000) {
        return Ok(current);
    }
    Err(Error::http(409, "FreeCode 账号凭据在续期期间发生变化，请重试").with_code("account_changed"))
}

pub fn expiring(params: &Value) -> Result<bool> {
    let record = account::current()?;
    let lead = sdk::expiring_lead(params, 60_000);
    Ok(account::expires_within(&record["secret"], lead))
}

pub fn session_with_secret(secret: &Value, version: &str) -> Result<SessionUser> {
    let headers = auth_headers(secret, version, "GET", config::SESSION_URL, Some("desktop"), None)?;
    let response = http::open_timeout("GET", config::SESSION_URL, headers, None, 30_000)?;
    let (status, body) = body_json(response, 1024 * 1024)?;
    if !(200..300).contains(&status) {
        let (code, message) = errors::parse_body(&body);
        if status == 401 {
            return Err(Error::http(401, "FreeCode 会话校验失败：access token 已失效").with_code("auth_expired"));
        }
        return Err(errors::operation("FreeCode 会话校验", status, &code, &message));
    }
    let user_id = text(&body["user"], &["id"]);
    if user_id.is_empty() {
        return Err(Error::http(502, "FreeCode 会话响应缺少用户信息"));
    }
    Ok(SessionUser {
        user_id,
        name: text(&body["user"], &["name"]),
        email: text(&body["user"], &["email"]),
    })
}

/// 请求体：JSON 值（宿主序列化）或已编码好的原始字节（如 gzip 正文）。
enum Payload<'a> {
    Json(Option<&'a Value>),
    Raw(Option<&'a [u8]>),
}

impl<'a> Payload<'a> {
    fn open(&self, method: &str, url: &str, headers: Value, timeout_ms: u64) -> Result<http::Response> {
        match self {
            Payload::Json(body) => http::open_timeout(method, url, headers, *body, timeout_ms),
            Payload::Raw(body) => http::open_raw_timeout(method, url, headers, *body, timeout_ms),
        }
    }
}

/// 账号上下文请求：自带 401 刷新重试与 403 设备登记重试。
pub fn send_account(
    method: &str,
    url: &str,
    extra: Value,
    body: Option<&Value>,
    surface: Option<&str>,
    conversation: Option<(&str, i64)>,
    timeout_ms: u64,
) -> Result<http::Response> {
    send_account_payload(method, url, extra, Payload::Json(body), surface, conversation, timeout_ms)
}

/// 同 [`send_account`]，但请求体是调用方已编码好的原始字节（gzip 等）。
pub fn send_account_raw(
    method: &str,
    url: &str,
    extra: Value,
    body: Option<&[u8]>,
    surface: Option<&str>,
    conversation: Option<(&str, i64)>,
    timeout_ms: u64,
) -> Result<http::Response> {
    send_account_payload(method, url, extra, Payload::Raw(body), surface, conversation, timeout_ms)
}

fn send_account_payload(
    method: &str,
    url: &str,
    extra: Value,
    body: Payload<'_>,
    surface: Option<&str>,
    conversation: Option<(&str, i64)>,
    timeout_ms: u64,
) -> Result<http::Response> {
    let version = config::client_version();
    let mut secret = ensure_account_access(false)?;
    let mut attempt = 0;
    loop {
        attempt += 1;
        let headers = auth_headers(&secret, &version, method, url, surface, conversation)?;
        let headers = merge_headers(headers, &extra);
        let response = body.open(method, url, headers, timeout_ms)?;
        if response.status == 401 && attempt == 1 {
            secret = ensure_account_access(true)?;
            continue;
        }
        if response.status == 403 && attempt == 1 {
            let status = response.status;
            let bytes = response.bytes(1024 * 1024).unwrap_or_default();
            let value = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
            let (code, _) = errors::parse_body(&value);
            if errors::is_device_verification(&code) {
                // 用同一份设备身份调 get-session 登记设备后重试一次。
                let _ = session_with_secret(&secret, &version);
                continue;
            }
            // 不是设备登记问题：把已读取的响应体包装成错误返回。
            return Err(errors::upstream(status, &value, &version));
        }
        return Ok(response);
    }
}
