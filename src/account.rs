//! 账号凭据形状、公开视图、稳定身份与凭据 JSON 导入。
//!
//! secret 字段：
//!   accessToken / refreshToken / expiresAt / dpopJwk
//!   deviceSalt / installId / timezone / platform / arch / deviceLabel /
//!   fingerprint / quality / machineIdentity
//!   userId / name / email（用于展示）
//!
//! 稳定身份绑定 DPoP 公钥（每账号唯一且永不轮换），不会因 refresh token 轮换而改变。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};
use base64::Engine;

use crate::config::{self, PROVIDER_ID};
use crate::crypto::{sha256_hex, text};
use crate::dpop::Jwk;
use crate::identity;

pub fn current() -> Result<Value> {
    let record = sdk::account()?;
    if record["provider"].as_str() != Some(PROVIDER_ID) {
        return Err(Error::http(409, "当前账号不属于 FreeCode 提供商"));
    }
    if !record["secret"].is_object() {
        return Err(Error::http(401, "FreeCode 账号缺少凭据，请重新登录"));
    }
    Ok(record)
}

pub fn access_token(secret: &Value) -> String {
    text(secret, &["accessToken", "access_token"])
}

pub fn refresh_token(secret: &Value) -> Result<String> {
    let token = text(secret, &["refreshToken", "refresh_token", "refresh"]);
    if token.is_empty() || token.len() > 8192 || !token.is_ascii() || token.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err(Error::http(401, "FreeCode 账号缺少有效的 refresh token，请重新登录"));
    }
    Ok(token)
}

pub fn expires_at(secret: &Value) -> i64 {
    secret["expiresAt"]
        .as_i64()
        .or_else(|| secret["expiresAt"].as_u64().and_then(|v| i64::try_from(v).ok()))
        .unwrap_or(0)
}

pub fn jwk(secret: &Value) -> Result<Jwk> {
    let value = secret
        .get("dpopJwk")
        .or_else(|| secret.get("dpop_jwk"))
        .or_else(|| secret.get("jwk"))
        .ok_or_else(|| Error::http(400, "FreeCode 账号缺少 DPoP 私钥，请重新登录或重新导入凭据"))?;
    Jwk::from_trusted_value(value)
}

pub fn machine_identity(secret: &Value) -> Result<String> {
    let mut encoded = text(secret, &["machineIdentity", "machine_identity"]);
    if encoded.is_empty() {
        return Err(Error::http(400, "FreeCode 账号缺少设备身份，请重新登录"));
    }
    // 上游实际校验的是机器身份里的 c.os_machine 组件（真实设备标识的哈希）。
    // 用户可在设置里填 deviceOsMachine / deviceMachineId 复用官方桌面端已登记的设备，
    // 这里在请求时动态覆盖，无需让已有账号重新登录。
    let os_machine = config::effective_os_machine();
    if let Some(bytes) = crate::crypto::b64url_decode(&encoded) {
        if let Ok(mut value) = serde_json::from_slice::<Value>(&bytes) {
            if value["c"].is_object() {
                value["c"]["os_machine"] = json!(os_machine);
                if let Ok(patched) = serde_json::to_string(&value) {
                    encoded = crate::crypto::b64url(patched.as_bytes());
                }
            }
        }
    }
    Ok(encoded)
}

pub fn account_identity(secret: &Value) -> Result<String> {
    let key = jwk(secret)?;
    let digest = sha256_hex(&format!("{}.{}", key.x, key.y));
    Ok(format!("freecode:{}", &digest[..32]))
}

pub fn identity_for(secret: &Value) -> Result<String> {
    account_identity(secret)
}

pub fn tail(text_value: &str, count: usize) -> String {
    let chars: Vec<char> = text_value.chars().collect();
    chars[chars.len().saturating_sub(count)..].iter().collect()
}

pub fn view(secret: &Value) -> Value {
    let user_id = text(secret, &["userId", "uid", "user_id"]);
    let email = text(secret, &["email"]);
    let name = text(secret, &["name"]);
    let display = if !email.is_empty() {
        email.clone()
    } else if !name.is_empty() {
        name.clone()
    } else if !user_id.is_empty() {
        format!("FreeCode {}", tail(&user_id, 8))
    } else {
        "FreeCode 账号".to_string()
    };
    let refresh_ok = !text(secret, &["refreshToken", "refresh_token", "refresh"]).is_empty();
    let access_ok = !access_token(secret).is_empty();
    json!({
        "name": display,
        "uid": user_id,
        "userId": user_id,
        "email": email,
        "hasAccessToken": access_ok,
        "hasRefreshToken": refresh_ok,
        "canRefresh": refresh_ok && secret.get("dpopJwk").is_some(),
        "needsRelogin": false
    })
}

pub fn expires_within(secret: &Value, lead_ms: i64) -> bool {
    let expires = expires_at(secret);
    let now = sdk::now();
    expires <= 0 || expires.saturating_sub(now) <= lead_ms.max(0)
}

pub fn update_secret(expect: &Value, secret: &Value) -> Result<bool> {
    let reply = sdk::host(
        "account.update",
        json!({ "expect": expect, "secret": secret, "public": view(secret) }),
    )?;
    Ok(reply["updated"].as_bool() == Some(true))
}

pub fn mark_relogin(secret: &Value, reason: &str) {
    let mut public = view(secret);
    public["needsRelogin"] = json!(true);
    public["needsReloginReason"] = json!(reason);
    let _ = sdk::host(
        "account.update",
        json!({ "expect": secret, "secret": secret, "public": public }),
    );
}

/// 从导入的 JSON 中提取凭据材料。
fn flattened(payload: &Value) -> Value {
    // 兼容 FreeCode2API 网关的 state.json：{"accounts":[{refreshToken,dpopJwk,...}]}
    // 以及账号数组本身。
    if let Some(first) = payload.as_array().and_then(|items| items.first()) {
        if first.is_object() {
            return flattened(first);
        }
    }
    if let Some(first) = payload
        .get("accounts")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
    {
        if first.is_object() {
            return flattened(first);
        }
    }
    if let Some(secret) = payload.get("secret").filter(|value| value.is_object()) {
        return secret.clone();
    }
    if let Some(inner) = payload.get("credentials").filter(|value| value.is_object()) {
        return inner.clone();
    }
    payload.clone()
}

fn parse_json_text(raw: &str) -> Result<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::http(400, "导入内容为空，请粘贴包含 refreshToken 与 dpopJwk 的 JSON"));
    }
    serde_json::from_str::<Value>(trimmed)
        .or_else(|_| serde_json::from_str::<Value>(raw))
        .map_err(|_| Error::http(400, "导入内容不是有效的 JSON 凭据"))
}

fn import_payload(params: &Value) -> Result<Value> {
    let source = &params["source"];
    match source["kind"].as_str() {
        Some("manual") => {
            let payload = &source["payload"];
            if let Some(index) = payload.get("methodIndex").and_then(Value::as_u64) {
                if index == 0 {
                    return Err(Error::http(400, "请使用设备码登录添加账号，或选择「导入凭据 JSON」"));
                }
                if index != 1 {
                    return Err(Error::http(400, "FreeCode 登录方式已变化，请重新选择"));
                }
            }
            // 宿主把声明式表单字段放在 payload.inputs 里，先解包再读取 credentialJson。
            let inputs = payload
                .get("inputs")
                .filter(|value| value.is_object())
                .unwrap_or(payload);
            if let Some(raw) = inputs.get("credentialJson").and_then(Value::as_str) {
                return parse_json_text(raw);
            }
            if let Some(raw) = inputs.get("credentialText").and_then(Value::as_str) {
                return parse_json_text(raw);
            }
            if let Some(raw) = inputs.as_str() {
                return parse_json_text(raw);
            }
            if inputs.is_object() {
                return Ok(inputs.clone());
            }
            Err(Error::http(400, "FreeCode 请粘贴包含 refreshToken 与 dpopJwk 的 JSON"))
        }
        Some("file_text") => {
            let raw = source["content"].as_str().unwrap_or("");
            if raw.len() > 512 * 1024 {
                return Err(Error::http(400, "FreeCode 凭据文件超过大小限制"));
            }
            parse_json_text(raw)
        }
        Some("file_base64") => {
            let raw = source["content"].as_str().unwrap_or("");
            if raw.len() > 768 * 1024 {
                return Err(Error::http(400, "FreeCode 凭据文件超过大小限制"));
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(raw)
                .map_err(|_| Error::http(400, "FreeCode 凭据文件不是有效 base64"))?;
            let text = String::from_utf8(bytes).map_err(|_| Error::http(400, "FreeCode 凭据文件不是 UTF-8 文本"))?;
            parse_json_text(&text)
        }
        Some("desktop") => Err(Error::http(400, "FreeCode 不支持导入桌面端登录态，请使用设备码登录")),
        _ => Err(Error::http(400, "FreeCode 请使用设备码登录或导入凭据 JSON")),
    }
}

fn extract_identity(payload: &Value) -> Result<Value> {
    let source = payload
        .get("profile")
        .filter(|value| value.is_object())
        .unwrap_or(payload);
    let candidate = json!({
        "deviceSalt": text(source, &["deviceSalt", "device_salt"]),
        "installId": text(source, &["installId", "install_id"]),
        "timezone": text(source, &["timezone"]),
        "platform": text(source, &["platform"]),
        "arch": text(source, &["arch"]),
        "deviceLabel": text(source, &["deviceLabel", "device_label"]),
        "fingerprint": text(source, &["fingerprint"]),
        "quality": text(source, &["quality"]),
        "machineIdentity": text(source, &["machineIdentity", "machine_identity"])
    });
    let mut candidate = candidate;
    if source != payload {
        for key in [
            "deviceSalt",
            "installId",
            "timezone",
            "platform",
            "arch",
            "deviceLabel",
            "fingerprint",
            "quality",
            "machineIdentity",
        ] {
            if text(&candidate, &[key]).is_empty() {
                let fallback = text(payload, &[key]);
                if !fallback.is_empty() {
                    candidate[key] = json!(fallback);
                }
            }
        }
    }
    if identity::usable(&candidate) {
        let mut identity = candidate;
        if text(&identity, &["timezone"]).is_empty() {
            identity["timezone"] = json!(config::timezone());
        }
        return Ok(identity);
    }
    identity::generate()
}

/// `account.normalize`：导入包含 refreshToken + dpopJwk 的 JSON 并在线校验。
pub fn normalize(params: &Value) -> Result<Value> {
    let payload = import_payload(params)?;
    let payload = flattened(&payload);
    let refresh = text(&payload, &["refreshToken", "refresh_token", "refresh"]);
    if refresh.is_empty() {
        return Err(Error::http(400, "FreeCode 凭据 JSON 缺少 refreshToken"));
    }
    let jwk_value = payload
        .get("dpopJwk")
        .or_else(|| payload.get("dpop_jwk"))
        .or_else(|| payload.get("dpopPrivateJwk"))
        .or_else(|| payload.get("dpop_private_jwk"))
        .or_else(|| payload.get("jwk"))
        .or_else(|| payload.get("dpopKeyPair").filter(|value| value.is_object()))
        .or_else(|| {
            payload
                .get("dpopKeyPair")
                .and_then(|pair| pair.get("privateKeyJwk").or_else(|| pair.get("private_key_jwk")))
        })
        .ok_or_else(|| Error::http(400, "FreeCode 凭据 JSON 缺少 dpopJwk（EC P-256 私钥）"))?
        .clone();
    let key = Jwk::from_value(&jwk_value)?;
    let identity = extract_identity(&payload)?;
    let version = config::client_version();
    let mut preliminary = json!({
        "refreshToken": refresh,
        "accessToken": "",
        "expiresAt": 0,
        "dpopJwk": key.to_value()
    });
    identity::copy_fields(&mut preliminary, &identity);
    for name in ["userId", "uid", "email", "name"] {
        let value = text(&payload, &[name]);
        if !value.is_empty() {
            preliminary[name] = json!(value);
        }
    }
    // 用一次 refresh 校验 refresh token 与 DPoP 私钥，同时拿到新 access token。
    let mut secret = crate::client::refresh_secret(&preliminary, &version)?;
    // get-session 同时完成设备登记；非 401 的失败不阻塞导入，首个对话会再登记。
    if let Ok(user) = crate::client::session_with_secret(&secret, &version) {
        if !user.user_id.is_empty() {
            secret["userId"] = json!(user.user_id);
        }
        if !user.name.is_empty() {
            secret["name"] = json!(user.name);
        }
        if !user.email.is_empty() {
            secret["email"] = json!(user.email);
        }
    }
    let account = json!({
        "identity": account_identity(&secret)?,
        "public": view(&secret),
        "secret": secret,
        "desktop": false
    });
    Ok(account)
}

pub fn ensure_identity(secret: &mut Value) -> Result<()> {
    if identity::usable(secret) {
        if text(secret, &["timezone"]).is_empty() {
            secret["timezone"] = json!(config::timezone());
        }
        return Ok(());
    }
    let generated = identity::generate()?;
    identity::copy_fields(secret, &generated);
    Ok(())
}

pub fn error_for_missing() -> Error {
    Error::http(401, "FreeCode 账号登录已失效，请重新登录")
}
