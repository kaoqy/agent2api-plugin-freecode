//! 上游错误解析与脱敏。freecode 的错误体既可能是 OAuth 风格的
//! `{"error":"authorization_pending"}`，也可能是 `{"error":{"code","message"}}`
//! 或 `{"code","message"}`；统一抽出 code / message，再把令牌等秘密抹掉。

use agent2api_wasm_sdk::{json, Error, Result, Value};

use crate::config::DEFAULT_CLIENT_VERSION;

pub fn local(message: impl Into<String>) -> Error {
    Error::new(message)
}

pub fn integer(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|v| i64::try_from(v).ok()))
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
}

pub fn parse_body(body: &Value) -> (String, String) {
    let mut code = String::new();
    let mut message = String::new();
    if let Some(object) = body.as_object() {
        if let Some(error) = object.get("error") {
            match error {
                Value::String(text) => code = text.trim().to_string(),
                Value::Object(map) => {
                    if let Some(field) = map.get("code").and_then(Value::as_str) {
                        code = field.trim().to_string();
                    }
                    if code.is_empty() {
                        if let Some(field) = map.get("type").and_then(Value::as_str) {
                            code = field.trim().to_string();
                        }
                    }
                    if let Some(field) = map.get("message").and_then(Value::as_str) {
                        message = field.trim().to_string();
                    }
                }
                _ => {}
            }
        }
        if code.is_empty() {
            for key in ["code", "error_code"] {
                if let Some(field) = object.get(key).and_then(Value::as_str) {
                    code = field.trim().to_string();
                    if !code.is_empty() {
                        break;
                    }
                }
            }
        }
        if message.is_empty() {
            for key in ["message", "error_description", "msg", "detail"] {
                if let Some(field) = object.get(key).and_then(Value::as_str) {
                    message = field.trim().to_string();
                    if !message.is_empty() {
                        break;
                    }
                }
            }
        }
    } else if let Some(text) = body.as_str() {
        message = text.trim().to_string();
    }
    (code, message)
}

/// 从字节响应体解析错误；非 JSON 时保留截断后的原文。
pub fn parse_bytes(bytes: &[u8]) -> (String, String) {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return (String::new(), String::new());
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(value) => parse_body(&value),
        Err(_) => (String::new(), trimmed.chars().take(500).collect()),
    }
}

pub fn redact(mut message: String, secrets: &[&str]) -> String {
    for secret in secrets {
        if secret.len() >= 6 {
            message = message.replace(secret, "[已隐藏]");
        }
    }
    message
}

pub fn is_device_verification(code: &str) -> bool {
    code.eq_ignore_ascii_case("device_verification_required")
}

pub fn is_version_refused(status: u16, code: &str) -> bool {
    code.eq_ignore_ascii_case("client_update_required") || status == 409
}

/// 把上游 HTTP 错误转成宿主可分类的 Error。
pub fn upstream(status: u16, body: &Value, version: &str) -> Error {
    let (code, message) = parse_body(body);
    upstream_fields(status, &code, &message, version)
}

pub fn upstream_fields(status: u16, code: &str, message: &str, version: &str) -> Error {
    let mut error = if code.eq_ignore_ascii_case("client_update_required") || status == 409 {
        Error::http(
            409,
            format!(
                "freecode 客户端版本过旧（client_update_required）。当前插件版本 {version}，请在插件设置中更新「客户端版本号」后重试"
            ),
        )
        .with_code("client_update_required")
    } else if is_device_verification(code) {
        Error::http(
            403,
            "freecode 设备未被接受（device_verification_required）：账号设备身份未登记或无效，请重新登录该账号",
        )
        .with_code("device_verification_required")
    } else if status == 401 {
        Error::http(401, "FreeCode 登录已失效，请重新登录该账号").with_code("auth_expired")
    } else if status == 429 {
        Error::http(429, "FreeCode 上游限流，请稍后重试").with_code("rate_limited")
    } else if status >= 400 && status < 600 {
        let fallback = if message.is_empty() {
            format!("FreeCode 上游请求失败（HTTP {status}）")
        } else {
            format!("FreeCode 上游请求失败（HTTP {status}）：{message}")
        };
        Error::http(status, fallback)
    } else {
        Error::http(502, "FreeCode 上游返回了无法识别的响应")
    };
    if !code.is_empty() && error.code.is_none() {
        error.code = Some(code.to_string());
    }
    if let Some(upstream) = code.trim().parse::<i64>().ok() {
        if upstream != 0 {
            error.upstream_code = Some(upstream);
        }
    }
    error
}

/// 登录/续期/校验失败时使用，避免把上游原始错误体直接回显。
pub fn operation(op: &str, status: u16, code: &str, message: &str) -> Error {
    let detail = match (code.is_empty(), message.is_empty()) {
        (false, false) => format!("{code}: {message}"),
        (false, true) => code.to_string(),
        (true, false) => message.to_string(),
        (true, true) => format!("HTTP {status}"),
    };
    let detail: String = detail.chars().take(300).collect();
    match status {
        401 | 403 => Error::http(status, format!("{op}失败：{detail}")).with_code(if code.is_empty() {
            "auth_failed".into()
        } else {
            code.to_string()
        }),
        429 => Error::http(429, format!("{op}被上游限流：{detail}")).with_code("rate_limited"),
        _ if status >= 400 && status < 600 => {
            Error::http(status, format!("{op}失败：{detail}")).with_code("upstream_error")
        }
        _ => Error::http(502, format!("{op}返回无法识别的响应")),
    }
}

/// 流式响应中发生错误时追加给宿主的错误事件（与其它提供商同形）。
/// 429 限流/并发繁忙：保留上游说明，并把 `Retry-After` 折算成 reset_at 供宿主冷却。
pub fn rate_limited(retry_after_ms: Option<i64>, message: &str, busy: bool) -> Error {
    let now = agent2api_wasm_sdk::now();
    let detail: String = message.trim().chars().take(220).collect();
    let detail = if detail.is_empty() {
        String::new()
    } else {
        format!("：{detail}")
    };
    let (code, text) = if busy {
        ("concurrency_busy", format!("FreeCode 账号并发已满（最多 4 个同时对话）{detail}"))
    } else {
        ("rate_limited", format!("FreeCode 上游限流{detail}"))
    };
    let mut error = Error::http(429, text).with_code(code);
    error.reset_at = Some(now.saturating_add(retry_after_ms.unwrap_or(5_000).max(1_000)));
    error
}

pub fn event(error: &Error) -> Value {
    json!({
        "error": {
            "message": error.message,
            "code": error.code,
            "upstreamCode": error.upstream_code,
            "status": error.status.unwrap_or(502),
            "type": if error.status == Some(429) { "rate_limit_error" }
                else if error.status == Some(401) { "authentication_error" }
                else { "upstream_error" }
        }
    })
}

pub fn version_hint() -> &'static str {
    DEFAULT_CLIENT_VERSION
}

/// `classify` 方法：给宿主一个稳定的错误分类。
pub fn classify(status: u16, body: &Value) -> Result<Value> {
    let (code, _) = parse_body(body);
    let kind = if is_version_refused(status, &code) {
        "unsupported"
    } else if is_device_verification(&code) || status == 401 {
        "auth"
    } else if status == 429 {
        "rate_limit"
    } else if matches!(status, 400 | 413 | 422) {
        "bad_request"
    } else if status >= 500 {
        "transient"
    } else {
        "unknown"
    };
    Ok(json!({ "kind": kind, "status": status, "code": code }))
}
