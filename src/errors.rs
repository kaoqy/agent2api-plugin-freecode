//! 上游错误解析、脱敏与宿主四档错误分类（`ErrorClass`）。
//!
//! 宿主 `classify` 的返回被反序列化为封闭的 `proto::ErrorClass`，只接受四种 `kind`：
//! `quota_limited` / `token_expired` / `content_blocked` / `fatal`。
//! 不能返回 `unknown`、`rate_limit`、`auth` 等规则层语义（那是 `error_classifications`
//! 用的另一套枚举），否则宿主报 `unknown variant` 并把错误变成不可路由的 Fatal。

use agent2api_wasm_sdk::{json, Error, Result, Value};

use crate::config::DEFAULT_CLIENT_VERSION;

/// 解析错误体里提取出的全部可读信号。
#[derive(Clone, Debug, Default)]
pub struct ErrorFacts {
    pub code: String,
    pub message: String,
    pub reset_at: Option<i64>,
    pub retry_after_secs: Option<i64>,
    pub upstream_num: Option<i64>,
}

pub fn local(message: impl Into<String>) -> Error {
    Error::new(message)
}

pub fn integer(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().and_then(|v| i64::try_from(v).ok()))
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
}

fn number_or_string_i64(value: Option<&Value>) -> Option<i64> {
    let value = value?;
    integer(value)
}

/// 把毫秒/秒时间戳或 RFC3339 字符串统一折算成毫秒时间戳。
pub fn timestamp_ms(value: &Value) -> Option<i64> {
    if let Some(number) = integer(value) {
        if number <= 0 {
            return None;
        }
        if (1..100_000_000_000).contains(&number) {
            return number.checked_mul(1000);
        }
        return Some(number);
    }
    let text = value.as_str()?.trim();
    if text.is_empty() {
        return None;
    }
    parse_rfc3339_ms(text)
}

/// 解析形如 `2026-12-28T00:00:00Z` / `2026-12-28T00:00:00.123+08:00` 的 ISO-8601 时间。
pub fn parse_rfc3339_ms(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let year: i64 = text.get(0..4)?.parse().ok()?;
    let month: i64 = text.get(5..7)?.parse().ok()?;
    let day: i64 = text.get(8..10)?.parse().ok()?;
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    if bytes.get(10) != Some(&b'T') && bytes.get(10) != Some(&b' ') {
        return None;
    }
    if bytes.get(13) != Some(&b':') || bytes.get(16) != Some(&b':') {
        return None;
    }
    let hour: i64 = text.get(11..13)?.parse().ok()?;
    let minute: i64 = text.get(14..16)?.parse().ok()?;
    let second: i64 = text.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut index = 19;
    let mut millis: i64 = 0;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        let frac = &text[start..index];
        let digits: String = frac.chars().take(3).collect();
        if !digits.is_empty() {
            let mut value: i64 = digits.parse().ok()?;
            if digits.len() == 1 {
                value *= 100;
            } else if digits.len() == 2 {
                value *= 10;
            }
            millis = value;
        }
    }
    let mut offset_secs: i64 = 0;
    match bytes.get(index) {
        Some(&b'Z') | Some(&b'z') => {}
        Some(&b'+') | Some(&b'-') => {
            let sign = if bytes[index] == b'+' { 1 } else { -1 };
            let rest = &text[index + 1..];
            let parts: Vec<&str> = rest.split(':').collect();
            let oh: i64 = parts.first()?.parse().ok()?;
            let om: i64 = parts.get(1).and_then(|v| v.parse().ok()).unwrap_or(0);
            if oh > 23 || om > 59 {
                return None;
            }
            offset_secs = sign * (oh * 3600 + om * 60);
        }
        _ => return None,
    }
    let days = days_from_civil(year, month, day)?;
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs;
    secs.checked_mul(1000)?.checked_add(millis)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    // Howard Hinnant 的 civil_from_days 逆算法，纯整数运算。
    if year < 1970 || year > 9999 {
        return None;
    }
    let y = year - (if month <= 2 { 1 } else { 0 });
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + (if month > 2 { -3 } else { 9 })) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn first_str<'a>(object: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(text) = object.get(*key).and_then(Value::as_str) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn extract_from_object(object: &serde_json::Map<String, Value>, facts: &mut ErrorFacts) {
    if facts.code.is_empty() {
        for key in ["providerCode", "provider_code", "code"] {
            if let Some(text) = object.get(key).and_then(Value::as_str) {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    facts.code = trimmed.to_string();
                    break;
                }
            }
        }
    }
    if facts.upstream_num.is_none() {
        for key in ["upstreamCode", "upstream_code"] {
            if let Some(num) = object.get(key).and_then(integer) {
                facts.upstream_num = Some(num);
                break;
            }
        }
        if facts.upstream_num.is_none() {
            if let Some(num) = object.get("code").and_then(Value::as_i64) {
                facts.upstream_num = Some(num);
            }
        }
    }
    if facts.message.is_empty() {
        if let Some(text) = first_str(object, &["message", "error_description", "msg", "detail"]) {
            facts.message = text.to_string();
        }
    }
    if facts.reset_at.is_none() {
        for key in ["resetAt", "reset_at", "resetsAt", "resets_at"] {
            if let Some(ms) = object.get(key).and_then(timestamp_ms) {
                facts.reset_at = Some(ms);
                break;
            }
        }
    }
    if facts.retry_after_secs.is_none() {
        for key in ["retryAfterSeconds", "retryAfterSecs", "retry_after_secs", "retry_after_seconds"] {
            if let Some(secs) = number_or_string_i64(object.get(key)).filter(|secs| *secs >= 0) {
                facts.retry_after_secs = Some(secs);
                break;
            }
        }
    }
}

pub fn facts_from_value(body: &Value) -> ErrorFacts {
    let mut facts = ErrorFacts::default();
    if let Some(object) = body.as_object() {
        if let Some(error) = object.get("error") {
            if let Some(map) = error.as_object() {
                if let Some(code) = map.get("code").or_else(|| map.get("type")).and_then(Value::as_str) {
                    let trimmed = code.trim();
                    if !trimmed.is_empty() {
                        facts.code = trimmed.to_string();
                    }
                }
                if let Some(message) = map.get("message").and_then(Value::as_str) {
                    facts.message = message.trim().to_string();
                }
            } else if let Some(text) = error.as_str() {
                let trimmed = text.trim();
                if trimmed.contains(char::is_whitespace) || trimmed.len() > 64 {
                    if facts.message.is_empty() {
                        facts.message = trimmed.to_string();
                    }
                } else if !trimmed.is_empty() {
                    facts.code = trimmed.to_string();
                }
            }
        }
        extract_from_object(object, &mut facts);
        if let Some(map) = body.get("error").and_then(Value::as_object) {
            extract_from_object(map, &mut facts);
            if facts.message.is_empty() {
                if let Some(message) = map.get("message").and_then(Value::as_str) {
                    facts.message = message.trim().to_string();
                }
            }
        }
        if facts.code.is_empty() {
            if let Some(text) = body.as_object().and_then(|map| first_str(map, &["type"])) {
                if text != "error" {
                    facts.code = text.to_string();
                }
            }
        }
    } else if let Some(text) = body.as_str() {
        facts.message = text.trim().to_string();
    }
    facts
}

pub fn parse_body(body: &Value) -> (String, String) {
    let facts = facts_from_value(body);
    (facts.code, facts.message)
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
    code.eq_ignore_ascii_case("client_update_required")
        || code.eq_ignore_ascii_case("app_update_required")
        || status == 409
}

fn valid_status(status: u16, fallback: u16) -> u16 {
    if (400..600).contains(&status) { status } else { fallback }
}

fn is_token_code(code: &str) -> bool {
    matches!(
        code,
        "unauthenticated"
            | "authentication_required"
            | "auth_expired"
            | "invalid_grant"
            | "invalid_token"
            | "token_expired"
            | "token_expired_error"
            | "session_expired"
            | "authentication_error"
    )
}

fn is_rate_limit_code(code: &str) -> bool {
    matches!(
        code,
        "rate_limited"
            | "model_rate_limited"
            | "model_device_rate_limited"
            | "model_risk_throttled"
            | "too_many_requests"
            | "model_gateway_rate_limited"
            | "concurrency_busy"
            | "model_account_concurrency_limited"
            | "model_concurrency_exhausted"
            | "inference_model_rate_limited"
            | "rate_limit_error"
            | "too_many_requests_error"
    )
}

pub(crate) fn is_quota_code(code: &str) -> bool {
    matches!(
        code,
        "model_user_daily_budget_exhausted"
            | "model_global_daily_budget_exhausted"
            | "model_budget_exhausted"
            | "model_token_budget_exhausted"
            | "model_spend_budget_exhausted"
            | "model_gateway_budget_exhausted"
            | "model_promo_credit_exhausted"
            | "model_openai_credit_exhausted"
            | "model_guest_trial_exhausted"
            | "model_guest_network_daily_budget_exhausted"
            | "provider_usage_limit_reached"
            | "provider_third_party_quota"
            | "monetization_turn_limit"
            | "inference_quota_exhausted"
            | "insufficient_quota"
            | "quota_exceeded"
            | "usage_limit_reached"
    )
}

fn is_content_code(code: &str) -> bool {
    matches!(
        code,
        "model_gateway_content_refused"
            | "content_filter"
            | "content_policy_violation"
            | "content_blocked"
            | "content_policy_rejected"
            | "prohibited_content"
    )
}

fn is_bad_request_code(code: &str) -> bool {
    matches!(
        code,
        "request_too_large"
            | "payload_too_large"
            | "model_gateway_request_too_large"
            | "model_gateway_context_rejected"
            | "model_gateway_continuation_unsupported"
            | "model_gateway_rejected_request"
            | "model_gateway_attachment_rejected"
            | "model_image_too_large"
            | "prompt_too_long"
            | "context_length_exceeded"
            | "context_window_exceeded"
            | "invalid_request_error"
            | "invalid_request"
            | "prompt_invalid_request"
            | "chat_summary_budget"
    )
}

fn is_transient_code(code: &str) -> bool {
    matches!(
        code,
        "model_gateway_unavailable"
            | "model_gateway_timeout"
            | "model_capacity_unavailable"
            | "model_admission_unavailable"
            | "model_request_unavailable"
            | "model_reply_interrupted"
            | "neon_step_retry_exhausted"
            | "model_gateway_invalid_tool_call"
            | "runtime_policy_unavailable"
            | "model_cancellation_check_unavailable"
            | "internal_error"
            | "overloaded_error"
            | "api_error"
    )
}

fn is_region_code(code: &str) -> bool {
    code == "model_gateway_region_unavailable" || code == "region_unavailable" || code == "unsupported_region"
}

fn short_message(message: &str) -> String {
    let trimmed = message.trim();
    trimmed.chars().take(360).collect()
}

/// 只把「真正的上游原文」拼进文案；插件自己的中文提示或宿主回传的同一句提示
/// 不再重复拼接（避免 Agent2API 二次分类时出现「上游原文：FreeCode ...（上游原文：...）」套娃）。
fn upstream_detail(message: &str) -> String {
    let trimmed = message.trim();
    if trimmed.is_empty()
        || trimmed.contains("（上游原文：")
        || trimmed.contains("Open the latest Freecode Desktop")
        || is_own_message(trimmed)
    {
        return String::new();
    }
    short_message(trimmed)
}

/// 判断是否是插件自己生成的中文提示（避免二次分类时重复嵌套）；
/// 上游真实英文文案（如 "FreeCode could not reach its servers."）不算。
fn is_own_message(message: &str) -> bool {
    const MARKERS: &[&str] = &[
        "FreeCode 上游请求失败",
        "FreeCode 上游服务暂时不可用",
        "FreeCode 推理端点",
        "FreeCode 桌面端校验",
        "FreeCode 当前账号或模型目录",
        "FreeCode 登录态",
        "FreeCode 该模型",
        "FreeCode 拒绝",
        "FreeCode 请求触发",
        "FreeCode 今日共享",
        "FreeCode Gemini",
        "FreeCode Astra",
        "FreeCode Ergo",
        "FreeCode 账号",
        "FreeCode 该登录设备",
        "FreeCode 设备校验",
        "FreeCode 模型内容",
        "FreeCode 模型配额",
        "FreeCode 模型不可用",
        "freecode 客户端版本",
    ];
    MARKERS.iter().any(|marker| message.starts_with(marker))
}

fn is_model_unavailable_code(code: &str) -> bool {
    matches!(
        code,
        "unsupported_model_route"
            | "funded_model_unavailable"
            | "model_not_available_for_account"
            | "model_unavailable"
            | "model_not_found"
    )
}

fn region_message(message: &str) -> String {
    let detail = upstream_detail(message);
    let suffix = if detail.is_empty() { String::new() } else { format!("（上游原文：{detail}）") };
    format!(
        "FreeCode 该模型在当前出口 IP 所在地区不可用。Google 系模型（如 Gemini Helium / gemini-neon）在香港、部分受限地区 IP 下会被上游拒绝；请给该账号配置非香港出口代理（美区 / 日本 / 新加坡等：Agent2API 账号 → 代理设置，或将 Agent2API 系统代理切到非香港节点）后重试，或改用 free（DeepSeek 4.1 Flash）/ muse-ember{suffix}"
    )
}

fn friendly_class_message(status: u16, code: &str, message: &str, kind: &str) -> String {
    let lower = message.to_ascii_lowercase();
    let detail = upstream_detail(message);
    match kind {
        "token_expired" => {
            if is_device_verification(code) {
                "FreeCode 设备校验未通过（device_verification_required）：上游只放行已在官方桌面端登记过的设备标识。请在插件设置填入「设备校验标识（deviceOsMachine）」或「本机设备标识（deviceMachineId）」：前者可直接复制 freecode-2api /admin/api/export 返回的 machineIdentity 中 c.os_machine，后者填运行官方桌面端那台机器的 Machine ID（Linux /etc/machine-id、macOS IOPlatformUUID、Windows MachineGuid），插件会自动计算 os_machine 哈希。".to_string()
            } else {
                format!("FreeCode 登录态已失效（HTTP {status}），正在自动续期或切换账号，若持续出现请重新登录该账号{}", if detail.is_empty() { String::new() } else { format!("：{detail}") })
            }
        }
        "content_blocked" => {
            if detail.is_empty() {
                "FreeCode 触发了模型内容安全策略拦截，未计入账号额度；请调整提示词或更换模型/渠道。".to_string()
            } else {
                format!("FreeCode 模型内容安全策略拦截（非账号额度问题）：{detail}")
            }
        }
        _ => {
            let code_lower = code.to_ascii_lowercase();
            if is_device_verification(code) {
                return "FreeCode 设备校验未通过（device_verification_required）：该账号的设备尚未通过官方桌面端设备校验。请在插件设置填写「设备校验标识（deviceOsMachine）」或「本机设备标识（deviceMachineId）」以复用已登记设备，具体取值见设置说明。".to_string();
            }
            if code == "desktop_client_required" || lower.contains("open the latest freecode desktop") {
                // 幂等：Agent2API 会把插件返回的中文文案再交回 classify，直接复用首轮文案。
                if message.contains("FreeCode 桌面端校验未通过（desktop_client_required）") {
                    return short_message(message);
                }
                return format!(
                    "FreeCode 桌面端校验未通过（desktop_client_required）：插件已按桌面端请求形态发送（opencode/latest/{}/cli、x-freecode-surface=desktop、system 以 You are Freecode 开头、tools 含 gravity_index、x-freecode-resumable 等），但上游仍拒绝。若同一错误同时出现在所有账号上，通常是 FreeCode 上游再次收紧桌面端校验，请稍后重试，并先核对模型目录与模型映射中的模型仍在 funded-models 列表内；若持续出现，请更新插件设置「桌面端引擎版本号」为最新 engineVersion（GET https://releases.freecode.sh/native/desktop/channels/rc.json），或等待插件适配新版桌面端协议。",
                    crate::config::engine_version()
                );
            }
            if is_model_unavailable_code(code) {
                return format!(
                    "FreeCode 当前账号或模型目录中没有该模型（{code}）：请刷新模型列表并检查 Agent2API 的模型映射；若所有账号同时出现，通常是 FreeCode 已将该模型从 funded-models 下架或暂不可用（例如 Gemini Helium 限时推广结束），请稍后重试或改用列表中的可用模型{}",
                    if detail.is_empty() { String::new() } else { format!("（上游原文：{detail}）") }
                );
            }
            if is_region_code(code) || lower.contains("available in your region") || lower.contains("region unavailable") || code_lower.contains("available in your region") {
                return region_message(message);
            }
            if code == "vpn_blocked" || lower.contains("vpn") && lower.contains("turn off") {
                return format!("FreeCode 拒绝当前代理出口（vpn_blocked）：赞助方要求非 VPN 直连 IP。请为该账号更换一个非香港、且未被识别为 VPN 的代理节点后重试{}", if detail.is_empty() { String::new() } else { format!("（{detail}）") });
            }
            if code == "model_user_daily_budget_exhausted" {
                return format!("FreeCode 今日共享免费额度已用完（deepseek / muse-ember 共享日额度）{}。可切换其他账号或等待重置（通常 UTC 00:00）", if detail.is_empty() { "。".into() } else { format!("：{detail}") });
            }
            if code == "model_promo_credit_exhausted" {
                return format!("FreeCode Gemini 周推广额度已用完，可切换账号或改用其它模型{}", if detail.is_empty() { String::new() } else { format!("（{detail}）") });
            }
            if code == "model_openai_credit_exhausted" {
                return format!("FreeCode Astra 赠送额度不足或已用完，可切换账号或改用其它模型{}", if detail.is_empty() { String::new() } else { format!("（{detail}）") });
            }
            if matches!(code, "ergo_voucher_required" | "ergo_voucher_expired" | "ergo_voucher_exhausted") {
                return format!("FreeCode Ergo 模型需要有效的 Premium Week 模型凭证（可在免费额度用完后切换其它模型）{}", if detail.is_empty() { String::new() } else { format!("：{detail}") });
            }
            if is_version_refused(status, code) {
                let _ = detail;
                return format!("freecode 客户端版本过旧（client_update_required）。请在插件设置「客户端版本号」中填写最新桌面端版本（如 0.1.0-rc.2045）后重试");
            }
            if code == "account_blocked" {
                return format!("FreeCode 账号已被上游封禁或暂停使用（account_blocked）：{}", if detail.is_empty() { "请联系 FreeCode 支持确认账号状态".into() } else { detail });
            }
            if code == "device_revoked" {
                return "FreeCode 该登录设备已被吊销（device_revoked），请在 Agent2API 中重新登录该账号".to_string();
            }
            if is_rate_limit_code(code) || status == 429 {
                return format!("FreeCode 请求触发限流或并发繁忙，正在冷却并切换账号{}", if detail.is_empty() { "（可稍后重试）".into() } else { format!("：{detail}") });
            }
            if is_quota_code(code) {
                return format!("FreeCode 模型配额/预算额度已耗尽，正在切换账号{}", if detail.is_empty() { String::new() } else { format!("：{detail}") });
            }
            if is_bad_request_code(code) {
                if matches!(code, "request_too_large" | "payload_too_large" | "model_gateway_request_too_large" | "model_gateway_context_rejected" | "prompt_too_long" | "context_length_exceeded" | "context_window_exceeded") {
                    return format!("请求上下文长度超出模型上限（{code}）：请压缩会话或减小单次输入后重试{}", if detail.is_empty() { String::new() } else { format!("（{detail}）") });
                }
                return format!("FreeCode 拒绝了当前请求参数（HTTP {status}，{code}）{}", if detail.is_empty() { String::new() } else { format!("：{detail}") });
            }
            if is_transient_code(&code_lower) || status >= 500 {
                if message.contains("FreeCode 上游服务暂时不可用") {
                    return short_message(message);
                }
                return format!(
                    "FreeCode 上游服务暂时不可用（HTTP {status}{}）：多半是 FreeCode 上游临时故障或过载，请稍后重试；若同一错误同时出现在所有账号上，先检查模型目录与模型映射是否指向 funded-models 中仍存在的模型（当前香港出口仅 free；非香港为 free / muse-ember；Gemini Helium 已下架）{}",
                    if code.is_empty() { String::new() } else { format!("，{code}") },
                    if detail.is_empty() { String::new() } else { format!("（上游原文：{detail}）") }
                );
            }
            if detail.is_empty() {
                format!("FreeCode 上游请求失败（HTTP {status}{}）", if code.is_empty() { String::new() } else { format!("，{code}") })
            } else {
                format!("FreeCode 上游请求失败（HTTP {status}）：{detail}")
            }
        }
    }
}

/// 统一核心：根据 HTTP status + 业务 code + message + reset 计算四档 `ErrorClass`。
pub fn decide_class(
    status: u16,
    code: &str,
    message: &str,
    reset_at: Option<i64>,
    retry_after_secs: Option<i64>,
    upstream_num: Option<i64>,
    version: &str,
) -> Value {
    let code_lower = code.to_ascii_lowercase();
    let lower_msg = message.to_ascii_lowercase();
    let now = agent2api_wasm_sdk::now();
    let effective_reset = reset_at
        .filter(|at| *at > now)
        .or_else(|| retry_after_secs.map(|secs| now.saturating_add(secs.clamp(1, 86_400) * 1000)));

    // 1) 登录态 / 令牌失效
    if is_token_code(&code_lower) || status == 401 {
        return json!({
            "kind": "token_expired",
            "message": friendly_class_message(status, &code_lower, message, "token_expired"),
        });
    }

    // 2) 内容策略拦截（不是账号额度问题）
    if is_content_code(&code_lower) || lower_msg.contains("safety filter blocked") {
        return json!({
            "kind": "content_blocked",
            "status": if (400..500).contains(&status) { status } else { 400 },
            "message": friendly_class_message(status, &code_lower, message, "content_blocked"),
            "upstream_code": upstream_num,
        });
    }

    // 3) 配额 / 预算耗尽 → quota_limited（切换账号）
    if is_quota_code(&code_lower) || status == 402 {
        return json!({
            "kind": "quota_limited",
            "status": 429,
            "reset_at": effective_reset,
            "message": friendly_class_message(status, &code_lower, message, "quota_limited"),
            "upstream_code": upstream_num,
        });
    }

    // 4) 并发繁忙 / 限流 → quota_limited（短冷却并切换账号）
    if is_rate_limit_code(&code_lower) || status == 429 || is_rate_busy_text(&lower_msg, &code_lower) {
        let reset = effective_reset.or_else(|| Some(now + if code_lower.contains("concurrency") || code_lower == "concurrency_busy" { 8_000 } else { 20_000 }));
        return json!({
            "kind": "quota_limited",
            "status": 429,
            "reset_at": reset,
            "message": friendly_class_message(status, &code_lower, message, "quota_limited"),
            "upstream_code": upstream_num,
        });
    }

    // 5) 其余错误 → fatal（保留可读 HTTP 状态与精确业务码文案）
    let http = if is_version_refused(status, &code_lower) {
        409
    } else if is_region_code(&code_lower) {
        valid_status(status, 403)
    } else if is_transient_code(&code_lower) {
        if (400..500).contains(&status) { 503 } else { valid_status(status, 503) }
    } else {
        valid_status(status, 502)
    };
    let msg = if is_version_refused(status, &code_lower) {
        format!("freecode 客户端版本过旧（client_update_required）。当前插件内置客户端版本 {version}，请在插件设置「客户端版本号」中填写最新桌面端版本后重试")
    } else {
        friendly_class_message(http, &code_lower, message, "fatal")
    };
    json!({
        "kind": "fatal",
        "status": http,
        "message": msg,
        "upstream_code": upstream_num,
    })
}

fn is_rate_busy_text(lower_msg: &str, lower_code: &str) -> bool {
    [lower_msg, lower_code].iter().any(|text| {
        text.contains("all runs are busy")
            || text.contains("sending requests faster than free code allows")
            || text.contains("rate-limiting free code (429)")
    })
}

pub fn version_hint() -> &'static str {
    DEFAULT_CLIENT_VERSION
}

/// `classify` 方法：给宿主 `proto::ErrorClass`（仅四种合法 kind）。
pub fn classify(status: u16, body: &Value) -> Result<Value> {
    let facts = facts_from_value(body);
    let now = agent2api_wasm_sdk::now();
    let reset_at = facts.reset_at.or_else(|| {
        body.get("resetAt")
            .and_then(timestamp_ms)
            .filter(|at| *at > now)
    });
    Ok(decide_class(
        status,
        &facts.code,
        &facts.message,
        reset_at,
        facts.retry_after_secs,
        facts.upstream_num,
        &crate::config::client_version(),
    ))
}

/// 把上游 HTTP 错误转成 WASM `Error`（带 `status`、上游精确 `code`、`reset_at`）。
/// 宿主会把它编码为 `provider_http:{status, code, resetAt, ...}` 后调用本插件的 `classify`。
pub fn upstream(status: u16, body: &Value, version: &str) -> Error {
    let facts = facts_from_value(body);
    build_upstream_error(status, facts, version)
}

pub fn upstream_fields(status: u16, code: &str, message: &str, version: &str) -> Error {
    build_upstream_error(
        status,
        ErrorFacts {
            code: code.to_string(),
            message: message.to_string(),
            reset_at: None,
            retry_after_secs: None,
            upstream_num: None,
        },
        version,
    )
}

fn build_upstream_error(status: u16, facts: ErrorFacts, version: &str) -> Error {
    let code = facts.code.clone();
    let class = decide_class(
        status,
        &code,
        &facts.message,
        facts.reset_at,
        facts.retry_after_secs,
        facts.upstream_num,
        version,
    );
    let kind = class["kind"].as_str().unwrap_or("fatal");
    let http = if kind == "token_expired" {
        401
    } else if kind == "quota_limited" {
        429
    } else {
        class["status"]
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .filter(|s| (400..600).contains(s))
            .unwrap_or(502)
    };
    let message = class["message"].as_str().unwrap_or("FreeCode 上游请求失败").to_string();
    let mut error = Error::http(http, message);
    if !code.is_empty() {
        error.code = Some(code);
    } else if kind == "token_expired" {
        error.code = Some("auth_expired".into());
    } else if kind == "quota_limited" {
        error.code = Some("rate_limited".into());
    }
    error.upstream_code = facts.upstream_num;
    error.reset_at = class["reset_at"].as_i64().or_else(|| facts.reset_at);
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
            Error::http(status, format!("{op}失败：{detail}")).with_code(if code.is_empty() { "upstream_error".into() } else { code.to_string() })
        }
        _ => Error::http(502, format!("{op}返回无法识别的响应")),
    }
}

/// 429 限流/并发繁忙：保留上游说明，并把 `Retry-After` 折算成 reset_at 供宿主冷却。
pub fn rate_limited(retry_after_ms: Option<i64>, message: &str, busy: bool) -> Error {
    let now = agent2api_wasm_sdk::now();
    let detail: String = message.trim().chars().take(220).collect();
    let detail = if detail.is_empty() {
        String::new()
    } else {
        format!("：{detail}")
    };
    let (code, text, default_ms) = if busy {
        ("concurrency_busy", format!("FreeCode 账号并发已满（最多 4 个同时对话）{detail}"), 8_000)
    } else {
        ("rate_limited", format!("FreeCode 上游限流{detail}"), 20_000)
    };
    let mut error = Error::http(429, text).with_code(code);
    error.reset_at = Some(now.saturating_add(retry_after_ms.unwrap_or(default_ms).max(1_000)));
    error
}

/// 流已开始后发生的错误的 in-band 帧：同时带 `providerCode` / `status` / `resetAt`，
/// 使宿主 `frame_failure` + `classify_inband_stream_error` 能再次走本插件的四档 `classify`。
pub fn event(error: &Error) -> Value {
    let mut object = json!({
        "message": error.message,
        "status": error.status.unwrap_or(502),
        "code": error.code.clone().unwrap_or_else(|| "upstream_error".to_string()),
        "providerCode": error.code.clone().unwrap_or_else(|| "upstream_error".to_string()),
        "upstreamCode": error.upstream_code,
        "type": if error.status == Some(429) { "rate_limit_error" }
            else if error.status == Some(401) { "authentication_error" }
            else { "upstream_error" }
    });
    if let Some(reset_at) = error.reset_at {
        object["resetAt"] = json!(reset_at);
        let secs = reset_at.saturating_sub(agent2api_wasm_sdk::now()).max(1000) / 1000;
        object["retryAfterSecs"] = json!(secs);
    }
    json!({ "error": object })
}
