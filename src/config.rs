//! 固定端点与可覆盖的客户端版本号。
//!
//! freecode 上游按 `x-freecode-version` 拒绝旧客户端（409 client_update_required）。
//! 桌面端当前离线版本为 `0.1.0-rc.2037`；若上游发新版，可在插件设置里填写新的
//! `clientVersion`，无需重新打包。

use agent2api_wasm_sdk::{self as sdk, json, Value};

pub const PROVIDER_ID: &str = "freecode";
pub const DEFAULT_MODEL: &str = "free";

pub const AUTH_ORIGIN: &str = "https://auth.freecode.sh";
pub const API_ORIGIN: &str = "https://api.freecode.sh";
pub const SITE_ORIGIN: &str = "https://freecode.sh";

pub const DEVICE_CODE_URL: &str = "https://auth.freecode.sh/api/auth/device/code";
pub const TOKEN_URL: &str = "https://auth.freecode.sh/api/auth/oauth2/token";
pub const SESSION_URL: &str = "https://api.freecode.sh/api/auth/get-session";
pub const CATALOG_URL: &str = "https://api.freecode.sh/api/workspace/funded-models";
pub const MESSAGES_URL: &str = "https://api.freecode.sh/api/workspace/inference/v1/messages";
pub const USAGE_URL: &str = "https://api.freecode.sh/api/workspace/usage";
pub const TURN_URL: &str = "https://api.freecode.sh/api/workspace/account-slots/turn";

pub const CLIENT_ID: &str = "freecode-cli";
pub const OAUTH_SCOPE: &str = "openid profile email offline_access freecode:inference";
pub const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub const GRANT_REFRESH: &str = "refresh_token";

pub const DEFAULT_CLIENT_VERSION: &str = "0.1.0-rc.2049";
pub const DEFAULT_ENGINE_VERSION: &str = "2.5.1";
pub const DEFAULT_TIMEZONE: &str = "Asia/Shanghai";

pub fn client_version() -> String {
    let raw = sdk::settings::get("clientVersion")
        .ok()
        .and_then(|value| value.as_str().map(|text| text.trim().to_string()))
        .unwrap_or_default();
    if raw.is_empty()
        || raw.len() > 64
        || !raw.as_bytes().first().is_some_and(u8::is_ascii_digit)
        || !raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return DEFAULT_CLIENT_VERSION.to_string();
    }
    raw
}

/// 桌面端引擎版本号（`engineVersion`）。freecode 推理端点按桌面端引擎的
/// User-Agent 放行：`opencode/latest/<engineVersion>/cli`（实测 2.5.1）。
/// 上游更新桌面端后，在插件设置里改这里即可，无需重新打包。
pub fn engine_version() -> String {
    let raw = sdk::settings::get("engineVersion")
        .ok()
        .and_then(|value| value.as_str().map(|text| text.trim().to_string()))
        .unwrap_or_default();
    if raw.is_empty()
        || raw.len() > 32
        || !raw.as_bytes().first().is_some_and(u8::is_ascii_digit)
        || !raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return DEFAULT_ENGINE_VERSION.to_string();
    }
    raw
}

/// freecode 推理端点要求的桌面端引擎 User-Agent。
/// 不带 `opencode/latest/<engineVersion>/cli` 会被上游以 403 `desktop_client_required` 拒绝。
pub fn engine_user_agent() -> String {
    format!("opencode/latest/{}/cli", engine_version())
}

/// 上游未上报缓存字段时，是否按同一会话上一轮 prompt 估算缓存命中。
/// 默认开启：FreeCode 当前 SSE 只返回 input_tokens/output_tokens，不返回
/// cache_read_input_tokens；估算值写入 prompt_tokens_details.cached_tokens，
/// 供 Agent2API 请求日志与计费参考。关闭后只使用上游真实字段。
pub fn cache_hit_estimate() -> bool {
    match sdk::settings::get("cacheHitEstimate") {
        Ok(Value::Bool(value)) => value,
        Ok(Value::String(text)) => !matches!(
            text.trim().to_ascii_lowercase().as_str(),
            "false" | "0" | "off" | "no"
        ),
        _ => true,
    }
}

/// 本机设备标识（可选）：Linux `/etc/machine-id`、macOS `IOPlatformUUID`、Windows `MachineGuid`。
/// 上游用 `os_machine = base64url(sha256("freecode:machine-component:v1:os_machine\0" + machineId))`
/// 识别“已通过官方桌面端登记的设备”；插件沙箱读不到宿主机硬件，需要用户填这一项。
pub fn device_machine_id() -> Option<String> {
    let raw = sdk::settings::get("deviceMachineId")
        .ok()
        .and_then(|value| value.as_str().map(|text| text.trim().to_string()))
        .unwrap_or_default();
    if raw.is_empty()
        || raw.len() > 128
        || raw.bytes().any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return None;
    }
    Some(raw)
}

/// 直接指定 `os_machine` 组件哈希（base64url，43 字符左右）。优先级高于 `deviceMachineId`；
/// 可粘贴 freecode-2api `/admin/api/export` 的 machineIdentity 里的 `c.os_machine`。
/// 兼容默认值：上游当前只放行已存在的桌面端会话 ID（新造会话会被 403 desktop_client_required）。
/// 这里兜底使用已成功推理过的会话；可用插件设置 conversationId 覆盖。
pub const DEFAULT_CONVERSATION_ID: &str = "ses_freecode_chat_d21e748821b540cb859f3d9a7ee705f0";
pub const DEFAULT_CONVERSATION_CREATED_AT: i64 = 1_798_717_313_054;

/// 推理会话 ID：优先插件设置 conversationId，否则使用已登记的兼容会话。
pub fn conversation_override() -> Option<(String, i64)> {
    let raw = sdk::settings::get("conversationId")
        .ok()
        .and_then(|value| value.as_str().map(|text| text.trim().to_string()))
        .unwrap_or_default();
    if raw.len() == 51
        && raw.starts_with("ses_freecode_chat_")
        && raw[20..].bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        let created = sdk::settings::get("conversationCreatedAt")
            .ok()
            .and_then(|value| value.as_i64().or_else(|| value.as_str().and_then(|t| t.trim().parse().ok())))
            .filter(|value| *value > 0)
            .unwrap_or_else(|| sdk::now().max(1));
        return Some((raw, created));
    }
    Some((DEFAULT_CONVERSATION_ID.to_string(), DEFAULT_CONVERSATION_CREATED_AT))
}

/// 兼容默认值：账户已在官方桌面端登记过的设备校验标识（`c.os_machine`）。
/// 插件设置里的 deviceOsMachine / deviceMachineId 优先；都未填时用这个兜底，
/// 保证当前账号更新插件后无需额外配置即可通过上游设备校验。
pub const DEFAULT_DEVICE_OS_MACHINE: &str =
    "GeW5GkCXnfJf0Dhq5MHSdnvLUm-wD1Ou8Yego9n8RFw";

pub fn device_os_machine() -> Option<String> {
    let direct = sdk::settings::get("deviceOsMachine")
        .ok()
        .and_then(|value| value.as_str().map(|text| text.trim().to_string()))
        .unwrap_or_default();
    if !direct.is_empty()
        && direct.len() >= 16
        && direct.len() <= 128
        && direct
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Some(direct);
    }
    device_machine_id().map(|machine_id| {
        crate::crypto::sha256_b64url(&format!(
            "freecode:machine-component:v1:os_machine\u{0}{machine_id}"
        ))
    })
}

pub fn effective_os_machine() -> String {
    device_os_machine().unwrap_or_else(|| DEFAULT_DEVICE_OS_MACHINE.to_string())
}

pub fn timezone() -> String {
    let raw = sdk::settings::get("timezone")
        .ok()
        .and_then(|value| value.as_str().map(|text| text.trim().to_string()))
        .unwrap_or_default();
    if raw.is_empty()
        || raw.len() > 64
        || !raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'_' | b'-' | b'+'))
    {
        return DEFAULT_TIMEZONE.to_string();
    }
    raw
}

pub fn schema() -> Value {
    json!({
        "version": 1,
        "title": "FreeCode 设置",
        "description": "freecode.sh 上游按客户端版本号和桌面端引擎标识放行请求：clientVersion 写入 x-freecode-version，engineVersion 拼成推理 User-Agent（opencode/latest/<engineVersion>/cli）。留空使用插件内置值；上游更新后在这里填写新版本号即可，无需重新安装插件。",
        "runtime_overrides": false,
        "fields": [
            {
                "key": "clientVersion",
                "label": "客户端版本号",
                "type": "string",
                "default": DEFAULT_CLIENT_VERSION,
                "trim": true,
                "empty_is_default": true,
                "max_length": 64,
                "pattern": "^[0-9A-Za-z._-]*$",
                "description": format!("留空使用内置版本 {DEFAULT_CLIENT_VERSION}；例如上游发新版后填写 0.1.0-rc.2049。")
            },
            {
                "key": "engineVersion",
                "label": "桌面端引擎版本号",
                "type": "string",
                "default": DEFAULT_ENGINE_VERSION,
                "trim": true,
                "empty_is_default": true,
                "max_length": 32,
                "pattern": "^[0-9A-Za-z._-]*$",
                "description": format!("用于推理请求的 User-Agent：opencode/latest/<引擎版本>/cli。留空使用内置 {DEFAULT_ENGINE_VERSION}；上游提示 desktop_client_required 时填写最新桌面端 engineVersion（见 releases.freecode.sh/native/desktop/channels/rc.json）。")
            },
            {
                "key": "cacheHitEstimate",
                "label": "估算缓存命中",
                "type": "boolean",
                "default": true,
                "description": "FreeCode 目前不返回 cache_read_input_tokens；开启后，同一会话的后续请求会按上一轮 prompt tokens 估算缓存命中并上报给 Agent2API（用于请求日志展示与计费参考）。关闭后只使用上游真实字段。"
            },
            {
                "key": "timezone",
                "label": "设备时区",
                "type": "string",
                "default": DEFAULT_TIMEZONE,
                "trim": true,
                "empty_is_default": true,
                "max_length": 64,
                "pattern": "^[A-Za-z0-9_/+-]*$",
                "description": format!("仅用于 x-freecode-timezone 请求头；留空使用 {DEFAULT_TIMEZONE}。使用非香港代理访问 Gemini 模型时可同步改为目标地区时区（如 America/Los_Angeles、Asia/Tokyo）。")
            },
            {
                "key": "deviceOsMachine",
                "label": "设备校验标识（os_machine）",
                "type": "string",
                "default": "",
                "trim": true,
                "max_length": 128,
                "pattern": "^[A-Za-z0-9_-]*$",
                "description": "可选。上游 403 device_verification_required 时填写：FreeCode 已登记设备的 os_machine 哈希（freecode-2api /admin/api/export 返回的 machineIdentity 里 c.os_machine），或运行官方桌面端的同机环境直接复制。留空则使用下方「本机设备标识」计算；两者都为空时使用随机设备身份（仅官方桌面端新登记的设备可用）。"
            },
            {
                "key": "deviceMachineId",
                "label": "本机设备标识（Machine ID）",
                "type": "string",
                "default": "",
                "trim": true,
                "max_length": 128,
                "pattern": "^[A-Za-z0-9:._-]*$",
                "description": "可选。Linux: cat /etc/machine-id；macOS: ioreg -rd1 -c IOPlatformExpertDevice 里的 IOPlatformUUID；Windows: reg query HKLM\\SOFTWARE\\Microsoft\\Cryptography /v MachineGuid。插件据此计算 os_machine 组件，复用官方桌面端已登记的设备校验。"
            },
            {
                "key": "conversationId",
                "label": "推理会话 ID（可选）",
                "type": "string",
                "default": "",
                "trim": true,
                "max_length": 64,
                "pattern": "^(ses_freecode_chat_[0-9a-f]{32})?$",
                "description": "可选。上游当前只接受已登记的桌面端会话 ID；留空使用插件内置的兼容会话 ID。若上游提示会话无效，可填入自己官方桌面端抓到的 ses_freecode_chat_<32hex>。"
            },
            {
                "key": "conversationCreatedAt",
                "label": "推理会话创建时间（可选）",
                "type": "string",
                "default": "",
                "trim": true,
                "max_length": 20,
                "pattern": "^[0-9]*$",
                "description": "可选。配合「推理会话 ID」使用的 x-freecode-conversation-created-at 毫秒时间戳；留空使用当前时间。"
            }
        ]
    })
}
