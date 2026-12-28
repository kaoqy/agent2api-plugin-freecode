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

pub const CLIENT_ID: &str = "freecode-cli";
pub const OAUTH_SCOPE: &str = "openid profile email offline_access freecode:inference";
pub const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub const GRANT_REFRESH: &str = "refresh_token";

pub const DEFAULT_CLIENT_VERSION: &str = "0.1.0-rc.2041";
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

pub const CLIENT_ID: &str = "freecode-cli";
pub const OAUTH_SCOPE: &str = "openid profile email offline_access freecode:inference";
pub const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub const GRANT_REFRESH: &str = "refresh_token";

pub const DEFAULT_CLIENT_VERSION: &str = "0.1.0-rc.2045";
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
                "description": format!("留空使用内置版本 {DEFAULT_CLIENT_VERSION}；例如上游发新版后填写 0.1.0-rc.2045。")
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
                "key": "timezone",
                "label": "设备时区",
                "type": "string",
                "default": DEFAULT_TIMEZONE,
                "trim": true,
                "empty_is_default": true,
                "max_length": 64,
                "pattern": "^[A-Za-z0-9_/+-]*$",
                "description": format!("仅用于 x-freecode-timezone 请求头；留空使用 {DEFAULT_TIMEZONE}。使用非香港代理访问 Gemini 模型时可同步改为目标地区时区（如 America/Los_Angeles、Asia/Tokyo）。")
            }
        ]
    })
}
/// freecode 推理端点要求的桌面端引擎 User-Agent。
/// 不带 `opencode/latest/<engineVersion>/cli` 会被上游以 403 `desktop_client_required` 拒绝。
pub fn engine_user_agent() -> String {
    format!("opencode/latest/{}/cli", engine_version())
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
                "description": format!("留空使用内置版本 {DEFAULT_CLIENT_VERSION}；例如上游发新版后填写 0.1.0-rc.2038。")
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
                "key": "timezone",
                "label": "设备时区",
                "type": "string",
                "default": DEFAULT_TIMEZONE,
                "trim": true,
                "empty_is_default": true,
                "max_length": 64,
                "pattern": "^[A-Za-z0-9_/+-]*$",
                "description": format!("仅用于 x-freecode-timezone 请求头；留空使用 {DEFAULT_TIMEZONE}。使用非香港代理访问 Gemini 模型时可同步改为目标地区时区（如 America/Los_Angeles、Asia/Tokyo）。")
            }
        ]
    })
}
