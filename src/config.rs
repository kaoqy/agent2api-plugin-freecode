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

pub const DEFAULT_CLIENT_VERSION: &str = "0.1.0-rc.2037";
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
        "description": "freecode.sh 上游按客户端版本号拒绝旧客户端；留空使用插件内置版本，遇到 client_update_required 时在这里填写新版版本号即可，无需重新安装插件。",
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
