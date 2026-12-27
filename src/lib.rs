//! Agent2API 提供商插件：FreeCode（freecode.sh）。
//!
//! 上游协议参考 2951461586/FreeCode2API：
//!   OAuth 设备流（auth.freecode.sh）+ DPoP（ES256）+ 机器指纹
//!   → Anthropic Messages 推理端点（api.freecode.sh/api/workspace/inference/v1/messages）
//! 对话协议转换交给宿主 `protocol.convert.v1`，本插件负责鉴权、续期、设备登记、
//! 模型目录与流式转发。

mod account;
mod chat;
mod client;
mod concurrency;
mod config;
mod crypto;
mod dpop;
mod errors;
mod identity;
mod login;
mod models;

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

pub const PROVIDER_ID: &str = "freecode";

sdk::export_provider!(handle);

fn metadata() -> Value {
    use sdk::error_rules::{attach, class};
    let meta = json!({
        "id": PROVIDER_ID,
        "label": "FreeCode",
        "order": 40,
        "capabilities": {
            "chat": true,
            "stateful": false,
            "refresh": true,
            "model_refresh": true,
            "usage": false,
            "checkin": false,
            "claims": false,
            "web_login": true,
            "sse_model_rewrite": true,
            "refresh_uses_account": true,
            "supports_default_model": true,
            "anonymous_default_session": false,
            "system_proxy_when_unset": false,
            "env_credentials": false
        },
        "login_methods": [
            { "kind": "browser", "button": "设备码登录", "hint": "打开 freecode.sh 授权页并确认设备码" },
            { "kind": "token", "label": "导入凭据 JSON", "placeholder": "粘贴包含 refreshToken 与 dpopJwk 的 JSON", "extra_fields": [] }
        ],
        "account_features": { "usage": false, "identifier": ["uid", "email"], "long_lived": true },
        "default_models": [
            { "id": "free", "name": "DeepSeek 4.1 Flash", "supportsToolCall": true },
            { "id": "gemini-neon", "name": "Gemini Helium", "supportsToolCall": true },
            { "id": "muse-ember", "name": "Muse Ember 1.1", "supportsToolCall": true },
            { "id": "gpt-astra", "name": "GPT-6.3 Astra", "supportsToolCall": true },
            { "id": "ergo", "name": "Ergo", "supportsToolCall": true }
        ],
        "settings_schema": config::schema(),
        "settings_group": { "label": "FreeCode" }
    });
    attach(
        meta,
        vec![
            class("auth", &[401], &["auth_expired", "device_verification_required"]),
            class("rate_limit", &[429], &[]),
            class("unsupported", &[409], &["client_update_required"]),
        ],
        vec![],
    )
}

fn handle(method: &str, params: Value) -> Result<Value> {
    match method {
        "init" => Ok(json!([metadata()])),
        "ping" => Ok(json!(true)),
        "provider.info" => Ok(metadata()),
        "admin.action" => match params["action"].as_str().unwrap_or("") {
            "auth.methods" => Ok(login::methods(&params)),
            "quota.sources" => Ok(json!([])),
            "network.user-agent" => Ok(json!({ "accountWide": true })),
            _ => Err(Error::unsupported()),
        },
        "account.normalize" => account::normalize(&params),
        "account.view" => Ok(account::view(&params["secret"])),
        "account.identity" => Ok(json!(account::account_identity(&params["secret"])?)),
        "token.ensure" => {
            let secret = client::ensure_account_access(false)?;
            Ok(json!(account::access_token(&secret)))
        }
        "token.refresh" => {
            let secret = client::ensure_account_access(true)?;
            Ok(json!(account::access_token(&secret)))
        }
        "token.expiring" => Ok(json!(client::expiring(&params)?)),
        "login.start" => login::start(&params),
        "login.poll" => login::poll(&params),
        "login.cancel" => login::cancel(),
        "models.list" => models::list(&params),
        "models.refresh" => models::refresh(&params),
        "conversation" => {
            chat::forward(params)?;
            Ok(Value::Null)
        }
        "classify" => errors::classify(
            params["status"]
                .as_u64()
                .and_then(|value| u16::try_from(value).ok())
                .unwrap_or(502),
            &params["body"],
        ),
        "is_error_response" => Ok(json!(
            params["status"].as_u64().unwrap_or(502) >= 400
                || params["body"]["type"] == "error"
                || params["body"]
                    .get("error")
                    .is_some_and(|value| !value.is_null())
        )),
        "error.policy" => Ok(json!({ "stop": false })),
        "retry.decision" => Ok(json!({ "action": "default" })),
        "retry_advice" => Ok(Value::Null),
        "cooldown_models" => Ok(json!({ "models": [] })),
        "reasoning_patch" => Ok(json!({
            "action": "skip",
            "reason": "FreeCode 上游是 Anthropic Messages，保留客户端思考参数与工具调用"
        })),
        "images.capabilities" => Ok(json!({ "generation": false, "editing": false })),
        "refusal_markers" => Ok(json!({ "finishes": [], "markers": [] })),
        _ => Err(Error::unsupported()),
    }
}
