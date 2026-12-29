//! Agent2API 提供商插件：FreeCode（freecode.sh）。
//!
//! 上游协议参考 2951461586/FreeCode2API：
//!   OAuth 设备流（auth.freecode.sh）+ DPoP（ES256）+ 机器指纹
//!   → Anthropic Messages 推理端点（api.freecode.sh/api/workspace/inference/v1/messages）
//! 对话协议转换交给宿主 `protocol.convert.v1`，本插件负责鉴权、续期、设备登记、
//! 模型目录、配额查询（与 https://freecode.sh/account/usage 同源接口）与流式转发。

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
mod usage;

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};

pub const PROVIDER_ID: &str = "freecode";

sdk::export_provider!(handle);

fn metadata() -> Value {
    use sdk::error_rules::{attach, class, class_scoped, rule};
    let meta = json!({
        "id": PROVIDER_ID,
        "label": "FreeCode",
        "order": 40,
        "capabilities": {
            "chat": true,
            "stateful": false,
            "refresh": true,
            "model_refresh": true,
            "usage": true,
            "checkin": false,
            "claims": false,
            "web_login": true,
            "sse_model_rewrite": true,
            "refresh_uses_account": true,
            "supports_default_model": true,
            "anonymous_default_session": false,
            "system_proxy_when_unset": true,
            "env_credentials": false
        },
        "login_methods": [
            { "kind": "browser", "button": "设备码登录", "hint": "打开 freecode.sh 授权页并确认设备码" },
            { "kind": "token", "label": "导入凭据 JSON", "placeholder": "粘贴包含 refreshToken 与 dpopJwk 的 JSON", "extra_fields": [] }
        ],
        "account_features": {
            "usage": true,
            "identifier": ["uid", "email"],
            "long_lived": true
        },
        "usage_query": { "concurrency": 2, "minIntervalMs": 3000 },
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
            class("auth", &[401], &[]),
            class("auth", &[], &["unauthenticated", "authentication_required", "invalid_session", "auth_expired", "invalid_grant"]),
            class_scoped("auth", &[], &["device_verification_required"], "account"),
            class_scoped("rate_limit", &[], &["concurrency_busy", "model_account_concurrency_limited"], "account"),
            class("rate_limit", &[], &["model_concurrency_exhausted", "rate_limited", "model_rate_limited", "model_device_rate_limited", "model_risk_throttled", "too_many_requests", "model_gateway_rate_limited", "inference_model_rate_limited"]),
            class("rate_limit", &[429], &[]),
            class_scoped("quota", &[], &["model_user_daily_budget_exhausted", "model_global_daily_budget_exhausted", "model_budget_exhausted"], "account"),
            class_scoped("quota", &[], &["model_token_budget_exhausted", "model_spend_budget_exhausted", "model_gateway_budget_exhausted", "model_guest_trial_exhausted", "model_guest_network_daily_budget_exhausted", "monetization_turn_limit"], "model"),
            class_scoped("quota", &[], &["model_promo_credit_exhausted", "model_openai_credit_exhausted", "provider_usage_limit_reached", "provider_third_party_quota"], "model"),
            class("content", &[], &["model_gateway_content_refused", "content_filter", "content_policy_violation", "content_blocked"]),
            class_scoped("unsupported", &[], &["model_gateway_region_unavailable"], "model"),
            class_scoped("unsupported", &[], &["unsupported_model_route", "funded_model_unavailable", "model_not_available_for_account", "model_unavailable"], "model"),
            class_scoped("unsupported", &[], &["ergo_voucher_required", "ergo_voucher_expired", "ergo_voucher_exhausted"], "model"),
            class_scoped("unsupported", &[], &["vpn_blocked", "account_blocked", "device_revoked"], "account"),
            class("transient", &[], &["model_gateway_unavailable", "model_gateway_timeout", "model_capacity_unavailable", "model_admission_unavailable", "model_request_unavailable", "model_reply_interrupted", "neon_step_retry_exhausted", "api_error", "internal_error", "overloaded_error"]),
            class("bad_request", &[], &["request_too_large", "payload_too_large", "model_gateway_request_too_large", "model_gateway_context_rejected", "model_gateway_continuation_unsupported", "model_gateway_rejected_request", "model_gateway_attachment_rejected", "model_image_too_large", "prompt_too_long", "prompt_invalid_request"]),
            class("bad_request", &[400, 413, 422], &[]),
        ],
        vec![
            rule("region_unavailable", "模型地区限制（Google 模型香港 IP 等）", "Google 系模型在香港等地区 IP 不可用，切换其他账号尝试并降低当前账号该模型优先级。", "unsupported", &[], "model_gateway_region_unavailable", "switch_account", "deprioritize", 1800, true, 7200, "model"),
            rule("model_route_unsupported", "账号无该模型权限", "当前账号无该模型访问权限，切换其他账号尝试。", "unsupported", &[], "unsupported_model_route", "switch_account", "deprioritize", 1800, true, 7200, "model"),
            rule("funded_model_unavailable", "模型已从目录下架或暂不可用", "该模型当前不在 funded-models 列表中（例如限时推广结束）；降低该模型优先级，改用目录内可用模型。", "unsupported", &[], "funded_model_unavailable", "switch_provider", "deprioritize", 1800, true, 7200, "model"),
            rule("ergo_voucher_required", "Ergo 需要模型凭证", "当前账号缺少有效 Ergo 凭证，切换其他账号尝试。", "unsupported", &[], "ergo_voucher_required", "switch_account", "deprioritize", 1800, true, 7200, "model"),
            rule("ergo_voucher_expired", "Ergo 模型凭证已过期", "当前账号 Ergo 凭证已过期，切换其他账号尝试。", "unsupported", &[], "ergo_voucher_expired", "switch_account", "deprioritize", 1800, true, 7200, "model"),
            rule("ergo_voucher_exhausted", "Ergo 模型凭证额度不足", "当前账号 Ergo 凭证无法覆盖本次请求，切换其他账号尝试。", "unsupported", &[], "ergo_voucher_exhausted", "switch_account", "deprioritize", 1800, true, 7200, "model"),
            rule("device_verification", "设备校验未通过", "当前账号设备身份未登记或指纹无效，切换其他账号并冷却该账号；必要时重新登录。", "auth", &[], "device_verification_required", "switch_account", "fixed", 300, false, 300, "account"),
            rule("vpn_blocked", "出口被识别为 VPN", "上游赞助方拒绝 VPN 出口，切换其他账号尝试并冷却该账号出口。", "unsupported", &[], "vpn_blocked", "switch_account", "fixed", 1800, false, 1800, "account"),
            rule("account_blocked", "账号被上游封禁", "当前账号被封禁或暂停使用，切换其他账号。", "unsupported", &[], "account_blocked", "switch_account", "deprioritize", 1800, true, 7200, "account"),
            rule("device_revoked", "登录设备被吊销", "当前设备已被吊销，切换其他账号并提示重新登录。", "unsupported", &[], "device_revoked", "switch_account", "deprioritize", 1800, true, 7200, "account"),
        ],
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
        "usage.query" => usage::query(&params),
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
