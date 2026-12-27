//! 账号配额查询（`usage.query`），对应网页 https://freecode.sh/account/usage 的数据源：
//!   1. `GET https://api.freecode.sh/api/workspace/usage`
//!      → `usage.today.usedRatio` / `usage.today.resetsAt`（今日共享额度，usedRatio 是**已用**比例）、
//!        `usage.totals.{tokens,messages}` 与 `usage.activity.{windowDays,days[]}`（近 30 天活动）。
//!   2. `GET https://api.freecode.sh/api/workspace/funded-models?launches=1`
//!      → `promotion`（Gemini Helium 等推广池）、`astraPromotion`（一次性 Astra 池），
//!        以及 `models[].freeForNewChatsUntil`（Muse Ember 限时无限新会话推广，存在时 Ember 不占共享日额度）。
//!
//! 两个端点都用 OAuth Bearer + DPoP 自证（`client::send_account` 自动续期与 403 设备登记重试）。
//! 缺失或非法的 ratio 绝不补 0（0 表示满额未用），而是跳过该窗口。

use agent2api_wasm_sdk::{json, Error, Result, Value};

use crate::client;
use crate::config;
use crate::errors;
use crate::crypto::text;

const HTTP_TIMEOUT_MS: u64 = 30_000;
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

fn usable_ratio(value: &Value) -> Option<f64> {
    let number = value.as_f64()?;
    if number.is_finite() && (0.0..=1.0).contains(&number) {
        Some(number)
    } else {
        None
    }
}

fn round_percent(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn format_int(value: i64) -> String {
    let digits = value.to_string();
    let bytes = digits.as_bytes();
    let mut out = String::with_capacity(bytes.len() + bytes.len() / 3);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 && (bytes.len() - index) % 3 == 0 {
            out.push(',');
        }
        out.push(*byte as char);
    }
    out
}

fn get_json(url: &str, extra: Value) -> Result<(u16, Value)> {
    let response = client::send_account("GET", url, extra, None, Some("desktop"), None, HTTP_TIMEOUT_MS)?;
    let status = response.status;
    let bytes = response.bytes(MAX_BODY_BYTES).unwrap_or_default();
    let value = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
    Ok((status, value))
}

fn fetch_usage_payload() -> Result<Value> {
    let (status, payload) = get_json(config::USAGE_URL, json!({}))?;
    if (200..300).contains(&status) {
        let has_today = payload.get("usage").and_then(|u| u.get("today")).is_some() || payload.get("today").is_some();
        if has_today {
            return Ok(payload);
        }
        // 少数账号默认视图不带 today：回退到 ?view=today 或 auth.freecode.sh 同源路径。
        let today_url = format!("{}?view=today", config::USAGE_URL);
        if let Ok((s, p)) = get_json(&today_url, json!({})) {
            if (200..300).contains(&s) && (p.get("usage").and_then(|u| u.get("today")).is_some() || p.get("today").is_some()) {
                return Ok(p);
            }
        }
    }
    if status == 401 {
        return Err(Error::http(401, "FreeCode 登录态已失效，无法读取配额").with_code("auth_expired"));
    }
    // api.freecode.sh 不可用（404/5xx）时尝试 auth.freecode.sh 的同一工作区接口。
    let auth_url = format!("{}/api/workspace/usage", config::AUTH_ORIGIN);
    if let Ok((s2, p2)) = get_json(&auth_url, json!({})) {
        if (200..300).contains(&s2) {
            return Ok(p2);
        }
        if s2 == 401 {
            return Err(Error::http(401, "FreeCode 登录态已失效，无法读取配额").with_code("auth_expired"));
        }
    }
    Err(errors::upstream(status, &payload, &config::client_version()))
}

fn fetch_funded_pools() -> Value {
    let url = format!("{}?launches=1", config::CATALOG_URL);
    match get_json(&url, json!({ "x-freecode-desktop-funded-catalog": "1" })) {
        Ok((status, value)) if (200..300).contains(&status) && value.is_object() => value,
        _ => Value::Null,
    }
}

struct WindowSpec {
    key: String,
    label: String,
    window: Option<&'static str>,
    used_ratio: Option<f64>,
    remaining_percent: Option<f64>,
    unlimited: bool,
    resets_at: Option<i64>,
    models: Vec<String>,
}

fn build_window(spec: &WindowSpec, provider_id: &str) -> (Value, Value) {
    let mut row = json!({
        "key": spec.key,
        "label": spec.label,
        "group": "FreeCode",
        "unit": "%",
    });
    if let Some(window) = spec.window {
        row["window"] = json!(window);
    }
    let mut source = json!({
        "id": format!("window:{}", spec.key),
        "provider": provider_id,
        "label": spec.label,
        "unit": "%",
        "models": spec.models,
    });
    if spec.unlimited {
        row["unlimited"] = json!(true);
        source["unlimited"] = json!(true);
        source["remainingPercent"] = Value::Null;
    } else if let Some(ratio) = spec.used_ratio {
        let used_percent = round_percent(ratio * 100.0);
        let remaining_percent = spec
            .remaining_percent
            .unwrap_or_else(|| (100.0 - ratio * 100.0).clamp(0.0, 100.0));
        row["usedPercent"] = json!(used_percent);
        row["remainingPercent"] = json!(remaining_percent);
        source["used"] = json!(used_percent);
        source["total"] = json!(100);
        source["remaining"] = json!(remaining_percent);
        source["remainingPercent"] = json!(remaining_percent);
    }
    if let Some(at) = spec.resets_at.filter(|at| *at > 0) {
        row["resetsAt"] = json!(at);
        source["resetsAt"] = json!(at);
    }
    (row, source)
}

/// 与桌面端 account/usage 页面一致的共享日额度模型分组：
/// - 基础模型 = `defaultModel`（DeepSeek 4.1 Flash 12-14）；
/// - `muse-ember` 存在且 `freeForNewChatsUntil` 尚未到期时，Ember 走限时无限新会话推广，不占共享日额度；
/// - `muse-ember` 存在但推广已结束/未配置时，与基础模型共享日额度；
/// - 地区受限时上游可能只返回基础模型（并带 `availabilityNotice`），此时不能凭空补出 Ember/Gemini。
fn daily_group(funded: &Value, now: i64) -> (Vec<String>, Vec<String>, Option<(String, i64)>, Vec<String>) {
    let default_model = funded["defaultModel"].as_str().unwrap_or("free");
    let rows = funded["models"].as_array().cloned().unwrap_or_default();
    let label_of = |row: &Value, fallback: &str| -> String {
        let label = text(row, &["label", "name"]);
        if label.is_empty() { fallback.to_string() } else { label }
    };
    let base_label = rows
        .iter()
        .find(|row| row["id"].as_str() == Some(default_model))
        .map(|row| label_of(row, "DeepSeek 4.1 Flash"))
        .unwrap_or_else(|| "DeepSeek 4.1 Flash".to_string());
    let ember_row = rows
        .iter()
        .find(|row| row["id"].as_str() == Some("muse-ember"))
        .or_else(|| {
            rows.iter()
                .find(|row| row.get("freeForNewChatsUntil").is_some_and(|value| !value.is_null()))
        });
    let ember_label = ember_row
        .map(|row| label_of(row, "Muse Ember"))
        .unwrap_or_else(|| "Muse Ember".to_string());
    let ember_until = ember_row
        .and_then(|row| errors::timestamp_ms(&row["freeForNewChatsUntil"]))
        .filter(|at| *at > now);
    let mut daily_ids = vec![default_model.to_string()];
    let mut daily_labels = vec![base_label];
    let mut ember_promo = None;
    if let Some(until) = ember_until {
        ember_promo = Some((ember_label, until));
    } else if ember_row.is_some() {
        daily_ids.push("muse-ember".to_string());
        daily_labels.push(ember_label);
    }
    let mut warnings = Vec::new();
    let notice = text(funded, &["availabilityNotice"]);
    if !notice.is_empty() {
        let message = match notice.as_str() {
            "ember_region_unavailable" => "Muse Ember / Gemini 在当前出口 IP 所在地区不可用；为该账号配置非香港出口代理后可恢复".to_string(),
            other => format!("FreeCode 地区提示：{other}"),
        };
        warnings.push(message);
    }
    (daily_ids, daily_labels, ember_promo, warnings)
}

fn pool_window(pool: &Value, fallback_key: &str, fallback_label: &str, window: Option<&'static str>) -> Option<WindowSpec> {
    if !pool.is_object() {
        return None;
    }
    let ratio = usable_ratio(&pool["usedRatio"])?;
    let model = text(pool, &["model"]);
    let label = {
        let raw = text(pool, &["label"]);
        if raw.is_empty() { fallback_label.to_string() } else { raw }
    };
    let key = if model.is_empty() {
        format!("promo:{fallback_key}")
    } else {
        format!("promo:{model}")
    };
    let models = if model.is_empty() { vec![] } else { vec![model] };
    let resets_at = errors::timestamp_ms(&pool["resetsAt"]);
    Some(WindowSpec {
        key,
        label,
        window,
        used_ratio: Some(ratio),
        remaining_percent: None,
        unlimited: false,
        resets_at,
        models,
    })
}

pub fn query(_params: &Value) -> Result<Value> {
    let record = crate::account::current()?;
    let secret = &record["secret"];
    let user = {
        let email = text(secret, &["email"]);
        if !email.is_empty() {
            email
        } else {
            let name = text(secret, &["name"]);
            if !name.is_empty() { name } else { text(secret, &["userId", "user_id"]) }
        }
    };

    let payload = fetch_usage_payload()?;
    let usage = payload
        .get("usage")
        .filter(|value| value.is_object())
        .unwrap_or(&payload);
    let funded = fetch_funded_pools();
    let now = agent2api_wasm_sdk::now();
    let (daily_ids, daily_labels, ember_promo, warnings) = daily_group(&funded, now);

    let mut specs: Vec<WindowSpec> = Vec::new();
    if let Some(today) = usage.get("today").filter(|value| value.is_object()) {
        if let Some(ratio) = usable_ratio(&today["usedRatio"]) {
            let remaining = ((1.0 - ratio) * 100.0).clamp(0.0, 100.0);
            specs.push(WindowSpec {
                key: "daily".to_string(),
                label: format!("每日额度（{}）", daily_labels.join(" and ")),
                window: Some("daily"),
                used_ratio: Some(ratio),
                remaining_percent: Some(remaining),
                unlimited: false,
                resets_at: errors::timestamp_ms(&today["resetsAt"]),
                models: daily_ids,
            });
        }
    }
    if let Some(spec) = pool_window(&funded["promotion"], "promotion", "Gemini Helium 推广额度", Some("weekly")) {
        specs.push(spec);
    }
    if let Some(spec) = pool_window(&funded["astraPromotion"], "astra", "Astra 赠送额度", None) {
        specs.push(spec);
    }
    if let Some((label, until)) = ember_promo {
        specs.push(WindowSpec {
            key: "promo:ember-unlimited".to_string(),
            label: format!("{label}（限时无限）"),
            window: None,
            used_ratio: None,
            remaining_percent: None,
            unlimited: true,
            resets_at: Some(until),
            models: vec!["muse-ember".to_string()],
        });
    }

    if specs.is_empty() {
        return Err(Error::http(502, "FreeCode 配额接口返回中缺少 usage.today.usedRatio，未伪造零额度").with_code("usage_unavailable"));
    }

    let mut windows = Vec::with_capacity(specs.len());
    let mut sources = Vec::with_capacity(specs.len());
    let mut min_remaining: Option<f64> = None;
    for spec in &specs {
        if !spec.unlimited {
            if let Some(remaining) = spec.remaining_percent {
                min_remaining = Some(min_remaining.map_or(remaining, |current| current.min(remaining)));
            } else if let Some(ratio) = spec.used_ratio {
                let remaining = ((1.0 - ratio) * 100.0).clamp(0.0, 100.0);
                min_remaining = Some(min_remaining.map_or(remaining, |current| current.min(remaining)));
            }
        }
        let (row, source) = build_window(spec, config::PROVIDER_ID);
        windows.push(row);
        sources.push(source);
    }

    let null_json = Value::Null;
    let totals = usage.get("totals").filter(|value| value.is_object()).unwrap_or(&null_json);
    let total_tokens_i64 = totals["tokens"].as_i64().or_else(|| totals["tokens"].as_f64().map(|n| n as i64));
    let total_messages_i64 = totals["messages"].as_i64().or_else(|| totals["messages"].as_f64().map(|n| n as i64));
    let activity = usage.get("activity").filter(|value| value.is_object()).unwrap_or(&null_json);
    let window_days = activity["windowDays"].as_i64().unwrap_or(30).max(1);
    let days = activity["days"].as_array().cloned().unwrap_or_default();
    let active_days = days
        .iter()
        .filter(|day| {
            day["active"].as_bool() == Some(true)
                || day["tokens"].as_i64().is_some_and(|n| n > 0)
        })
        .count();

    let mut wallets = Vec::new();
    if let Some(tokens) = total_tokens_i64 {
        wallets.push(json!({
            "type": "tokens_activity",
            "displayName": format!("近{window_days}天 Token"),
            "balance": tokens,
            "balanceView": format_int(tokens),
            "snapshot": true,
        }));
    }
    if let Some(messages) = total_messages_i64 {
        wallets.push(json!({
            "type": "messages_activity",
            "displayName": format!("近{window_days}天消息"),
            "balance": messages,
            "balanceView": format!("{} 条 · 活跃 {active_days} 天", format_int(messages)),
            "snapshot": true,
        }));
    }

    let mut report = json!({
        "available": min_remaining,
        "unit": "%",
        "plan": "FreeCode",
        "user": user,
        "subscription": { "planName": "FreeCode 免费额度" },
        "windows": windows,
        "wallets": wallets,
        "quotaSources": sources,
        "activity": {
            "windowDays": window_days,
            "tokens": total_tokens_i64,
            "messages": total_messages_i64,
            "activeDays": active_days,
        },
    });
    if let Some(tokens) = total_tokens_i64 {
        report["totals"] = json!({ "tokens": tokens, "messages": total_messages_i64 });
    }
    if !warnings.is_empty() {
        report["warnings"] = json!(warnings);
    }
    Ok(report)
}
