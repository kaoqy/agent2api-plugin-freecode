//! 上游 `/api/workspace/funded-models` 模型目录（账号维度由宿主持久化缓存）。

use agent2api_wasm_sdk::{self as sdk, json, Result, Value};

use crate::client;
use crate::config;
use crate::crypto::text;

const TTL_MS: i64 = 10 * 60 * 1000;

fn empty() -> Value {
    json!({ "models": [], "meta": { "remote": false, "refreshed_at": 0 } })
}

fn cached() -> Result<Value> {
    let value = sdk::catalog::cached()?;
    if value["models"].is_array() && value["meta"].is_object() {
        Ok(value)
    } else {
        Ok(empty())
    }
}

fn outcome(mut value: Value, refreshed: bool, message: Option<String>) -> Value {
    value["refreshed"] = json!(refreshed);
    value["count"] = json!(value["models"].as_array().map(Vec::len).unwrap_or(0));
    if let Some(message) = message {
        value["message"] = json!(message);
    }
    value
}

pub fn list(params: &Value) -> Result<Value> {
    if params["account"].as_str().unwrap_or("").is_empty() {
        return Ok(empty());
    }
    cached()
}

pub fn refresh(params: &Value) -> Result<Value> {
    if params["account"].as_str().unwrap_or("").is_empty() {
        return Ok(outcome(empty(), false, None));
    }
    let previous = cached()?;
    if params["force"].as_bool() != Some(true) {
        let age = sdk::now().saturating_sub(previous["meta"]["refreshed_at"].as_i64().unwrap_or(0));
        if previous["meta"]["remote"] == true && (0..TTL_MS).contains(&age) {
            return Ok(outcome(previous, false, None));
        }
    }
    let catalog_url = format!("{}?launches=1", config::CATALOG_URL);
    let response = client::send_account(
        "GET",
        &catalog_url,
        json!({ "x-freecode-desktop-funded-catalog": "1" }),
        None,
        Some("desktop"),
        None,
        30_000,
    );
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            if matches!(error.code.as_deref(), Some("account_changed" | "forbidden" | "auth_expired")) {
                return Err(error);
            }
            return Ok(outcome(previous, false, Some(error.message)));
        }
    };
    let status = response.status;
    let bytes = match response.bytes(1024 * 1024) {
        Ok(bytes) => bytes,
        Err(error) => return Ok(outcome(previous, false, Some(error.message))),
    };
    let payload: Value = match serde_json::from_slice(&bytes) {
        Ok(payload) => payload,
        Err(_) => {
            return Ok(outcome(
                previous,
                false,
                Some(format!("FreeCode 模型目录返回了非 JSON 响应（HTTP {status}）")),
            ))
        }
    };
    if !(200..300).contains(&status) {
        let (code, message) = crate::errors::parse_body(&payload);
        if status == 401 {
            return Err(crate::errors::upstream_fields(401, &code, &message, &config::client_version()));
        }
        return Ok(outcome(
            previous,
            false,
            Some(format!(
                "FreeCode 模型目录查询失败（HTTP {status}）：{}",
                if message.is_empty() { code } else { message }
            )),
        ));
    }
    let Some(rows) = payload.get("models").and_then(Value::as_array) else {
        return Ok(outcome(previous, false, Some("FreeCode 模型目录格式无法识别（保留现有清单）".into())));
    };
    if rows.len() > 4096 {
        return Ok(outcome(previous, false, Some("FreeCode 模型目录条目超过上限（保留现有清单）".into())));
    }
    let mut models: Vec<Value> = Vec::with_capacity(rows.len());
    for row in rows {
        let id = text(row, &["id"]);
        if id.is_empty() || id.len() > 512 || id.chars().any(char::is_control) {
            continue;
        }
        if models.iter().any(|model: &Value| model["id"].as_str() == Some(id.as_str())) {
            continue;
        }
        let name = {
            let label = text(row, &["label", "name"]);
            if label.is_empty() { id.clone() } else { label }
        };
        models.push(json!({ "id": id, "name": name, "supportsToolCall": true }));
    }
    if models.is_empty() {
        return Ok(outcome(previous, false, Some("FreeCode 模型目录为空（保留现有清单）".into())));
    }
    let refreshed = sdk::catalog::refreshed(models);
    if refreshed.to_string().len() > 256 * 1024 {
        return Ok(outcome(previous, false, Some("FreeCode 模型目录超过宿主限额（保留现有清单）".into())));
    }
    Ok(refreshed)
}
