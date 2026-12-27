//! 对话转发：OpenAI Chat 请求 → 宿主 `protocol.request` 转 Anthropic Messages →
//! 调 freecode 上游推理端点 → Anthropic SSE 经宿主 `protocol.convert.v1` 转回
//! OpenAI Chat SSE，流式推给网关。
//!
//! 性能相关：
//! - 复用会话：按宿主传入的 `session`（或账号默认会话）派生稳定的
//!   `x-freecode-conversation` 与 `created-at`，吃到上游会话级前缀缓存；
//! - 批量转换：一次 `http.read` 内的多个 Anthropic 事件合并成一次
//!   `protocol.push`，转换后的多个 OpenAI chunk 合并成一次 `stream.chunk`；
//! - 并发闸门：同一账号最多 4 个在途 run（上游硬限制），超出在插件内排队；
//! - 429 `All runs are busy` 按 `Retry-After` 自动重试；普通限流带 `reset_at`
//!   返回，交给宿主冷却/切换账号。

use agent2api_wasm_sdk::{
    self as sdk, json, protocol, sse::SseDecoder, Error, Result, Value,
};

use crate::client;
use crate::concurrency;
use crate::config;
use crate::crypto::{sha256, sha256_hex, text, uuid_from_bytes};
use crate::errors;

const CONVERSATION_TTL_MS: i64 = 86_400_000;
const MAX_BUSY_RETRIES: u32 = 3;

pub fn strip_model(raw: &str) -> String {
    let raw = raw.trim();
    raw.strip_prefix("freecode/")
        .or_else(|| raw.strip_prefix("freecode:"))
        .unwrap_or(raw)
        .trim()
        .to_string()
}

fn number_value(value: &Value) -> Option<Value> {
    if let Some(number) = value.as_i64() {
        return Some(json!(number));
    }
    if let Some(number) = value.as_u64() {
        return i64::try_from(number).ok().map(|number| json!(number));
    }
    if let Some(number) = value.as_f64().filter(|number| number.is_finite()) {
        return Some(json!(number as i64));
    }
    value
        .as_str()
        .and_then(|text| text.trim().parse::<i64>().ok())
        .map(|number| json!(number))
}

fn first_number(object: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<Value> {
    let mut zero = None;
    for key in keys {
        if let Some(value) = object.get(*key).and_then(number_value) {
            if value.as_i64().is_some_and(|number| number > 0) {
                return Some(value);
            }
            zero = Some(value);
        }
    }
    zero
}

fn nested_number(usage: &serde_json::Map<String, Value>, containers: &[&str], keys: &[&str]) -> Option<Value> {
    for container in containers {
        if let Some(details) = usage.get(*container).and_then(Value::as_object) {
            if let Some(value) = first_number(details, keys) {
                if value.as_i64().is_some_and(|number| number > 0) {
                    return Some(value);
                }
            }
        }
    }
    None
}

/// 把上游 usage 的别名（camelCase / 短名 / OpenAI 嵌套形态）归一成 Anthropic 规范字段，
/// 让宿主的 Anthropic→OpenAI 转换器能正确读出缓存命中/写入 token。
/// 占位 0 不覆盖同帧里的正数别名；任意别名有正数时优先正数。
fn normalize_usage(usage: &mut Value) {
    let Some(object) = usage.as_object_mut() else {
        return;
    };
    if !object.get("input_tokens").and_then(number_value).is_some_and(|value| value.as_i64().is_some_and(|number| number > 0)) {
        if let Some(value) = first_number(object, &["input"]) {
            object.insert("input_tokens".into(), value);
        }
    }
    if !object.get("output_tokens").and_then(number_value).is_some_and(|value| value.as_i64().is_some_and(|number| number > 0)) {
        if let Some(value) = first_number(object, &["output"]) {
            object.insert("output_tokens".into(), value);
        }
    }
    let cache_read = first_number(
        object,
        &[
            "cacheRead",
            "cache_read",
            "cache_read_input_tokens",
            "cacheReadInputTokens",
            "cache_read_tokens",
            "cached_tokens",
            "cached_input_tokens",
            "prompt_cache_hit_tokens",
        ],
    )
    .or_else(|| {
        nested_number(
            object,
            &["prompt_tokens_details", "input_tokens_details"],
            &["cached_tokens", "cache_read_tokens", "cached_input_tokens"],
        )
    });
    if let Some(value) = cache_read {
        let replace = match object.get("cache_read_input_tokens").and_then(number_value).and_then(|value| value.as_i64()) {
            Some(current) => current <= 0 && value.as_i64().is_some_and(|number| number > 0),
            None => true,
        };
        if replace {
            object.insert("cache_read_input_tokens".into(), value);
        }
    }
    let cache_creation = first_number(
        object,
        &[
            "cacheWrite",
            "cache_write",
            "cache_creation_input_tokens",
            "cacheWriteInputTokens",
            "cache_creation_tokens",
            "cache_write_tokens",
        ],
    )
    .or_else(|| {
        object
            .get("cache_creation")
            .and_then(Value::as_object)
            .and_then(|details| {
                let short = details.get("ephemeral_5m_input_tokens").and_then(number_value).and_then(|value| value.as_i64()).unwrap_or(0);
                let long = details.get("ephemeral_1h_input_tokens").and_then(number_value).and_then(|value| value.as_i64()).unwrap_or(0);
                (short > 0 || long > 0).then(|| json!(short.saturating_add(long)))
            })
    });
    if let Some(value) = cache_creation {
        let replace = match object.get("cache_creation_input_tokens").and_then(number_value).and_then(|value| value.as_i64()) {
            Some(current) => current <= 0 && value.as_i64().is_some_and(|number| number > 0),
            None => true,
        };
        if replace {
            object.insert("cache_creation_input_tokens".into(), value);
        }
    }
}

fn normalize_usage_event(event: &mut Value) {
    if let Some(usage) = event.get_mut("usage") {
        normalize_usage(usage);
    }
    if let Some(message) = event.get_mut("message") {
        if let Some(usage) = message.get_mut("usage") {
            normalize_usage(usage);
        }
    }
}

/// 跨事件保留正数 usage：上游常在 message_start 报真实输入/缓存，
/// 在 message_delta 用 0 占位；宿主转换器按「字段存在即覆盖」吸收，
/// 不还原就会把命中 token 覆盖成 0。
#[derive(Default)]
struct UsageHistory {
    input: i64,
    output: i64,
    cache_read: i64,
    cache_creation: i64,
}

fn restore_usage(usage: &mut Value, history: &mut UsageHistory) {
    normalize_usage(usage);
    let Some(object) = usage.as_object_mut() else {
        return;
    };
    let fields: [(&str, &mut i64); 4] = [
        ("input_tokens", &mut history.input),
        ("output_tokens", &mut history.output),
        ("cache_read_input_tokens", &mut history.cache_read),
        ("cache_creation_input_tokens", &mut history.cache_creation),
    ];
    for (key, slot) in fields {
        match object
            .get(key)
            .and_then(number_value)
            .and_then(|value| value.as_i64())
        {
            Some(value) if value > 0 => *slot = value,
            Some(_) if *slot > 0 => {
                object.insert(key.into(), json!(*slot));
            }
            _ => {}
        }
    }
}

fn restore_usage_event(event: &mut Value, history: &mut UsageHistory) {
    if let Some(usage) = event.get_mut("usage") {
        restore_usage(usage, history);
    }
    if let Some(message) = event.get_mut("message") {
        if let Some(usage) = message.get_mut("usage") {
            restore_usage(usage, history);
        }
    }
}

fn count_cache_control(value: &Value) -> usize {
    match value {
        Value::Object(object) => {
            let own = usize::from(object.get("cache_control").is_some_and(Value::is_object));
            own + object.values().map(count_cache_control).sum::<usize>()
        }
        Value::Array(items) => items.iter().map(count_cache_control).sum(),
        _ => 0,
    }
}

/// 客户端没有显式给 cache_control 断点时，给长上下文的稳定前缀补上断点：
/// system 末尾 + 最后一条 user 消息（覆盖 system/tools/历史前缀），
/// 让上游真正返回 cache_read_input_tokens（否则全部按未缓存输入计费）。
fn ensure_cache_control(body: &mut Value) {
    let size = serde_json::to_string(body).map(|text| text.len()).unwrap_or(0);
    if size < 4096 {
        return;
    }
    let explicit_count = count_cache_control(body);
    if explicit_count >= 4 {
        return;
    }
    let explicit = explicit_count > 0;
    let cache = json!({ "type": "ephemeral" });
    let Some(object) = body.as_object_mut() else {
        return;
    };
    if !explicit {
        if let Some(system) = object.get_mut("system") {
            match system {
                Value::String(text) if !text.is_empty() => {
                    let text = text.clone();
                    *system = json!([{ "type": "text", "text": text, "cache_control": cache }]);
                }
                Value::Array(blocks) => {
                    if let Some(last) = blocks
                        .iter_mut()
                        .rev()
                        .find(|block| block.is_object() && block.get("cache_control").is_none())
                    {
                        last["cache_control"] = cache.clone();
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(messages) = object.get_mut("messages").and_then(Value::as_array_mut) {
        if let Some(message) = messages
            .iter_mut()
            .rev()
            .find(|message| message["role"].as_str() == Some("user"))
        {
            match message.get_mut("content") {
                Some(Value::String(text)) if !text.is_empty() => {
                    let text = text.clone();
                    message["content"] = json!([{ "type": "text", "text": text, "cache_control": cache }]);
                }
                Some(Value::Array(blocks)) => {
                    if let Some(last) = blocks.iter_mut().rev().find(|block| {
                        block.is_object()
                            && matches!(
                                block["type"].as_str(),
                                Some("text" | "tool_result" | "image" | "document")
                            )
                    }) {
                        if last.get("cache_control").is_none() {
                            last["cache_control"] = cache;
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn retry_after_ms(headers: &Value) -> Option<i64> {
    let raw = headers["retry-after"]
        .as_str()
        .or_else(|| headers["Retry-After"].as_str())?;
    let seconds = raw.trim().parse::<f64>().ok()?;
    if seconds.is_finite() && seconds >= 0.0 {
        Some((seconds * 1000.0).min(60_000.0) as i64)
    } else {
        None
    }
}

fn is_runs_busy(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("all runs are busy") || lower.contains("wait for a reply to finish")
}

/// 没有宿主 session 时的会话键：用首条用户消息的哈希区分不同对话，
/// 避免同一账号下的多个对话共用 `account-default` 导致前缀缓存互相覆盖。
/// 同一对话后续轮次的首条用户消息不变，因此键保持稳定。
fn first_user_fingerprint(body: &Value, account: &str) -> Option<String> {
    for message in body["messages"].as_array()? {
        if message["role"].as_str() != Some("user") {
            continue;
        }
        let text = match &message["content"] {
            Value::String(text) => text.clone(),
            Value::Array(blocks) => {
                let mut out = String::new();
                for block in blocks {
                    if block["type"].as_str() == Some("text") {
                        if let Some(text) = block["text"].as_str() {
                            out.push_str(text);
                        }
                    }
                }
                out
            }
            _ => String::new(),
        };
        if text.is_empty() {
            continue;
        }
        return Some(sha256_hex(&format!("freecode:first-user:v1\u{0}{account}\u{0}{text}")));
    }
    None
}

/// 从宿主会话标识派生稳定的上游 conversation id / created-at。
///
/// 宿主 `conversation` 参数来自客户端会话头（x-session-id、prompt_cache_key、
/// Claude Code metadata.user_id 等）；没有会话标识时退化为每账号一个默认会话，
/// 让普通 OpenAI SDK 客户端也能命中前缀缓存。状态保存在宿主 conversation scope，
/// 只写一次 created_at，后续请求只读。
fn conversation_for(params: &Value, fallback_key: Option<&str>) -> (String, i64) {
    let session = params["session"].as_str().unwrap_or("").trim();
    let account = params["account"].as_str().unwrap_or("");
    let key = if !session.is_empty() {
        sha256_hex(&format!("freecode:session:v1\u{0}{session}"))
    } else if let Some(fallback) = fallback_key.filter(|key| !key.is_empty()) {
        fallback.to_string()
    } else {
        "account-default".to_string()
    };
    let digest = sha256(format!("freecode:conversation:v1\u{0}{account}\u{0}{key}").as_bytes());
    let id = uuid_from_bytes(digest[..16].to_vec());
    let now = sdk::now().max(1);
    let mut created_at = 0i64;
    if let Ok(snapshot) = sdk::state::conversation_get(&key, "conversation", 1) {
        if snapshot.compatible {
            if let Some(value) = snapshot.value["created_at"].as_i64() {
                if value > 0 {
                    created_at = value;
                }
            }
            if created_at == 0 {
                let value = json!({ "created_at": now });
                match sdk::state::conversation_compare_exchange(
                    &key,
                    "conversation",
                    1,
                    snapshot.revision,
                    value,
                    CONVERSATION_TTL_MS,
                ) {
                    Ok(true) => created_at = now,
                    Ok(false) => {
                        if let Ok(latest) = sdk::state::conversation_get(&key, "conversation", 1) {
                            if let Some(value) = latest.value["created_at"].as_i64() {
                                if value > 0 {
                                    created_at = value;
                                }
                            }
                        }
                    }
                    Err(_) => {}
                }
            }
        }
    }
    if created_at <= 0 {
        created_at = now;
    }
    (id, created_at)
}

struct Output {
    decoder: SseDecoder,
    started: bool,
    done: bool,
    content: bool,
    finish: bool,
    pending: Vec<Value>,
    pending_bytes: usize,
    out: String,
}

impl Output {
    fn new() -> Self {
        Self {
            decoder: SseDecoder::default(),
            started: false,
            done: false,
            content: false,
            finish: false,
            pending: Vec::new(),
            pending_bytes: 0,
            out: String::new(),
        }
    }

    fn push_event(&mut self, value: &Value) {
        self.out.push_str("data: ");
        if let Ok(text) = serde_json::to_string(value) {
            self.out.push_str(&text);
        }
        self.out.push_str("\n\n");
    }

    fn start(&mut self) -> Result<()> {
        if !self.started {
            sdk::stream_head(200)?;
            self.started = true;
        }
        let pending = std::mem::take(&mut self.pending);
        for event in pending {
            self.push_event(&event);
        }
        self.pending_bytes = 0;
        Ok(())
    }

    fn flush_out(&mut self) -> Result<()> {
        if !self.out.is_empty() {
            let bytes = std::mem::take(&mut self.out);
            sdk::stream_bytes(bytes.as_bytes())?;
        }
        Ok(())
    }

    fn push(&mut self, bytes: &[u8], model: &str) -> Result<()> {
        for data in self.decoder.push(bytes)? {
            if self.done {
                break;
            }
            let trimmed = data.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed == "[DONE]" {
                if !self.finish {
                    return Err(Error::http(502, "FreeCode 上游未返回有效结束原因"));
                }
                self.start()?;
                self.out.push_str("data: [DONE]\n\n");
                self.done = true;
                break;
            }
            let mut value: Value = serde_json::from_str(trimmed)
                .map_err(|_| Error::http(502, "FreeCode 转换后的流式事件不是有效 JSON"))?;
            if value.get("error").is_some_and(|error| !error.is_null()) {
                return Err(stream_error(&value));
            }
            let choices = value["choices"]
                .as_array()
                .cloned()
                .ok_or_else(|| Error::http(502, "FreeCode 转换后的流式事件缺少 choices"))?;
            for choice in &choices {
                self.content |= ["content", "reasoning_content", "reasoning"]
                    .iter()
                    .any(|key| {
                        choice["delta"][*key]
                            .as_str()
                            .is_some_and(|text| !text.is_empty())
                    })
                    || choice["delta"]["tool_calls"]
                        .as_array()
                        .is_some_and(|calls| !calls.is_empty())
                    || choice["delta"]["function_call"].is_object();
                self.finish |= choice["finish_reason"]
                    .as_str()
                    .is_some_and(|reason| !reason.is_empty());
            }
            value["model"] = json!(model);
            if self.started {
                self.push_event(&value);
            } else {
                self.pending_bytes = self.pending_bytes.saturating_add(data.len());
                if self.pending.len() >= 128 || self.pending_bytes > 1024 * 1024 {
                    return Err(Error::http(502, "FreeCode 仅返回控制帧，没有有效内容"));
                }
                self.pending.push(value);
                if self.content || self.finish {
                    self.start()?;
                }
            }
        }
        self.flush_out()
    }
}

fn upstream_error_from_event(event: &Value, version: &str) -> Error {
    let error = &event["error"];
    let code = {
        let value = text(error, &["code", "type"]);
        if value.is_empty() {
            text(event, &["code"])
        } else {
            value
        }
    };
    let message = {
        let value = text(error, &["message", "msg"]);
        if value.is_empty() {
            text(event, &["message"])
        } else {
            value
        }
    };
    let status = error["status"]
        .as_u64()
        .or_else(|| event["status"].as_u64())
        .and_then(|value| u16::try_from(value).ok())
        .filter(|status| (400..600).contains(status))
        .unwrap_or(502);
    errors::upstream_fields(status, &code, &message, version)
}

fn stream_error(value: &Value) -> Error {
    upstream_error_from_event(value, &config::client_version())
}

fn finish_reason(stop: &str) -> &'static str {
    match stop {
        "end_turn" | "stop_sequence" | "pause_turn" => "stop",
        "max_tokens" => "length",
        "tool_use" => "tool_calls",
        "refusal" => "content_filter",
        _ => "stop",
    }
}

/// 上游若忽略 stream=true 直接返回完整 Anthropic message，转成单个 chunk。
fn emit_message_json(value: &Value, model: &str, version: &str) -> Result<()> {
    if value["type"] == "error" || value.get("error").is_some_and(|error| !error.is_null()) {
        return Err(upstream_error_from_event(value, version));
    }
    let mut content = String::new();
    let mut reasoning = String::new();
    let mut tool_calls = Vec::new();
    let mut tool_index = 0usize;
    for block in value["content"].as_array().into_iter().flatten() {
        match block["type"].as_str() {
            Some("text") => {
                if let Some(text) = block["text"].as_str() {
                    content.push_str(text);
                }
            }
            Some("thinking") => {
                if let Some(text) = block["thinking"].as_str() {
                    reasoning.push_str(text);
                }
            }
            Some("tool_use") => {
                let id = block["id"].as_str().unwrap_or("").to_string();
                let name = block["name"].as_str().unwrap_or("").to_string();
                let arguments = serde_json::to_string(&block["input"]).unwrap_or_else(|_| "{}".to_string());
                tool_calls.push(json!({
                    "index": tool_index,
                    "id": id,
                    "type": "function",
                    "function": { "name": name, "arguments": arguments }
                }));
                tool_index += 1;
            }
            _ => {}
        }
    }
    let mut usage = value["usage"].clone();
    normalize_usage(&mut usage);
    let input_tokens = usage["input_tokens"].as_i64().unwrap_or(0);
    let output_tokens = usage["output_tokens"].as_i64().unwrap_or(0);
    let cache_read = usage["cache_read_input_tokens"].as_i64().unwrap_or(0);
    let cache_creation = usage["cache_creation_input_tokens"].as_i64().unwrap_or(0);
    let prompt_tokens = input_tokens
        .saturating_add(cache_read)
        .saturating_add(cache_creation);
    let mut delta = json!({ "role": "assistant", "content": content });
    if !reasoning.is_empty() {
        delta["reasoning_content"] = json!(reasoning);
    }
    if !tool_calls.is_empty() {
        delta["tool_calls"] = json!(tool_calls);
    }
    let chunk = json!({
        "id": value["id"].as_str().unwrap_or("msg_freecode"),
        "object": "chat.completion.chunk",
        "created": (sdk::now() / 1000).max(0),
        "model": model,
        "choices": [{
            "index": 0,
            "delta": delta,
            "finish_reason": finish_reason(value["stop_reason"].as_str().unwrap_or("end_turn"))
        }],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": output_tokens,
            "total_tokens": prompt_tokens.saturating_add(output_tokens),
            "prompt_tokens_details": { "cached_tokens": cache_read },
            "cache_creation_input_tokens": cache_creation
        }
    });
    sdk::stream_head(200)?;
    sdk::stream_event(&chunk)?;
    sdk::stream_bytes(b"data: [DONE]\n\n")?;
    Ok(())
}

pub fn forward(mut params: Value) -> Result<()> {
    let session = params["session"].as_str().unwrap_or("").to_string();
    let account_id = params["account"].as_str().unwrap_or("").to_string();
    let mut original = sdk::take_body(&mut params).unwrap_or(Value::Null);
    drop(params);
    if !original.is_object() {
        return Err(Error::http(400, "FreeCode 请求体必须是 JSON 对象"));
    }
    let raw_model = original["model"]
        .as_str()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(config::DEFAULT_MODEL);
    let wire_model = strip_model(raw_model);
    if wire_model.is_empty() || wire_model.len() > 256 || wire_model.chars().any(char::is_control) {
        return Err(Error::http(400, "FreeCode 模型名无效"));
    }
    let model = raw_model.to_string();
    let fallback_key = first_user_fingerprint(&original, &account_id);
    original["stream"] = json!(true);
    let mut body = protocol::request("anthropic", &original, &wire_model)?;
    drop(original);
    let object = body
        .as_object_mut()
        .ok_or_else(|| Error::http(502, "FreeCode 协议转换未返回有效请求体"))?;
    object.insert("stream".to_string(), json!(true));
    object.insert("model".to_string(), json!(wire_model));
    ensure_cache_control(&mut body);

    let conversation = conversation_for(
        &json!({ "session": session, "account": account_id }),
        fallback_key.as_deref(),
    );
    let version = config::client_version();

    // 同账号最多 4 个在途 run；超出在这里排队，避免上游 429 All runs are busy。
    let _lease = concurrency::acquire()?;

    let mut busy_retries = 0u32;
    let mut response = loop {
        let response = client::send_account(
            "POST",
            config::MESSAGES_URL,
            json!({ "content-type": "application/json", "accept": "text/event-stream" }),
            Some(&body),
            Some("desktop"),
            Some((&conversation.0, conversation.1)),
            3_600_000,
        )?;
        if response.status == 429 {
            let retry_after = retry_after_ms(&response.headers);
            let bytes = response.bytes(1024 * 1024).unwrap_or_default();
            let value = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
            let (_, message) = errors::parse_body(&value);
            let busy = is_runs_busy(&message);
            if busy && busy_retries < MAX_BUSY_RETRIES {
                busy_retries += 1;
                let wait = retry_after.unwrap_or(1_000).clamp(200, 10_000) as u64;
                sdk::sleep(wait)?;
                continue;
            }
            return Err(errors::rate_limited(retry_after, &message, busy));
        }
        break response;
    };
    let status = response.status;
    let content_type = response.headers["content-type"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !(200..300).contains(&status) {
        let bytes = response.bytes(1024 * 1024).unwrap_or_default();
        let value = serde_json::from_slice::<Value>(&bytes).unwrap_or_else(|_| {
            json!({ "message": String::from_utf8_lossy(&bytes).chars().take(400).collect::<String>() })
        });
        return Err(errors::upstream(status, &value, &version));
    }
    if content_type.contains("text/html") {
        return Err(Error::http(502, "FreeCode 返回了网页而不是模型回答"));
    }
    if content_type.contains("application/json") {
        let bytes = response.bytes(4 * 1024 * 1024)?;
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|_| Error::http(502, "FreeCode 上游返回了无法解析的 JSON"))?;
        return emit_message_json(&value, &model, &version);
    }

    let mut converter = protocol::Converter::new("anthropic", &wire_model)?;
    let mut upstream_decoder = SseDecoder::default();
    let mut upstream_complete = false;
    let mut usage_history = UsageHistory::default();
    let mut output = Output::new();
    let result = (|| -> Result<()> {
        while let Some(bytes) = response.read()? {
            let mut batch = String::new();
            for data in upstream_decoder.push(&bytes)? {
                let trimmed = data.trim();
                if trimmed.is_empty() || trimmed == "[DONE]" {
                    continue;
                }
                let mut event: Value = serde_json::from_str(trimmed)
                    .map_err(|_| Error::http(502, "FreeCode 上游 Anthropic 事件不是有效 JSON"))?;
                if event["type"] == "error"
                    || event.get("error").is_some_and(|error| !error.is_null())
                {
                    return Err(upstream_error_from_event(&event, &version));
                }
                if event["type"] == "message_stop" {
                    upstream_complete = true;
                }
                restore_usage_event(&mut event, &mut usage_history);
                let event_text = serde_json::to_string(&event)
                    .map_err(|_| Error::http(502, "FreeCode 上游事件序列化失败"))?;
                batch.push_str("data: ");
                batch.push_str(&event_text);
                batch.push_str("\n\n");
            }
            if !batch.is_empty() {
                let converted = converter.push(batch.as_bytes())?;
                output.push(&converted, &model)?;
            }
            if output.done {
                break;
            }
        }
        if !upstream_complete && !output.done {
            return Err(
                Error::http(502, "FreeCode 上游流未收到 message_stop，未伪造完成帧")
                    .with_code("runtime_stream_interrupted"),
            );
        }
        if !output.done {
            let tail = converter.finish()?;
            output.push(&tail, &model)?;
        }
        if !output.done {
            return Err(
                Error::http(502, "FreeCode 上游流提前中断，未收到完整结束标记")
                    .with_code("runtime_stream_interrupted"),
            );
        }
        Ok(())
    })();
    if let Err(error) = result {
        if output.started && !output.done {
            let _ = sdk::stream_event(&errors::event(&error));
        }
        return Err(error);
    }
    Ok(())
}
