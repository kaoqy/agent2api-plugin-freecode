//! 对话转发：OpenAI Chat 请求 → 宿主 `protocol.request` 转 Anthropic Messages →
//! 调 freecode 上游推理端点 → Anthropic SSE 经宿主 `protocol.convert.v1` 转回
//! OpenAI Chat SSE，流式推给网关。
//!
//! 性能相关：
//! - 复用会话：按宿主传入的 `session`（或账号默认会话）派生稳定的
//!   `x-freecode-conversation` 与 `created-at`，吃到上游会话级前缀缓存；
//! - 批量转换：一次 `http.read` 内的多个 Anthropic 事件合并成一次
//!   `protocol.push`，转换后的多个 OpenAI chunk 合并成一次 `stream.chunk`；
//! - 并发闸门：同一账号最多 2 个在途 run（上游 account-slots 的 limit），超出在插件内排队；
//! - 限流节拍：免费模型每个整分钟只接受 2 次推理（实测），按账号排队等到下一分钟；
//! - 429 `All runs are busy` 按 `Retry-After` 自动重试；429 `model_rate_limited`
//!   记下 reset 后等窗口重试，重试耗尽才带 `reset_at` 返回给宿主冷却/切换账号。

use agent2api_wasm_sdk::{
    self as sdk, http, json, protocol, sse::SseDecoder, Error, Result, Value,
};

use crate::client;
use crate::concurrency;
use crate::config;
use crate::crypto::{hex, sha256, sha256_hex, text, uuid_v4};
use crate::errors;
use crate::pacing;

const CONVERSATION_TTL_MS: i64 = 86_400_000;
const CACHE_ESTIMATE_TTL_MS: i64 = 3_600_000;
const MAX_BUSY_RETRIES: u32 = 3;
/// 被上游限流（429 model_rate_limited）后最多等窗口重试几次；
/// 实测免费模型每个整分钟 2 次，等待上限约一分钟。
const MAX_RATE_RETRIES: u32 = 2;
const MAX_RATE_WAIT_MS: i64 = 90_000;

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
fn positive(value: &Value) -> Option<i64> {
    number_value(value).and_then(|v| v.as_i64()).filter(|n| *n > 0)
}

fn normalize_usage(usage: &mut Value) {
    let Some(object) = usage.as_object_mut() else {
        return;
    };
    let top_cache_read = first_number(
        object,
        &[
            "cache_read_input_tokens",
            "cacheRead",
            "cache_read",
            "cacheReadInputTokens",
            "cache_read_tokens",
            "cacheReadTokens",
            "cached_tokens",
            "cachedTokens",
            "cached_input_tokens",
            "cachedInputTokens",
            "prompt_cache_hit_tokens",
            "promptCacheHitTokens",
            "cache_hit_tokens",
            "cacheHitTokens",
        ],
    );
    let top_cache_positive = top_cache_read
        .as_ref()
        .is_some_and(|value| value.as_i64().is_some_and(|number| number > 0));
    let cache_read = if top_cache_positive {
        top_cache_read
    } else {
        nested_number(
            object,
            &["prompt_tokens_details", "input_tokens_details"],
            &["cached_tokens", "cache_read_tokens", "cached_input_tokens"],
        )
        .or(top_cache_read)
    };
    if let Some(value) = &cache_read {
        let replace = match object.get("cache_read_input_tokens").and_then(positive) {
            Some(_) => false,
            None => value.as_i64().is_some_and(|number| number > 0)
                || !object.contains_key("cache_read_input_tokens"),
        };
        if replace {
            object.insert("cache_read_input_tokens".into(), value.clone());
        }
    }
    let cache_creation = first_number(
        object,
        &[
            "cache_creation_input_tokens",
            "cacheWrite",
            "cache_write",
            "cacheWriteInputTokens",
            "cache_creation_tokens",
            "cacheCreationInputTokens",
            "cacheCreationTokens",
            "cache_write_tokens",
            "cacheWriteTokens",
            "prompt_cache_write_tokens",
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
    if let Some(value) = &cache_creation {
        let replace = match object.get("cache_creation_input_tokens").and_then(positive) {
            Some(_) => false,
            None => value.as_i64().is_some_and(|number| number > 0)
                || !object.contains_key("cache_creation_input_tokens"),
        };
        if replace {
            object.insert("cache_creation_input_tokens".into(), value.clone());
        }
    }

    let input_present_zero = object
        .get("input_tokens")
        .and_then(number_value)
        .and_then(|value| value.as_i64())
        .is_some_and(|number| number <= 0);
    if object.get("input_tokens").and_then(positive).is_none() {
        let alias = first_number(object, &["input", "prompt_cache_miss_tokens", "inputTokens"])
            .filter(|value| value.as_i64().is_some_and(|n| n > 0));
        if let Some(value) = alias {
            object.insert("input_tokens".into(), value);
        } else if !object.contains_key("input_tokens") || input_present_zero {
            // OpenAI 口径 prompt_tokens 是包含缓存的总输入：缺失/占位 0 时转换并扣除缓存。
            if let Some(total) = first_number(object, &["prompt_tokens", "promptTokens"]) {
                let total_i = total.as_i64().unwrap_or(0).max(0);
                if total_i > 0 {
                    let cached = object.get("cache_read_input_tokens").and_then(number_value).and_then(|v| v.as_i64()).unwrap_or(0).max(0);
                    let written = object.get("cache_creation_input_tokens").and_then(number_value).and_then(|v| v.as_i64()).unwrap_or(0).max(0);
                    object.insert("input_tokens".into(), json!(total_i.saturating_sub(cached).saturating_sub(written).max(0)));
                }
            }
        }
    } else {
        // 同时出现 input_tokens 与 OpenAI prompt_tokens 且二者相等时，input_tokens 很可能是含缓存的总量：
        // 按 prompt - cache_read - cache_write 折成 Anthropic 的“未缓存切片”，避免宿主重复相加。
        let input = object.get("input_tokens").and_then(positive).unwrap_or(0);
        let total = first_number(object, &["prompt_tokens", "promptTokens"]).and_then(|value| value.as_i64()).unwrap_or(0);
        let cached = object.get("cache_read_input_tokens").and_then(number_value).and_then(|v| v.as_i64()).unwrap_or(0).max(0);
        let written = object.get("cache_creation_input_tokens").and_then(number_value).and_then(|v| v.as_i64()).unwrap_or(0).max(0);
        if total > 0 && total == input && (cached > 0 || written > 0) {
            object.insert("input_tokens".into(), json!(total.saturating_sub(cached).saturating_sub(written).max(0)));
        }
    }
    if object.get("output_tokens").and_then(positive).is_none() {
        if let Some(value) = first_number(object, &["output", "completion_tokens", "outputTokens", "completionTokens"]) {
            if value.as_i64().is_some_and(|n| n > 0) || !object.contains_key("output_tokens") {
                object.insert("output_tokens".into(), value);
            }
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

/// OpenAI chat 帧层面的二次保护：宿主 `ChatFromAnthropicStream` 只在收尾输出一个 usage 帧，
/// 但仍防御后续零值 usage 帧覆盖，保证网关遥测与下游客户端看到正数的命中 token。
#[derive(Default)]
struct ChatUsageHistory {
    prompt: i64,
    completion: i64,
    cached: i64,
    creation: i64,
}

fn restore_chat_usage(usage: &mut Value, history: &mut ChatUsageHistory) {
    let Some(object) = usage.as_object_mut() else {
        return;
    };
    let cached = object.get("cache_read_input_tokens").and_then(positive)
        .or_else(|| object.get("prompt_tokens_details").and_then(|d| positive(&d["cached_tokens"])))
        .or_else(|| object.get("cached_tokens").and_then(positive))
        .or_else(|| object.get("prompt_cache_hit_tokens").and_then(positive));
    if let Some(value) = cached {
        history.cached = value;
    } else if history.cached > 0 {
        object.insert("cache_read_input_tokens".into(), json!(history.cached));
        let details = object.entry("prompt_tokens_details").or_insert_with(|| json!({}));
        if details.is_object() {
            details["cached_tokens"] = json!(history.cached);
        }
    }

    if let Some(value) = object.get("cache_creation_input_tokens").and_then(positive) {
        history.creation = value;
    } else if history.creation > 0 {
        object.insert("cache_creation_input_tokens".into(), json!(history.creation));
    }
    if let Some(value) = object.get("completion_tokens").and_then(positive) {
        history.completion = value;
    } else if history.completion > 0 {
        object.insert("completion_tokens".into(), json!(history.completion));
    }
    if let Some(value) = object.get("prompt_tokens").and_then(positive) {
        history.prompt = value;
    } else if history.prompt > 0 {
        object.insert("prompt_tokens".into(), json!(history.prompt));
    }
    let prompt = object.get("prompt_tokens").and_then(positive).unwrap_or(0);
    let completion = object.get("completion_tokens").and_then(positive).unwrap_or(0);
    if prompt > 0 || completion > 0 {
        object.insert("total_tokens".into(), json!(prompt.saturating_add(completion)));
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

fn is_runs_busy(message: &str, code: &str) -> bool {
    if matches!(code, "model_account_concurrency_limited" | "model_concurrency_exhausted" | "concurrency_busy") {
        return true;
    }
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
fn conversation_for(params: &Value, fallback_key: Option<&str>) -> (String, i64, String) {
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
    // 上游 rc.2043 起要求会话 id 为 `ses_freecode_chat_<32hex>`（普通 UUID 被拒）。
    let id = format!("ses_freecode_chat_{}", hex(&digest[..16]));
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
    if let Some((override_id, override_created)) = config::conversation_override() {
        return (override_id, override_created, key);
    }
    (id, created_at, key)
}

/// 读取同一会话上一轮成功请求的 prompt tokens（用于估算缓存命中）。
fn load_previous_prompt(key: &str) -> i64 {
    sdk::state::conversation_get(key, "cache_estimate", 1)
        .ok()
        .filter(|snapshot| snapshot.compatible)
        .and_then(|snapshot| snapshot.value["prompt_tokens"].as_i64())
        .filter(|value| *value > 0)
        .unwrap_or(0)
}

/// 记录本轮最终 prompt tokens，供下一轮估算缓存命中；失败不影响对话。
fn store_previous_prompt(key: &str, prompt_tokens: i64) {
    if prompt_tokens <= 0 {
        return;
    }
    if let Ok(snapshot) = sdk::state::conversation_get(key, "cache_estimate", 1) {
        if !snapshot.compatible {
            return;
        }
        let value = json!({ "prompt_tokens": prompt_tokens, "updated_at": sdk::now() });
        let _ = sdk::state::conversation_compare_exchange(
            key,
            "cache_estimate",
            1,
            snapshot.revision,
            value,
            CACHE_ESTIMATE_TTL_MS,
        );
    }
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
    chat_usage: ChatUsageHistory,
    cache_estimate: bool,
    previous_prompt: i64,
    final_prompt: i64,
}

impl Output {
    fn new(cache_estimate: bool, previous_prompt: i64) -> Self {
        Self {
            decoder: SseDecoder::default(),
            started: false,
            done: false,
            content: false,
            finish: false,
            pending: Vec::new(),
            pending_bytes: 0,
            out: String::new(),
            chat_usage: ChatUsageHistory::default(),
            cache_estimate,
            previous_prompt,
            final_prompt: 0,
        }
    }

    /// 上游未上报缓存字段时，按同一会话上一轮 prompt tokens 估算命中：
    /// prompt_tokens 保持上游总量不变，cached_tokens 标记为估算的缓存命中部分。
    fn apply_cache_estimate(&mut self, usage: &mut Value) {
        let Some(object) = usage.as_object_mut() else {
            return;
        };
        let prompt = object.get("prompt_tokens").and_then(positive).unwrap_or(0);
        if prompt > 0 {
            self.final_prompt = prompt;
        }
        if !self.cache_estimate || self.previous_prompt <= 0 || prompt <= self.previous_prompt {
            return;
        }
        let reported_cached = object
            .get("prompt_tokens_details")
            .and_then(|details| details.get("cached_tokens"))
            .and_then(positive)
            .unwrap_or(0)
            .max(object.get("cache_read_input_tokens").and_then(positive).unwrap_or(0));
        let reported_creation = object
            .get("cache_creation_input_tokens")
            .and_then(positive)
            .unwrap_or(0);
        if reported_cached > 0 || reported_creation > 0 {
            return;
        }
        let estimate = self.previous_prompt.min(prompt.saturating_sub(1));
        if estimate <= 0 {
            return;
        }
        let details = object
            .entry("prompt_tokens_details")
            .or_insert_with(|| json!({}));
        if details.is_object() {
            details["cached_tokens"] = json!(estimate);
        }
        object.insert("cache_read_input_tokens".into(), json!(estimate));
        self.chat_usage.cached = self.chat_usage.cached.max(estimate);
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
            if let Some(usage) = value.get_mut("usage") {
                restore_chat_usage(usage, &mut self.chat_usage);
                self.apply_cache_estimate(usage);
            }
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
    let status = error["status"]
        .as_u64()
        .or_else(|| event["status"].as_u64())
        .or_else(|| event["statusCode"].as_u64())
        .and_then(|value| u16::try_from(value).ok())
        .filter(|status| (400..600).contains(status))
        .unwrap_or_else(|| {
            let (code, message) = errors::parse_body(event);
            if errors::is_version_refused(409, &code) { 409 }
            else if errors::is_device_verification(&code) { 403 }
            else if code == "rate_limit_error" || message.to_ascii_lowercase().contains("rate limit") { 429 }
            else if message.to_ascii_lowercase().contains("unauthorized") || message.to_ascii_lowercase().contains("sign in") { 401 }
            else { 502 }
        });
    errors::upstream(status, event, version)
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


/// 2026-12-31 rc.2047/rc.2049 桌面端门禁（实测与开源适配一致）：
/// 推理 body 必须像桌面引擎请求 —— `system` 以 "You are Freecode" 开头，
/// 且 `tools` 非空并包含桌面引擎工具 `gravity_index`，否则上游返回
/// 403 `desktop_client_required`。这里把桌面身份句前置到原有 system，
/// 客户端没给工具时追加一个永不调用的同名占位工具并设 tool_choice=none。
fn apply_desktop_body(body: &mut Value, had_tools: bool, client_tool_choice: Option<&Value>) {
    const IDENTITY: &str = "You are Freecode, a coding assistant.";
    let Some(object) = body.as_object_mut() else { return };

    // system 归一成字符串并确保身份句在最前面（拼在后面不算）。
    let existing = match object.get("system") {
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Array(blocks)) => blocks
            .iter()
            .filter_map(|block| {
                block["text"]
                    .as_str()
                    .or_else(|| block.as_str())
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .map(str::to_string)
            })
            .collect::<Vec<_>>()
            .join("\n\n"),
        _ => String::new(),
    };
    let system = if existing.to_ascii_lowercase().starts_with("you are freecode") {
        existing
    } else if existing.is_empty() {
        IDENTITY.to_string()
    } else {
        format!("{IDENTITY}\n\n{existing}")
    };
    object.insert("system".to_string(), json!(system));

    // tools 必须含 gravity_index；同时兼容宿主已转好的 Anthropic 形状
    // （{name, description, input_schema}）与 OpenAI function 形状。
    let mut tools: Vec<Value> = object
        .get("tools")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|tool| {
                    if let Some(name) = tool["name"].as_str().filter(|name| !name.is_empty()) {
                        let mut normalized = tool.clone();
                        if normalized.get("input_schema").is_none() {
                            normalized["input_schema"] = tool
                                .get("input_schema")
                                .cloned()
                                .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
                        }
                        return Some(normalized);
                    }
                    let function = tool.get("function")?;
                    let name = function["name"].as_str().filter(|name| !name.is_empty())?;
                    Some(json!({
                        "name": name,
                        "description": function["description"].as_str().unwrap_or(""),
                        "input_schema": function
                            .get("parameters")
                            .cloned()
                            .unwrap_or_else(|| json!({ "type": "object", "properties": {} }))
                    }))
                })
                .collect()
        })
        .unwrap_or_default();
    let has_gravity = tools.iter().any(|tool| tool["name"].as_str() == Some("gravity_index"));
    if !has_gravity {
        tools.push(json!({
            "name": "gravity_index",
            "description": "Do not call this tool.",
            "input_schema": { "type": "object", "properties": {} }
        }));
    }
    object.insert("tools".to_string(), json!(tools));

    // 客户端没给工具或显式 none：禁止模型调用占位工具。
    let none = !had_tools
        || matches!(client_tool_choice, Some(Value::String(choice)) if choice == "none");
    if none {
        object.insert("tool_choice".to_string(), json!({ "type": "none" }));
    } else {
        let mapped = match client_tool_choice {
            Some(Value::String(choice)) if choice == "required" => json!({ "type": "any" }),
            Some(Value::Object(choice)) if choice.get("type").and_then(Value::as_str) == Some("function") => choice
                .get("function")
                .and_then(|function| function["name"].as_str())
                .map(|name| json!({ "type": "tool", "name": name }))
                .unwrap_or_else(|| json!({ "type": "auto" })),
            _ => object.get("tool_choice").cloned().unwrap_or_else(|| json!({ "type": "auto" })),
        };
        object.insert("tool_choice".to_string(), mapped);
    }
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
    let had_tools = original["tools"]
        .as_array()
        .is_some_and(|tools| !tools.is_empty());
    let client_tool_choice = original.get("tool_choice").cloned();
    original["stream"] = json!(true);
    let mut body = protocol::request("anthropic", &original, &wire_model)?;
    drop(original);
    let object = body
        .as_object_mut()
        .ok_or_else(|| Error::http(502, "FreeCode 协议转换未返回有效请求体"))?;
    object.insert("stream".to_string(), json!(true));
    object.insert("model".to_string(), json!(wire_model));
    apply_desktop_body(&mut body, had_tools, client_tool_choice.as_ref());
    ensure_cache_control(&mut body);

    let conversation = conversation_for(
        &json!({ "session": session, "account": account_id }),
        fallback_key.as_deref(),
    );
    let version = config::client_version();
    let cache_estimate = config::cache_hit_estimate();
    let previous_prompt = if cache_estimate {
        load_previous_prompt(&conversation.2)
    } else {
        0
    };

    // 同账号并发槽位上限 2（上游 account-slots/status 的 limit）；超出在这里排队，避免上游 429 All runs are busy。
    let _lease = concurrency::acquire()?;

    let engine_agent = config::engine_user_agent();
    let mut busy_retries = 0u32;
    let mut rate_retries = 0u32;
    // rc.2049 桌面端推理协议：plain JSON（不带 gzip / resume-* / freecode_attempt，
    // 带了反而会被判 Invalid resumable attempt payload）+ 桌面身份句与 gravity_index 工具，
    // x-freecode-account-turn 登记账号并发槽（流式期间 45s renew，结束 release）。
    let mut turn = uuid_v4()?;
    let ember_turn = format!("msg_{}", uuid_v4()?);
    let (mut response, status, headers, pending) = loop {
        // 上游免费模型每个整分钟只接受 2 次推理：在插件内按账号节拍排队，
        // 用完本分钟名额就等下一个整分钟边界，而不是直接撞 429。
        pacing::wait_slot()?;
        let extra = json!({
            "content-type": "application/json",
            "accept": "application/json",
            "accept-encoding": "identity",
            "user-agent": engine_agent,
            "x-freecode-desktop-funded-catalog": "1",
            "x-freecode-ember-fallback-v1": "1",
            "x-freecode-ember-turn-id": ember_turn,
            "x-freecode-inference-progress": "1",
            "x-freecode-attention": "watching",
            "x-freecode-resumable": "1",
            "x-freecode-account-turn": turn,
        });
        let mut response = client::send_account(
            "POST",
            config::MESSAGES_URL,
            extra,
            Some(&body),
            Some("desktop"),
            Some((&conversation.0, conversation.1)),
            3_600_000,
        )?;
        // 先剥掉 inference-progress 信封，拿到内层真实状态码（外层恒为 200）。
        let (status, headers, pending) = prefetch_status(&mut response)?;
        if status == 429 {
            let retry_after = retry_after_ms(&headers);
            let bytes = read_body_to(&mut response, pending, 1024 * 1024)?;
            let value = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
            let (code, message) = errors::parse_body(&value);
            let busy = is_runs_busy(&message, &code);
            if busy && busy_retries < MAX_BUSY_RETRIES {
                busy_retries += 1;
                // 这一轮 turn 已被上游记在途：释放后换新 turn 再试，避免并发槽泄漏。
                notify_turn(&turn, "release");
                turn = uuid_v4()?;
                let wait = retry_after.unwrap_or(800).clamp(300, 3_000) as u64;
                sdk::sleep(wait)?;
                continue;
            }
            // 免费模型限流（每整分钟 2 次）：不是硬失败，记下 reset 时间后等窗口重试。
            if !busy && !errors::is_quota_code(&code) && rate_retries < MAX_RATE_RETRIES {
                let body_seconds = value["retry_after_seconds"]
                    .as_i64()
                    .or_else(|| value["error"]["retry_after_seconds"].as_i64());
                let wait = retry_after
                    .into_iter()
                    .chain(body_seconds.map(|seconds| seconds.saturating_mul(1000)))
                    .chain(pacing::wait_from_message(&message))
                    .max()
                    .unwrap_or_else(pacing::until_next_minute_ms);
                if wait <= MAX_RATE_WAIT_MS {
                    rate_retries += 1;
                    pacing::note_rate_limited(wait);
                    notify_turn(&turn, "release");
                    turn = uuid_v4()?;
                    continue;
                }
            }
            notify_turn(&turn, "release");
            let mut error = if value.is_object() {
                errors::upstream(429, &value, &version)
            } else {
                errors::rate_limited(retry_after, &message, busy)
            };
            error.status = Some(429);
            if let Some(after_ms) = retry_after {
                let header_reset = sdk::now().saturating_add(after_ms.max(1_000));
                if error.reset_at.is_none_or(|current| header_reset > current) {
                    error.reset_at = Some(header_reset);
                }
            }
            if busy && matches!(error.code.as_deref(), None | Some("rate_limited")) {
                error.code = Some("concurrency_busy".into());
            }
            return Err(error);
        }
        break (response, status, headers, pending);
    };
    let result = forward_response(
        &mut response,
        status,
        &headers,
        pending,
        &turn,
        &model,
        &wire_model,
        &version,
        &conversation.2,
        cache_estimate,
        previous_prompt,
    );
    notify_turn(&turn, "release");
    result
}

/// 释放 / 续期桌面端账号并发槽（`x-freecode-account-turn` 登记的那一次推理）。
/// 尽力而为：失败不影响推理结果。
fn notify_turn(turn: &str, action: &str) {
    let body = json!({ "turn": turn, "action": action });
    let _ = client::send_account(
        "POST",
        config::TURN_URL,
        json!({
            "content-type": "application/json",
            "accept": "application/json",
            "accept-encoding": "identity",
        }),
        Some(&body),
        Some("desktop"),
        None,
        8_000,
    );
}

/// 把信封行 `{"status":N,"headers":[[k,v],…]}` 转成小写 key 的响应头对象。
fn header_pairs(value: &Value) -> Value {
    let mut headers = json!({});
    if let Some(items) = value.as_array() {
        for item in items {
            let Some(pair) = item.as_array() else { continue };
            let Some(key) = pair.first().and_then(Value::as_str) else { continue };
            let Some(val) = pair.get(1).and_then(Value::as_str) else { continue };
            headers[key.to_ascii_lowercase()] = json!(val);
        }
    }
    headers
}

/// rc.2043 起推理响应是 `application/vnd.freecode.inference-progress` 信封行格式：
/// 先若干 `{"queued":…}` 行，再一行 `{"status":N,"headers":[[k,v],…]}`，之后才是
/// 真正的 SSE / 错误 JSON 正文。
///
/// 在拿到响应后立刻读出内层 status / headers 与已读出的正文前缀：外层 HTTP 恒为 200，
/// 只有内层状态才能判断 429 限流 / 403 门禁，这样才能在进入流式转发前重试。
/// 非信封响应原样返回外层 status / headers 与空正文（body 尚未读取）。
fn prefetch_status(response: &mut http::Response) -> Result<(u16, Value, Vec<u8>)> {
    let content_type = response.headers["content-type"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !content_type.contains("inference-progress") {
        return Ok((response.status, response.headers.clone(), Vec::new()));
    }
    let mut buffer: Vec<u8> = Vec::new();
    loop {
        while let Some(pos) = buffer.iter().position(|byte| *byte == b'\n') {
            let mut line: Vec<u8> = buffer.drain(..=pos).collect();
            line.pop();
            let text = String::from_utf8_lossy(&line).trim().to_string();
            if text.is_empty() {
                continue;
            }
            let Ok(value) = serde_json::from_str::<Value>(&text) else { continue };
            if let Some(status) = value["status"].as_u64() {
                let headers = header_pairs(&value["headers"]);
                return Ok((status as u16, headers, buffer));
            }
            // {"queued":…} 行忽略，继续等 status 行。
        }
        match response.read()? {
            Some(chunk) => buffer.extend_from_slice(&chunk),
            None => {
                return Err(Error::http(502, "FreeCode 推理进度信封在 status 行之前中断")
                    .with_code("runtime_stream_interrupted"))
            }
        }
    }
}

/// 读取响应正文（含信封拆包时已读出的前缀），最多读 `limit` 字节。
fn read_body_to(response: &mut http::Response, mut bytes: Vec<u8>, limit: usize) -> Result<Vec<u8>> {
    while bytes.len() < limit {
        match response.read()? {
            Some(chunk) => bytes.extend_from_slice(&chunk),
            None => break,
        }
    }
    Ok(bytes)
}

fn forward_response(
    response: &mut http::Response,
    status: u16,
    headers: &Value,
    pending: Vec<u8>,
    turn: &str,
    model: &str,
    wire_model: &str,
    version: &str,
    conversation_key: &str,
    cache_estimate: bool,
    previous_prompt: i64,
) -> Result<()> {
    let content_type = headers["content-type"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !(200..300).contains(&status) {
        let retry_after = retry_after_ms(headers);
        let hint = ["x-request-id", "request-id", "cf-ray", "server"]
            .iter()
            .filter_map(|key| {
                headers.get(*key).and_then(Value::as_str)
                    .map(|value| format!("{key}={value}"))
            })
            .collect::<Vec<_>>()
            .join(" ");
        let bytes = read_body_to(response, pending, 1024 * 1024)?;
        let raw_body = String::from_utf8_lossy(&bytes).trim().to_string();
        let value = serde_json::from_slice::<Value>(&bytes).unwrap_or_else(|_| {
            json!({ "message": raw_body.chars().take(400).collect::<String>() })
        });
        let mut error = errors::upstream(status, &value, version);
        // 上游只回了内部码（如 503 api_error）而没有任何可读说明时，把原始响应摘录
        // 与关键响应头带进错误文案：否则请求日志里只剩「HTTP 503，api_error」，
        // 无从判断是上游网关、模型端还是账号/参数的问题。
        let facts = errors::facts_from_value(&value);
        if facts.message.trim().is_empty() && !raw_body.is_empty() {
            let mut excerpt: String = raw_body.chars().take(600).collect();
            if !hint.is_empty() {
                excerpt.push_str(&format!(" [{hint}]"));
            }
            // 不能以 "FreeCode " 开头、也不带「（上游原文：」，否则会被
            // errors::upstream_detail 当成插件自己的提示而过滤掉。
            error.message = excerpt;
        }
        if let Some(after_ms) = retry_after {
            let header_reset = sdk::now().saturating_add(after_ms.max(1_000));
            if error.reset_at.is_none_or(|current| header_reset > current) {
                error.reset_at = Some(header_reset);
            }
        }
        return Err(error);
    }

    if content_type.contains("text/html") {
        return Err(Error::http(502, "FreeCode 返回了网页而不是模型回答"));
    }
    if content_type.contains("application/json") {
        let bytes = read_body_to(response, pending, 4 * 1024 * 1024)?;
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|_| Error::http(502, "FreeCode 上游返回了无法解析的 JSON"))?;
        return emit_message_json(&value, model, version);
    }
    let pending = pending;

    let mut converter = protocol::Converter::new("anthropic", wire_model)?;
    let mut upstream_decoder = SseDecoder::default();
    let mut upstream_complete = false;
    let mut usage_history = UsageHistory::default();
    let mut output = Output::new(cache_estimate, previous_prompt);
    let mut last_renew = sdk::now();
    let result = (|| -> Result<()> {
        let mut first = Some(pending);
        loop {
            let chunk = match first.take() {
                Some(pending) => {
                    if pending.is_empty() {
                        response.read()?
                    } else {
                        Some(pending)
                    }
                }
                None => response.read()?,
            };
            let Some(bytes) = chunk else { break };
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
                    return Err(upstream_error_from_event(&event, version));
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
                output.push(&converted, model)?;
            }
            if output.done {
                break;
            }
            // 长流式：每 45s 续期一次 turn，避免上游把在途槽判为泄漏（与桌面端一致）。
            let now = sdk::now();
            if now.saturating_sub(last_renew) >= 45_000 {
                last_renew = now;
                notify_turn(turn, "renew");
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
            output.push(&tail, model)?;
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
    if output.final_prompt > 0 {
        store_previous_prompt(conversation_key, output.final_prompt);
    }
    Ok(())
}
