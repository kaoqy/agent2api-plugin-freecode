//! 上游免费模型限流节拍（2027-01-01 压测实测）：
//!
//! freecode 免费模型按「整分钟」计数，每个 UTC 分钟只接受 2 次推理请求；第 3 次起
//! 返回 429 `model_rate_limited`（`You are sending requests faster than Free Code
//! allows. Try again in N seconds.`），在下一个整分钟边界重置。
//!
//! 与其把 429 直接抛给用户，这里用账号级状态做节拍排队：
//! - 本分钟已用满 2 次 → 等到下一分钟边界再发；
//! - 已收到上游 429 → 记下 reset 时间，所有后续请求统一等它过去。
//!
//! 状态保存在宿主 account scope（与 `concurrency.rs` 一致），宿主状态不可用时
//! 直接放行，由上游 429 与上层重试兜底。

use agent2api_wasm_sdk::{self as sdk, json, state::Scope, Result};

const KEY: &str = "freecode-pacing";
const SCHEMA: u32 = 1;
const TTL_MS: i64 = 600_000;
const MINUTE_MS: i64 = 60_000;
/// 上游每个整分钟允许的推理请求数。
pub const PER_MINUTE: i64 = 2;
/// 整分钟边界后多等一点，抵消与上游时钟的细微偏差。
const BOUNDARY_PAD_MS: i64 = 180;

/// 等本账号下一次允许发起推理的时机（必要时在插件内 sleep 到下一分钟）。
/// 返回 Ok 时调用方已在本分钟「占掉」一个名额。
pub fn wait_slot() -> Result<()> {
    loop {
        let now = sdk::now();
        let bucket = now.div_euclid(MINUTE_MS);
        let Ok(snapshot) = sdk::state::get(Scope::Account, KEY, SCHEMA) else {
            // 没有可用状态：不节流，交给上游 429 兜底
            return Ok(());
        };
        if !snapshot.compatible {
            // schema 不兼容（宿主升级过状态格式）：当空状态处理，尝试覆盖写回
        }
        let state = &snapshot.value;
        let stored_bucket = state["bucket"].as_i64().unwrap_or(-1);
        let mut used = if stored_bucket == bucket {
            state["used"].as_i64().unwrap_or(0).max(0)
        } else {
            0
        };
        let blocked_until = state["blocked_until"].as_i64().unwrap_or(0);
        if now < blocked_until {
            let wait = (blocked_until - now).clamp(40, 30_000) as u64;
            sdk::sleep(wait)?;
            continue;
        }
        if used >= PER_MINUTE {
            let next = bucket
                .saturating_add(1)
                .saturating_mul(MINUTE_MS)
                .saturating_add(BOUNDARY_PAD_MS);
            let wait = (next - now).clamp(40, 65_000) as u64;
            sdk::sleep(wait)?;
            continue;
        }
        used += 1;
        let value = json!({ "bucket": bucket, "used": used, "blocked_until": blocked_until });
        match sdk::state::compare_exchange(
            Scope::Account,
            KEY,
            SCHEMA,
            snapshot.revision,
            value,
            TTL_MS,
        ) {
            Ok(true) => return Ok(()),
            // 被别的并发请求抢先/状态已变更：重读再评估
            Ok(false) => continue,
            Err(_) => return Ok(()),
        }
    }
}

/// 上游已经返回 429 限流：把 reset 时间写进账号状态，让所有后续请求一起等。
/// 同时把当前分钟的名额记为用满，避免等待结束后继续撞 429。
pub fn note_rate_limited(wait_ms: i64) {
    for _ in 0..4 {
        let now = sdk::now();
        let Ok(snapshot) = sdk::state::get(Scope::Account, KEY, SCHEMA) else {
            return;
        };
        let bucket = now.div_euclid(MINUTE_MS);
        let requested = now.saturating_add(wait_ms.clamp(500, 180_000)).saturating_add(300);
        let previous = snapshot.value["blocked_until"].as_i64().unwrap_or(0);
        let blocked_until = requested.max(previous);
        let value = json!({ "bucket": bucket, "used": PER_MINUTE, "blocked_until": blocked_until });
        match sdk::state::compare_exchange(
            Scope::Account,
            KEY,
            SCHEMA,
            snapshot.revision,
            value,
            TTL_MS,
        ) {
            Ok(true) | Err(_) => return,
            Ok(false) => continue,
        }
    }
}

/// 从上游文案 `Try again in N seconds` 解析等待毫秒数。
pub fn wait_from_message(message: &str) -> Option<i64> {
    let lower = message.to_ascii_lowercase();
    let marker = "try again in ";
    let index = lower.find(marker)?;
    let rest = &message[index + marker.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    let seconds = digits.parse::<i64>().ok()?;
    (seconds > 0).then(|| seconds.saturating_mul(1000))
}

/// 距离下一个整分钟边界还有多少毫秒（作为没有明确等待秒数时的兜底）。
pub fn until_next_minute_ms() -> i64 {
    let now = sdk::now();
    let bucket = now.div_euclid(MINUTE_MS);
    bucket
        .saturating_add(1)
        .saturating_mul(MINUTE_MS)
        .saturating_add(BOUNDARY_PAD_MS)
        .saturating_sub(now)
        .max(1_000)
}
