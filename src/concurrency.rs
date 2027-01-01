//! 每账号并发闸门：freecode 上游同一账号并发槽位由 `/api/workspace/account-slots/status`
//! 给出（实测免费账号 `limit` 为 2），超出返回 429 `All runs are busy`。
//! 这里用账号级持久化状态做一个 2 槽位租约队列，让超出部分在插件内短暂排队，
//! 而不是直接打上游失败。
//!
//! 租约带过期时间：正常结束在 Drop 中释放；宿主取消/实例被杀时无法执行 Drop，
//! 租约最多在 LEASE_MS 后自动过期，不会永久占坑。

use agent2api_wasm_sdk::{self as sdk, json, state::Scope, Error, Result, Value};

use crate::crypto::{hex, random_bytes};

const KEY: &str = "freecode-concurrency";
const MAX_SLOTS: usize = 2;
const LEASE_MS: i64 = 180_000;
const WAIT_BUDGET_MS: i64 = 120_000;
const POLL_MS: u64 = 80;
const STATE_TTL_MS: i64 = 86_400_000;

pub struct Lease {
    id: String,
}

impl Lease {
    fn inactive() -> Self {
        Self { id: String::new() }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if !self.id.is_empty() {
            release(&self.id);
        }
    }
}

fn active_leases(value: &Value, now: i64) -> Vec<Value> {
    value["leases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|lease| {
            lease["expires_at"]
                .as_i64()
                .is_some_and(|expires| expires > now)
        })
        .cloned()
        .collect()
}

pub fn acquire() -> Result<Lease> {
    let id = hex(&random_bytes(8)?);
    let deadline = sdk::now().saturating_add(WAIT_BUDGET_MS);
    loop {
        let now = sdk::now();
        let snapshot = match sdk::state::get(Scope::Account, KEY, 1) {
            Ok(snapshot) => snapshot,
            Err(_) => return Ok(Lease::inactive()),
        };
        let mut leases = if snapshot.compatible {
            active_leases(&snapshot.value, now)
        } else {
            Vec::new()
        };
        if leases.len() < MAX_SLOTS {
            leases.push(json!({ "id": id, "expires_at": now.saturating_add(LEASE_MS) }));
            let value = json!({ "leases": leases });
            match sdk::state::compare_exchange(Scope::Account, KEY, 1, snapshot.revision, value, STATE_TTL_MS) {
                Ok(true) => return Ok(Lease { id }),
                Ok(false) => continue,
                Err(_) => return Ok(Lease::inactive()),
            }
        }
        if now >= deadline {
            return Err(Error::http(429, "FreeCode 账号并发已满（最多 2 个同时对话），请稍后重试")
                .with_code("concurrency_busy")
                .with_reset(Some(now.saturating_add(5_000))));
        }
        let remaining = deadline.saturating_sub(now).max(1) as u64;
        sdk::sleep(POLL_MS.min(remaining))?;
    }
}

fn release(id: &str) {
    for _ in 0..4 {
        let Ok(snapshot) = sdk::state::get(Scope::Account, KEY, 1) else {
            return;
        };
        if !snapshot.compatible {
            return;
        }
        let now = sdk::now();
        let leases: Vec<Value> = active_leases(&snapshot.value, now)
            .into_iter()
            .filter(|lease| lease["id"].as_str() != Some(id))
            .collect();
        let value = json!({ "leases": leases });
        match sdk::state::compare_exchange(Scope::Account, KEY, 1, snapshot.revision, value, STATE_TTL_MS) {
            Ok(true) | Err(_) => return,
            Ok(false) => continue,
        }
    }
}
