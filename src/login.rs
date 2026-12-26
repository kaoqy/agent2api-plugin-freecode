//! 设备码登录（OAuth device flow）与凭据导入表单。
//!
//! 流程与 freecode 桌面端一致：
//!   1. POST /api/auth/device/code（不带 DPoP）→ device_code + user_code
//!   2. 用户在浏览器打开 verification_uri_complete 并确认
//!   3. 每次 login.poll 只兑换一次；authorization_pending / slow_down 继续等待
//!   4. 拿到 token 后用 access token 调 get-session 完成设备登记并读取账号信息

use agent2api_wasm_sdk::{self as sdk, http, json, state::Scope, Error, Result, Value};

use crate::account;
use crate::client;
use crate::config;
use crate::crypto::text;
use crate::dpop::Jwk;
use crate::errors;
use crate::identity;

const KEY: &str = "device-authorization";
const TTL_MAX: i64 = 900_000;

fn flow(params: &Value) -> Result<String> {
    params["flow"]
        .as_str()
        .filter(|value| !value.is_empty() && value.len() <= 256)
        .map(str::to_string)
        .ok_or_else(|| Error::http(400, "主程序未分配 FreeCode 登录流程"))
}

fn locale(params: &Value) -> &'static str {
    let raw = params["payload"]["locale"]
        .as_str()
        .or_else(|| params["locale"].as_str())
        .unwrap_or("zh-CN");
    if raw.starts_with("zh-TW") || raw.starts_with("zh-HK") || raw.starts_with("zh-Hant") {
        "zh-Hant"
    } else if raw.starts_with("en") {
        "en"
    } else if raw.starts_with("ja") {
        "ja"
    } else {
        "zh-CN"
    }
}

fn is_valid_activation_url(raw: &str) -> bool {
    raw.starts_with("https://freecode.sh/") || raw.starts_with("https://auth.freecode.sh/")
}

pub fn methods(params: &Value) -> Value {
    let locale = locale(params);
    let (oauth_label, oauth_hint, import_label, import_hint, import_field) = match locale {
        "en" => (
            "Device code sign-in",
            "Open the freecode.sh activation page in your browser and confirm the device code. No local callback is required.",
            "Import credential JSON",
            "Paste JSON containing refreshToken and dpopJwk (from a FreeCode2API state file, Magpie auth or this plugin's export).",
            "Credential JSON",
        ),
        "zh-Hant" => (
            "裝置碼登入",
            "在瀏覽器開啟 freecode.sh 授權頁並確認裝置碼，不需要本機回呼。",
            "匯入憑證 JSON",
            "貼上包含 refreshToken 與 dpopJwk 的 JSON（可來自 FreeCode2API 狀態檔、Magpie 授權或本插件匯出）。",
            "憑證 JSON",
        ),
        "ja" => (
            "デバイスコードでログイン",
            "ブラウザーで freecode.sh の認証ページを開き、表示されたコードを確認します。ローカルコールバックは不要です。",
            "認証 JSON を取り込む",
            "refreshToken と dpopJwk を含む JSON を貼り付けてください。",
            "認証 JSON",
        ),
        _ => (
            "设备码登录",
            "打开 freecode.sh 授权页并确认设备码，不需要本机回调。",
            "导入凭据 JSON",
            "粘贴包含 refreshToken 与 dpopJwk 的 JSON（来自 FreeCode2API 状态文件、Magpie 授权或本插件导出）。",
            "凭据 JSON",
        ),
    };
    json!({ "methods": [
        { "methodIndex": 0, "type": "oauth", "label": oauth_label, "instructions": oauth_hint,
          "prompts": [], "browserMode": "choice", "manualCallback": false },
        { "methodIndex": 1, "type": "api", "label": import_label, "instructions": import_hint,
          "prompts": [ { "key": "credentialJson", "type": "text", "label": import_field, "secret": true } ] }
    ] })
}

fn prompt(locale: &str, code: &str, seconds: i64) -> String {
    let minutes = (seconds / 60).max(1);
    match locale {
        "en" => format!("In the browser, open the freecode.sh activation page and confirm code {code} (valid for about {minutes} minutes). The account is added automatically after confirmation."),
        "zh-Hant" => format!("請在瀏覽器開啟 freecode.sh 授權頁並確認裝置碼 {code}（約 {minutes} 分鐘內有效），確認後會自動加入帳號。"),
        "ja" => format!("ブラウザーで freecode.sh の認証ページを開き、コード {code} を確認してください（約 {minutes} 分間有効）。確認後、アカウントは自動的に追加されます。"),
        _ => format!("请在浏览器打开 freecode.sh 授权页并确认设备码 {code}（约 {minutes} 分钟内有效），确认后会自动添加账号。"),
    }
}

fn pending(locale: &str, hint: Option<&str>) -> Value {
    let default = match locale {
        "en" => "Waiting for freecode.sh authorization in your browser",
        "zh-Hant" => "等待在瀏覽器完成 freecode.sh 授權",
        "ja" => "ブラウザーで freecode.sh の認証が完了するまで待機中",
        _ => "等待在浏览器完成 freecode.sh 授权",
    };
    json!({ "state": "pending", "hint": hint.unwrap_or(default) })
}

fn failed(message: &str) -> Value {
    json!({ "state": "failed", "message": message })
}

fn clear(revision: u64) {
    let _ = sdk::state::compare_exchange(Scope::Login, KEY, 1, revision, Value::Null, 1000);
}

fn save(revision: u64, value: Value, ttl: i64) -> Result<()> {
    if !sdk::state::compare_exchange(Scope::Login, KEY, 1, revision, value, ttl.clamp(1000, TTL_MAX))? {
        return Err(Error::http(409, "FreeCode 登录步骤已变化，请重新发起登录"));
    }
    Ok(())
}

pub fn start(params: &Value) -> Result<Value> {
    if params["payload"]
        .get("methodIndex")
        .and_then(Value::as_u64)
        .is_some_and(|index| index != 0)
    {
        return Err(Error::http(400, "FreeCode 手工凭据请通过账号表单提交"));
    }
    let flow = flow(params)?;
    let locale = locale(params);
    let version = config::client_version();
    let key = Jwk::generate()?;
    let identity = identity::generate()?;
    let headers = client::public_headers(&identity, &version)?;
    let headers = client::with_json_headers(headers);
    let payload = json!({
        "client_id": config::CLIENT_ID,
        "scope": config::OAUTH_SCOPE,
        "resource": config::API_ORIGIN
    });
    let response = http::open_timeout("POST", config::DEVICE_CODE_URL, headers, Some(&payload), 30_000)?;
    let status = response.status;
    let bytes = response.bytes(1024 * 1024)?;
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if !(200..300).contains(&status) {
        let (code, message) = errors::parse_body(&body);
        return Err(errors::operation("FreeCode 申请设备码", status, &code, &message));
    }
    let device_code = text(&body, &["device_code"]);
    let user_code = text(&body, &["user_code"]);
    if device_code.is_empty()
        || device_code.len() > 8192
        || device_code.chars().any(char::is_control)
        || user_code.is_empty()
        || user_code.len() > 128
        || user_code.chars().any(char::is_control)
    {
        return Err(Error::http(502, "FreeCode 设备码响应不完整"));
    }
    let mut url = text(&body, &["verification_uri_complete", "verification_uri"]);
    if !is_valid_activation_url(&url) {
        url = format!("https://freecode.sh/activate?user_code={user_code}");
    }
    let expires_seconds = body["expires_in"].as_i64().unwrap_or(900).clamp(1, 900);
    let interval = body["interval"].as_i64().unwrap_or(5).clamp(1, 60);
    let now = sdk::now();
    let state = json!({
        "phase": "waiting",
        "device_code": device_code,
        "user_code": user_code,
        "interval": interval * 1000,
        "next_at": now.saturating_add(interval * 1000),
        "expires_at": now.saturating_add(expires_seconds * 1000),
        "locale": locale,
        "version": version,
        "jwk": key.to_value(),
        "identity": identity
    });
    let current = sdk::state::get(Scope::Login, KEY, 1)?;
    if !current.compatible && current.revision > 0 {
        let _ = sdk::state::compare_exchange(Scope::Login, KEY, 1, current.revision, Value::Null, 1000);
        return Err(Error::http(409, "FreeCode 登录状态已变化，请重新发起登录"));
    }
    save(current.revision, state, expires_seconds.saturating_mul(1000).min(TTL_MAX))?;
    Ok(json!({
        "flow": flow,
        "url": url,
        "poll_interval_ms": interval * 1000,
        "instructions": prompt(locale, &user_code, expires_seconds),
        "external_browser": false,
        "allowed_hosts": ["freecode.sh", "auth.freecode.sh"],
        "login_ui": { "browserMode": "choice", "manualCallback": false, "callbackInput": "url", "cookieCapture": null, "captureCallback": false }
    }))
}

pub fn poll(params: &Value) -> Result<Value> {
    let _ = flow(params)?;
    let snapshot = sdk::state::get(Scope::Login, KEY, 1)?;
    let state = snapshot.value;
    let locale = locale(params);
    let stored_locale = state["locale"].as_str().unwrap_or(locale);
    if !snapshot.compatible || state.is_null() || state["phase"].as_str().is_none() {
        return Ok(failed("FreeCode 登录已取消，请重新发起"));
    }
    let now = sdk::now();
    if state["expires_at"].as_i64().is_none_or(|at| at <= now) {
        clear(snapshot.revision);
        return Ok(failed("FreeCode 设备码已过期，请重新发起登录"));
    }
    let interval = state["interval"].as_i64().unwrap_or(5000).clamp(1000, 60_000);
    if state["next_at"].as_i64().is_some_and(|at| at > now) {
        return Ok(pending(stored_locale, None));
    }
    let device_code = text(&state, &["device_code"]);
    if device_code.is_empty() {
        clear(snapshot.revision);
        return Ok(failed("FreeCode 登录状态已损坏，请重新发起"));
    }
    let key = state["jwk"].clone();
    let key = Jwk::from_value(&key).map_err(|_| Error::http(409, "FreeCode 登录状态已失效，请重新发起"))?;
    let identity = state["identity"].clone();
    let version = state["version"].as_str().filter(|v| !v.is_empty()).unwrap_or(config::DEFAULT_CLIENT_VERSION).to_string();
    let form = format!(
        "grant_type={}&device_code={}&client_id={}",
        client::form_value(config::GRANT_DEVICE_CODE),
        client::form_value(&device_code),
        client::form_value(config::CLIENT_ID)
    );
    let response = client::token_form_request(config::TOKEN_URL, &form, &key, &identity, &version);

    let response = match response {
        Ok(response) => response,
        Err(_) => {
            // 网络抖动：不消费设备码，下一次 poll 继续。
            let mut next = state.clone();
            next["next_at"] = json!(now.saturating_add(interval));
            let _ = sdk::state::compare_exchange(Scope::Login, KEY, 1, snapshot.revision, next, TTL_MAX);
            return Ok(pending(stored_locale, Some(match stored_locale {
                "en" => "Network unavailable, retrying…",
                "zh-Hant" => "網路暫時不可用，正在重試…",
                "ja" => "ネットワークが一時的に利用できません。再試行中…",
                _ => "网络暂时不可用，正在重试…",
            })));
        }
    };
    let status = response.status;
    let bytes = response.bytes(1024 * 1024)?;
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if !(200..300).contains(&status) {
        let (code, message) = errors::parse_body(&body);
        let code_lower = code.to_ascii_lowercase();
        if code_lower == "authorization_pending" || code_lower == "slow_down" {
            let mut next = state.clone();
            let interval = if code_lower == "slow_down" {
                (interval + 5000).min(60_000)
            } else {
                interval
            };
            next["interval"] = json!(interval);
            next["next_at"] = json!(now.saturating_add(interval));
            if !sdk::state::compare_exchange(Scope::Login, KEY, 1, snapshot.revision, next, TTL_MAX)? {
                return Ok(failed("FreeCode 登录已取消，请重新发起"));
            }
            return Ok(pending(stored_locale, None));
        }
        if status == 429 || status >= 500 {
            let mut next = state.clone();
            let wait = (interval + 5000).min(60_000);
            next["interval"] = json!(wait);
            next["next_at"] = json!(now.saturating_add(wait));
            let _ = sdk::state::compare_exchange(Scope::Login, KEY, 1, snapshot.revision, next, TTL_MAX);
            return Ok(pending(stored_locale, None));
        }
        clear(snapshot.revision);
        let detail = if code.is_empty() { message } else { format!("{code}：{message}") };
        let detail: String = detail.chars().take(180).collect();
        return Ok(failed(&format!("FreeCode 登录失败：{detail}")));
    }
    let access = text(&body, &["access_token"]);
    let refresh = text(&body, &["refresh_token"]);
    if access.is_empty() || refresh.is_empty() {
        clear(snapshot.revision);
        return Ok(failed("FreeCode 授权响应缺少令牌，请重新发起登录"));
    }
    let expires_in = body["expires_in"].as_i64().unwrap_or(1800).clamp(60, 86_400);
    let mut secret = json!({
        "accessToken": access,
        "refreshToken": refresh,
        "expiresAt": now.saturating_add(expires_in.saturating_mul(1000)),
        "dpopJwk": key.to_value()
    });
    identity::copy_fields(&mut secret, &identity);
    if let Ok(user) = client::session_with_secret(&secret, &version) {
        if !user.user_id.is_empty() {
            secret["userId"] = json!(user.user_id);
        }
        if !user.name.is_empty() {
            secret["name"] = json!(user.name);
        }
        if !user.email.is_empty() {
            secret["email"] = json!(user.email);
        }
    }
    let account_value = json!({
        "identity": account::account_identity(&secret)?,
        "public": account::view(&secret),
        "secret": secret,
        "desktop": false
    });
    clear(snapshot.revision);
    Ok(json!({ "state": "done", "account": account_value }))
}

pub fn cancel() -> Result<Value> {
    let snapshot = sdk::state::get(Scope::Login, KEY, 1)?;
    if snapshot.compatible && !snapshot.value.is_null() {
        let _ = sdk::state::compare_exchange(Scope::Login, KEY, 1, snapshot.revision, Value::Null, 1000);
    }
    Ok(Value::Null)
}
