//! 小型密码/编码工具：只用宿主注入的安全随机与 RustCrypto，不接触系统接口。

use agent2api_wasm_sdk::{self as sdk, json, Error, Result, Value};
use base64::Engine;
use sha2::{Digest, Sha256};

pub fn random_bytes(length: usize) -> Result<Vec<u8>> {
    if length == 0 || length > 256 {
        return Err(Error::new("随机字节长度无效"));
    }
    let value = sdk::host("random.bytes", json!({ "length": length }))?;
    let encoded = value
        .as_str()
        .ok_or_else(|| Error::new("宿主未返回随机字节"))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| Error::new("宿主返回的随机字节编码无效"))?;
    if bytes.len() != length {
        return Err(Error::new("宿主返回的随机字节长度不符"));
    }
    Ok(bytes)
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
        out.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap_or('0'));
    }
    out
}

pub fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

pub fn sha256_b64url(text: &str) -> String {
    b64url(&sha256(text.as_bytes()))
}

pub fn sha256_hex(text: &str) -> String {
    hex(&sha256(text.as_bytes()))
}

pub fn uuid_v4() -> Result<String> {
    let bytes = random_bytes(16)?;
    Ok(uuid_from_bytes(bytes))
}

pub fn uuid_from_bytes(bytes: Vec<u8>) -> String {
    let mut b = [0u8; 16];
    for (index, value) in bytes.into_iter().take(16).enumerate() {
        b[index] = value;
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

pub fn text(value: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| {
            value
                .get(*key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty())
        })
        .unwrap_or("")
        .to_string()
}
