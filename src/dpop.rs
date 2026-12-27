//! ES256 DPoP（RFC 9449）：P-256 私钥 JWK 与一次性 `DPoP` 自证头。
//! 与 freecode.sh 桌面端 / FreeCode2API 网关同算法：头部嵌入公钥 JWK，
//! 载荷声明 htm/htu/iat/jti，带 access token 时附 ath=base64url(sha256(token))。

use agent2api_wasm_sdk::{json, Error, Result, Value};
use base64::Engine;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use sha2::{Digest, Sha256};

use crate::crypto::{b64url, b64url_decode, random_bytes, sha256_b64url, uuid_v4};
use crate::errors;

#[derive(Clone, Debug)]
pub struct Jwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub y: String,
    pub d: String,
}

fn decode_field(raw: &str, name: &str) -> Result<Vec<u8>> {
    let bytes = b64url_decode(raw)
        .ok_or_else(|| Error::http(400, format!("DPoP 私钥字段 {name} 不是有效 base64url")))?;
    if bytes.len() != 32 {
        return Err(Error::http(400, "DPoP 私钥字段长度无效"));
    }
    Ok(bytes)
}

impl Jwk {
    pub fn generate() -> Result<Self> {
        let bytes = random_bytes(32)?;
        let signing = SigningKey::from_slice(&bytes)
            .map_err(|_| Error::http(500, "生成 DPoP 私钥失败"))?;
        let public = signing.verifying_key().to_encoded_point(false);
        let x = public
            .x()
            .ok_or_else(|| Error::http(500, "生成 DPoP 公钥失败"))?;
        let y = public
            .y()
            .ok_or_else(|| Error::http(500, "生成 DPoP 公钥失败"))?;
        let d = signing.to_bytes();
        Ok(Self {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: b64url(x),
            y: b64url(y),
            d: b64url(&d),
        })
    }

    pub fn from_value(value: &Value) -> Result<Self> {
        let key = Self::from_trusted_value(value)?;
        key.signing_key()?;
        Ok(key)
    }

    /// 请求热路径使用：账号 secret 在登录/导入时已经完整校验过，这里只检查
    /// 字段形状，省掉每次请求重复做一次 P-256 公钥派生。
    pub fn from_trusted_value(value: &Value) -> Result<Self> {
        let kty = value["kty"].as_str().unwrap_or("").to_string();
        let crv = value["crv"].as_str().unwrap_or("").to_string();
        let x = value["x"].as_str().unwrap_or("").trim().to_string();
        let y = value["y"].as_str().unwrap_or("").trim().to_string();
        let d = value["d"].as_str().unwrap_or("").trim().to_string();
        if kty != "EC" || crv != "P-256" || x.is_empty() || y.is_empty() || d.is_empty() {
            return Err(Error::http(400, "DPoP 私钥必须包含 EC / P-256 的 x、y、d"));
        }
        Ok(Self { kty, crv, x, y, d })
    }

    pub fn to_value(&self) -> Value {
        json!({ "kty": self.kty, "crv": self.crv, "x": self.x, "y": self.y, "d": self.d })
    }

    fn signing_key(&self) -> Result<SigningKey> {
        let d = decode_field(&self.d, "d")?;
        let x = decode_field(&self.x, "x")?;
        let y = decode_field(&self.y, "y")?;
        let signing = SigningKey::from_slice(&d)
            .map_err(|_| Error::http(400, "DPoP 私钥无效"))?;
        let public = signing.verifying_key().to_encoded_point(false);
        let expected_x = public.x().map(|v| v.to_vec()).unwrap_or_default();
        let expected_y = public.y().map(|v| v.to_vec()).unwrap_or_default();
        if expected_x != x || expected_y != y {
            return Err(Error::http(400, "DPoP 私钥与公钥不匹配"));
        }
        Ok(signing)
    }

    fn signing_key_unchecked(&self) -> Result<SigningKey> {
        let d = decode_field(&self.d, "d")?;
        SigningKey::from_slice(&d).map_err(|_| Error::http(400, "DPoP 私钥无效"))
    }

    pub fn proof(&self, method: &str, url: &str, access_token: Option<&str>) -> Result<String> {
        let signing = self.signing_key_unchecked()?;
        let header = json!({
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": { "kty": self.kty, "crv": self.crv, "x": self.x, "y": self.y }
        });
        // RFC 9449 与桌面端 Eye() 一致：htu 只含 origin + pathname，去掉 query / fragment。
        let htu = url.split(|c| c == '?' || c == '#').next().unwrap_or(url);
        let mut payload = json!({
            "htm": method.to_ascii_uppercase(),
            "htu": htu,
            "iat": (agent2api_wasm_sdk::now() / 1000).max(0),
            "jti": uuid_v4()?
        });
        if let Some(token) = access_token.filter(|token| !token.is_empty()) {
            payload["ath"] = json!(sha256_b64url(token));
        }
        let header_json = serde_json::to_string(&header)
            .map_err(|_| errors::local("DPoP 头部序列化失败"))?;
        let payload_json = serde_json::to_string(&payload)
            .map_err(|_| errors::local("DPoP 载荷序列化失败"))?;
        let input = format!("{}.{}", b64url(header_json.as_bytes()), b64url(payload_json.as_bytes()));
        let digest = Sha256::digest(input.as_bytes());
        let signature: Signature = signing
            .sign_prehash(&digest)
            .map_err(|_| errors::local("DPoP 签名失败"))?;
        let signature_bytes = signature.to_bytes();
        Ok(format!("{input}.{}", b64url(&signature_bytes)))
    }
}
