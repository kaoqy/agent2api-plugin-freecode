//! 每个账号一份独立设备身份（`x-freecode-machine-identity` / `x-freecode-installation`）。
//!
//! 算法与 freecode 桌面端 / FreeCode2API 网关相同：
//!   fingerprint = base64url(sha256("freecode:machine-fingerprint:v1\0" + stableJson(snapshot)))
//!   quality     = strong（machineId 或 hardware uuid 非空）/ medium（只有 MAC）/ weak
//! 组件哈希 = base64url(sha256("freecode:machine-component:v1:<kind>\0<value>"))。
//!
//! WASM 沙箱读不到真实硬件序列号；这里用每账号随机生成的 machineId / 硬件 UUID /
//! 主机名 / MAC 构造一份稳定的强指纹，并随账号凭据保存，登录与续期期间保持不变。
//! 上游按设备限流，多账号共用同一份指纹容易撞桶，所以每个账号独立生成。

use agent2api_wasm_sdk::{self as sdk, json, Result, Value};

use crate::config;
use crate::crypto::{b64url, b64url_decode, hex, random_bytes, sha256, sha256_b64url, text};

const IDENTITY_VERSION: u32 = 1;
const RUNTIME: &str = "v22.20.0";

struct PlatformProfile {
    platform: &'static str,
    arch: &'static str,
    label: &'static str,
    distro: &'static str,
    shell: &'static str,
    cpu_brand: &'static str,
    cpu_vendor: &'static str,
    system_manufacturer: &'static str,
    system_model: &'static str,
}

fn profile() -> PlatformProfile {
    let detected = sdk::host("runtime.platform", json!({}))
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_else(|| "win".to_string());
    match detected.as_str() {
        "mac" => PlatformProfile {
            platform: "darwin",
            arch: "arm64",
            label: "Free Code on macOS",
            distro: "macOS 15.0",
            shell: "zsh",
            cpu_brand: "Apple M2",
            cpu_vendor: "Apple Inc.",
            system_manufacturer: "Apple Inc.",
            system_model: "Mac14,2",
        },
        "linux" => PlatformProfile {
            platform: "linux",
            arch: "x64",
            label: "Free Code on Linux",
            distro: "Linux 6.8.0",
            shell: "bash",
            cpu_brand: "AMD Ryzen 7 5800X",
            cpu_vendor: "AMD",
            system_manufacturer: "ASUS",
            system_model: "ROG STRIX B550",
        },
        _ => PlatformProfile {
            platform: "win32",
            arch: "x64",
            label: "Free Code on Windows",
            distro: "Windows 10.0.26100",
            shell: "cmd.exe",
            cpu_brand: "Intel(R) Core(TM) i7-12700",
            cpu_vendor: "Intel",
            system_manufacturer: "Dell Inc.",
            system_model: "XPS 15 9520",
        },
    }
}

fn component_hash(kind: &str, value: &str) -> String {
    sha256_b64url(&format!(
        "freecode:machine-component:v{IDENTITY_VERSION}:{kind}\u{0}{value}"
    ))
}

fn random_mac() -> Result<String> {
    let bytes = random_bytes(6)?;
    let mut mac = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    // 本地管理地址（单播、非全零），保证形态像普通网卡 MAC。
    mac.replace_range(0..2, &format!("{:02x}", (bytes[0] & 0xfe) | 0x02));
    Ok(mac)
}

/// 生成一份新的账号设备身份（也用于 login.start 时提前写入登录状态）。
pub fn generate() -> Result<Value> {
    let profile = profile();
    let salt = hex(&random_bytes(16)?);
    let machine_id = uuid_from_sha(&format!("freecode:device-salt:v1:machine\u{0}{salt}"));
    let hardware_uuid = uuid_from_sha(&format!("freecode:device-salt:v1:uuid\u{0}{salt}"));
    let hostname = format!("freecode-{}", &hex(&random_bytes(3)?));
    let mac = random_mac()?;
    let serial = format!("FC{}", hex(&random_bytes(6)?).to_uppercase());
    let memory_bucket: i64 = 16;
    let cores: i64 = 8;
    let physical_cores: i64 = 4;

    // serde_json 默认按键名排序序列化，正好等价于桌面端的 stableJson。
    let snapshot = json!({
        "cpu": {
            "brand": profile.cpu_brand,
            "cores": cores,
            "manufacturer": profile.cpu_vendor,
            "physicalCores": physical_cores
        },
        "machineId": machine_id,
        "network": {
            "interfaceCount": 1,
            "macAddresses": [mac]
        },
        "os": {
            "arch": profile.arch,
            "distro": profile.distro,
            "hostname": hostname,
            "platform": profile.platform
        },
        "runtime": {
            "arch": profile.arch,
            "cpuCount": cores,
            "memoryBucketGiB": memory_bucket,
            "nodeVersion": RUNTIME,
            "platform": profile.platform,
            "shell": profile.shell
        },
        "system": {
            "manufacturer": profile.system_manufacturer,
            "model": profile.system_model,
            "serial": serial,
            "uuid": hardware_uuid
        }
    });
    let canonical = serde_json::to_string(&snapshot).map_err(|_| crate::errors::local("设备快照序列化失败"))?;
    let fingerprint = b64url(&sha256(
        format!("freecode:machine-fingerprint:v{IDENTITY_VERSION}\u{0}{canonical}").as_bytes(),
    ));

    let shape = json!({
        "arch": profile.arch,
        "cpu": snapshot["cpu"],
        "distro": profile.distro,
        "manufacturer": profile.system_manufacturer,
        "memoryBucketGiB": memory_bucket,
        "model": profile.system_model,
        "platform": profile.platform
    });
    let shape_json = serde_json::to_string(&shape).map_err(|_| crate::errors::local("设备形状序列化失败"))?;
    let os_machine = config::effective_os_machine();
    let encoded_json = canonical_machine_identity(
        &json!({
            "v": IDENTITY_VERSION,
            "f": fingerprint,
            "q": "strong",
            "c": {
                "os_machine": os_machine,
                "hardware_uuid": component_hash("hardware_uuid", hardware_uuid.as_str()),
                "hardware_serial": component_hash("hardware_serial", serial.as_str()),
                "hostname": component_hash("hostname", hostname.as_str()),
                "system_shape": component_hash("system_shape", shape_json.as_str()),
                "mac": [component_hash("mac", mac.as_str())]
            }
        }),
        None,
    )
    .ok_or_else(|| crate::errors::local("设备身份序列化错误"))?;
    let encoded = b64url(encoded_json.as_bytes());
    let install_id = format!(
        "h1_{}",
        crate::crypto::hex(&sha256(format!("freecode:install-id:v1\u{0}{salt}").as_bytes()))
    );
    Ok(json!({
        "deviceSalt": salt,
        "installId": install_id,
        "timezone": config::timezone(),
        "platform": profile.platform,
        "arch": profile.arch,
        "deviceLabel": profile.label,
        "fingerprint": fingerprint,
        "quality": "strong",
        "machineIdentity": encoded
    }))
}

/// 严格按桌面端字段顺序序列化机器身份：`{"v":1,"f":...,"q":...,"c":{os_machine,...}}`。
/// 上游门禁会快速校验该 header 的 JSON 形态，serde_json::Value 默认按键名排序会产出
/// `{"c":...}` 开头，被上游当作非桌面端请求直接 403 desktop_client_required。
pub fn canonical_machine_identity(value: &Value, override_os_machine: Option<&str>) -> Option<String> {
    let version = value["v"].as_u64().unwrap_or(IDENTITY_VERSION as u64);
    let fingerprint = value["f"].as_str()?;
    let quality = value["q"].as_str()?;
    let components = value["c"].as_object()?;
    let escape = |text: &str| serde_json::to_string(text).unwrap_or_else(|_| "\"\"".to_string());
    let mut parts: Vec<String> = Vec::new();
    for key in ["os_machine", "hardware_uuid", "hardware_serial", "hostname", "system_shape"] {
        if key == "os_machine" {
            if let Some(os_machine) = override_os_machine {
                parts.push(format!("\"os_machine\":{}", escape(os_machine)));
                continue;
            }
        }
        if let Some(text) = components.get(key).and_then(Value::as_str) {
            parts.push(format!("\"{key}\":{}", escape(text)));
        }
    }
    if let Some(macs) = components.get("mac").and_then(Value::as_array) {
        let items = macs
            .iter()
            .filter_map(Value::as_str)
            .map(escape)
            .collect::<Vec<_>>()
            .join(",");
        if !items.is_empty() {
            parts.push(format!("\"mac\":[{items}]"));
        }
    }
    for (key, component) in components {
        if matches!(
            key.as_str(),
            "os_machine" | "hardware_uuid" | "hardware_serial" | "hostname" | "system_shape" | "mac"
        ) {
            continue;
        }
        if let Some(text) = component.as_str() {
            parts.push(format!("{}:{}", escape(key), escape(text)));
        }
    }
    Some(format!(
        "{{\"v\":{version},\"f\":{},\"q\":{},\"c\":{{{}}}}}",
        escape(fingerprint),
        escape(quality),
        parts.join(",")
    ))
}

fn uuid_from_sha(seed: &str) -> String {
    let digest = sha256(seed.as_bytes());
    let mut bytes = digest[..16].to_vec();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let h = hex(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// 检查一份已有身份是否完整；缺失或损坏时返回 false，由调用方重新生成。
pub fn usable(identity: &Value) -> bool {
    let encoded = text(identity, &["machineIdentity"]);
    let install = text(identity, &["installId"]);
    let platform = text(identity, &["platform"]);
    let arch = text(identity, &["arch"]);
    let label = text(identity, &["deviceLabel"]);
    let fingerprint = text(identity, &["fingerprint"]);
    let quality = text(identity, &["quality"]);
    if encoded.is_empty()
        || install.is_empty()
        || fingerprint.is_empty()
        || !matches!(platform.as_str(), "win32" | "darwin" | "linux")
        || !matches!(arch.as_str(), "x64" | "arm64" | "ia32")
        || label.is_empty()
        || !matches!(quality.as_str(), "strong" | "medium" | "weak")
    {
        return false;
    }
    let Some(bytes) = b64url_decode(&encoded) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    value["v"].as_u64() == Some(1)
        && value["f"].as_str() == Some(fingerprint.as_str())
        && value["q"].as_str() == Some(quality.as_str())
        && value["c"].is_object()
}

/// 把身份字段合并进一份新 secret（只保留公开形状字段，不复制令牌）。
pub fn copy_fields(secret: &mut Value, identity: &Value) {
    if let Some(target) = secret.as_object_mut() {
        for key in [
            "deviceSalt",
            "installId",
            "timezone",
            "platform",
            "arch",
            "deviceLabel",
            "fingerprint",
            "quality",
            "machineIdentity",
        ] {
            if let Some(value) = identity.get(key).filter(|value| !value.is_null()) {
                target.insert(key.to_string(), value.clone());
            }
        }
    }
}
