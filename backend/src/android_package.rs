use crate::r2_storage::sha256_hex;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{Cursor, Read};
use std::path::Path;
use zip::ZipArchive;

pub const XAPK_INSTALL_HINT: &str = "此文件为 XAPK/APKS 分包，请使用 MT 管理器、SAI（Split APKs Installer）或 APKPure 安装器安装，不能直接用系统安装器点击打开。";

#[derive(Debug, Clone)]
pub struct AndroidError {
    pub message: String,
    pub incompatible: bool,
}

impl AndroidError {
    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            incompatible: false,
        }
    }
    pub fn incompatible(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            incompatible: true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AndroidExpected {
    pub package_name: Option<String>,
    pub architecture: String,
    pub android_version: String,
    pub device_sdk: Option<u32>,
    pub signer_sha256: Vec<String>,
    pub verify_android: bool,
    pub allow_xapk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedUa {
    pub version: String,
    pub sdk: Option<u32>,
    pub model: String,
    pub build_id: String,
    pub ua_reduced: bool,
}

static RE_API_SDK: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)^(?:api|sdk)\s*(\d{2})$").unwrap());
static RE_ANDROID_PREFIX: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)^android\s*").unwrap());
static RE_VER_NUM: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^(\d{1,2})(?:\.(\d+))?(?:\.\d+)?$").unwrap());
static RE_REDUCED_UA: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)Linux;\s*Android 10;\s*K(?:\)|;|\s+Build/)").unwrap());
static RE_UA_VER: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)Android\s+(\d{1,2}(?:\.\d+)*)").unwrap());
static RE_UA_BUILD: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bBuild/([A-Za-z0-9._-]+)").unwrap());
static RE_UA_PAREN: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\(([^)]*Android[^)]*)\)").unwrap());
static RE_STRIP_BUILD: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\s*Build/[A-Za-z0-9._-]+.*$").unwrap());
static RE_SKIP_MODEL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)^(linux|u|android(?:\s+[\w.-]+)?|mobile|tablet|wv|[a-z]{2}(?:-[a-z]{2})?)$")
        .unwrap()
});

pub fn sdk_to_android_version(sdk: u32) -> Option<&'static str> {
    match sdk {
        37 => Some("17"),
        36 => Some("16"),
        35 => Some("15"),
        34 => Some("14"),
        33 => Some("13"),
        32 => Some("12L"),
        31 => Some("12"),
        30 => Some("11"),
        29 => Some("10"),
        28 => Some("9"),
        27 => Some("8.1"),
        26 => Some("8.0"),
        25 => Some("7.1"),
        24 => Some("7.0"),
        23 => Some("6.0"),
        22 => Some("5.1"),
        21 => Some("5.0"),
        20 => Some("4.4W"),
        19 => Some("4.4"),
        _ => None,
    }
}

pub fn normalize_android_version(value: &str) -> String {
    let raw = value.trim();
    if raw.is_empty() {
        return String::new();
    }
    if let Some(caps) = RE_API_SDK.captures(raw) {
        if let Ok(n) = caps[1].parse::<u32>() {
            return sdk_to_android_version(n).unwrap_or("").to_string();
        }
    }
    let cleaned = RE_ANDROID_PREFIX.replace(raw, "").trim().to_string();
    if cleaned.eq_ignore_ascii_case("12l") {
        return "12L".to_string();
    }
    let Some(caps) = RE_VER_NUM.captures(&cleaned) else {
        return String::new();
    };
    let Ok(major) = caps[1].parse::<u32>() else {
        return String::new();
    };
    let minor = caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok());
    if !(4..=25).contains(&major) {
        return String::new();
    }
    if major == 12 && minor.unwrap_or(0) >= 1 {
        return "12.1".to_string();
    }
    if matches!(major, 8 | 7 | 5) && minor == Some(1) {
        return format!("{major}.1");
    }
    if major == 4 && minor == Some(4) {
        return "4.4".to_string();
    }
    major.to_string()
}

pub fn android_version_to_sdk(value: &str) -> Option<u32> {
    let raw = value.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(num) = raw.parse::<u32>() {
        if (19..=45).contains(&num) {
            return Some(num);
        }
    }
    if let Some(caps) = RE_API_SDK.captures(raw) {
        return caps[1].parse::<u32>().ok();
    }
    let norm = normalize_android_version(raw).to_lowercase();
    match norm.as_str() {
        "17" => Some(37),
        "16" => Some(36),
        "15" => Some(35),
        "14" => Some(34),
        "13" => Some(33),
        "12.1" | "12l" => Some(32),
        "12" => Some(31),
        "11" => Some(30),
        "10" => Some(29),
        "9" => Some(28),
        "8.1" => Some(27),
        "8.0" | "8" => Some(26),
        "7.1" => Some(25),
        "7.0" | "7" => Some(24),
        "6.0" | "6" => Some(23),
        "5.1" => Some(22),
        "5.0" | "5" => Some(21),
        "4.4" => Some(19),
        _ => None,
    }
}

pub fn is_reduced_android_ua(user_agent: &str) -> bool {
    RE_REDUCED_UA.is_match(user_agent)
}

pub fn parse_android_ua(user_agent: &str) -> ParsedUa {
    let reduced = is_reduced_android_ua(user_agent);
    let version = if !reduced {
        RE_UA_VER
            .captures(user_agent)
            .and_then(|c| c.get(1))
            .map(|m| normalize_android_version(m.as_str()))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let build_id = RE_UA_BUILD
        .captures(user_agent)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().chars().take(80).collect::<String>())
        .unwrap_or_default();
    let mut model = String::new();
    if let Some(caps) = RE_UA_PAREN.captures(user_agent) {
        let parts: Vec<&str> = caps[1]
            .split(';')
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .collect();
        for part in parts.into_iter().rev() {
            let cleaned = RE_STRIP_BUILD.replace(part, "").trim().to_string();
            if cleaned.is_empty()
                || cleaned == "K"
                || cleaned.eq_ignore_ascii_case("wv")
                || RE_SKIP_MODEL.is_match(&cleaned)
            {
                continue;
            }
            model = cleaned.chars().take(80).collect();
            break;
        }
    }
    let sdk = android_version_to_sdk(&version);
    ParsedUa {
        version,
        sdk,
        model,
        build_id,
        ua_reduced: reduced,
    }
}

pub fn verify_cached_android_info(android: &Value, expected: &AndroidExpected) -> Result<(), AndroidError> {
    let Some(obj) = android.as_object() else {
        return Ok(());
    };
    if let (Some(exp_pkg), Some(act_pkg)) = (
        expected.package_name.as_deref().filter(|s| !s.is_empty()),
        obj.get("package_name").and_then(|v| v.as_str()).filter(|s| !s.is_empty()),
    ) {
        if act_pkg != exp_pkg {
            return Err(AndroidError::incompatible("APK 实际包名与所需软件不符"));
        }
    }

    let abis: Vec<String> = obj
        .get("abis")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();
    let wanted = match expected.architecture.as_str() {
        "arm64" => Some("arm64-v8a"),
        "arm32" => Some("armeabi-v7a"),
        "x64" => Some("x86_64"),
        _ => None,
    };
    if let Some(w) = wanted {
        if !abis.is_empty() && !abis.iter().any(|a| a == w) {
            return Err(AndroidError::incompatible(format!(
                "APK 实际架构与设备不匹配（需要 {w}，实际为 {}）",
                abis.join(", ")
            )));
        }
    }
    if expected.architecture == "universal"
        && !abis.is_empty()
        && !["arm64-v8a", "armeabi-v7a", "x86_64"]
            .iter()
            .all(|req| abis.iter().any(|a| a == req))
    {
        return Err(AndroidError::incompatible("APK 不是已核实的通用架构包"));
    }

    let device_sdk = expected
        .device_sdk
        .or_else(|| android_version_to_sdk(&expected.android_version));
    let min_sdk = obj.get("min_sdk").and_then(|v| v.as_u64()).map(|v| v as u32);
    if let (Some(dev), Some(min)) = (device_sdk, min_sdk) {
        if min > dev {
            let req_ver = sdk_to_android_version(min)
                .map(|v| format!("Android {v}（SDK {min}）"))
                .unwrap_or_else(|| format!("Android SDK {min}"));
            let cur_ver = sdk_to_android_version(dev)
                .map(|v| format!("Android {v}（SDK {dev}）"))
                .unwrap_or_else(|| format!("Android SDK {dev}"));
            return Err(AndroidError::incompatible(format!(
                "APK 最低系统要求为 {req_ver}，与当前设备 {cur_ver}不兼容"
            )));
        }
    }

    if let Some(dev) = device_sdk {
        if dev >= 30 && obj.get("v2_signature").and_then(|v| v.as_bool()) == Some(false) {
            return Err(AndroidError::incompatible(
                "APK 缺少 Android 11+ 必需的 v2/v3 签名，系统安装会提示安装包已损坏",
            ));
        }
        let act_pkg = obj
            .get("package_name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if act_pkg == "com.google.android.gsf" {
            let vc = obj
                .get("version_code")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32);
            if let Some(api_vc) = vc {
                if (21..=45).contains(&api_vc) && api_vc != dev {
                    let cur_ver = sdk_to_android_version(dev)
                        .map(|v| format!("Android {v}（SDK {dev}）"))
                        .unwrap_or_else(|| format!("Android SDK {dev}"));
                    return Err(AndroidError::incompatible(format!(
                        "Google 服务框架版本（API {api_vc}）与当前设备 {cur_ver}不匹配，安装会失败或提示损坏"
                    )));
                }
            } else if min_sdk.is_none() {
                return Err(AndroidError::incompatible(
                    "Google 服务框架缺少系统版本信息（min_sdk / version_code），拒绝交付",
                ));
            }
        }
    }

    if !expected.signer_sha256.is_empty() {
        if let Some(actual_signers) = obj.get("signer_sha256").and_then(|v| v.as_array()) {
            let matched = actual_signers
                .iter()
                .filter_map(|v| v.as_str())
                .any(|s| expected.signer_sha256.iter().any(|e| e.eq_ignore_ascii_case(s)));
            if !matched {
                return Err(AndroidError::incompatible("APK 签名与清单中的开发者证书不符"));
            }
        }
    }
    Ok(())
}

// ---------- Pure Rust Binary AXML (AndroidManifest.xml) Parser ----------

#[derive(Debug, Default)]
struct ManifestInfo {
    package_name: Option<String>,
    version_name: Option<String>,
    version_code: Option<u64>,
    min_sdk: Option<u32>,
    target_sdk: Option<u32>,
    split_name: Option<String>,
    uses_split: bool,
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(buf.get(off..off + 2)?.try_into().ok()?))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(off..off + 4)?.try_into().ok()?))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(buf.get(off..off + 8)?.try_into().ok()?))
}

fn decode_utf8_len(buf: &[u8], mut off: usize) -> Option<(usize, usize)> {
    let first = *buf.get(off)? as usize;
    off += 1;
    if first & 0x80 != 0 {
        let second = *buf.get(off)? as usize;
        off += 1;
        Some((((first & 0x7f) << 8) | second, off))
    } else {
        Some((first, off))
    }
}

fn decode_utf16_len(buf: &[u8], mut off: usize) -> Option<(usize, usize)> {
    let first = read_u16_le(buf, off)? as usize;
    off += 2;
    if first & 0x8000 != 0 {
        let second = read_u16_le(buf, off)? as usize;
        off += 2;
        Some((((first & 0x7fff) << 16) | second, off))
    } else {
        Some((first, off))
    }
}

fn parse_string_pool(chunk: &[u8]) -> Vec<String> {
    let Some(header_size) = read_u16_le(chunk, 2).map(|v| v as usize) else {
        return Vec::new();
    };
    let Some(string_count) = read_u32_le(chunk, 8).map(|v| v as usize) else {
        return Vec::new();
    };
    let flags = read_u32_le(chunk, 16).unwrap_or(0);
    let is_utf8 = (flags & (1 << 8)) != 0;
    let Some(strings_start) = read_u32_le(chunk, 20).map(|v| v as usize) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(string_count.min(65536));
    for i in 0..string_count.min(65536) {
        let Some(rel_off) = read_u32_le(chunk, header_size + i * 4).map(|v| v as usize) else {
            break;
        };
        let pos = strings_start.saturating_add(rel_off);
        if pos >= chunk.len() {
            out.push(String::new());
            continue;
        }
        if is_utf8 {
            // UTF-16 char count, then UTF-8 byte count
            let Some((_, next)) = decode_utf8_len(chunk, pos) else {
                out.push(String::new());
                continue;
            };
            let Some((byte_len, data_start)) = decode_utf8_len(chunk, next) else {
                out.push(String::new());
                continue;
            };
            let end = data_start.saturating_add(byte_len).min(chunk.len());
            out.push(String::from_utf8_lossy(&chunk[data_start..end]).to_string());
        } else {
            let Some((char_len, data_start)) = decode_utf16_len(chunk, pos) else {
                out.push(String::new());
                continue;
            };
            let byte_len = char_len.saturating_mul(2);
            let end = data_start.saturating_add(byte_len).min(chunk.len());
            let u16s: Vec<u16> = chunk[data_start..end]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            out.push(String::from_utf16_lossy(&u16s));
        }
    }
    out
}

fn parse_binary_axml(data: &[u8]) -> Result<ManifestInfo, AndroidError> {
    if data.len() < 8 {
        return Err(AndroidError::err("AndroidManifest.xml 数据过短"));
    }
    let root_type = read_u16_le(data, 0).unwrap_or(0);
    if root_type != 0x0003 {
        return Err(AndroidError::err("AndroidManifest.xml 不是有效的二进制 AXML"));
    }
    let root_header = read_u16_le(data, 2).unwrap_or(8) as usize;
    let mut offset = root_header;
    let mut strings: Vec<String> = Vec::new();
    let mut info = ManifestInfo::default();

    while offset + 8 <= data.len() {
        let chunk_type = read_u16_le(data, offset).unwrap_or(0);
        let chunk_header = read_u16_le(data, offset + 2).unwrap_or(0) as usize;
        let chunk_size = read_u32_le(data, offset + 4).unwrap_or(0) as usize;
        if chunk_size < 8 || offset + chunk_size > data.len() {
            break;
        }
        let chunk = &data[offset..offset + chunk_size];
        match chunk_type {
            0x0001 => {
                // RES_STRING_POOL_TYPE
                strings = parse_string_pool(chunk);
            }
            0x0102 => {
                // RES_XML_START_ELEMENT_TYPE
                if chunk.len() >= 36 {
                    let name_idx = read_u32_le(chunk, 20).unwrap_or(u32::MAX) as usize;
                    let tag_name = strings.get(name_idx).map(|s| s.as_str()).unwrap_or("");
                    let attr_start = read_u16_le(chunk, 24).unwrap_or(20) as usize;
                    let attr_size = read_u16_le(chunk, 26).unwrap_or(20) as usize;
                    let attr_count = read_u16_le(chunk, 28).unwrap_or(0) as usize;
                    let attrs_base = chunk_header.saturating_add(attr_start);

                    if tag_name == "uses-split" {
                        info.uses_split = true;
                    }

                    for i in 0..attr_count {
                        let aoff = attrs_base.saturating_add(i.saturating_mul(attr_size));
                        if aoff + 20 > chunk.len() {
                            break;
                        }
                        let aname_idx = read_u32_le(chunk, aoff + 4).unwrap_or(u32::MAX) as usize;
                        let raw_val_idx = read_u32_le(chunk, aoff + 8).unwrap_or(u32::MAX) as usize;
                        let val_type = chunk[aoff + 15];
                        let val_data = read_u32_le(chunk, aoff + 16).unwrap_or(0);
                        let aname = strings.get(aname_idx).map(|s| s.as_str()).unwrap_or("");

                        let str_val = || -> Option<String> {
                            if raw_val_idx < strings.len() {
                                Some(strings[raw_val_idx].clone())
                            } else if val_type == 0x03 && (val_data as usize) < strings.len() {
                                Some(strings[val_data as usize].clone())
                            } else {
                                None
                            }
                        };
                        let int_val = || -> Option<u32> {
                            if matches!(val_type, 0x10 | 0x11) {
                                Some(val_data)
                            } else {
                                str_val().and_then(|s| s.parse::<u32>().ok())
                            }
                        };

                        match (tag_name, aname) {
                            ("manifest", "package") => {
                                if let Some(v) = str_val() {
                                    if !v.is_empty() {
                                        info.package_name = Some(v);
                                    }
                                }
                            }
                            ("manifest", "versionName") => {
                                if let Some(v) = str_val() {
                                    if !v.is_empty() {
                                        info.version_name = Some(v);
                                    }
                                }
                            }
                            ("manifest", "versionCode") => {
                                if let Some(v) = int_val() {
                                    info.version_code = Some(v as u64);
                                }
                            }
                            ("manifest", "split") => {
                                if let Some(v) = str_val() {
                                    if !v.is_empty() {
                                        info.split_name = Some(v);
                                    }
                                }
                            }
                            ("uses-sdk", "minSdkVersion") => {
                                if let Some(v) = int_val() {
                                    if v > 0 {
                                        info.min_sdk = Some(v);
                                    }
                                }
                            }
                            ("uses-sdk", "targetSdkVersion") => {
                                if let Some(v) = int_val() {
                                    if v > 0 {
                                        info.target_sdk = Some(v);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
        offset += chunk_size;
    }

    Ok(info)
}

// ---------- Pure Rust APK Certificate Extractor (v2/v3 Signing Block + v1 PKCS#7) ----------

fn find_eocd_offset(buf: &[u8]) -> Option<usize> {
    if buf.len() < 22 {
        return None;
    }
    let start = buf.len().saturating_sub(65557);
    for i in (start..=buf.len() - 22).rev() {
        if read_u32_le(buf, i) == Some(0x06054b50) {
            let comment_len = read_u16_le(buf, i + 20)? as usize;
            if i + 22 + comment_len == buf.len() {
                return Some(i);
            }
        }
    }
    None
}

fn extract_v2_v3_certs(apk_bytes: &[u8]) -> Vec<String> {
    let Some(eocd) = find_eocd_offset(apk_bytes) else {
        return Vec::new();
    };
    let Some(cd_offset) = read_u32_le(apk_bytes, eocd + 16).map(|v| v as usize) else {
        return Vec::new();
    };
    if cd_offset < 32 || cd_offset > apk_bytes.len() {
        return Vec::new();
    }
    // Check magic "APK Sig Block 42" right before cd_offset
    if &apk_bytes[cd_offset - 16..cd_offset] != b"APK Sig Block 42" {
        return Vec::new();
    }
    let Some(block_size_footer) = read_u64_le(apk_bytes, cd_offset - 24).map(|v| v as usize) else {
        return Vec::new();
    };
    let total_size = block_size_footer.saturating_add(8);
    if total_size > cd_offset || total_size < 32 {
        return Vec::new();
    }
    let block_start = cd_offset - total_size;
    let Some(block_size_header) = read_u64_le(apk_bytes, block_start).map(|v| v as usize) else {
        return Vec::new();
    };
    if block_size_header != block_size_footer {
        return Vec::new();
    }

    let pairs_end = cd_offset - 24;
    let mut pos = block_start + 8;
    let mut v2_certs = Vec::new();
    let mut v3_certs = Vec::new();

    while pos + 12 <= pairs_end {
        let Some(pair_len) = read_u64_le(apk_bytes, pos).map(|v| v as usize) else {
            break;
        };
        pos += 8;
        if pair_len < 4 || pos + pair_len > pairs_end {
            break;
        }
        let id = read_u32_le(apk_bytes, pos).unwrap_or(0);
        let val = &apk_bytes[pos + 4..pos + pair_len];
        pos += pair_len;

        // 0x7109871a = APK Signature Scheme v2, 0xf05368c0 = v3, 0x1b93ad61 = v3.1
        if matches!(id, 0x7109871a | 0xf05368c0 | 0x1b93ad61) {
            let parsed = parse_apk_sig_scheme_signers(val, id != 0x7109871a);
            if id == 0x7109871a {
                v2_certs.extend(parsed);
            } else {
                v3_certs.extend(parsed);
            }
        }
    }

    if !v3_certs.is_empty() {
        v3_certs
    } else {
        v2_certs
    }
}

fn read_len_prefixed<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = read_u32_le(buf, *pos)? as usize;
    *pos += 4;
    let slice = buf.get(*pos..*pos + len)?;
    *pos += len;
    Some(slice)
}

fn parse_apk_sig_scheme_signers(block: &[u8], is_v3: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0;
    let Some(signers_buf) = read_len_prefixed(block, &mut pos) else {
        return out;
    };
    let mut spos = 0;
    while spos < signers_buf.len() {
        let Some(signer) = read_len_prefixed(signers_buf, &mut spos) else {
            break;
        };
        let mut inner = 0;
        let Some(signed_data) = read_len_prefixed(signer, &mut inner) else {
            continue;
        };
        let mut dpos = 0;
        // digests
        if read_len_prefixed(signed_data, &mut dpos).is_none() {
            continue;
        }
        // certificates
        let Some(certs_buf) = read_len_prefixed(signed_data, &mut dpos) else {
            continue;
        };
        let mut cpos = 0;
        if let Some(first_cert_der) = read_len_prefixed(certs_buf, &mut cpos) {
            if !first_cert_der.is_empty() {
                out.push(sha256_hex(first_cert_der));
            }
        }
        let _ = is_v3;
    }
    out
}

fn parse_der_tlv(buf: &[u8], pos: usize) -> Option<(u8, usize, usize, usize)> {
    let tag = *buf.get(pos)?;
    let first_len = *buf.get(pos + 1)? as usize;
    let (content_start, content_len) = if first_len < 0x80 {
        (pos + 2, first_len)
    } else {
        let num_bytes = first_len & 0x7f;
        if num_bytes == 0 || num_bytes > 4 || pos + 2 + num_bytes > buf.len() {
            return None;
        }
        let mut len = 0usize;
        for i in 0..num_bytes {
            len = (len << 8) | (buf[pos + 2 + i] as usize);
        }
        (pos + 2 + num_bytes, len)
    };
    let end = content_start.checked_add(content_len)?;
    if end > buf.len() {
        return None;
    }
    Some((tag, content_start, end, end))
}

fn extract_pkcs7_certs(der: &[u8]) -> Vec<String> {
    // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT SignedData }
    let Some((0x30, ci_start, ci_end, _)) = parse_der_tlv(der, 0) else {
        return Vec::new();
    };
    let Some((_, _, _, after_oid)) = parse_der_tlv(der, ci_start) else {
        return Vec::new();
    };
    if after_oid >= ci_end {
        return Vec::new();
    }
    let Some((0xa0, exp_start, _, _)) = parse_der_tlv(der, after_oid) else {
        return Vec::new();
    };
    // SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, certificates [0] IMPLICIT ... }
    let Some((0x30, sd_start, sd_end, _)) = parse_der_tlv(der, exp_start) else {
        return Vec::new();
    };
    let mut pos = sd_start;
    let mut out = Vec::new();
    while pos < sd_end {
        let Some((tag, c_start, c_end, next)) = parse_der_tlv(der, pos) else {
            break;
        };
        if tag == 0xa0 {
            let mut cpos = c_start;
            while cpos < c_end {
                let Some((ctag, _, _, cnext)) = parse_der_tlv(der, cpos) else {
                    break;
                };
                if ctag == 0x30 {
                    out.push(sha256_hex(&der[cpos..cnext]));
                }
                cpos = cnext;
            }
            break;
        }
        pos = next;
    }
    out
}

fn inspect_apk_bytes(
    apk_bytes: &[u8],
    allow_split: bool,
) -> Result<(ManifestInfo, Vec<String>, Vec<String>, bool), AndroidError> {
    let cursor = Cursor::new(apk_bytes);
    let mut archive = ZipArchive::new(cursor)
        .map_err(|_| AndroidError::err("APK 不是有效的 ZIP 安装包"))?;

    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut abi_set = BTreeSet::new();
    let mut cert_entries: Vec<String> = Vec::new();

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|_| AndroidError::err("APK 文件目录损坏"))?;
        let name = entry.name().to_string();
        if name == "AndroidManifest.xml" {
            let mut buf = Vec::new();
            let mut reader = entry.take(8 * 1024 * 1024);
            reader
                .read_to_end(&mut buf)
                .map_err(|_| AndroidError::err("读取 AndroidManifest.xml 失败"))?;
            manifest_bytes = Some(buf);
        } else if let Some(rest) = name.strip_prefix("lib/") {
            if let Some((abi, _)) = rest.split_once('/') {
                if !abi.is_empty() {
                    abi_set.insert(abi.to_string());
                }
            }
        } else {
            let upper = name.to_uppercase();
            if upper.starts_with("META-INF/")
                && (upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC"))
            {
                cert_entries.push(name);
            }
        }
    }

    let manifest_raw = manifest_bytes
        .ok_or_else(|| AndroidError::err("APK 缺少 AndroidManifest.xml"))?;
    let manifest = parse_binary_axml(&manifest_raw)?;
    if manifest.package_name.is_none() {
        return Err(AndroidError::err("未读取到 APK 包名"));
    }
    if !allow_split && (manifest.split_name.is_some() || manifest.uses_split) {
        return Err(AndroidError::incompatible(
            "来源是分包 APK，不能作为独立安装包交付",
        ));
    }

    let mut signers = extract_v2_v3_certs(apk_bytes);
    let has_v2_sig = !signers.is_empty();
    if !has_v2_sig {
        for cname in cert_entries {
            if let Ok(mut f) = archive.by_name(&cname) {
                let mut buf = Vec::new();
                if f.read_to_end(&mut buf).is_ok() {
                    signers.extend(extract_pkcs7_certs(&buf));
                }
            }
        }
    }
    signers.sort();
    signers.dedup();
    if signers.is_empty() {
        return Err(AndroidError::err("未读取到 APK 签名证书"));
    }

    Ok((manifest, abi_set.into_iter().collect(), signers, has_v2_sig))
}

pub fn inspect_android_package(
    file: &Path,
    expected: &AndroidExpected,
) -> Result<Value, AndroidError> {
    let raw = std::fs::read(file).map_err(|_| AndroidError::err("读取 APK 文件失败"))?;
    let (manifest, abis, signers, has_v2_sig) = inspect_apk_bytes(&raw, false)?;
    let min_android = manifest.min_sdk.and_then(sdk_to_android_version);
    let info = json!({
        "package_name": manifest.package_name,
        "version": manifest.version_name,
        "version_code": manifest.version_code,
        "min_sdk": manifest.min_sdk,
        "min_android_version": min_android,
        "target_sdk": manifest.target_sdk,
        "abis": abis,
        "signer_sha256": signers,
        "signature_verified": true,
        "v2_signature": has_v2_sig,
        "signer_trusted": !expected.signer_sha256.is_empty(),
    });
    verify_cached_android_info(&info, expected)?;
    Ok(info)
}

pub fn inspect_android_bundle(
    file: &Path,
    expected: &AndroidExpected,
) -> Result<Value, AndroidError> {
    let raw = std::fs::read(file).map_err(|_| AndroidError::err("读取 XAPK 文件失败"))?;
    let cursor = Cursor::new(&raw);
    let mut archive = ZipArchive::new(cursor)
        .map_err(|_| AndroidError::err("XAPK 不是有效的 ZIP 归档文件"))?;

    let mut apk_names: Vec<String> = Vec::new();
    let mut total_uncompressed: u64 = 0;

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|_| AndroidError::err("XAPK 文件目录损坏"))?;
        let clean = entry.name().replace('\\', "/");
        if clean.starts_with('/') || clean.contains("../") || clean.contains('\0') {
            continue;
        }
        if clean.to_lowercase().ends_with(".apk") && !clean.starts_with("__MACOSX/") {
            total_uncompressed = total_uncompressed.saturating_add(entry.size());
            apk_names.push(entry.name().to_string());
        }
    }

    if apk_names.is_empty() {
        return Err(AndroidError::incompatible("XAPK 归档中不包含任何 APK 文件"));
    }
    if apk_names.len() > 32 {
        return Err(AndroidError::err("XAPK 内部 APK 数量过多，拒绝处理"));
    }
    if total_uncompressed > 512 * 1024 * 1024 {
        return Err(AndroidError::err("XAPK 解压后体积超过 512 MB 限制"));
    }

    let mut inspected: Vec<(String, ManifestInfo, Vec<String>, Vec<String>, bool)> = Vec::new();
    for name in apk_names {
        let mut entry = archive
            .by_name(&name)
            .map_err(|_| AndroidError::err("XAPK 内部条目读取失败"))?;
        let mut data = Vec::new();
        entry
            .read_to_end(&mut data)
            .map_err(|_| AndroidError::err("XAPK 内部条目解压失败"))?;
        let (manifest, abis, signers, has_v2) = inspect_apk_bytes(&data, true)?;
        let base_name = name.rsplit('/').next().unwrap_or(&name).to_string();
        inspected.push((base_name, manifest, abis, signers, has_v2));
    }

    let base_idx = inspected
        .iter()
        .position(|(_, m, _, _, _)| m.split_name.is_none())
        .unwrap_or(0);
    let base_pkg = inspected[base_idx]
        .1
        .package_name
        .clone()
        .unwrap_or_default();
    let base_signers = inspected[base_idx].3.clone();

    let mut combined_abis = BTreeSet::new();
    let mut split_apks = Vec::new();
    let mut all_v2 = true;
    for (entry_name, m, abis, signers, has_v2) in &inspected {
        if !*has_v2 {
            all_v2 = false;
        }
        let pkg = m.package_name.as_deref().unwrap_or("");
        if pkg != base_pkg {
            return Err(AndroidError::incompatible(format!(
                "XAPK 内部存在包名不一致的分包（{entry_name}: {pkg}）"
            )));
        }
        if signers != &base_signers {
            return Err(AndroidError::incompatible(format!(
                "XAPK 内部存在签名不一致的分包（{entry_name}）"
            )));
        }
        for a in abis {
            combined_abis.insert(a.clone());
        }
        split_apks.push(entry_name.clone());
    }

    let base = &inspected[base_idx].1;
    let info = json!({
        "bundle_type": "xapk",
        "is_split_bundle": true,
        "package_name": base_pkg,
        "version": base.version_name,
        "version_code": base.version_code,
        "min_sdk": base.min_sdk,
        "min_android_version": base.min_sdk.and_then(sdk_to_android_version),
        "target_sdk": base.target_sdk,
        "abis": combined_abis.into_iter().collect::<Vec<_>>(),
        "split_apks": split_apks,
        "signer_sha256": base_signers,
        "signature_verified": true,
        "v2_signature": all_v2,
        "signer_trusted": !expected.signer_sha256.is_empty(),
        "install_hint": XAPK_INSTALL_HINT,
    });
    verify_cached_android_info(&info, expected)?;
    Ok(info)
}

#[derive(Debug, Clone)]
pub struct InstallerCheck {
    pub manifest_bytes: u64,
    #[allow(dead_code)]
    pub zip_abis: Vec<String>,
}

pub fn verify_installer(
    file: &Path,
    filename: &str,
    architecture: &str,
) -> Result<Option<InstallerCheck>, AndroidError> {
    let raw = std::fs::read(file).map_err(|_| AndroidError::err("读取安装包失败"))?;
    let head = String::from_utf8_lossy(&raw[..raw.len().min(64)]);
    let head_trim = head.trim_start().to_lowercase();
    if head_trim.starts_with("<!doctype") || head_trim.starts_with("<html") || head_trim.starts_with('{') {
        return Err(AndroidError::err("安装包内容实际是网页或错误信息"));
    }
    if !filename.to_lowercase().ends_with(".apk") {
        return Ok(None);
    }
    if raw.len() < 4 || read_u32_le(&raw, 0) != Some(0x04034b50) {
        return Err(AndroidError::err("APK 不是有效的 ZIP 安装包"));
    }
    let cursor = Cursor::new(&raw);
    let mut archive = ZipArchive::new(cursor)
        .map_err(|_| AndroidError::err("APK 文件目录不完整"))?;

    let mut has_manifest = false;
    let mut manifest_bytes = 0u64;
    let mut abi_set = BTreeSet::new();

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|_| AndroidError::err("APK 文件目录损坏"))?;
        let name = entry.name();
        if name == "AndroidManifest.xml" {
            has_manifest = true;
            manifest_bytes = entry.compressed_size();
        } else if let Some(rest) = name.strip_prefix("lib/") {
            if let Some((abi, _)) = rest.split_once('/') {
                if !abi.is_empty() {
                    abi_set.insert(abi.to_string());
                }
            }
        }
    }

    if !has_manifest {
        return Err(AndroidError::err("APK 缺少 AndroidManifest.xml"));
    }

    let zip_abis: Vec<String> = abi_set.into_iter().collect();
    if architecture == "universal"
        && !zip_abis.is_empty()
        && !["arm64-v8a", "armeabi-v7a", "x86_64"]
            .iter()
            .all(|req| zip_abis.iter().any(|a| a == req))
    {
        return Err(AndroidError::incompatible(
            "此 APK 未核实为通用架构包，请明确设备架构",
        ));
    }
    let wanted_abi = match architecture {
        "arm64" => Some("arm64-v8a"),
        "arm32" => Some("armeabi-v7a"),
        "x64" => Some("x86_64"),
        _ => None,
    };
    if let Some(w) = wanted_abi {
        if !zip_abis.is_empty() && !zip_abis.iter().any(|a| a == w) {
            return Err(AndroidError::incompatible(format!(
                "APK 实际架构与设备不匹配（需要 {w}，实际为 {}）",
                zip_abis.join(", ")
            )));
        }
    }

    Ok(Some(InstallerCheck {
        manifest_bytes,
        zip_abis,
    }))
}
