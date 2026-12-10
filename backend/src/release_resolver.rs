use crate::software_catalog::find_catalog_by_id;
use once_cell::sync::Lazy;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use regex::Regex;
use reqwest::Client;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use url::Url;

static RELEASE_CACHE: Lazy<RwLock<HashMap<String, (Instant, Value)>>> =
    Lazy::new(|| RwLock::new(HashMap::new()));

static RE_ANDROID: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)android|安卓").unwrap());
static RE_IOS: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)iphone|ipad|ios").unwrap());
static RE_WINDOWS: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)windows|win32|win64").unwrap());
static RE_MACOS: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)mac|darwin").unwrap());
static RE_LINUX: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)linux").unwrap());

static RE_ARM64: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)arm64|aarch64|arm.?64|armv8").unwrap());
static RE_ARM32: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)armeabi|arm32|armv7|arm.?32").unwrap());
static RE_X64: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)x86.?64|amd64|x64").unwrap());
static RE_UNIVERSAL: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)universal|neutral|通用|全架构").unwrap());

static RE_GITHUB_REPO: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^https://github\.com/[\w.-]+/[\w.-]+$").unwrap());
static RE_WINGET_ID: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]+\.[A-Za-z0-9._-]+$").unwrap());
static RE_SHA256_DIGEST: Lazy<Regex> = Lazy::new(|| Regex::new(r"^sha256:[a-f0-9]{64}$").unwrap());
static RE_SHA256_HEX: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)^[a-f0-9]{64}$").unwrap());
static RE_MD5_HEX: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)^[a-f0-9]{32}$").unwrap());
static RE_SKIP_ASSET: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)cli|unsigned|debug|symbols").unwrap());
static RE_WIN_EXT: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\.(exe|msi|zip)$").unwrap());
static RE_LINUX_EXT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\.(appimage|deb|rpm|tar\.gz)$").unwrap());
static RE_PREFERRED_EXT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\.(exe|msi|appimage|dmg|apk)$").unwrap());
static RE_APKPURE_HOST: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(^|\.)(apkpure\.net|apkpure\.com|winudf\.com|pureapk\.com)$").unwrap());
static RE_APKPURE_VER_HOST: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(^|\.)(apkpure\.net|apkpure\.com)$").unwrap());
static RE_APKPURE_VERSION: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)_(\d.+?)_APKPure\.apk$").unwrap());
static RE_CD_FILENAME: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?i)filename="?([^";]+)"#).unwrap());
static RE_HREF: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?i)href\s*=\s*(?:"([^"]*)"|'([^']*)')"#).unwrap());
static RE_NON_ALNUM_SEP: Lazy<Regex> = Lazy::new(|| Regex::new(r"[^0-9a-zA-Z]+").unwrap());

pub fn normalize_platform(value: &str) -> &'static str {
    if RE_ANDROID.is_match(value) {
        return "Android";
    }
    if RE_IOS.is_match(value) {
        return "iOS";
    }
    if RE_WINDOWS.is_match(value) {
        return "Windows";
    }
    if RE_MACOS.is_match(value) {
        return "macOS";
    }
    if RE_LINUX.is_match(value) {
        return "Linux";
    }
    ""
}

pub fn normalize_arch(value: &str) -> &'static str {
    if RE_ARM64.is_match(value) {
        return "arm64";
    }
    if RE_ARM32.is_match(value) {
        return "arm32";
    }
    if RE_X64.is_match(value) {
        return "x64";
    }
    if RE_UNIVERSAL.is_match(value) {
        return "universal";
    }
    ""
}

fn decode_html_entities(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&AMP;", "&")
        .replace("&quot;", "\"")
        .replace("&QUOT;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

fn strip_v(s: &str) -> &str {
    s.strip_prefix('v')
        .or_else(|| s.strip_prefix('V'))
        .unwrap_or(s)
}

fn compare_versions_desc(a: &str, b: &str) -> std::cmp::Ordering {
    let pa: Vec<&str> = RE_NON_ALNUM_SEP.split(strip_v(a)).collect();
    let pb: Vec<&str> = RE_NON_ALNUM_SEP.split(strip_v(b)).collect();
    let len = pa.len().max(pb.len());
    for i in 0..len {
        let sa = pa.get(i).copied().unwrap_or("0");
        let sb = pb.get(i).copied().unwrap_or("0");
        if let (Ok(na), Ok(nb)) = (sa.parse::<u64>(), sb.parse::<u64>()) {
            if na != nb {
                return nb.cmp(&na);
            }
        } else if sa != sb {
            return sb.cmp(sa);
        }
    }
    std::cmp::Ordering::Equal
}

fn sanitize_filename_token(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(120)
        .collect()
}

pub fn select_release_assets(
    item: &Value,
    release: &Value,
    platform: &str,
    architecture: &str,
) -> (Option<Value>, Vec<Value>) {
    let repo = item.get("repository").and_then(|v| v.as_str()).unwrap_or("");
    let base = format!("{repo}/releases/download/");
    let item_id = item.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let android_pkg = item
        .get("package_names")
        .and_then(|p| p.get("android"))
        .and_then(|v| v.as_str());
    let signers = item.get("signer_sha256").and_then(|v| v.as_array());

    let mut candidates: Vec<Value> = Vec::new();
    if let Some(assets) = release.get("assets").and_then(|v| v.as_array()) {
        for asset in assets {
            let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let name_lower = name.to_lowercase();
            let dl_url = asset
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let size = asset.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            if !dl_url.starts_with(&base) || name.contains('/') || name.contains('\\') {
                continue;
            }
            if size == 0 || size > 512 * 1024 * 1024 {
                continue;
            }
            if RE_SKIP_ASSET.is_match(&name_lower) {
                continue;
            }
            let platform_ok = match platform {
                "Android" => name_lower.ends_with(".apk"),
                "Windows" => RE_WINDOWS.is_match(&name_lower) && RE_WIN_EXT.is_match(&name_lower),
                "macOS" => name_lower.ends_with(".dmg"),
                "Linux" => name_lower.contains("linux") && RE_LINUX_EXT.is_match(&name_lower),
                _ => false,
            };
            if !platform_ok {
                continue;
            }

            let universal = name_lower.contains("universal")
                || (item_id == "localsend" && name_lower.ends_with("android-google-play.apk"))
                || (item_id == "localsend" && platform == "macOS");
            let digest = asset
                .get("digest")
                .and_then(|v| v.as_str())
                .filter(|d| RE_SHA256_DIGEST.is_match(d))
                .map(|s| Value::String(s.to_string()))
                .unwrap_or(Value::Null);
            let arch = if universal {
                "universal"
            } else {
                normalize_arch(name)
            };

            let mut obj = Map::new();
            obj.insert("name".into(), json!(name));
            obj.insert("bytes".into(), json!(size));
            obj.insert("url".into(), json!(dl_url));
            obj.insert("digest".into(), digest);
            obj.insert("architecture".into(), json!(arch));
            if platform == "Android" {
                if let Some(pkg) = android_pkg {
                    obj.insert("package_name".into(), json!(pkg));
                }
                if let Some(s) = signers {
                    if !s.is_empty() {
                        obj.insert("signer_sha256".into(), Value::Array(s.clone()));
                    }
                }
            }
            candidates.push(Value::Object(obj));
        }
    }

    let mut eligible: Vec<Value> = if architecture.is_empty() {
        candidates
            .iter()
            .filter(|a| a.get("architecture").and_then(|v| v.as_str()) == Some("universal"))
            .cloned()
            .collect()
    } else {
        candidates
            .iter()
            .filter(|a| {
                let arch = a.get("architecture").and_then(|v| v.as_str()).unwrap_or("");
                arch == "universal" || arch == architecture
            })
            .cloned()
            .collect()
    };

    eligible.sort_by(|a, b| {
        let score = |asset: &Value| -> i32 {
            let arch = asset.get("architecture").and_then(|v| v.as_str()).unwrap_or("");
            let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or("");
            (if !architecture.is_empty() && arch == architecture { 10 } else { 0 })
                + (if RE_PREFERRED_EXT.is_match(name) { 2 } else { 0 })
        };
        score(b).cmp(&score(a)).then_with(|| {
            let na = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let nb = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
            na.cmp(nb)
        })
    });

    (eligible.into_iter().next(), candidates)
}

async fn resolve_direct_download(
    client: &Client,
    item: &Value,
    platform: &str,
    architecture: &str,
) -> Option<Value> {
    let entries: Vec<&Value> = item
        .get("direct_downloads")
        .and_then(|v| v.as_array())?
        .iter()
        .filter(|e| {
            normalize_platform(e.get("platform").and_then(|v| v.as_str()).unwrap_or("")) == platform
        })
        .collect();
    if entries.is_empty() {
        return None;
    }

    let normalized: Vec<(String, &Value)> = entries
        .into_iter()
        .map(|e| {
            let a = normalize_arch(e.get("architecture").and_then(|v| v.as_str()).unwrap_or(""));
            let arch = if a.is_empty() { "universal" } else { a }.to_string();
            (arch, e)
        })
        .collect();

    let mut eligible: Vec<(String, &Value)> = if architecture.is_empty() {
        normalized
            .iter()
            .filter(|(a, _)| a == "universal")
            .cloned()
            .collect()
    } else {
        normalized
            .iter()
            .filter(|(a, _)| a == "universal" || a == architecture)
            .cloned()
            .collect()
    };
    eligible.sort_by(|a, b| {
        let sa = i32::from(a.0 == architecture);
        let sb = i32::from(b.0 == architecture);
        sb.cmp(&sa)
    });

    let Some((chosen_arch, chosen)) = eligible.into_iter().next() else {
        let source = normalized[0]
            .1
            .get("source")
            .and_then(|v| v.as_str())
            .unwrap_or("官方直链");
        return Some(json!({
            "software": item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
            "software_id": item.get("id").and_then(|v| v.as_str()).unwrap_or(""),
            "platform": platform,
            "source": source,
            "release_url": item.get("official").cloned().unwrap_or(Value::Null),
            "asset": Value::Null,
            "candidates": normalized.iter().map(|(a, e)| json!({
                "architecture": a,
                "name": e.get("filename").cloned().unwrap_or(Value::Null)
            })).collect::<Vec<_>>(),
            "needs_architecture": architecture.is_empty(),
            "unavailable": !architecture.is_empty(),
        }));
    };

    let url = chosen.get("url").and_then(|v| v.as_str()).unwrap_or("");
    let filename = chosen.get("filename").and_then(|v| v.as_str()).unwrap_or("");
    let mut bytes: Option<u64> = None;
    if let Ok(resp) = client
        .head(url)
        .timeout(Duration::from_secs(15))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Some(len) = resp
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
            {
                if len > 0 && len <= 512 * 1024 * 1024 {
                    bytes = Some(len);
                }
            }
        }
    }

    let is_apk = filename.to_lowercase().ends_with(".apk");
    let mut asset = Map::new();
    asset.insert("name".into(), json!(filename));
    asset.insert("bytes".into(), bytes.map(Into::into).unwrap_or(Value::Null));
    asset.insert("url".into(), json!(url));
    asset.insert(
        "digest".into(),
        chosen.get("digest").cloned().unwrap_or(Value::Null),
    );
    asset.insert("architecture".into(), json!(chosen_arch));
    asset.insert("version".into(), json!("latest"));
    if is_apk {
        if let Some(pkg) = item
            .get("package_names")
            .and_then(|p| p.get("android"))
            .and_then(|v| v.as_str())
        {
            asset.insert("package_name".into(), json!(pkg));
            asset.insert("verify_android".into(), json!(true));
        }
        if let Some(signers) = item.get("signer_sha256").and_then(|v| v.as_array()) {
            if !signers.is_empty() {
                asset.insert("signer_sha256".into(), Value::Array(signers.clone()));
            }
        }
    }

    Some(json!({
        "software": item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
        "software_id": item.get("id").and_then(|v| v.as_str()).unwrap_or(""),
        "version": "latest",
        "platform": platform,
        "source": chosen.get("source").and_then(|v| v.as_str()).unwrap_or("官方直链"),
        "release_url": item.get("official").cloned().unwrap_or(Value::Null),
        "asset": Value::Object(asset),
    }))
}

async fn resolve_github_release(
    client: &Client,
    item: &Value,
    platform: &str,
    architecture: &str,
) -> Result<Option<Value>, String> {
    let Some(repo_url) = item.get("repository").and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    if !RE_GITHUB_REPO.is_match(repo_url) {
        return Ok(None);
    }
    let repo = &repo_url["https://github.com/".len()..];
    let cache_key = format!("github:{repo}");
    let cached_release = {
        let guard = RELEASE_CACHE.read().await;
        guard
            .get(&cache_key)
            .filter(|(exp, _)| *exp > Instant::now())
            .map(|(_, v)| v.clone())
    };
    let release = if let Some(r) = cached_release {
        r
    } else {
        let resp = client
            .get(format!("https://api.github.com/repos/{repo}/releases/latest"))
            .header("Accept", "application/vnd.github+json")
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| format!("读取官方发布信息失败：{e}"))?;
        if !resp.status().is_success() {
            return Err(format!("读取官方发布信息失败（HTTP {}）", resp.status().as_u16()));
        }
        let data: Value = resp
            .json()
            .await
            .map_err(|e| format!("解析官方发布信息失败：{e}"))?;
        let draft = data.get("draft").and_then(|v| v.as_bool()).unwrap_or(false);
        let prerelease = data.get("prerelease").and_then(|v| v.as_bool()).unwrap_or(false);
        let tag = data.get("tag_name").and_then(|v| v.as_str()).unwrap_or("");
        if draft || prerelease || tag.is_empty() {
            return Err("没有可用的正式发布版本".to_string());
        }
        RELEASE_CACHE.write().await.insert(
            cache_key,
            (Instant::now() + Duration::from_secs(300), data.clone()),
        );
        data
    };

    let tag_name = release.get("tag_name").and_then(|v| v.as_str()).unwrap_or("");
    let (selected, candidates) = select_release_assets(item, &release, platform, architecture);
    let encoded_tag = utf8_percent_encode(tag_name, NON_ALPHANUMERIC).to_string();
    Ok(Some(json!({
        "software": item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
        "software_id": item.get("id").and_then(|v| v.as_str()).unwrap_or(""),
        "version": tag_name,
        "platform": platform,
        "source": "GitHub 官方发布",
        "release_url": format!("{repo_url}/releases/tag/{encoded_tag}"),
        "asset": selected,
        "candidates": candidates,
        "needs_architecture": selected.is_none() && !candidates.is_empty(),
        "unavailable": candidates.is_empty(),
    })))
}

#[derive(Debug, Clone)]
pub struct WingetParsed {
    #[allow(dead_code)]
    pub package_id: String,
    pub package_version: String,
    pub installers: Vec<HashMap<String, String>>,
}

pub fn parse_winget_installer_yaml(yaml_text: &str) -> WingetParsed {
    let mut package_id = String::new();
    let mut package_version = String::new();
    let mut default_type = String::new();
    let mut installers: Vec<HashMap<String, String>> = Vec::new();
    let mut in_installers = false;

    let unquote = |val: &str| -> String {
        let t = val.trim();
        if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
            || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
        {
            t[1..t.len() - 1].trim().to_string()
        } else {
            t.to_string()
        }
    };

    fn strip_comment(line: &str) -> &str {
        if let Some(pos) = line.find(" #") {
            &line[..pos]
        } else {
            line
        }
    }

    for raw_line in yaml_text.lines() {
        let line = strip_comment(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();
        if indent == 0 {
            if trimmed.eq_ignore_ascii_case("Installers:") {
                in_installers = true;
                continue;
            }
            if in_installers && trimmed.contains(':') {
                in_installers = false;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim();
                let val = unquote(v);
                match key {
                    "PackageIdentifier" => package_id = val,
                    "PackageVersion" => package_version = val,
                    "InstallerType" => default_type = val,
                    _ => {}
                }
            }
            continue;
        }

        if !in_installers {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- ") {
            let mut item = HashMap::new();
            item.insert("InstallerType".to_string(), default_type.clone());
            if let Some((k, v)) = rest.trim().split_once(':') {
                item.insert(k.trim().to_string(), unquote(v));
            }
            installers.push(item);
        } else if let Some(current) = installers.last_mut() {
            if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim().to_string();
                current.entry(key).or_insert_with(|| unquote(v));
            }
        }
    }

    WingetParsed {
        package_id,
        package_version,
        installers,
    }
}

pub async fn resolve_winget_release(
    client: &Client,
    winget_id: &str,
    architecture: &str,
    display_name: &str,
) -> Result<Value, String> {
    let id = winget_id.trim();
    if !RE_WINGET_ID.is_match(id) {
        return Err("Winget 包标识符格式不合法".to_string());
    }
    let cache_key = format!("winget:{id}");
    let cached_val = {
        let guard = RELEASE_CACHE.read().await;
        guard
            .get(&cache_key)
            .filter(|(exp, _)| *exp > Instant::now())
            .map(|(_, v)| v.clone())
    };

    let (version, release_url, yaml_text) = if let Some(v) = cached_val {
        (
            v["version"].as_str().unwrap_or("").to_string(),
            v["release_url"].as_str().unwrap_or("").to_string(),
            v["yaml"].as_str().unwrap_or("").to_string(),
        )
    } else {
        let parts: Vec<&str> = id.split('.').collect();
        let first = id.chars().next().unwrap_or('a').to_ascii_lowercase();
        let manifest_dir = format!("manifests/{first}/{}", parts.join("/"));
        let dir_res = client
            .get(format!(
                "https://api.github.com/repos/microsoft/winget-pkgs/contents/{manifest_dir}"
            ))
            .header("Accept", "application/vnd.github+json")
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| format!("查询 Winget 清单失败：{e}"))?;
        if !dir_res.status().is_success() {
            return Err(format!(
                "查询 Winget 清单失败（HTTP {}）",
                dir_res.status().as_u16()
            ));
        }
        let entries: Value = dir_res
            .json()
            .await
            .map_err(|e| format!("解析 Winget 清单目录失败：{e}"))?;
        let mut versions: Vec<String> = entries
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| e.get("type").and_then(|v| v.as_str()) == Some("dir"))
            .filter_map(|e| e.get("name").and_then(|v| v.as_str()))
            .filter(|n| !n.starts_with('.'))
            .map(|s| s.to_string())
            .collect();
        versions.sort_by(|a, b| compare_versions_desc(a, b));
        let latest = versions
            .into_iter()
            .next()
            .ok_or_else(|| "Winget 清单中未找到可用版本".to_string())?;
        let enc_ver = utf8_percent_encode(&latest, NON_ALPHANUMERIC).to_string();
        let enc_id = utf8_percent_encode(id, NON_ALPHANUMERIC).to_string();
        let installer_url = format!(
            "https://raw.githubusercontent.com/microsoft/winget-pkgs/master/{manifest_dir}/{enc_ver}/{enc_id}.installer.yaml"
        );
        let mut yaml_res = client
            .get(&installer_url)
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| format!("读取 Winget 安装清单失败：{e}"))?;
        if yaml_res.status().as_u16() == 404 {
            let singleton_url = format!(
                "https://raw.githubusercontent.com/microsoft/winget-pkgs/master/{manifest_dir}/{enc_ver}/{enc_id}.yaml"
            );
            yaml_res = client
                .get(&singleton_url)
                .timeout(Duration::from_secs(20))
                .send()
                .await
                .map_err(|e| format!("读取 Winget 安装清单失败：{e}"))?;
        }
        if !yaml_res.status().is_success() {
            return Err(format!(
                "读取 Winget 安装清单失败（HTTP {}）",
                yaml_res.status().as_u16()
            ));
        }
        let text = yaml_res
            .text()
            .await
            .map_err(|e| format!("读取 Winget 清单内容失败：{e}"))?;
        let parsed = parse_winget_installer_yaml(&text);
        let ver = if parsed.package_version.is_empty() {
            latest
        } else {
            parsed.package_version
        };
        let rel_url = format!(
            "https://github.com/microsoft/winget-pkgs/tree/master/{manifest_dir}/{enc_ver}"
        );
        RELEASE_CACHE.write().await.insert(
            cache_key,
            (
                Instant::now() + Duration::from_secs(600),
                json!({ "version": ver, "release_url": rel_url, "yaml": text }),
            ),
        );
        (ver, rel_url, text)
    };

    let parsed = parse_winget_installer_yaml(&yaml_text);
    let mut candidates: Vec<Value> = Vec::new();
    for entry in parsed.installers {
        let url_str = entry.get("InstallerUrl").map(|s| s.as_str()).unwrap_or("");
        let sha_str = entry
            .get("InstallerSha256")
            .map(|s| s.as_str())
            .unwrap_or("");
        if !url_str.to_lowercase().starts_with("https://") || !RE_SHA256_HEX.is_match(sha_str) {
            continue;
        }
        let Ok(url_obj) = Url::parse(url_str) else {
            continue;
        };
        let arch_raw = entry.get("Architecture").map(|s| s.as_str()).unwrap_or("");
        let arch = {
            let norm = normalize_arch(arch_raw);
            if !norm.is_empty() {
                norm
            } else if arch_raw.eq_ignore_ascii_case("x86") {
                "x86"
            } else {
                "universal"
            }
        };
        let raw_name = url_obj
            .path_segments()
            .and_then(|s| s.last())
            .unwrap_or("");
        let decoded = percent_encoding::percent_decode_str(raw_name)
            .decode_utf8_lossy()
            .to_string();
        let inst_type = entry
            .get("InstallerType")
            .map(|s| s.as_str())
            .unwrap_or("exe");
        let lower_dec = decoded.to_lowercase();
        let has_ext = [".exe", ".msi", ".msix", ".msixbundle", ".zip"]
            .iter()
            .any(|e| lower_dec.ends_with(e));
        let ext = if has_ext {
            String::new()
        } else {
            let t = inst_type.to_lowercase();
            let mapped = if matches!(t.as_str(), "inno" | "nullsoft" | "burn" | "wix" | "") {
                "exe".to_string()
            } else {
                t
            };
            format!(".{mapped}")
        };
        let name_src = if decoded.is_empty() {
            format!("{id}-{version}{ext}")
        } else {
            decoded
        };
        let name = sanitize_filename_token(&name_src);
        candidates.push(json!({
            "name": name,
            "bytes": Value::Null,
            "url": url_str,
            "digest": format!("sha256:{}", sha_str.to_lowercase()),
            "architecture": arch,
            "version": version,
            "installer_type": inst_type,
        }));
    }

    let target_arch = if architecture.is_empty() {
        "x64"
    } else {
        architecture
    };
    let mut eligible: Vec<Value> = candidates
        .iter()
        .filter(|c| {
            let a = c.get("architecture").and_then(|v| v.as_str()).unwrap_or("");
            a == target_arch || a == "universal"
        })
        .cloned()
        .collect();
    if eligible.is_empty() && target_arch == "x64" {
        eligible = candidates
            .iter()
            .filter(|c| c.get("architecture").and_then(|v| v.as_str()) == Some("x86"))
            .cloned()
            .collect();
    }
    eligible.sort_by(|a, b| {
        let score = |c: &Value| -> i32 {
            let arch = c.get("architecture").and_then(|v| v.as_str()).unwrap_or("");
            let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
            (if arch == target_arch { 10 } else { 0 })
                + (if name.ends_with(".exe") || name.ends_with(".msi") { 3 } else { 0 })
        };
        score(b).cmp(&score(a))
    });
    let selected = eligible.into_iter().next();

    Ok(json!({
        "software": if display_name.is_empty() { id } else { display_name },
        "software_id": id,
        "version": version,
        "platform": "Windows",
        "source": "Microsoft Winget 官方清单",
        "release_url": release_url,
        "asset": selected,
        "candidates": candidates.iter().map(|c| json!({
            "architecture": c["architecture"],
            "name": c["name"],
        })).collect::<Vec<_>>(),
        "needs_architecture": false,
        "unavailable": selected.is_none(),
    }))
}

async fn resolve_fdroid_release(
    client: &Client,
    item: &Value,
    architecture: &str,
) -> Result<Option<Value>, String> {
    let Some(pkg) = item.get("fdroid_package").and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    let cache_key = format!("fdroid:{pkg}");
    let cached = {
        let guard = RELEASE_CACHE.read().await;
        guard
            .get(&cache_key)
            .filter(|(exp, _)| *exp > Instant::now())
            .map(|(_, v)| v.clone())
    };
    let mut release = if let Some(r) = cached {
        r
    } else {
        let enc_pkg = utf8_percent_encode(pkg, NON_ALPHANUMERIC).to_string();
        let res = client
            .get(format!("https://f-droid.org/api/v1/packages/{enc_pkg}"))
            .header("Accept", "application/json")
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| format!("查询 F-Droid 仓库失败：{e}"))?;
        if !res.status().is_success() {
            return Err(format!(
                "查询 F-Droid 仓库失败（HTTP {}）",
                res.status().as_u16()
            ));
        }
        let data: Value = res
            .json()
            .await
            .map_err(|e| format!("解析 F-Droid 数据失败：{e}"))?;
        let packages = data
            .get("packages")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let suggested = data.get("suggestedVersionCode").and_then(|v| v.as_i64());
        let chosen = packages
            .iter()
            .find(|p| suggested.is_some() && p.get("versionCode").and_then(|v| v.as_i64()) == suggested)
            .or_else(|| packages.first())
            .ok_or_else(|| "F-Droid 仓库未返回可用版本".to_string())?;
        let ver_code = chosen
            .get("versionCode")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| "F-Droid 仓库未返回可用版本".to_string())?;
        let apk_url = format!("https://f-droid.org/repo/{enc_pkg}_{ver_code}.apk");
        let head = client
            .head(&apk_url)
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|e| format!("F-Droid 安装包不可用：{e}"))?;
        if !head.status().is_success() {
            return Err(format!(
                "F-Droid 安装包不可用（HTTP {}）",
                head.status().as_u16()
            ));
        }
        let bytes = head
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        if bytes == 0 || bytes > 512 * 1024 * 1024 {
            return Err("F-Droid 未返回有效的安装包大小".to_string());
        }
        let version = chosen
            .get("versionName")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| ver_code.to_string());
        let item_id = item.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let rel = json!({
            "software": item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
            "software_id": item_id,
            "version": version,
            "platform": "Android",
            "source": "F-Droid 官方仓库",
            "release_url": format!("https://f-droid.org/packages/{enc_pkg}/"),
            "asset": {
                "name": format!("{item_id}-{}-fdroid.apk", sanitize_filename_token(&version)),
                "bytes": bytes,
                "url": apk_url,
                "digest": Value::Null,
                "architecture": if architecture.is_empty() { "universal" } else { architecture },
                "version": version,
                "package_name": pkg,
                "verify_android": true,
                "signer_sha256": [],
            }
        });
        RELEASE_CACHE.write().await.insert(
            cache_key,
            (Instant::now() + Duration::from_secs(600), rel.clone()),
        );
        rel
    };

    if !architecture.is_empty() {
        if let Some(asset) = release.get_mut("asset").and_then(|v| v.as_object_mut()) {
            asset.insert("architecture".into(), json!(architecture));
        }
    }
    Ok(Some(release))
}

async fn resolve_apkpure_latest(
    no_redirect_client: &Client,
    item: &Value,
    architecture: &str,
) -> Result<Option<Value>, String> {
    let package_name = item
        .get("package_names")
        .and_then(|p| p.get("android"))
        .and_then(|v| v.as_str());
    let mirror = item.get("android_mirror").and_then(|v| v.as_str());
    let (Some(package_name), Some(mirror)) = (package_name, mirror) else {
        return Ok(None);
    };
    let enc_pkg = utf8_percent_encode(package_name, NON_ALPHANUMERIC).to_string();
    let endpoint = format!("https://d.apkpure.net/b/APK/{enc_pkg}?version=latest");
    let cached = {
        let guard = RELEASE_CACHE.read().await;
        guard
            .get(&endpoint)
            .filter(|(exp, _)| *exp > Instant::now())
            .map(|(_, v)| v.clone())
    };
    let release = if let Some(r) = cached {
        r
    } else {
        let mut url = Url::parse(&endpoint).map_err(|e| e.to_string())?;
        let mut last_resp = None;
        for _ in 0..6 {
            let host = url.host_str().unwrap_or("");
            if url.scheme() != "https" || !RE_APKPURE_HOST.is_match(host) {
                return Err("安装包来源跳转到了未核验的域名".to_string());
            }
            let resp = no_redirect_client
                .head(url.clone())
                .timeout(Duration::from_secs(20))
                .send()
                .await
                .map_err(|e| format!("查询安装包失败：{e}"))?;
            let status = resp.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let loc = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| "安装包来源未返回下载位置".to_string())?;
                url = url.join(loc).map_err(|e| e.to_string())?;
                continue;
            }
            last_resp = Some(resp);
            break;
        }
        let resp = last_resp.ok_or_else(|| {
            format!(
                "查询 {} 安装包失败（HTTP 0），尚未生成下载链接",
                item.get("name").and_then(|v| v.as_str()).unwrap_or("")
            )
        })?;
        if !resp.status().is_success() {
            return Err(format!(
                "查询 {} 安装包失败（HTTP {}），尚未生成下载链接",
                item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                resp.status().as_u16()
            ));
        }
        let q_filename = url
            .query_pairs()
            .find(|(k, _)| k == "filename")
            .map(|(_, v)| v.to_string());
        let cd_filename = resp
            .headers()
            .get("content-disposition")
            .and_then(|v| v.to_str().ok())
            .and_then(|cd| RE_CD_FILENAME.captures(cd))
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string());
        let filename = q_filename.or(cd_filename).unwrap_or_default().replace('+', " ");
        let version = RE_APKPURE_VERSION
            .captures(&filename)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string());
        let bytes = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        if version.is_none()
            || !filename.to_lowercase().ends_with(".apk")
            || bytes == 0
            || bytes > 512 * 1024 * 1024
        {
            return Err("来源没有返回可核验的独立 APK 安装包".to_string());
        }
        if let Some((_, q_pkg)) = url.query_pairs().find(|(k, _)| k == "package_name") {
            if q_pkg != package_name {
                return Err("来源包名与所需软件不符".to_string());
            }
        }
        let version = version.unwrap();
        let arch = normalize_arch(&filename);
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .replace('"', "");
        let md5 = if RE_MD5_HEX.is_match(&etag) {
            Value::String(etag.to_lowercase())
        } else {
            Value::Null
        };
        let item_id = item.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let signers = item
            .get("signer_sha256")
            .cloned()
            .unwrap_or_else(|| json!([]));
        let rel = json!({
            "software": item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
            "software_id": item_id,
            "version": version,
            "platform": "Android",
            "source": "APKPure（第三方镜像）",
            "release_url": mirror,
            "asset": {
                "name": format!("{item_id}-{}.apk", sanitize_filename_token(&version)),
                "bytes": bytes,
                "url": endpoint,
                "digest": Value::Null,
                "md5": md5,
                "architecture": arch,
                "version": version,
                "package_name": package_name,
                "verify_android": true,
                "signer_sha256": signers,
            }
        });
        RELEASE_CACHE.write().await.insert(
            endpoint.clone(),
            (Instant::now() + Duration::from_secs(300), rel.clone()),
        );
        rel
    };

    let mut rel_out = release.clone();
    let reported_arch = rel_out["asset"]["architecture"]
        .as_str()
        .unwrap_or("")
        .to_string();
    if (architecture.is_empty() && reported_arch != "universal")
        || (!architecture.is_empty()
            && !reported_arch.is_empty()
            && reported_arch != "universal"
            && architecture != reported_arch)
    {
        let cands: Vec<Value> = if !reported_arch.is_empty() {
            vec![json!({ "architecture": reported_arch })]
        } else {
            vec![
                json!({ "architecture": "arm64" }),
                json!({ "architecture": "arm32" }),
                json!({ "architecture": "x64" }),
            ]
        };
        if let Some(obj) = rel_out.as_object_mut() {
            obj.insert("asset".into(), Value::Null);
            obj.insert("needs_architecture".into(), json!(architecture.is_empty()));
            obj.insert("unavailable".into(), json!(!architecture.is_empty()));
            obj.insert("candidates".into(), Value::Array(cands));
            obj.insert("available_architecture".into(), json!(reported_arch));
        }
        return Ok(Some(rel_out));
    }
    if reported_arch.is_empty() && !architecture.is_empty() {
        rel_out["asset"]["architecture"] = json!(architecture);
    }
    Ok(Some(rel_out))
}

#[derive(Debug, Clone)]
pub struct ApkpureVariant {
    pub url: String,
    pub is_xapk: bool,
    pub min_sdk: Option<u32>,
    pub abis: Vec<String>,
    pub version_code: Option<u64>,
    pub arch_match: bool,
    pub sdk_match: bool,
}

pub fn parse_apkpure_versions_html(
    html: &str,
    base_url: &str,
    package_name: &str,
    architecture: &str,
    device_sdk: Option<u32>,
    allow_xapk: bool,
) -> (Option<ApkpureVariant>, Vec<ApkpureVariant>) {
    let base = Url::parse(base_url).unwrap_or_else(|_| Url::parse("https://apkpure.com").unwrap());
    let enc_pkg = utf8_percent_encode(package_name, NON_ALPHANUMERIC).to_string();
    let mut variants = Vec::new();
    let mut seen = HashSet::new();

    for caps in RE_HREF.captures_iter(html) {
        let raw_href = caps
            .get(1)
            .or_else(|| caps.get(2))
            .map(|m| decode_html_entities(m.as_str()))
            .unwrap_or_default();
        if raw_href.is_empty() {
            continue;
        }
        let Ok(url) = base.join(&raw_href) else {
            continue;
        };
        let host = url.host_str().unwrap_or("");
        if !RE_APKPURE_VER_HOST.is_match(host) {
            continue;
        }
        let path_lower = url.path().to_lowercase();
        let is_direct_apk = path_lower.contains("/b/apk/");
        let is_direct_xapk = path_lower.contains("/b/xapk/");
        if !is_direct_apk && !(allow_xapk && is_direct_xapk) {
            continue;
        }
        if !package_name.is_empty()
            && !url.path().contains(package_name)
            && !url.path().contains(&enc_pkg)
        {
            continue;
        }
        if !seen.insert(url.as_str().to_string()) {
            continue;
        }

        let mut min_sdk = None;
        let mut nc_raw = String::new();
        let mut version_code = None;
        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "sv" => {
                    if let Ok(n) = v.parse::<u32>() {
                        if n > 0 {
                            min_sdk = Some(n);
                        }
                    }
                }
                "nc" => nc_raw = v.to_string(),
                "versionCode" => {
                    if let Ok(n) = v.parse::<u64>() {
                        if n > 0 {
                            version_code = Some(n);
                        }
                    }
                }
                _ => {}
            }
        }
        let abis: Vec<String> = nc_raw
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(normalize_arch)
            .filter(|a| !a.is_empty())
            .map(|s| s.to_string())
            .collect();
        let is_universal = abis.iter().any(|a| a == "universal")
            || (abis.iter().any(|a| a == "arm64") && abis.iter().any(|a| a == "arm32"));
        let arch_match = architecture.is_empty()
            || abis.is_empty()
            || is_universal
            || abis.iter().any(|a| a == architecture);
        let sdk_match = match (device_sdk, min_sdk) {
            (Some(dev), Some(min)) => min <= dev,
            _ => true,
        };
        variants.push(ApkpureVariant {
            url: url.to_string(),
            is_xapk: is_direct_xapk,
            min_sdk,
            abis,
            version_code,
            arch_match,
            sdk_match,
        });
    }

    let mut eligible: Vec<ApkpureVariant> = variants
        .iter()
        .filter(|v| v.arch_match && v.sdk_match)
        .cloned()
        .collect();
    eligible.sort_by(|a, b| {
        let score = |v: &ApkpureVariant| -> i32 {
            (if v.is_xapk { 0 } else { 100 })
                + (if !architecture.is_empty() && v.abis.iter().any(|x| x == architecture) {
                    20
                } else {
                    0
                })
                + (if v.min_sdk.is_some() { 5 } else { 0 })
        };
        score(b)
            .cmp(&score(a))
            .then_with(|| b.version_code.unwrap_or(0).cmp(&a.version_code.unwrap_or(0)))
    });
    (eligible.into_iter().next(), variants)
}

async fn resolve_apkpure_versions(
    client: &Client,
    item: &Value,
    architecture: &str,
    device_sdk: Option<u32>,
    allow_xapk: bool,
) -> Result<Option<Value>, String> {
    let Some(package_name) = item
        .get("package_names")
        .and_then(|p| p.get("android"))
        .and_then(|v| v.as_str())
    else {
        return Ok(None);
    };
    let mirror_base = item
        .get("android_mirror")
        .and_then(|v| v.as_str())
        .or_else(|| {
            item.get("mirrors")
                .and_then(|v| v.as_array())
                .and_then(|arr| {
                    arr.iter()
                        .filter_map(|m| m.get("url").and_then(|u| u.as_str()))
                        .find(|u| u.to_lowercase().contains("apkpure.com"))
                })
        });
    let Some(mirror_base) = mirror_base else {
        return Ok(None);
    };
    let versions_url = if mirror_base.ends_with("/versions") {
        mirror_base.to_string()
    } else {
        format!("{}/versions", mirror_base.trim_end_matches('/'))
    };
    let res = client
        .get(&versions_url)
        .header("Accept", "text/html")
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| format!("读取 APKPure 历史版本页失败：{e}"))?;
    if !res.status().is_success() {
        return Err(format!(
            "读取 APKPure 历史版本页失败（HTTP {}）",
            res.status().as_u16()
        ));
    }
    let html = res
        .text()
        .await
        .map_err(|e| format!("读取 APKPure 历史版本页失败：{e}"))?;
    let (selected, variants) = parse_apkpure_versions_html(
        &html,
        &versions_url,
        package_name,
        architecture,
        device_sdk,
        allow_xapk,
    );
    let item_id = item.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let Some(selected) = selected else {
        return Ok(Some(json!({
            "software": item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
            "software_id": item_id,
            "platform": "Android",
            "source": "APKPure 历史版本（第三方镜像）",
            "release_url": versions_url,
            "asset": Value::Null,
            "unavailable": true,
            "candidates": variants.iter().take(6).map(|v| json!({
                "abis": v.abis,
                "min_sdk": v.min_sdk,
                "is_xapk": v.is_xapk,
            })).collect::<Vec<_>>(),
        })));
    };
    let ext = if selected.is_xapk { "xapk" } else { "apk" };
    let version_tag = selected
        .version_code
        .map(|c| c.to_string())
        .unwrap_or_else(|| "matched".to_string());
    let arch = if !architecture.is_empty() {
        architecture.to_string()
    } else {
        selected
            .abis
            .first()
            .cloned()
            .unwrap_or_else(|| "universal".to_string())
    };
    let signers = item
        .get("signer_sha256")
        .cloned()
        .unwrap_or_else(|| json!([]));
    Ok(Some(json!({
        "software": item.get("name").and_then(|v| v.as_str()).unwrap_or(""),
        "software_id": item_id,
        "version": version_tag,
        "platform": "Android",
        "source": "APKPure 历史版本（第三方镜像）",
        "release_url": versions_url,
        "asset": {
            "name": format!("{item_id}-{version_tag}.{ext}"),
            "bytes": Value::Null,
            "url": selected.url,
            "digest": Value::Null,
            "architecture": arch,
            "version": version_tag,
            "package_name": package_name,
            "verify_android": !selected.is_xapk,
            "allow_xapk": selected.is_xapk,
            "signer_sha256": signers,
        }
    })))
}

pub async fn resolve_release(
    client: &Client,
    no_redirect_client: &Client,
    software_id: &str,
    platform: &str,
    architecture: &str,
    device_sdk: Option<u32>,
    allow_xapk: bool,
) -> Result<Value, String> {
    let Some(item) = find_catalog_by_id(software_id) else {
        if platform == "Windows" && RE_WINGET_ID.is_match(software_id) {
            return resolve_winget_release(client, software_id, architecture, "").await;
        }
        return Err("软件不在清单中，请先查询软件清单".to_string());
    };

    let has_platform = item
        .get("platforms")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().any(|p| p.as_str() == Some(platform)))
        .unwrap_or(false);
    if !has_platform {
        return Ok(json!({
            "software": item["name"],
            "needs_platform": true,
            "platforms": item["platforms"],
        }));
    }

    let mut adapter_names: Vec<&'static str> = Vec::new();
    if item
        .get("direct_downloads")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter().any(|d| {
                normalize_platform(d.get("platform").and_then(|p| p.as_str()).unwrap_or(""))
                    == platform
            })
        })
        .unwrap_or(false)
    {
        adapter_names.push("direct");
    }
    if item
        .get("repository")
        .and_then(|v| v.as_str())
        .map(|r| RE_GITHUB_REPO.is_match(r))
        .unwrap_or(false)
    {
        adapter_names.push("github");
    }
    if platform == "Windows" && item.get("winget_id").and_then(|v| v.as_str()).is_some() {
        adapter_names.push("winget");
    }
    if platform == "Android" && item.get("fdroid_package").and_then(|v| v.as_str()).is_some() {
        adapter_names.push("fdroid");
    }
    if platform == "Android"
        && item.get("android_mirror").and_then(|v| v.as_str()).is_some()
        && item
            .get("package_names")
            .and_then(|p| p.get("android"))
            .and_then(|v| v.as_str())
            .is_some()
    {
        adapter_names.push("apkpure");
    }
    let has_apkpure_mirror = item.get("android_mirror").and_then(|v| v.as_str()).is_some()
        || item
            .get("mirrors")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| m.get("url").and_then(|u| u.as_str()))
                    .any(|u| u.to_lowercase().contains("apkpure.com"))
            })
            .unwrap_or(false);
    if platform == "Android"
        && item
            .get("package_names")
            .and_then(|p| p.get("android"))
            .and_then(|v| v.as_str())
            .is_some()
        && has_apkpure_mirror
    {
        adapter_names.push("apkpure-versions");
    }

    if adapter_names.is_empty() {
        return Ok(json!({
            "software": item["name"],
            "needs_source": true,
            "official": item["official"],
            "message": "清单暂时只有官方入口，没有可核验的安装包直链。请用 read_public_page 继续读取官方入口和清单中的来源，查找真实安装包链接。",
        }));
    }

    let mut attempted: Vec<Value> = Vec::new();
    let mut last_result: Option<Value> = None;
    let mut last_error: Option<String> = None;

    for &name in &adapter_names {
        let res: Result<Option<Value>, String> = match name {
            "direct" => Ok(resolve_direct_download(client, item, platform, architecture).await),
            "github" => resolve_github_release(client, item, platform, architecture).await,
            "winget" => {
                let wid = item.get("winget_id").and_then(|v| v.as_str()).unwrap_or("");
                let dname = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
                resolve_winget_release(client, wid, architecture, dname)
                    .await
                    .map(Some)
            }
            "fdroid" => resolve_fdroid_release(client, item, architecture).await,
            "apkpure" => resolve_apkpure_latest(no_redirect_client, item, architecture).await,
            "apkpure-versions" => {
                resolve_apkpure_versions(client, item, architecture, device_sdk, allow_xapk).await
            }
            _ => Ok(None),
        };

        match res {
            Ok(Some(mut val)) => {
                if val.get("asset").map(|a| !a.is_null()).unwrap_or(false) {
                    if !attempted.is_empty() {
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert("attempted_sources".into(), Value::Array(attempted));
                        }
                    }
                    return Ok(val);
                }
                let needs_arch = val
                    .get("needs_architecture")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let mut att = json!({
                    "source": name,
                    "reason": if needs_arch { "needs_architecture" } else { "unavailable" },
                });
                if let Some(avail) = val.get("available_architecture").and_then(|v| v.as_str()) {
                    if !avail.is_empty() {
                        att["available_architecture"] = json!(avail);
                    }
                }
                attempted.push(att);
                if needs_arch && adapter_names.len() == 1 {
                    return Ok(val);
                }
                last_result = Some(val);
            }
            Ok(None) => {}
            Err(err) => {
                attempted.push(json!({ "source": name, "error": err }));
                last_error = Some(err);
            }
        }
    }

    if let Some(mut val) = last_result {
        if let Some(obj) = val.as_object_mut() {
            obj.insert("attempted_sources".into(), Value::Array(attempted));
        }
        return Ok(val);
    }
    Err(last_error.unwrap_or_else(|| {
        format!(
            "未能从可用来源解析 {} 的安装包",
            item.get("name").and_then(|v| v.as_str()).unwrap_or("")
        )
    }))
}
