use crate::r2_storage::{
    r2_edge_delivery_enabled, r2_enabled, read_r2_config_from_env, R2Config,
};
use chrono::Utc;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tokio::sync::{Mutex, RwLock};
use url::Url;

static RE_ACCOUNT_ID: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)^[a-f0-9]{32}$").unwrap());
static RE_BUCKET: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[a-z0-9-]{3,64}$").unwrap());

const ALLOWED_REASONING_EFFORTS: &[&str] = &["", "none", "minimal", "low", "medium", "high", "xhigh"];
const SECRET_FIELDS: &[&str] = &[
    "ai_api_key",
    "tool_token",
    "r2_api_token",
    "r2_secret_access_key",
    "r2_edge_signing_secret",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeConfigValues {
    pub mirror_origin: String,
    pub site_name: String,
    pub node_name: String,
    pub ai_system_prompt_extra: String,
    pub ai_base_url: String,
    pub ai_api_key: String,
    pub ai_model: String,
    pub ai_reasoning_effort: String,
    pub tool_token: String,
    pub r2_account_id: String,
    pub r2_bucket: String,
    pub r2_api_token: String,
    pub r2_access_key_id: String,
    pub r2_secret_access_key: String,
    pub r2_public_base_url: String,
    pub r2_edge_signing_secret: String,
    pub r2_presign_ttl_seconds: u64,
}

impl RuntimeConfigValues {
    pub fn from_env() -> Self {
        let env_or = |k: &str, def: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| def.to_string())
        };
        let r2 = read_r2_config_from_env();
        Self {
            mirror_origin: env_or("MIRROR_ORIGIN", "https://mirror.example.com")
                .trim_end_matches('/')
                .to_string(),
            site_name: env_or("MIRROR_SITE_NAME", "镜像台"),
            node_name: env_or("MIRROR_NODE_NAME", "Mirror"),
            ai_system_prompt_extra: std::env::var("AI_SYSTEM_PROMPT_EXTRA")
                .unwrap_or_default()
                .trim()
                .to_string(),
            ai_base_url: env_or("AI_BASE_URL", "https://api.openai.com/v1")
                .trim_end_matches('/')
                .to_string(),
            ai_api_key: std::env::var("AI_API_KEY")
                .unwrap_or_default()
                .trim()
                .to_string(),
            ai_model: env_or("AI_MODEL", "gpt-6.2-sol"),
            ai_reasoning_effort: std::env::var("AI_REASONING_EFFORT")
                .unwrap_or_default()
                .trim()
                .to_string(),
            tool_token: std::env::var("MIRROR_TOOL_TOKEN")
                .unwrap_or_default()
                .trim()
                .to_string(),
            r2_account_id: r2.account_id,
            r2_bucket: r2.bucket,
            r2_api_token: r2.api_token,
            r2_access_key_id: r2.access_key_id,
            r2_secret_access_key: r2.secret_access_key,
            r2_public_base_url: r2.public_base_url,
            r2_edge_signing_secret: r2.edge_signing_secret,
            r2_presign_ttl_seconds: r2.presign_ttl_seconds,
        }
    }

    pub fn to_r2_config(&self) -> R2Config {
        R2Config {
            account_id: self.r2_account_id.clone(),
            bucket: self.r2_bucket.clone(),
            api_token: self.r2_api_token.clone(),
            access_key_id: self.r2_access_key_id.clone(),
            secret_access_key: self.r2_secret_access_key.clone(),
            public_base_url: self.r2_public_base_url.clone(),
            edge_signing_secret: self.r2_edge_signing_secret.clone(),
            presign_ttl_seconds: self.r2_presign_ttl_seconds,
        }
    }
}

pub fn mask_secret(value: &str) -> String {
    let text = value.trim();
    if text.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}****{tail}")
}

fn normalize_http_url(raw: &str, label: &str) -> Result<String, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Ok(String::new());
    }
    let parsed = Url::parse(text).map_err(|_| format!("{label} 不是有效的 URL"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(format!("{label} 必须以 http:// 或 https:// 开头"));
    }
    Ok(text.trim_end_matches('/').to_string())
}

fn normalize_plain_text(raw: &str, max_len: usize) -> String {
    raw.trim().chars().take(max_len).collect()
}

fn value_as_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

struct StoreInner {
    overrides: Map<String, Value>,
    updated_at: Option<String>,
}

pub struct RuntimeConfigStore {
    pub config_path: PathBuf,
    baseline: RuntimeConfigValues,
    setup_open_env: bool,
    inner: RwLock<StoreInner>,
    save_lock: Mutex<()>,
}

impl RuntimeConfigStore {
    pub async fn new(config_path: PathBuf) -> Self {
        let baseline = RuntimeConfigValues::from_env();
        let setup_open_env = std::env::var("MIRROR_SETUP_OPEN")
            .map(|v| v.trim() == "1")
            .unwrap_or(false);
        let mut overrides = Map::new();
        let mut updated_at = None;

        if let Ok(raw) = tokio::fs::read_to_string(&config_path).await {
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&raw) {
                if let Some(Value::Object(vals)) = obj.get("values") {
                    overrides = vals.clone();
                    updated_at = obj
                        .get("updated_at")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                } else {
                    overrides = obj;
                }
            }
        }

        Self {
            config_path,
            baseline,
            setup_open_env,
            inner: RwLock::new(StoreInner {
                overrides,
                updated_at,
            }),
            save_lock: Mutex::new(()),
        }
    }

    pub async fn get_values(&self) -> RuntimeConfigValues {
        let guard = self.inner.read().await;
        self.merge_values(&guard.overrides)
    }

    fn merge_values(&self, overrides: &Map<String, Value>) -> RuntimeConfigValues {
        let mut merged = self.baseline.clone();
        let get_str = |k: &str| overrides.get(k).and_then(|v| v.as_str()).map(|s| s.to_string());
        if let Some(v) = get_str("mirror_origin") {
            merged.mirror_origin = v;
        }
        if let Some(v) = get_str("site_name") {
            merged.site_name = v;
        }
        if let Some(v) = get_str("node_name") {
            merged.node_name = v;
        }
        if let Some(v) = get_str("ai_system_prompt_extra") {
            merged.ai_system_prompt_extra = v;
        }
        if let Some(v) = get_str("ai_base_url") {
            merged.ai_base_url = v;
        }
        if let Some(v) = get_str("ai_api_key") {
            merged.ai_api_key = v;
        }
        if let Some(v) = get_str("ai_model") {
            merged.ai_model = v;
        }
        if let Some(v) = get_str("ai_reasoning_effort") {
            merged.ai_reasoning_effort = v;
        }
        if let Some(v) = get_str("tool_token") {
            merged.tool_token = v;
        }
        if let Some(v) = get_str("r2_account_id") {
            merged.r2_account_id = v;
        }
        if let Some(v) = get_str("r2_bucket") {
            merged.r2_bucket = v;
        }
        if let Some(v) = get_str("r2_api_token") {
            merged.r2_api_token = v;
        }
        if let Some(v) = get_str("r2_access_key_id") {
            merged.r2_access_key_id = v;
        }
        if let Some(v) = get_str("r2_secret_access_key") {
            merged.r2_secret_access_key = v;
        }
        if let Some(v) = get_str("r2_public_base_url") {
            merged.r2_public_base_url = v;
        }
        if let Some(v) = get_str("r2_edge_signing_secret") {
            merged.r2_edge_signing_secret = v;
        }
        if let Some(v) = overrides.get("r2_presign_ttl_seconds").and_then(|v| v.as_u64()) {
            merged.r2_presign_ttl_seconds = v;
        }
        merged
    }

    pub async fn get_r2_config(&self) -> R2Config {
        self.get_values().await.to_r2_config()
    }

    pub async fn is_setup_open(&self) -> bool {
        if self.setup_open_env {
            return true;
        }
        let values = self.get_values().await;
        values.ai_api_key.is_empty() && values.tool_token.is_empty()
    }

    pub async fn get_public_view(&self) -> Value {
        let (values, updated_at) = {
            let guard = self.inner.read().await;
            (self.merge_values(&guard.overrides), guard.updated_at.clone())
        };
        let r2 = values.to_r2_config();
        let setup_open = self.setup_open_env || (values.ai_api_key.is_empty() && values.tool_token.is_empty());
        serde_json::json!({
            "mirror_origin": values.mirror_origin,
            "site_name": values.site_name,
            "node_name": values.node_name,
            "ai_system_prompt_extra": values.ai_system_prompt_extra,
            "ai_base_url": values.ai_base_url,
            "ai_api_key_configured": !values.ai_api_key.is_empty(),
            "ai_api_key_masked": mask_secret(&values.ai_api_key),
            "ai_model": values.ai_model,
            "ai_reasoning_effort": values.ai_reasoning_effort,
            "tool_token_configured": !values.tool_token.is_empty(),
            "tool_token_masked": mask_secret(&values.tool_token),
            "r2_account_id": values.r2_account_id,
            "r2_bucket": values.r2_bucket,
            "r2_api_token_configured": !values.r2_api_token.is_empty(),
            "r2_api_token_masked": mask_secret(&values.r2_api_token),
            "r2_access_key_id": values.r2_access_key_id,
            "r2_secret_access_key_configured": !values.r2_secret_access_key.is_empty(),
            "r2_secret_access_key_masked": mask_secret(&values.r2_secret_access_key),
            "r2_public_base_url": values.r2_public_base_url,
            "r2_edge_signing_secret_configured": !values.r2_edge_signing_secret.is_empty(),
            "r2_edge_signing_secret_masked": mask_secret(&values.r2_edge_signing_secret),
            "r2_presign_ttl_seconds": values.r2_presign_ttl_seconds,
            "status": {
                "ai_configured": !values.ai_api_key.is_empty(),
                "r2_enabled": r2_enabled(&r2),
                "r2_edge_enabled": r2_edge_delivery_enabled(&r2),
                "setup_open": setup_open,
                "updated_at": updated_at,
            }
        })
    }

    pub async fn update(&self, input: &Value) -> Result<Value, String> {
        let obj = input
            .as_object()
            .ok_or_else(|| "配置数据格式不对".to_string())?;
        let mut next = self.inner.read().await.overrides.clone();

        if let Some(v) = obj.get("mirror_origin") {
            let norm = normalize_http_url(&value_as_string(v), "站点地址 MIRROR_ORIGIN")?;
            let val = if norm.is_empty() {
                self.baseline.mirror_origin.clone()
            } else {
                norm
            };
            next.insert("mirror_origin".to_string(), Value::String(val));
        }
        if let Some(v) = obj.get("site_name") {
            let s = normalize_plain_text(&value_as_string(v), 64);
            let val = if s.is_empty() {
                self.baseline.site_name.clone()
            } else {
                s
            };
            next.insert("site_name".to_string(), Value::String(val));
        }
        if let Some(v) = obj.get("node_name") {
            let s = normalize_plain_text(&value_as_string(v), 64);
            let val = if s.is_empty() {
                self.baseline.node_name.clone()
            } else {
                s
            };
            next.insert("node_name".to_string(), Value::String(val));
        }
        if let Some(v) = obj.get("ai_system_prompt_extra") {
            let s = normalize_plain_text(&value_as_string(v), 2000);
            next.insert("ai_system_prompt_extra".to_string(), Value::String(s));
        }
        if let Some(v) = obj.get("ai_base_url") {
            let norm = normalize_http_url(&value_as_string(v), "AI 接口地址 AI_BASE_URL")?;
            let val = if norm.is_empty() {
                "https://api.openai.com/v1".to_string()
            } else {
                norm
            };
            next.insert("ai_base_url".to_string(), Value::String(val));
        }
        if let Some(v) = obj.get("ai_model") {
            let model = normalize_plain_text(&value_as_string(v), 160);
            if model.is_empty() {
                return Err("模型名称 AI_MODEL 不能为空".to_string());
            }
            next.insert("ai_model".to_string(), Value::String(model));
        }
        if let Some(v) = obj.get("ai_reasoning_effort") {
            let effort = normalize_plain_text(&value_as_string(v), 32).to_lowercase();
            if !ALLOWED_REASONING_EFFORTS.contains(&effort.as_str()) {
                return Err("AI_REASONING_EFFORT 仅支持留空或 none / minimal / low / medium / high / xhigh".to_string());
            }
            next.insert("ai_reasoning_effort".to_string(), Value::String(effort));
        }
        if let Some(v) = obj.get("r2_account_id") {
            let id = normalize_plain_text(&value_as_string(v), 64);
            if !id.is_empty() && !RE_ACCOUNT_ID.is_match(&id) {
                return Err("R2_ACCOUNT_ID 应为 32 位十六进制字符串".to_string());
            }
            next.insert("r2_account_id".to_string(), Value::String(id));
        }
        if let Some(v) = obj.get("r2_bucket") {
            let bucket = normalize_plain_text(&value_as_string(v), 64);
            if !bucket.is_empty() && !RE_BUCKET.is_match(&bucket) {
                return Err("R2_BUCKET 仅支持小写字母、数字和连字符（3-64 位）".to_string());
            }
            next.insert("r2_bucket".to_string(), Value::String(bucket));
        }
        if let Some(v) = obj.get("r2_access_key_id") {
            let val = normalize_plain_text(&value_as_string(v), 128);
            next.insert("r2_access_key_id".to_string(), Value::String(val));
        }
        if let Some(v) = obj.get("r2_public_base_url") {
            let val = normalize_http_url(&value_as_string(v), "R2 公开地址 R2_PUBLIC_BASE_URL")?;
            next.insert("r2_public_base_url".to_string(), Value::String(val));
        }
        if let Some(v) = obj.get("r2_presign_ttl_seconds") {
            let ttl = match v {
                Value::Null => self.baseline.r2_presign_ttl_seconds,
                Value::String(s) if s.trim().is_empty() => self.baseline.r2_presign_ttl_seconds,
                Value::String(s) => {
                    let n = s
                        .trim()
                        .parse::<f64>()
                        .map_err(|_| "R2 预签名有效期必须是数字".to_string())?;
                    if !n.is_finite() {
                        return Err("R2 预签名有效期必须是数字".to_string());
                    }
                    n.round().clamp(60.0, 3600.0) as u64
                }
                Value::Number(n) => {
                    let f = n
                        .as_f64()
                        .ok_or_else(|| "R2 预签名有效期必须是数字".to_string())?;
                    f.round().clamp(60.0, 3600.0) as u64
                }
                _ => return Err("R2 预签名有效期必须是数字".to_string()),
            };
            next.insert("r2_presign_ttl_seconds".to_string(), Value::Number(ttl.into()));
        }

        for secret_field in SECRET_FIELDS {
            let clear_flag = format!("clear_{secret_field}");
            if obj.get(&clear_flag).and_then(|v| v.as_bool()) == Some(true) {
                next.insert((*secret_field).to_string(), Value::String(String::new()));
            } else if let Some(Value::String(s)) = obj.get(*secret_field) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    let clipped: String = trimmed.chars().take(512).collect();
                    next.insert((*secret_field).to_string(), Value::String(clipped));
                }
            }
        }

        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        {
            let mut guard = self.inner.write().await;
            guard.overrides = next.clone();
            guard.updated_at = Some(now.clone());
        }

        let _lock = self.save_lock.lock().await;
        if let Some(parent) = self.config_path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| format!("创建配置目录失败: {e}"))?;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
        let tmp_path = PathBuf::from(format!(
            "{}.{}.{}.tmp",
            self.config_path.display(),
            std::process::id(),
            Utc::now().timestamp_millis()
        ));
        let payload = serde_json::to_string_pretty(&serde_json::json!({
            "updated_at": now,
            "values": next,
        }))
        .map_err(|e| e.to_string())?;
        tokio::fs::write(&tmp_path, payload)
            .await
            .map_err(|e| format!("写入配置文件失败: {e}"))?;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        tokio::fs::rename(&tmp_path, &self.config_path)
            .await
            .map_err(|e| format!("替换配置文件失败: {e}"))?;

        Ok(self.get_public_view().await)
    }
}
