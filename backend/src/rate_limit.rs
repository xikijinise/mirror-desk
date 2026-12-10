use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct PublicLimitConfig {
    pub window_hours: u64,
    pub window_ms: i64,
    pub window_max_chats: usize,
    pub minute_max_chats: usize,
    pub max_concurrent_chats: usize,
    pub window_max_downloads: usize,
    pub window_max_download_bytes: u64,
    pub public_max_messages: usize,
    pub public_max_message_chars: usize,
}

impl PublicLimitConfig {
    pub fn from_env() -> Self {
        let num = |key: &str, fallback: u64, min: u64, max: u64| -> u64 {
            std::env::var(key)
                .ok()
                .and_then(|v| v.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite())
                .map(|v| (v.round() as u64).clamp(min, max))
                .unwrap_or(fallback)
        };
        let window_hours = num("PUBLIC_WINDOW_HOURS", 5, 1, 168);
        Self {
            window_hours,
            window_ms: (window_hours as i64) * 3_600_000,
            window_max_chats: num("PUBLIC_WINDOW_MAX_CHATS", 15, 1, 10_000) as usize,
            minute_max_chats: num("PUBLIC_MINUTE_MAX_CHATS", 4, 1, 1000) as usize,
            max_concurrent_chats: num("PUBLIC_MAX_CONCURRENT_CHATS", 1, 1, 50) as usize,
            window_max_downloads: num("PUBLIC_WINDOW_MAX_DOWNLOADS", 5, 1, 1000) as usize,
            window_max_download_bytes: num(
                "PUBLIC_WINDOW_MAX_DOWNLOAD_BYTES",
                1024 * 1024 * 1024,
                1024 * 1024,
                100 * 1024 * 1024 * 1024,
            ),
            public_max_messages: num("PUBLIC_MAX_MESSAGES", 10, 1, 60) as usize,
            public_max_message_chars: num("PUBLIC_MAX_MESSAGE_CHARS", 800, 100, 4000) as usize,
        }
    }
}

pub fn format_wait_duration(ms: i64) -> String {
    let total_seconds = ((ms as f64) / 1000.0).ceil().max(1.0) as i64;
    if total_seconds < 60 {
        return format!("{total_seconds} 秒");
    }
    let total_minutes = (total_seconds + 59) / 60;
    if total_minutes < 60 {
        return format!("{total_minutes} 分钟");
    }
    let hours = total_minutes / 60;
    let minutes = total_minutes % 60;
    if minutes > 0 {
        format!("{hours} 小时 {minutes} 分钟")
    } else {
        format!("{hours} 小时")
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DownloadRecord {
    at: i64,
    bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct QuotaRow {
    #[serde(default)]
    chats: Vec<i64>,
    #[serde(default)]
    downloads: Vec<DownloadRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedQuotas {
    schema: u32,
    updated_at: String,
    ips: HashMap<String, QuotaRow>,
}

struct QuotaState {
    loaded: bool,
    ips: HashMap<String, QuotaRow>,
    inflight: HashMap<String, usize>,
}

pub struct PublicQuotaLimiter {
    pub config: PublicLimitConfig,
    file_path: Option<PathBuf>,
    state: Mutex<QuotaState>,
    save_lock: Mutex<()>,
}

pub enum ChatVerdict {
    Allowed {
        lease: ChatLease,
    },
    Denied {
        retry_after_seconds: u64,
        message: String,
    },
}

pub struct ChatLease {
    limiter: Arc<PublicQuotaLimiter>,
    ip: String,
    released: bool,
}

impl ChatLease {
    pub async fn release(mut self) {
        if !self.released {
            self.released = true;
            self.limiter.release_ip(&self.ip).await;
        }
    }
}

impl Drop for ChatLease {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            let limiter = self.limiter.clone();
            let ip = self.ip.clone();
            tokio::spawn(async move {
                limiter.release_ip(&ip).await;
            });
        }
    }
}

impl PublicQuotaLimiter {
    pub fn new(file_path: Option<PathBuf>, config: PublicLimitConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            file_path,
            state: Mutex::new(QuotaState {
                loaded: false,
                ips: HashMap::new(),
                inflight: HashMap::new(),
            }),
            save_lock: Mutex::new(()),
        })
    }

    fn prune_row(&self, row: &mut QuotaRow, current: i64) {
        let cutoff = current - self.config.window_ms;
        row.chats.retain(|&ts| ts > cutoff);
        row.downloads.retain(|d| d.at > cutoff);
    }

    async fn ensure_loaded(&self, state: &mut QuotaState) {
        if state.loaded {
            return;
        }
        state.loaded = true;
        let Some(ref path) = self.file_path else {
            return;
        };
        if let Ok(raw) = tokio::fs::read_to_string(path).await {
            if let Ok(parsed) = serde_json::from_str::<PersistedQuotas>(&raw) {
                let current = Utc::now().timestamp_millis();
                for (ip, mut row) in parsed.ips {
                    self.prune_row(&mut row, current);
                    if !row.chats.is_empty() || !row.downloads.is_empty() {
                        state.ips.insert(ip, row);
                    }
                }
            }
        }
    }

    async fn persist_snapshot(&self, snapshot: HashMap<String, QuotaRow>, current: i64) {
        let Some(ref path) = self.file_path else {
            return;
        };
        let _guard = self.save_lock.lock().await;
        if let Some(parent) = path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
        let payload = PersistedQuotas {
            schema: 1,
            updated_at: chrono::DateTime::from_timestamp_millis(current)
                .unwrap_or_else(Utc::now)
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            ips: snapshot,
        };
        if let Ok(text) = serde_json::to_string_pretty(&payload) {
            let tmp = PathBuf::from(format!(
                "{}.tmp-{}-{}",
                path.display(),
                std::process::id(),
                uuid::Uuid::new_v4().simple()
            ));
            if tokio::fs::write(&tmp, format!("{text}\n")).await.is_ok() {
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
                let _ = tokio::fs::rename(&tmp, path).await;
            }
        }
    }

    async fn release_ip(&self, ip: &str) {
        let mut state = self.state.lock().await;
        if let Some(count) = state.inflight.get_mut(ip) {
            if *count <= 1 {
                state.inflight.remove(ip);
            } else {
                *count -= 1;
            }
        }
    }

    pub async fn acquire_chat(self: &Arc<Self>, ip: &str) -> ChatVerdict {
        let current = Utc::now().timestamp_millis();
        let snapshot = {
            let mut state = self.state.lock().await;
            self.ensure_loaded(&mut state).await;
            let active = *state.inflight.get(ip).unwrap_or(&0);
            if active >= self.config.max_concurrent_chats {
                return ChatVerdict::Denied {
                    retry_after_seconds: 5,
                    message: "当前已有请求正在处理，请等待本次完成后再发送。".to_string(),
                };
            }
            let row = state.ips.entry(ip.to_string()).or_default();
            self.prune_row(row, current);

            let minute_cutoff = current - 60_000;
            let recent_minute: Vec<i64> = row
                .chats
                .iter()
                .copied()
                .filter(|&ts| ts > minute_cutoff)
                .collect();
            if recent_minute.len() >= self.config.minute_max_chats {
                let wait_ms = (recent_minute[0] + 60_000 - current).max(1000);
                return ChatVerdict::Denied {
                    retry_after_seconds: ((wait_ms + 999) / 1000) as u64,
                    message: format!("请求太频繁，请约 {}后再试。", format_wait_duration(wait_ms)),
                };
            }
            if row.chats.len() >= self.config.window_max_chats {
                let wait_ms = (row.chats[0] + self.config.window_ms - current).max(1000);
                return ChatVerdict::Denied {
                    retry_after_seconds: ((wait_ms + 999) / 1000) as u64,
                    message: format!(
                        "公开访问已达 {} 小时对话上限（{} 次），请约 {}后再试。",
                        self.config.window_hours,
                        self.config.window_max_chats,
                        format_wait_duration(wait_ms)
                    ),
                };
            }

            row.chats.push(current);
            *state.inflight.entry(ip.to_string()).or_insert(0) += 1;
            let mut snap = HashMap::new();
            for (k, v) in state.ips.iter_mut() {
                self.prune_row(v, current);
                if !v.chats.is_empty() || !v.downloads.is_empty() {
                    snap.insert(k.clone(), v.clone());
                }
            }
            snap
        };
        self.persist_snapshot(snapshot, current).await;
        ChatVerdict::Allowed {
            lease: ChatLease {
                limiter: self.clone(),
                ip: ip.to_string(),
                released: false,
            },
        }
    }

    pub async fn check_download_allowed(&self, ip: &str, incoming_bytes: u64) -> Result<(), String> {
        let current = Utc::now().timestamp_millis();
        let mut state = self.state.lock().await;
        self.ensure_loaded(&mut state).await;
        let row = state.ips.entry(ip.to_string()).or_default();
        self.prune_row(row, current);

        let used_bytes: u64 = row.downloads.iter().map(|d| d.bytes).sum();
        if row.downloads.len() >= self.config.window_max_downloads {
            let wait_ms = (row.downloads[0].at + self.config.window_ms - current).max(1000);
            return Err(format!(
                "公开访问已达 {} 小时新下载上限（{} 次），命中已有缓存的软件仍可获取；如需下载新文件，请约 {}后再试。",
                self.config.window_hours,
                self.config.window_max_downloads,
                format_wait_duration(wait_ms)
            ));
        }
        if used_bytes.saturating_add(incoming_bytes) > self.config.window_max_download_bytes {
            let wait_ms = row
                .downloads
                .first()
                .map(|d| (d.at + self.config.window_ms - current).max(1000))
                .unwrap_or(self.config.window_ms);
            let limit_mb = (self.config.window_max_download_bytes as f64 / (1024.0 * 1024.0)).round() as u64;
            return Err(format!(
                "公开访问已达 {} 小时新下载流量上限（{} MB），命中已有缓存的软件仍可获取；如需下载新文件，请约 {}后再试。",
                self.config.window_hours,
                limit_mb,
                format_wait_duration(wait_ms)
            ));
        }
        Ok(())
    }

    pub async fn record_download(&self, ip: &str, bytes: u64) {
        let current = Utc::now().timestamp_millis();
        let snapshot = {
            let mut state = self.state.lock().await;
            self.ensure_loaded(&mut state).await;
            let row = state.ips.entry(ip.to_string()).or_default();
            self.prune_row(row, current);
            row.downloads.push(DownloadRecord { at: current, bytes });
            let mut snap = HashMap::new();
            for (k, v) in state.ips.iter_mut() {
                self.prune_row(v, current);
                if !v.chats.is_empty() || !v.downloads.is_empty() {
                    snap.insert(k.clone(), v.clone());
                }
            }
            snap
        };
        self.persist_snapshot(snapshot, current).await;
    }
}
