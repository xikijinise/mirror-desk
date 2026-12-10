use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use once_cell::sync::Lazy;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

const RFC3986_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

static RE_ACCOUNT_ID: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)^[a-f0-9]{32}$").unwrap());
static RE_BUCKET: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[a-z0-9-]{3,64}$").unwrap());

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct R2Config {
    pub account_id: String,
    pub bucket: String,
    pub api_token: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub public_base_url: String,
    pub edge_signing_secret: String,
    pub presign_ttl_seconds: u64,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn encode_rfc3986(value: &str) -> String {
    utf8_percent_encode(value, RFC3986_SET).to_string()
}

pub fn read_r2_config_from_env() -> R2Config {
    let env_str = |k: &str| std::env::var(k).unwrap_or_default().trim().to_string();
    let ttl = std::env::var("R2_PRESIGN_TTL_SECONDS")
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .map(|v| v.round().clamp(60.0, 3600.0) as u64)
        .unwrap_or(600);
    R2Config {
        account_id: env_str("R2_ACCOUNT_ID"),
        bucket: env_str("R2_BUCKET"),
        api_token: env_str("R2_API_TOKEN"),
        access_key_id: env_str("R2_ACCESS_KEY_ID"),
        secret_access_key: env_str("R2_SECRET_ACCESS_KEY"),
        public_base_url: env_str("R2_PUBLIC_BASE_URL")
            .trim_end_matches('/')
            .to_string(),
        edge_signing_secret: env_str("R2_EDGE_SIGNING_SECRET"),
        presign_ttl_seconds: ttl,
    }
}

pub fn r2_enabled(cfg: &R2Config) -> bool {
    RE_ACCOUNT_ID.is_match(&cfg.account_id)
        && RE_BUCKET.is_match(&cfg.bucket)
        && !cfg.api_token.is_empty()
}

pub fn r2_presign_enabled(cfg: &R2Config) -> bool {
    RE_ACCOUNT_ID.is_match(&cfg.account_id)
        && RE_BUCKET.is_match(&cfg.bucket)
        && !cfg.access_key_id.is_empty()
        && !cfg.secret_access_key.is_empty()
}

pub fn r2_edge_delivery_enabled(cfg: &R2Config) -> bool {
    !cfg.public_base_url.is_empty() || r2_presign_enabled(cfg)
}

pub fn r2_source_hash(input_url: &str) -> Result<String, String> {
    let mut url = Url::parse(input_url).map_err(|e| e.to_string())?;
    url.set_fragment(None);
    Ok(sha256_hex(url.as_str().as_bytes()))
}

pub fn r2_object_url(key: &str, cfg: &R2Config) -> String {
    let encoded_key = key
        .split('/')
        .map(encode_rfc3986)
        .collect::<Vec<_>>()
        .join("/");
    format!(
        "https://api.cloudflare.com/client/v4/accounts/{}/r2/buckets/{}/objects/{}",
        cfg.account_id,
        encode_rfc3986(&cfg.bucket),
        encoded_key
    )
}

pub fn build_r2_presigned_url(
    object_key: &str,
    filename: &str,
    cfg: &R2Config,
    now: DateTime<Utc>,
) -> Option<String> {
    if !r2_presign_enabled(cfg) {
        return None;
    }
    let host = format!("{}.r2.cloudflarestorage.com", cfg.account_id);
    let region = "auto";
    let service = "s3";
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let canonical_uri = format!(
        "/{}/{}",
        encode_rfc3986(&cfg.bucket),
        object_key
            .split('/')
            .map(encode_rfc3986)
            .collect::<Vec<_>>()
            .join("/")
    );

    let mut params = BTreeMap::new();
    params.insert("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_string());
    params.insert(
        "X-Amz-Credential",
        format!("{}/{credential_scope}", cfg.access_key_id),
    );
    params.insert("X-Amz-Date", amz_date.clone());
    params.insert("X-Amz-Expires", cfg.presign_ttl_seconds.to_string());
    params.insert("X-Amz-SignedHeaders", "host".to_string());
    if !filename.is_empty() {
        params.insert(
            "response-content-disposition",
            format!("attachment; filename*=UTF-8''{}", encode_rfc3986(filename)),
        );
    }

    let canonical_query = params
        .iter()
        .map(|(k, v)| format!("{}={}", encode_rfc3986(k), encode_rfc3986(v)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "GET\n{canonical_uri}\n{canonical_query}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD"
    );
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", cfg.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    Some(format!(
        "https://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"
    ))
}

pub fn build_r2_edge_url(
    object_key: &str,
    filename: &str,
    cfg: &R2Config,
    now: DateTime<Utc>,
) -> Option<String> {
    if object_key.is_empty() {
        return None;
    }
    if !cfg.public_base_url.is_empty() {
        let encoded_key = object_key
            .split('/')
            .map(encode_rfc3986)
            .collect::<Vec<_>>()
            .join("/");
        let mut url = Url::parse(&format!("{}/{encoded_key}", cfg.public_base_url)).ok()?;
        {
            let mut pairs = url.query_pairs_mut();
            if !filename.is_empty() {
                pairs.append_pair("filename", filename);
            }
            if !cfg.edge_signing_secret.is_empty() {
                let exp = now.timestamp() + cfg.presign_ttl_seconds as i64;
                pairs.append_pair("exp", &exp.to_string());
                let payload = format!("{object_key}\n{filename}\n{exp}");
                let sig = hex::encode(hmac_sha256(
                    cfg.edge_signing_secret.as_bytes(),
                    payload.as_bytes(),
                ));
                pairs.append_pair("sig", &sig);
            }
        }
        return Some(url.to_string());
    }
    build_r2_presigned_url(object_key, filename, cfg, now)
}
