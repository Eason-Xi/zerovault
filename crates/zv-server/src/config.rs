use std::env;
use std::fmt;
use std::net::IpAddr;

use anyhow::{bail, Context, Result};
use ipnet::IpNet;
use zeroize::Zeroizing;
use zv_core::crypto::KdfPolicy;

/// 服务端运行环境
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerEnv {
    Development,
    Production,
}

/// 服务端配置（所有秘密字段均包裹 Zeroizing，Debug 实现脱敏隐藏敏感密钥）
#[derive(Clone)]
pub struct ServerConfig {
    pub env: ServerEnv,
    pub bind_addr: String,
    pub db_path: String,
    pub jwt_secret: Option<Zeroizing<Vec<u8>>>,
    pub prelogin_pepper: Option<Zeroizing<Vec<u8>>>,
    pub cors_origins: Vec<String>,
    pub trusted_proxies: Vec<IpNet>,
    pub proxy_secret: Option<Zeroizing<Vec<u8>>>,
    pub allow_registration: bool,
    pub registration_code: Option<Zeroizing<Vec<u8>>>,
    pub rate_limit_per_min: u32,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_days: i64,
    pub kdf_policy: KdfPolicy,
    pub fast_server_hash: bool,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("env", &self.env)
            .field("bind_addr", &self.bind_addr)
            .field("db_path", &self.db_path)
            .field(
                "jwt_secret",
                &self.jwt_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "prelogin_pepper",
                &self.prelogin_pepper.as_ref().map(|_| "[REDACTED]"),
            )
            .field("cors_origins", &self.cors_origins)
            .field("trusted_proxies", &self.trusted_proxies)
            .field(
                "proxy_secret",
                &self.proxy_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allow_registration", &self.allow_registration)
            .field(
                "registration_code",
                &self.registration_code.as_ref().map(|_| "[REDACTED]"),
            )
            .field("rate_limit_per_min", &self.rate_limit_per_min)
            .field("access_token_ttl_secs", &self.access_token_ttl_secs)
            .field("refresh_token_ttl_days", &self.refresh_token_ttl_days)
            .field("kdf_policy", &self.kdf_policy)
            .field("fast_server_hash", &self.fast_server_hash)
            .finish()
    }
}

impl ServerConfig {
    /// 从环境变量加载配置；生产环境强制要求强随机密钥
    pub fn from_env() -> Result<Self> {
        let env_str = env::var("ZV_ENV").unwrap_or_else(|_| "development".to_string());
        let server_env = match env_str.trim().to_ascii_lowercase().as_str() {
            "production" | "prod" => ServerEnv::Production,
            "development" | "dev" => ServerEnv::Development,
            other => bail!("未知 ZV_ENV 值 '{other}'，仅支持 development 或 production"),
        };

        let bind_addr = env::var("ZV_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
        let db_path = env::var("ZV_DB_PATH").unwrap_or_else(|_| "./zerovault.db".to_string());

        let jwt_secret = parse_secret_env("ZV_JWT_SECRET")?;
        let prelogin_pepper = parse_secret_env("ZV_PRELOGIN_PEPPER")?;
        let registration_code = parse_secret_env("ZV_REGISTRATION_CODE")?;
        let proxy_secret = parse_secret_env("ZV_PROXY_SECRET")?;

        if server_env == ServerEnv::Production {
            if jwt_secret.is_none() {
                bail!("生产环境 (ZV_ENV=production) 必须设置至少 32 字节的 ZV_JWT_SECRET");
            }
            if prelogin_pepper.is_none() {
                bail!("生产环境 (ZV_ENV=production) 必须设置至少 32 字节的 ZV_PRELOGIN_PEPPER");
            }
        }

        let cors_origins = env::var("ZV_CORS_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();

        let trusted_proxies = parse_trusted_proxies(&env::var("ZV_TRUSTED_PROXIES").unwrap_or_default())?;

        let allow_registration = match env::var("ZV_ALLOW_REGISTRATION") {
            Ok(v) => !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"),
            Err(_) => true,
        };

        let rate_limit_per_min = match env::var("ZV_RATE_LIMIT_PER_MIN") {
            Ok(v) => v
                .trim()
                .parse::<u32>()
                .context("ZV_RATE_LIMIT_PER_MIN 必须为正整数")?,
            Err(_) => 30,
        };

        Ok(Self {
            env: server_env,
            bind_addr,
            db_path,
            jwt_secret,
            prelogin_pepper,
            cors_origins,
            trusted_proxies,
            proxy_secret,
            allow_registration,
            registration_code,
            rate_limit_per_min: rate_limit_per_min.max(1),
            access_token_ttl_secs: 900,
            refresh_token_ttl_days: 30,
            kdf_policy: KdfPolicy::Production,
            fast_server_hash: false,
        })
    }

    /// 供测试使用的便捷配置构造方法
    #[cfg(any(test, feature = "insecure-test-kdf"))]
    pub fn for_test(db_path: impl Into<String>, rate_limit_per_min: u32) -> Self {
        Self {
            env: ServerEnv::Development,
            bind_addr: "127.0.0.1:0".to_string(),
            db_path: db_path.into(),
            jwt_secret: Some(Zeroizing::new(
                b"test-jwt-secret-key-at-least-32-bytes-long".to_vec(),
            )),
            prelogin_pepper: Some(Zeroizing::new(
                b"test-prelogin-pepper-key-at-least-32bytes".to_vec(),
            )),
            cors_origins: vec!["http://localhost:5173".to_string()],
            trusted_proxies: Vec::new(),
            proxy_secret: None,
            allow_registration: true,
            registration_code: None,
            rate_limit_per_min,
            access_token_ttl_secs: 900,
            refresh_token_ttl_days: 30,
            kdf_policy: KdfPolicy::TestFast,
            fast_server_hash: true,
        }
    }
}

fn parse_trusted_proxies(raw: &str) -> Result<Vec<IpNet>> {
    let mut nets = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(net) = entry.parse::<IpNet>() {
            nets.push(net);
        } else if let Ok(ip) = entry.parse::<IpAddr>() {
            nets.push(IpNet::from(ip));
        } else {
            bail!("ZV_TRUSTED_PROXIES 包含无效 IP 或 CIDR 网段: '{entry}'");
        }
    }
    Ok(nets)
}

fn parse_secret_env(var_name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    match env::var(var_name) {
        Ok(raw) => {
            let raw = Zeroizing::new(raw);
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if trimmed.len() < 32 {
                bail!(
                    "环境变量 {var_name} 长度至少需要 32 字节（当前 {} 字节）",
                    trimmed.len()
                );
            }
            Ok(Some(Zeroizing::new(trimmed.as_bytes().to_vec())))
        }
        Err(_) => Ok(None),
    }
}
