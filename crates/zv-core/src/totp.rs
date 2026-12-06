use std::fmt;

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, ZvError};

/// TOTP 摘要算法（RFC 6238）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TotpAlgorithm {
    #[default]
    #[serde(alias = "SHA1", alias = "sha1", alias = "Sha1")]
    Sha1,
    #[serde(alias = "SHA256", alias = "sha256", alias = "Sha256")]
    Sha256,
    #[serde(alias = "SHA512", alias = "sha512", alias = "Sha512")]
    Sha512,
}

impl fmt::Display for TotpAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha1 => write!(f, "SHA1"),
            Self::Sha256 => write!(f, "SHA256"),
            Self::Sha512 => write!(f, "SHA512"),
        }
    }
}

/// TOTP 配置参数（退出作用域自动零化密钥，Debug 输出脱敏）
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TotpConfig {
    pub secret_b32: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub algorithm: TotpAlgorithm,
    #[serde(default = "default_digits")]
    pub digits: u32,
    #[serde(default = "default_period")]
    pub period: u64,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub account_name: Option<String>,
}

impl fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfig")
            .field("secret_b32", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("issuer", &self.issuer)
            .field("account_name", &self.account_name)
            .finish()
    }
}

fn default_digits() -> u32 {
    6
}

fn default_period() -> u64 {
    30
}

fn clean_base32_secret(raw: &str) -> Zeroizing<String> {
    Zeroizing::new(
        raw.chars()
            .filter(|c| !c.is_whitespace() && *c != '=')
            .map(|c| c.to_ascii_uppercase())
            .collect(),
    )
}

impl TotpConfig {
    /// 校验配置合法性并返回标准化 Base32 密钥字节
    pub fn decode_secret(&self) -> Result<Zeroizing<Vec<u8>>> {
        if self.digits != 6 && self.digits != 8 {
            return Err(ZvError::InvalidTotp(format!(
                "TOTP 位数仅支持 6 或 8，当前为 {}",
                self.digits
            )));
        }
        if self.period == 0 || self.period > 300 {
            return Err(ZvError::InvalidTotp(format!(
                "TOTP period 必须在 1..=300 秒之间，当前为 {}",
                self.period
            )));
        }

        let cleaned = clean_base32_secret(&self.secret_b32);
        if cleaned.is_empty() {
            return Err(ZvError::InvalidTotp("TOTP secret 不能为空".into()));
        }

        let bytes = BASE32_NOPAD
            .decode(cleaned.as_bytes())
            .map_err(|e| ZvError::InvalidTotp(format!("Base32 secret 解码失败: {e}")))?;
        if bytes.is_empty() {
            return Err(ZvError::InvalidTotp("解码后的 TOTP secret 为空".into()));
        }
        Ok(Zeroizing::new(bytes))
    }
}

/// TOTP 计算结果
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub remaining_seconds: u64,
    pub counter: u64,
}

fn hmac_digest(
    alg: TotpAlgorithm,
    secret: &[u8],
    counter_be: &[u8; 8],
) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = match alg {
        TotpAlgorithm::Sha1 => {
            let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret)
                .map_err(|e| ZvError::InvalidTotp(format!("HMAC-SHA1 初始化失败: {e}")))?;
            mac.update(counter_be);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret)
                .map_err(|e| ZvError::InvalidTotp(format!("HMAC-SHA256 初始化失败: {e}")))?;
            mac.update(counter_be);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(secret)
                .map_err(|e| ZvError::InvalidTotp(format!("HMAC-SHA512 初始化失败: {e}")))?;
            mac.update(counter_be);
            mac.finalize().into_bytes().to_vec()
        }
    };
    Ok(Zeroizing::new(bytes))
}

/// 在指定 Unix 秒时间戳下计算 TOTP（RFC 4226 / RFC 6238）
pub fn generate_totp_at(config: &TotpConfig, unix_secs: u64) -> Result<TotpCode> {
    let secret = config.decode_secret()?;
    let counter = unix_secs / config.period;
    let elapsed = unix_secs % config.period;
    let remaining_seconds = config.period - elapsed;
    let counter_be = counter.to_be_bytes();

    let digest = hmac_digest(config.algorithm, &secret, &counter_be)?;
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    let modulo = 10_u32.pow(config.digits);
    let otp = binary % modulo;
    let code = format!("{:0width$}", otp, width = config.digits as usize);

    Ok(TotpCode {
        code,
        period: config.period,
        remaining_seconds,
        counter,
    })
}

/// 使用当前系统 UTC 时间计算 TOTP
pub fn generate_totp(config: &TotpConfig) -> Result<TotpCode> {
    let now = chrono::Utc::now().timestamp();
    if now < 0 {
        return Err(ZvError::InvalidTotp("系统时钟早于 Unix 纪元".into()));
    }
    generate_totp_at(config, now as u64)
}

/// 解析 `otpauth://totp/...` URI（严格使用 RFC 3986 path percent-decoding，保留 `+` 与 `&`）
pub fn parse_otpauth_uri(uri: &str) -> Result<TotpConfig> {
    let parsed = Url::parse(uri.trim())
        .map_err(|e| ZvError::InvalidTotp(format!("otpauth URI 解析失败: {e}")))?;

    if !parsed.scheme().eq_ignore_ascii_case("otpauth") {
        return Err(ZvError::InvalidTotp("URI scheme 必须为 otpauth".into()));
    }
    if parsed.host_str().map(|h| h.to_ascii_lowercase()).as_deref() != Some("totp") {
        return Err(ZvError::InvalidTotp("仅支持 otpauth://totp 类型".into()));
    }

    let raw_label = parsed.path().trim_start_matches('/');
    let decoded_label = percent_decode_str(raw_label)
        .decode_utf8()
        .map_err(|e| ZvError::InvalidTotp(format!("otpauth label UTF-8 解码失败: {e}")))?
        .into_owned();

    let (label_issuer, account_name) = if let Some((iss, acc)) = decoded_label.split_once(':') {
        let iss = iss.trim();
        let acc = acc.trim();
        (
            (!iss.is_empty()).then(|| iss.to_string()),
            (!acc.is_empty()).then(|| acc.to_string()),
        )
    } else {
        let acc = decoded_label.trim();
        (None, (!acc.is_empty()).then(|| acc.to_string()))
    };

    let mut secret_b32: Option<Zeroizing<String>> = None;
    let mut query_issuer: Option<String> = None;
    let mut algorithm = TotpAlgorithm::Sha1;
    let mut digits = 6_u32;
    let mut period = 30_u64;

    for (key, value) in parsed.query_pairs() {
        match key.to_ascii_lowercase().as_str() {
            "secret" => {
                secret_b32 = Some(clean_base32_secret(&value));
            }
            "issuer" => {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    query_issuer = Some(trimmed.to_string());
                }
            }
            "algorithm" => match value.to_ascii_uppercase().as_str() {
                "SHA1" => algorithm = TotpAlgorithm::Sha1,
                "SHA256" => algorithm = TotpAlgorithm::Sha256,
                "SHA512" => algorithm = TotpAlgorithm::Sha512,
                other => {
                    return Err(ZvError::InvalidTotp(format!(
                        "不支持的 TOTP 算法: {other}"
                    )))
                }
            },
            "digits" => {
                digits = value
                    .parse::<u32>()
                    .map_err(|_| ZvError::InvalidTotp(format!("非法 digits 参数: {value}")))?;
            }
            "period" => {
                period = value
                    .parse::<u64>()
                    .map_err(|_| ZvError::InvalidTotp(format!("非法 period 参数: {value}")))?;
            }
            _ => {}
        }
    }

    let secret_b32 =
        secret_b32.ok_or_else(|| ZvError::InvalidTotp("otpauth URI 缺少 secret 参数".into()))?;

    let config = TotpConfig {
        secret_b32: secret_b32.as_str().to_string(),
        algorithm,
        digits,
        period,
        issuer: query_issuer.or(label_issuer),
        account_name,
    };
    let _ = config.decode_secret()?;
    Ok(config)
}

/// 智能解析用户输入（既支持完整 `otpauth://totp/...`，也支持纯 Base32 密钥字符串）
pub fn parse_totp_input(input: &str) -> Result<TotpConfig> {
    let trimmed = input.trim();
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        parse_otpauth_uri(trimmed)
    } else {
        let cleaned = clean_base32_secret(trimmed);
        let config = TotpConfig {
            secret_b32: cleaned.as_str().to_string(),
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: None,
            account_name: None,
        };
        let _ = config.decode_secret()?;
        Ok(config)
    }
}

/// 将 TotpConfig 序列化为标准 `otpauth://totp/...` URI
pub fn to_otpauth_uri(config: &TotpConfig) -> Result<String> {
    let _ = config.decode_secret()?;
    let cleaned_secret = clean_base32_secret(&config.secret_b32);
    let label = match (&config.issuer, &config.account_name) {
        (Some(iss), Some(acc)) => format!(
            "{}:{}",
            utf8_percent_encode(iss, NON_ALPHANUMERIC),
            utf8_percent_encode(acc, NON_ALPHANUMERIC)
        ),
        (None, Some(acc)) => utf8_percent_encode(acc, NON_ALPHANUMERIC).to_string(),
        (Some(iss), None) => utf8_percent_encode(iss, NON_ALPHANUMERIC).to_string(),
        (None, None) => "ZeroVault".to_string(),
    };

    let mut url = Url::parse("otpauth://totp/")
        .map_err(|e| ZvError::InvalidTotp(format!("构造 otpauth 基础 URI 失败: {e}")))?;
    url.set_path(&label);

    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("secret", &cleaned_secret);
        if let Some(issuer) = &config.issuer {
            if !issuer.is_empty() {
                qp.append_pair("issuer", issuer);
            }
        }
        qp.append_pair("algorithm", &config.algorithm.to_string());
        qp.append_pair("digits", &config.digits.to_string());
        qp.append_pair("period", &config.period.to_string());
    }

    Ok(url.into())
}
