use thiserror::Error;

/// ZeroVault 核心库统一错误类型
#[derive(Debug, Error)]
pub enum ZvError {
    #[error("KDF 参数不符合当前安全策略要求: {0}")]
    InvalidKdfParams(String),

    #[error("Argon2id 密钥派生失败: {0}")]
    KdfFailed(String),

    #[error("密码学运算或认证解密失败: {0}")]
    CryptoError(String),

    #[error("密文信封格式非法或版本不受支持: {0}")]
    InvalidEnvelope(String),

    #[error("恢复码格式或校验和无效: {0}")]
    InvalidRecoveryKey(String),

    #[error("编码格式无效: {0}")]
    InvalidEncoding(String),

    #[error("TOTP 配置或 URI 无效: {0}")]
    InvalidTotp(String),

    #[error("输入参数非法: {0}")]
    InvalidInput(String),

    #[error("导入或导出数据处理失败: {0}")]
    TransferError(String),

    #[error("JSON 序列化或反序列化失败: {0}")]
    SerializationError(#[from] serde_json::Error),
}

impl ZvError {
    /// 返回稳定、面向跨端协议的错误码
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidKdfParams(_) => "INVALID_KDF_PARAMS",
            Self::KdfFailed(_) => "KDF_FAILED",
            Self::CryptoError(_) => "CRYPTO_ERROR",
            Self::InvalidEnvelope(_) => "INVALID_ENVELOPE",
            Self::InvalidRecoveryKey(_) => "INVALID_RECOVERY_KEY",
            Self::InvalidEncoding(_) => "INVALID_ENCODING",
            Self::InvalidTotp(_) => "INVALID_TOTP",
            Self::InvalidInput(_) => "INVALID_INPUT",
            Self::TransferError(_) => "TRANSFER_ERROR",
            Self::SerializationError(_) => "SERIALIZATION_ERROR",
        }
    }
}

pub type Result<T> = std::result::Result<T, ZvError>;
