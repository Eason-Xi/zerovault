use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use getrandom::getrandom;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::keys::{MasterKey, KEY_LEN};
use crate::error::{Result, ZvError};

/// 默认 Salt 字节长度
pub const SALT_LEN: usize = 32;

/// 生产环境 Argon2id 最低与最高安全边界（兼顾防 OOM 保护，特别是 WASM 线性内存安全）
pub const PROD_MIN_M_COST_KIB: u32 = 65_536;
pub const PROD_MAX_M_COST_KIB: u32 = 262_144;
pub const PROD_MIN_T_COST: u32 = 3;
pub const PROD_MAX_T_COST: u32 = 10;
pub const PROD_MIN_P_COST: u32 = 1;
pub const PROD_MAX_P_COST: u32 = 4;
/// `m_cost_kib * t_cost` 总工作量上限，防止恶意 KDF 参数造成内存/CPU 耗尽
pub const PROD_MAX_WORK_PRODUCT: u64 = 1_048_576;

/// KDF 参数配置（序列化后与服务端共享）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub algorithm: String,
    pub version: u32,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// 生产环境默认参数：Argon2id v19, 64 MiB, 3 次迭代, 1 并行度
    pub fn default_production() -> Self {
        Self {
            algorithm: "argon2id".to_string(),
            version: 19,
            m_cost_kib: PROD_MIN_M_COST_KIB,
            t_cost: PROD_MIN_T_COST,
            p_cost: PROD_MIN_P_COST,
        }
    }

    /// 仅限测试或 `insecure-test-kdf` 特性的极速参数，严禁用于生产数据
    #[cfg(any(test, feature = "insecure-test-kdf"))]
    pub fn default_test_fast() -> Self {
        Self {
            algorithm: "argon2id".to_string(),
            version: 19,
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    /// 按指定策略校验参数是否安全合法
    pub fn validate(&self, policy: KdfPolicy) -> Result<()> {
        if self.algorithm != "argon2id" {
            return Err(ZvError::InvalidKdfParams(format!(
                "仅支持 argon2id 算法，实际收到 {}",
                self.algorithm
            )));
        }
        if self.version != 19 {
            return Err(ZvError::InvalidKdfParams(format!(
                "仅支持 Argon2 v19 (0x13)，实际收到 {}",
                self.version
            )));
        }

        match policy {
            KdfPolicy::Production => {
                if !(PROD_MIN_M_COST_KIB..=PROD_MAX_M_COST_KIB).contains(&self.m_cost_kib) {
                    return Err(ZvError::InvalidKdfParams(format!(
                        "生产环境 m_cost_kib 必须在 {}..={} KiB 之间，当前为 {}",
                        PROD_MIN_M_COST_KIB, PROD_MAX_M_COST_KIB, self.m_cost_kib
                    )));
                }
                if !(PROD_MIN_T_COST..=PROD_MAX_T_COST).contains(&self.t_cost) {
                    return Err(ZvError::InvalidKdfParams(format!(
                        "生产环境 t_cost 必须在 {}..={} 之间，当前为 {}",
                        PROD_MIN_T_COST, PROD_MAX_T_COST, self.t_cost
                    )));
                }
                if !(PROD_MIN_P_COST..=PROD_MAX_P_COST).contains(&self.p_cost) {
                    return Err(ZvError::InvalidKdfParams(format!(
                        "生产环境 p_cost 必须在 {}..={} 之间，当前为 {}",
                        PROD_MIN_P_COST, PROD_MAX_P_COST, self.p_cost
                    )));
                }
                let work = u64::from(self.m_cost_kib).saturating_mul(u64::from(self.t_cost));
                if work > PROD_MAX_WORK_PRODUCT {
                    return Err(ZvError::InvalidKdfParams(format!(
                        "生产环境 m_cost_kib * t_cost 工作量乘积 ({work}) 超过安全上限 {PROD_MAX_WORK_PRODUCT}"
                    )));
                }
            }
            #[cfg(any(test, feature = "insecure-test-kdf"))]
            KdfPolicy::TestFast => {
                if self.m_cost_kib < 8 || self.t_cost < 1 || self.p_cost < 1 {
                    return Err(ZvError::InvalidKdfParams(
                        "测试 KDF 参数超出 Argon2 引擎最小允许下限".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::default_production()
    }
}

/// KDF 安全校验策略
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfPolicy {
    /// 生产策略：强制实施 OWASP/ZeroVault 最低安全基线
    Production,
    /// 测试策略：仅用于测试场景加速
    #[cfg(any(test, feature = "insecure-test-kdf"))]
    TestFast,
}

/// 生成 32 字节随机 Salt
pub fn generate_salt() -> Result<[u8; SALT_LEN]> {
    let mut salt = [0u8; SALT_LEN];
    getrandom(&mut salt)
        .map_err(|e| ZvError::CryptoError(format!("无法从 CSPRNG 生成随机 salt: {e}")))?;
    Ok(salt)
}

/// 生成 Base64url（无填充）编码的 32 字节随机 Salt
pub fn generate_salt_b64() -> Result<String> {
    let salt = generate_salt()?;
    Ok(URL_SAFE_NO_PAD.encode(salt))
}

/// 解码 Base64url Salt 并验证长度处于合法安全范围（16..=64 字节）
pub fn decode_salt_b64(salt_b64: &str) -> Result<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD
        .decode(salt_b64.trim())
        .map_err(|e| ZvError::InvalidEncoding(format!("kdf_salt Base64url 解码失败: {e}")))?;
    if !(16..=64).contains(&bytes.len()) {
        return Err(ZvError::InvalidKdfParams(format!(
            "kdf_salt 长度必须在 16..=64 字节之间，当前为 {} 字节",
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// 使用 Argon2id 从主密码与 Salt 派生 256-bit MasterKey
pub fn derive_master_key(
    master_password: &str,
    salt: &[u8],
    params: &KdfParams,
    policy: KdfPolicy,
) -> Result<MasterKey> {
    if master_password.is_empty() {
        return Err(ZvError::InvalidInput("主密码不能为空".into()));
    }
    if !(16..=64).contains(&salt.len()) {
        return Err(ZvError::InvalidKdfParams(format!(
            "salt 长度必须在 16..=64 字节之间，当前为 {} 字节",
            salt.len()
        )));
    }
    params.validate(policy)?;

    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|e| ZvError::InvalidKdfParams(format!("构造 Argon2 参数失败: {e}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut output = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(master_password.as_bytes(), salt, output.as_mut())
        .map_err(|e| ZvError::KdfFailed(format!("Argon2id 计算失败: {e}")))?;

    Ok(MasterKey::from_bytes(*output))
}
