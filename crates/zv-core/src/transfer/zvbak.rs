use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{
    decrypt_with_key, derive_master_key, encrypt_with_key, generate_salt_b64, decode_salt_b64,
    AadContext, CipherEnvelope, KdfParams, KdfPolicy,
};
use crate::error::{Result, ZvError};
use crate::transfer::VaultExportData;

/// `.zvbak` 加密备份文件格式标识与版本
pub const ZVBAK_FORMAT: &str = "zerovault-backup";
pub const ZVBAK_VERSION: u8 = 1;
/// 导入文件大小与条目数量保护上限（32 MiB / 50,000 条）
const MAX_IMPORT_BYTES: usize = 32 * 1024 * 1024;
const MAX_IMPORT_RECORDS: usize = 50_000;

/// ZeroVault 加密备份文件 `.zvbak` 顶层结构
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZvbakFile {
    pub format: String,
    pub version: u8,
    pub created_at: DateTime<Utc>,
    pub kdf: KdfParams,
    pub kdf_salt: String,
    pub envelope: CipherEnvelope,
}

/// 将密码库明文数据导出为独立加密的 `.zvbak` JSON 字符串
pub fn export_zvbak(
    data: &VaultExportData,
    backup_password: &str,
    kdf: KdfParams,
    policy: KdfPolicy,
) -> Result<String> {
    let kdf_salt = generate_salt_b64()?;
    let salt_bytes = decode_salt_b64(&kdf_salt)?;
    let backup_key = derive_master_key(backup_password, &salt_bytes, &kdf, policy)?;

    let plaintext = Zeroizing::new(serde_json::to_vec(data)?);
    let aad = AadContext::BackupPayload {
        kdf_salt_b64: &kdf_salt,
        m_cost_kib: kdf.m_cost_kib,
        t_cost: kdf.t_cost,
        p_cost: kdf.p_cost,
    };
    let envelope = encrypt_with_key(backup_key.as_bytes(), &plaintext, &aad)?;

    let file = ZvbakFile {
        format: ZVBAK_FORMAT.to_string(),
        version: ZVBAK_VERSION,
        created_at: Utc::now(),
        kdf,
        kdf_salt,
        envelope,
    };

    Ok(serde_json::to_string_pretty(&file)?)
}

/// 从 `.zvbak` JSON 字符串校验头信息与 AAD 后解密还原密码库数据
pub fn import_zvbak(
    zvbak_json: &str,
    backup_password: &str,
    policy: KdfPolicy,
) -> Result<VaultExportData> {
    if zvbak_json.len() > MAX_IMPORT_BYTES {
        return Err(ZvError::TransferError(
            "备份文件大小超过 32 MiB 安全上限".into(),
        ));
    }
    let file: ZvbakFile = serde_json::from_str(zvbak_json)?;
    if file.format != ZVBAK_FORMAT {
        return Err(ZvError::TransferError(format!(
            "不支持的备份格式 '{}'，期望 '{}'",
            file.format, ZVBAK_FORMAT
        )));
    }
    if file.version != ZVBAK_VERSION {
        return Err(ZvError::TransferError(format!(
            "不支持的备份版本 {}，期望 {}",
            file.version, ZVBAK_VERSION
        )));
    }

    let salt_bytes = decode_salt_b64(&file.kdf_salt)?;
    let backup_key = derive_master_key(backup_password, &salt_bytes, &file.kdf, policy)?;
    let aad = AadContext::BackupPayload {
        kdf_salt_b64: &file.kdf_salt,
        m_cost_kib: file.kdf.m_cost_kib,
        t_cost: file.kdf.t_cost,
        p_cost: file.kdf.p_cost,
    };

    let plaintext = decrypt_with_key(backup_key.as_bytes(), &file.envelope, &aad)?;
    let data: VaultExportData = serde_json::from_slice(&plaintext)?;
    if data.items.len() > MAX_IMPORT_RECORDS || data.folders.len() > MAX_IMPORT_RECORDS {
        return Err(ZvError::TransferError(
            "备份文件中的条目或文件夹数量超过 50,000 上限".into(),
        ));
    }
    Ok(data)
}
