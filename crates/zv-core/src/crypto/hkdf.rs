use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto::keys::{
    MasterKey, MasterWrapKey, RecoveryAuthKey, RecoveryKey, RecoveryWrapKey, ServerAuthKey,
    KEY_LEN,
};
use crate::error::{Result, ZvError};

/// HKDF 域分离标签常量
pub const INFO_MASTER_AUTH: &[u8] = b"zerovault-v1-auth";
pub const INFO_MASTER_WRAP: &[u8] = b"zerovault-v1-wrap";
pub const INFO_RECOVERY_AUTH: &[u8] = b"zerovault-v1-recovery-auth";
pub const INFO_RECOVERY_WRAP: &[u8] = b"zerovault-v1-recovery-wrap";

fn hkdf_expand_32(ikm: &[u8; KEY_LEN], info: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(info, out.as_mut())
        .map_err(|e| ZvError::CryptoError(format!("HKDF-SHA256 扩展失败: {e}")))?;
    Ok(out)
}

/// 从 MasterKey 派生域分离的服务端认证密钥与主封装密钥
pub fn derive_master_subkeys(master_key: &MasterKey) -> Result<(ServerAuthKey, MasterWrapKey)> {
    let auth_bytes = hkdf_expand_32(master_key.as_bytes(), INFO_MASTER_AUTH)?;
    let wrap_bytes = hkdf_expand_32(master_key.as_bytes(), INFO_MASTER_WRAP)?;
    Ok((
        ServerAuthKey::from_bytes(*auth_bytes),
        MasterWrapKey::from_bytes(*wrap_bytes),
    ))
}

/// 从 RecoveryKey 派生域分离的恢复认证密钥与恢复封装密钥
pub fn derive_recovery_subkeys(
    recovery_key: &RecoveryKey,
) -> Result<(RecoveryAuthKey, RecoveryWrapKey)> {
    let auth_bytes = hkdf_expand_32(recovery_key.as_bytes(), INFO_RECOVERY_AUTH)?;
    let wrap_bytes = hkdf_expand_32(recovery_key.as_bytes(), INFO_RECOVERY_WRAP)?;
    Ok((
        RecoveryAuthKey::from_bytes(*auth_bytes),
        RecoveryWrapKey::from_bytes(*wrap_bytes),
    ))
}
