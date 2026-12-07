use std::fmt;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::crypto::aead::{decrypt_with_key, encrypt_with_key, AadContext, CipherEnvelope};
use crate::crypto::hkdf::{derive_master_subkeys, derive_recovery_subkeys};
use crate::crypto::kdf::{
    decode_salt_b64, derive_master_key, generate_salt_b64, KdfParams, KdfPolicy,
};
use crate::crypto::keys::{
    canonicalize_email, MasterWrapKey, RecoveryAuthKey, RecoveryWrapKey, ServerAuthKey, VaultKey,
};
use crate::crypto::recovery::{format_recovery_key, generate_recovery_key, parse_recovery_key};
use crate::error::Result;
use crate::models::sync::RecordScope;

/// 发送至服务端的注册请求载荷（纯零知识密文与认证凭证）
#[derive(Clone, Serialize, Deserialize)]
pub struct RegistrationBundle {
    pub user_id: Uuid,
    pub email: String,
    pub kdf: KdfParams,
    pub kdf_salt: String,
    pub auth_verifier: String,
    pub recovery_auth_verifier: String,
    pub master_wrapped_vault_key: CipherEnvelope,
    pub recovery_wrapped_vault_key: CipherEnvelope,
}

impl fmt::Debug for RegistrationBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationBundle")
            .field("user_id", &self.user_id)
            .field("email", &self.email)
            .field("kdf", &self.kdf)
            .field("auth_verifier", &"[REDACTED]")
            .field("recovery_auth_verifier", &"[REDACTED]")
            .finish()
    }
}

/// 客户端注册准备输出（含本地密钥与需展示给用户离线保管的恢复码）
pub struct RegistrationOutput {
    pub bundle: RegistrationBundle,
    pub vault_key: VaultKey,
    pub recovery_key_formatted: String,
}

impl fmt::Debug for RegistrationOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationOutput")
            .field("bundle", &self.bundle)
            .field("vault_key", &self.vault_key)
            .field("recovery_key_formatted", &"[REDACTED]")
            .finish()
    }
}

impl RegistrationOutput {
    /// 主动擦除注册输出中包含的全部敏感内存材料
    pub fn zeroize_sensitive(&mut self) {
        self.recovery_key_formatted.zeroize();
        self.bundle.auth_verifier.zeroize();
        self.bundle.recovery_auth_verifier.zeroize();
        self.vault_key.zeroize();
    }
}

/// 登录派生物料
pub struct LoginMaterial {
    pub server_auth_key: ServerAuthKey,
    pub master_wrap_key: MasterWrapKey,
    pub auth_verifier: String,
}

impl fmt::Debug for LoginMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginMaterial")
            .field("server_auth_key", &self.server_auth_key)
            .field("master_wrap_key", &self.master_wrap_key)
            .field("auth_verifier", &"[REDACTED]")
            .finish()
    }
}

impl LoginMaterial {
    /// 主动擦除登录派生物料中包含的全部敏感内存数据
    pub fn zeroize_sensitive(&mut self) {
        self.auth_verifier.zeroize();
        self.server_auth_key.zeroize();
        self.master_wrap_key.zeroize();
    }
}

/// 改密重封装产物
#[derive(Clone, Serialize, Deserialize)]
pub struct PasswordRotationPayload {
    pub old_auth_verifier: String,
    pub new_kdf: KdfParams,
    pub new_kdf_salt: String,
    pub new_auth_verifier: String,
    pub new_master_wrapped_vault_key: CipherEnvelope,
}

impl fmt::Debug for PasswordRotationPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordRotationPayload")
            .field("old_auth_verifier", &"[REDACTED]")
            .field("new_kdf", &self.new_kdf)
            .field("new_auth_verifier", &"[REDACTED]")
            .finish()
    }
}

/// 使用恢复码重置主密码产物
#[derive(Clone, Serialize, Deserialize)]
pub struct RecoveryResetPayload {
    pub recovery_auth_verifier: String,
    pub new_kdf: KdfParams,
    pub new_kdf_salt: String,
    pub new_auth_verifier: String,
    pub new_master_wrapped_vault_key: CipherEnvelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_recovery_auth_verifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_recovery_wrapped_vault_key: Option<CipherEnvelope>,
}

impl fmt::Debug for RecoveryResetPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryResetPayload")
            .field("recovery_auth_verifier", &"[REDACTED]")
            .field("new_kdf", &self.new_kdf)
            .field("new_auth_verifier", &"[REDACTED]")
            .field(
                "new_recovery_auth_verifier",
                &self.new_recovery_auth_verifier.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// 轮换恢复码请求载荷（已登录验证当前主密码凭证后吊销旧恢复码）
#[derive(Clone, Serialize, Deserialize)]
pub struct RecoveryRotationPayload {
    pub auth_verifier: String,
    pub new_recovery_auth_verifier: String,
    pub new_recovery_wrapped_vault_key: CipherEnvelope,
}

impl fmt::Debug for RecoveryRotationPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryRotationPayload")
            .field("auth_verifier", &"[REDACTED]")
            .field("new_recovery_auth_verifier", &"[REDACTED]")
            .finish()
    }
}

/// 客户端轮换恢复码输出（含提交服务端的载荷与新可读恢复码）
pub struct RecoveryRotationOutput {
    pub payload: RecoveryRotationPayload,
    pub recovery_key_formatted: String,
}

impl fmt::Debug for RecoveryRotationOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryRotationOutput")
            .field("payload", &self.payload)
            .field("recovery_key_formatted", &"[REDACTED]")
            .finish()
    }
}

impl RecoveryRotationOutput {
    pub fn zeroize_sensitive(&mut self) {
        self.recovery_key_formatted.zeroize();
        self.payload.auth_verifier.zeroize();
        self.payload.new_recovery_auth_verifier.zeroize();
    }
}

/// 注册阶段在本地生成全套零知识密码学材料
pub fn prepare_registration(
    email: &str,
    master_password: &str,
    kdf: KdfParams,
    policy: KdfPolicy,
) -> Result<RegistrationOutput> {
    let canonical_email = canonicalize_email(email)?;
    let user_id = Uuid::new_v4();
    let kdf_salt = generate_salt_b64()?;
    let salt_bytes = decode_salt_b64(&kdf_salt)?;

    let master_key = derive_master_key(master_password, &salt_bytes, &kdf, policy)?;
    let (server_auth_key, master_wrap_key) = derive_master_subkeys(&master_key)?;

    let recovery_key = generate_recovery_key()?;
    let (recovery_auth_key, recovery_wrap_key) = derive_recovery_subkeys(&recovery_key)?;
    let recovery_key_formatted = format_recovery_key(&recovery_key);

    let vault_key = VaultKey::generate()?;

    let master_wrapped_vault_key = encrypt_with_key(
        master_wrap_key.as_bytes(),
        vault_key.as_bytes(),
        &AadContext::MasterWrapVaultKey { user_id },
    )?;
    let recovery_wrapped_vault_key = encrypt_with_key(
        recovery_wrap_key.as_bytes(),
        vault_key.as_bytes(),
        &AadContext::RecoveryWrapVaultKey { user_id },
    )?;

    let bundle = RegistrationBundle {
        user_id,
        email: canonical_email,
        kdf,
        kdf_salt,
        auth_verifier: server_auth_key.to_base64url(),
        recovery_auth_verifier: recovery_auth_key.to_base64url(),
        master_wrapped_vault_key,
        recovery_wrapped_vault_key,
    };

    Ok(RegistrationOutput {
        bundle,
        vault_key,
        recovery_key_formatted,
    })
}

/// 根据服务端返回的 prelogin salt/params 在客户端本地派生登录认证与封装密钥
pub fn derive_login_material(
    master_password: &str,
    kdf_salt_b64: &str,
    kdf: &KdfParams,
    policy: KdfPolicy,
) -> Result<LoginMaterial> {
    let salt_bytes = decode_salt_b64(kdf_salt_b64)?;
    let master_key = derive_master_key(master_password, &salt_bytes, kdf, policy)?;
    let (server_auth_key, master_wrap_key) = derive_master_subkeys(&master_key)?;
    let auth_verifier = server_auth_key.to_base64url();

    Ok(LoginMaterial {
        server_auth_key,
        master_wrap_key,
        auth_verifier,
    })
}

/// 使用主封装密钥解封 VaultKey（强校验 `user_id` AAD）
pub fn unwrap_vault_key_with_master(
    user_id: Uuid,
    master_wrap_key: &MasterWrapKey,
    envelope: &CipherEnvelope,
) -> Result<VaultKey> {
    let bytes = decrypt_with_key(
        master_wrap_key.as_bytes(),
        envelope,
        &AadContext::MasterWrapVaultKey { user_id },
    )?;
    VaultKey::from_slice(&bytes)
}

/// 从可读恢复码字符串派生恢复认证密钥与恢复封装密钥
pub fn derive_recovery_material(
    recovery_key_str: &str,
) -> Result<(RecoveryAuthKey, RecoveryWrapKey)> {
    let recovery_key = parse_recovery_key(recovery_key_str)?;
    derive_recovery_subkeys(&recovery_key)
}

/// 使用恢复封装密钥解封 VaultKey（强校验 `user_id` AAD）
pub fn unwrap_vault_key_with_recovery(
    user_id: Uuid,
    recovery_wrap_key: &RecoveryWrapKey,
    envelope: &CipherEnvelope,
) -> Result<VaultKey> {
    let bytes = decrypt_with_key(
        recovery_wrap_key.as_bytes(),
        envelope,
        &AadContext::RecoveryWrapVaultKey { user_id },
    )?;
    VaultKey::from_slice(&bytes)
}

/// 使用已知旧主密码与已解封的 VaultKey，为新主密码重新封装 VaultKey（无需重加密密码库）
pub fn rotate_master_password(
    user_id: Uuid,
    vault_key: &VaultKey,
    old_auth_verifier: String,
    new_master_password: &str,
    new_kdf: KdfParams,
    policy: KdfPolicy,
) -> Result<PasswordRotationPayload> {
    let new_kdf_salt = generate_salt_b64()?;
    let new_salt_bytes = decode_salt_b64(&new_kdf_salt)?;
    let new_master_key = derive_master_key(new_master_password, &new_salt_bytes, &new_kdf, policy)?;
    let (new_server_auth_key, new_master_wrap_key) = derive_master_subkeys(&new_master_key)?;
    let new_master_wrapped_vault_key = encrypt_with_key(
        new_master_wrap_key.as_bytes(),
        vault_key.as_bytes(),
        &AadContext::MasterWrapVaultKey { user_id },
    )?;

    Ok(PasswordRotationPayload {
        old_auth_verifier,
        new_kdf,
        new_kdf_salt,
        new_auth_verifier: new_server_auth_key.to_base64url(),
        new_master_wrapped_vault_key,
    })
}

/// 使用恢复码解封原 VaultKey 并用新主密码重新封装（恢复码本身保持可用且数据零重加密）
pub fn recover_and_reset_password(
    user_id: Uuid,
    recovery_key_str: &str,
    recovery_wrapped_vault_key: &CipherEnvelope,
    new_master_password: &str,
    new_kdf: KdfParams,
    policy: KdfPolicy,
) -> Result<(RecoveryResetPayload, VaultKey)> {
    let (recovery_auth_key, recovery_wrap_key) = derive_recovery_material(recovery_key_str)?;
    let vault_key =
        unwrap_vault_key_with_recovery(user_id, &recovery_wrap_key, recovery_wrapped_vault_key)?;

    let new_kdf_salt = generate_salt_b64()?;
    let new_salt_bytes = decode_salt_b64(&new_kdf_salt)?;
    let new_master_key = derive_master_key(new_master_password, &new_salt_bytes, &new_kdf, policy)?;
    let (new_server_auth_key, new_master_wrap_key) = derive_master_subkeys(&new_master_key)?;
    let new_master_wrapped_vault_key = encrypt_with_key(
        new_master_wrap_key.as_bytes(),
        vault_key.as_bytes(),
        &AadContext::MasterWrapVaultKey { user_id },
    )?;

    let payload = RecoveryResetPayload {
        recovery_auth_verifier: recovery_auth_key.to_base64url(),
        new_kdf,
        new_kdf_salt,
        new_auth_verifier: new_server_auth_key.to_base64url(),
        new_master_wrapped_vault_key,
        new_recovery_auth_verifier: None,
        new_recovery_wrapped_vault_key: None,
    };

    Ok((payload, vault_key))
}

/// 在已解锁状态下为账户生成全新的 256-bit 恢复码并重新封装 VaultKey，吊销旧恢复码
pub fn rotate_recovery_key(
    user_id: Uuid,
    vault_key: &VaultKey,
    auth_verifier: String,
) -> Result<RecoveryRotationOutput> {
    let new_recovery_key = generate_recovery_key()?;
    let (new_recovery_auth_key, new_recovery_wrap_key) =
        derive_recovery_subkeys(&new_recovery_key)?;
    let recovery_key_formatted = format_recovery_key(&new_recovery_key);

    let new_recovery_wrapped_vault_key = encrypt_with_key(
        new_recovery_wrap_key.as_bytes(),
        vault_key.as_bytes(),
        &AadContext::RecoveryWrapVaultKey { user_id },
    )?;

    Ok(RecoveryRotationOutput {
        payload: RecoveryRotationPayload {
            auth_verifier,
            new_recovery_auth_verifier: new_recovery_auth_key.to_base64url(),
            new_recovery_wrapped_vault_key,
        },
        recovery_key_formatted,
    })
}

/// 使用旧恢复码重置主密码的同时一并轮换生成新恢复码（一次性作废旧恢复码）
pub fn recover_and_rotate_recovery_key(
    user_id: Uuid,
    recovery_key_str: &str,
    recovery_wrapped_vault_key: &CipherEnvelope,
    new_master_password: &str,
    new_kdf: KdfParams,
    policy: KdfPolicy,
) -> Result<(RecoveryResetPayload, VaultKey, String)> {
    let (mut payload, vault_key) = recover_and_reset_password(
        user_id,
        recovery_key_str,
        recovery_wrapped_vault_key,
        new_master_password,
        new_kdf,
        policy,
    )?;

    let new_recovery_key = generate_recovery_key()?;
    let (new_recovery_auth_key, new_recovery_wrap_key) =
        derive_recovery_subkeys(&new_recovery_key)?;
    let recovery_key_formatted = format_recovery_key(&new_recovery_key);
    let new_recovery_wrapped_vault_key = encrypt_with_key(
        new_recovery_wrap_key.as_bytes(),
        vault_key.as_bytes(),
        &AadContext::RecoveryWrapVaultKey { user_id },
    )?;

    payload.new_recovery_auth_verifier = Some(new_recovery_auth_key.to_base64url());
    payload.new_recovery_wrapped_vault_key = Some(new_recovery_wrapped_vault_key);

    Ok((payload, vault_key, recovery_key_formatted))
}

/// 将任意可序列化密码库记录（VaultItem 或 Folder）加密为带完整 AAD 绑定的信封
pub fn encrypt_vault_record<T: Serialize>(
    vault_key: &VaultKey,
    user_id: Uuid,
    record_id: Uuid,
    scope: RecordScope,
    record: &T,
) -> Result<CipherEnvelope> {
    let plaintext = zeroize::Zeroizing::new(serde_json::to_vec(record)?);
    encrypt_with_key(
        vault_key.as_bytes(),
        &plaintext,
        &AadContext::VaultRecord {
            user_id,
            record_id,
            scope,
        },
    )
}

/// 解密密码库记录信封并反序列化为目标类型
pub fn decrypt_vault_record<T: DeserializeOwned>(
    vault_key: &VaultKey,
    user_id: Uuid,
    record_id: Uuid,
    scope: RecordScope,
    envelope: &CipherEnvelope,
) -> Result<T> {
    let plaintext = decrypt_with_key(
        vault_key.as_bytes(),
        envelope,
        &AadContext::VaultRecord {
            user_id,
            record_id,
            scope,
        },
    )?;
    Ok(serde_json::from_slice(&plaintext)?)
}
