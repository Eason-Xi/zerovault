use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use chrono::Utc;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;
use zv_core::crypto::{VaultKey, KEY_LEN, NONCE_LEN};

use crate::store::write_file_atomic_0600;

pub const ENV_SESSION_KEY: &str = "ZV_SESSION";
const SESSION_FILE_NAME: &str = "session.enc";

#[derive(Serialize, Deserialize)]
struct SessionFilePayload {
    user_id: Uuid,
    exp: i64,
    nonce: String,
    ct: String,
}

fn session_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SESSION_FILE_NAME)
}

fn session_aad(user_id: Uuid, exp: i64) -> Vec<u8> {
    format!("zv:v1|cli-session|u:{user_id}|exp:{exp}").into_bytes()
}

/// 生成随机 256-bit 会话密钥，使用 XChaCha20-Poly1305 加密 VaultKey 原子写入 0600 文件并返回 Base64url 会话密钥
pub fn create_session(
    data_dir: &Path,
    user_id: Uuid,
    vault_key: &VaultKey,
    ttl_secs: i64,
) -> Result<String> {
    let mut session_key = Zeroizing::new([0u8; KEY_LEN]);
    OsRng.fill_bytes(session_key.as_mut());

    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let exp = Utc::now().timestamp() + ttl_secs.clamp(60, 86400);
    let cipher = XChaCha20Poly1305::new(session_key.as_ref().into());
    let aad = session_aad(user_id, exp);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: vault_key.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|e| anyhow!("加密本地会话文件失败: {e}"))?;

    let payload = SessionFilePayload {
        user_id,
        exp,
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        ct: URL_SAFE_NO_PAD.encode(ct),
    };
    let json = serde_json::to_vec(&payload)?;

    let path = session_file_path(data_dir);
    write_file_atomic_0600(&path, &json)?;

    Ok(URL_SAFE_NO_PAD.encode(*session_key))
}

/// 若设置了 `ZV_SESSION` 且 `session.enc` 属于预期账户、有效未过期，则解密还原内存中的 VaultKey
pub fn load_vault_key_from_session(
    data_dir: &Path,
    expected_user_id: Uuid,
) -> Result<Option<VaultKey>> {
    let Ok(raw_key) = std::env::var(ENV_SESSION_KEY) else {
        return Ok(None);
    };
    let trimmed = raw_key.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let path = session_file_path(data_dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() {
        return Err(anyhow!(
            "安全拒绝：检测到本地会话文件 {} 为符号链接",
            path.display()
        ));
    }

    let file_bytes = fs::read(&path)?;
    let payload: SessionFilePayload = serde_json::from_slice(&file_bytes)?;
    if payload.user_id != expected_user_id {
        return Err(anyhow!(
            "本地会话文件属于其他账号，已拒绝复用，请重新执行 `zv unlock`"
        ));
    }
    if Utc::now().timestamp() > payload.exp {
        let _ = clear_session(data_dir);
        return Err(anyhow!("当前会话已过期，请重新执行 `zv unlock`"));
    }

    let key_bytes = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(trimmed)
            .map_err(|_| anyhow!("ZV_SESSION 环境变量编码无效"))?,
    );
    if key_bytes.len() != KEY_LEN {
        return Err(anyhow!("ZV_SESSION 密钥长度无效"));
    }

    let nonce_bytes = URL_SAFE_NO_PAD
        .decode(payload.nonce.trim())
        .map_err(|_| anyhow!("session.enc nonce 非法"))?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(anyhow!("session.enc nonce 长度非法"));
    }
    let ct_bytes = URL_SAFE_NO_PAD
        .decode(payload.ct.trim())
        .map_err(|_| anyhow!("session.enc ct 非法"))?;

    let mut key_arr = Zeroizing::new([0u8; KEY_LEN]);
    key_arr.copy_from_slice(&key_bytes);
    let cipher = XChaCha20Poly1305::new(key_arr.as_ref().into());
    let aad = session_aad(expected_user_id, payload.exp);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct_bytes,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("session.enc 解密失败，会话密钥不匹配或文件已损坏"))?,
    );

    Ok(Some(VaultKey::from_slice(&plaintext)?))
}

/// 覆写清零并删除 `session.enc`（严格拒绝跟随符号链接覆写目标文件）
pub fn clear_session(data_dir: &Path) -> Result<()> {
    let path = session_file_path(data_dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };

    if meta.file_type().is_symlink() {
        fs::remove_file(&path)?;
        return Ok(());
    }

    let len = (meta.len() as usize).clamp(128, 64 * 1024);
    if let Ok(mut file) = OpenOptions::new().write(true).open(&path) {
        let zeros = vec![0u8; len];
        let _ = file.write_all(&zeros);
        let _ = file.sync_all();
    }
    fs::remove_file(&path)?;
    Ok(())
}
