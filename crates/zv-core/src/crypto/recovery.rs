use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::keys::{constant_time_eq, RecoveryKey, KEY_LEN};
use crate::error::{Result, ZvError};

/// Crockford Base32 字符表（排除易混淆的 I, L, O, U）
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 恢复码校验和域分离前缀
const RECOVERY_CHECKSUM_DOMAIN: &[u8] = b"zerovault-v1-recovery-checksum";
/// 校验和字节长度（16-bit）
const CHECKSUM_LEN: usize = 2;
/// 原始荷载总字节数（32B key + 2B checksum = 34B = 272 bits）
const PAYLOAD_LEN: usize = KEY_LEN + CHECKSUM_LEN;
/// 272 bits / 5 = 54 余 2，共需 55 个 Crockford Base32 字符（末 3 bit 填充为 0）
const ENCODED_CHARS: usize = 55;
/// 恢复码版本号前缀
pub const RECOVERY_PREFIX: &str = "ZV1-";

fn compute_checksum(key_bytes: &[u8; KEY_LEN]) -> [u8; CHECKSUM_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(RECOVERY_CHECKSUM_DOMAIN);
    hasher.update(key_bytes);
    let digest = hasher.finalize();
    [digest[0], digest[1]]
}

fn decode_crockford_char(ch: u8) -> Result<u8> {
    let upper = match ch {
        b'a'..=b'z' => ch - 32,
        _ => ch,
    };
    let normalized = match upper {
        b'I' | b'L' => b'1',
        b'O' => b'0',
        other => other,
    };
    CROCKFORD_ALPHABET
        .iter()
        .position(|&c| c == normalized)
        .map(|idx| idx as u8)
        .ok_or_else(|| ZvError::InvalidRecoveryKey("恢复码包含非法字符".into()))
}

/// 生成新的 256-bit 恢复主密钥
pub fn generate_recovery_key() -> Result<RecoveryKey> {
    RecoveryKey::generate()
}

/// 将 256-bit RecoveryKey 格式化为带校验和与分组连字符的可读字符串（`ZV1-XXXXX-...-XXXXX`）
pub fn format_recovery_key(key: &RecoveryKey) -> String {
    let checksum = compute_checksum(key.as_bytes());
    let mut payload = Zeroizing::new([0u8; PAYLOAD_LEN]);
    payload[..KEY_LEN].copy_from_slice(key.as_bytes());
    payload[KEY_LEN..].copy_from_slice(&checksum);

    let mut chars = Zeroizing::new(Vec::with_capacity(ENCODED_CHARS));
    let mut buffer: u16 = 0;
    let mut bits_in_buffer: u8 = 0;

    for &byte in payload.iter() {
        buffer = (buffer << 8) | u16::from(byte);
        bits_in_buffer += 8;
        while bits_in_buffer >= 5 {
            bits_in_buffer -= 5;
            let idx = ((buffer >> bits_in_buffer) & 0x1f) as usize;
            chars.push(CROCKFORD_ALPHABET[idx] as char);
        }
    }
    // 272 bits % 5 = 2 bits 剩余，补 3 个 0 bit
    if bits_in_buffer > 0 {
        let idx = ((buffer << (5 - bits_in_buffer)) & 0x1f) as usize;
        chars.push(CROCKFORD_ALPHABET[idx] as char);
    }

    let mut out = String::with_capacity(4 + ENCODED_CHARS + 10);
    out.push_str(RECOVERY_PREFIX);
    for (i, ch) in chars.iter().enumerate() {
        if i > 0 && i % 5 == 0 {
            out.push('-');
        }
        out.push(*ch);
    }
    out
}

/// 解析并常量时间校验可读恢复码字符串，返回原始 256-bit RecoveryKey
pub fn parse_recovery_key(input: &str) -> Result<RecoveryKey> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ZvError::InvalidRecoveryKey("恢复码不能为空".into()));
    }

    let filtered_all: Zeroizing<Vec<u8>> = Zeroizing::new(
        trimmed
            .bytes()
            .filter(|b| !matches!(b, b'-' | b' ' | b'\t' | b'\r' | b'\n'))
            .collect(),
    );

    let filtered: &[u8] = if filtered_all.len() != ENCODED_CHARS
        && filtered_all.len() >= 3
        && filtered_all[..2].eq_ignore_ascii_case(b"ZV")
    {
        if filtered_all[2] != b'1' {
            return Err(ZvError::InvalidRecoveryKey(
                "不支持的恢复码版本前缀，期望 ZV1-".into(),
            ));
        }
        &filtered_all[3..]
    } else {
        &filtered_all
    };

    if filtered.len() != ENCODED_CHARS {
        return Err(ZvError::InvalidRecoveryKey(format!(
            "恢复码有效字符长度必须为 {}，当前为 {}",
            ENCODED_CHARS,
            filtered.len()
        )));
    }

    let mut payload = Zeroizing::new(Vec::with_capacity(PAYLOAD_LEN));
    let mut buffer: u16 = 0;
    let mut bits_in_buffer: u8 = 0;

    for (idx, &ch) in filtered.iter().enumerate() {
        let val = decode_crockford_char(ch)?;
        if idx == ENCODED_CHARS - 1 && (val & 0x07) != 0 {
            return Err(ZvError::InvalidRecoveryKey(
                "恢复码末尾填充位非法".into(),
            ));
        }
        buffer = (buffer << 5) | u16::from(val);
        bits_in_buffer += 5;
        if bits_in_buffer >= 8 {
            bits_in_buffer -= 8;
            payload.push(((buffer >> bits_in_buffer) & 0xff) as u8);
        }
    }

    if payload.len() != PAYLOAD_LEN {
        return Err(ZvError::InvalidRecoveryKey("恢复码解码长度异常".into()));
    }

    let mut key_bytes = Zeroizing::new([0u8; KEY_LEN]);
    key_bytes.copy_from_slice(&payload[..KEY_LEN]);
    let expected = compute_checksum(&key_bytes);

    if !constant_time_eq(&payload[KEY_LEN..], &expected) {
        return Err(ZvError::InvalidRecoveryKey(
            "恢复码校验和验证失败，请检查输入是否有误".into(),
        ));
    }

    Ok(RecoveryKey::from_bytes(*key_bytes))
}
