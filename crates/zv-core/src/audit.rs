use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::models::{ItemData, VaultItem};

/// 弱密码默认阈值（低于 50 bits 视为弱密码）
pub const WEAK_ENTROPY_THRESHOLD_BITS: f64 = 50.0;

const COMMON_WEAK_PASSWORDS: &[&str] = &[
    "password",
    "123456",
    "12345678",
    "123456789",
    "qwerty",
    "abc123",
    "letmein",
    "admin",
    "welcome",
    "monkey",
    "dragon",
    "iloveyou",
    "sunshine",
    "princess",
    "passw0rd",
    "p@ssw0rd",
    "zerovault",
];

/// 弱密码审计命中项（不含明文密码）
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WeakPasswordFinding {
    pub item_id: Uuid,
    pub item_name: String,
    pub entropy_bits: f64,
    pub reason: String,
}

/// 跨条目重复密码分组（不含明文密码与哈希值，仅返回涉及条目清单）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReusedPasswordGroup {
    pub count: usize,
    pub item_ids: Vec<Uuid>,
    pub item_names: Vec<String>,
}

/// 银行卡过期或即将过期告警
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardExpiryFinding {
    pub item_id: Uuid,
    pub item_name: String,
    pub exp_month: u32,
    pub exp_year: i32,
}

/// 本地密码库安全审计完整报告
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditReport {
    pub total_active_items: usize,
    pub login_count: usize,
    pub weak_passwords: Vec<WeakPasswordFinding>,
    pub reused_groups: Vec<ReusedPasswordGroup>,
    pub expired_cards: Vec<CardExpiryFinding>,
    pub expiring_soon_cards: Vec<CardExpiryFinding>,
    pub score: u8,
}

/// 估算密码信息熵（bits），并对常见弱口令、单调序列和大量重复字符施加惩罚
pub fn estimate_password_entropy(password: &str) -> f64 {
    if password.is_empty() {
        return 0.0;
    }

    let lower = password.to_ascii_lowercase();
    if COMMON_WEAK_PASSWORDS.contains(&lower.as_str()) {
        return 12.0;
    }

    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    let mut has_non_ascii = false;

    for ch in password.chars() {
        if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else if ch.is_ascii() {
            has_symbol = true;
        } else {
            has_non_ascii = true;
        }
    }

    let mut pool_size: f64 = 0.0;
    if has_lower {
        pool_size += 26.0;
    }
    if has_upper {
        pool_size += 26.0;
    }
    if has_digit {
        pool_size += 10.0;
    }
    if has_symbol {
        pool_size += 33.0;
    }
    if has_non_ascii {
        pool_size += 64.0;
    }

    if pool_size <= 1.0 {
        return 0.0;
    }

    let chars: Vec<char> = password.chars().collect();
    let len = chars.len();
    let unique_chars = {
        let mut set = std::collections::HashSet::with_capacity(len);
        for &c in &chars {
            set.insert(c);
        }
        set.len()
    };

    // 单一字符或高度重复降低有效熵
    let diversity_ratio = (unique_chars as f64) / (len as f64);
    let mut entropy = (len as f64) * pool_size.log2() * (0.4 + 0.6 * diversity_ratio);

    // 检测纯递增或纯递减 ASCII 序列（例如 "12345678", "abcdefgh"）
    if len >= 4 {
        let is_seq = chars.windows(2).all(|w| {
            let diff = (w[1] as i64) - (w[0] as i64);
            diff == 1
        }) || chars.windows(2).all(|w| {
            let diff = (w[1] as i64) - (w[0] as i64);
            diff == -1
        });
        if is_seq {
            entropy = entropy.min(20.0);
        }
    }

    entropy
}

fn parse_card_expiry(exp_month: Option<&str>, exp_year: Option<&str>) -> Option<(i32, u32)> {
    let m: u32 = exp_month?.trim().parse().ok()?;
    if !(1..=12).contains(&m) {
        return None;
    }
    let raw_year = exp_year?.trim();
    let mut y: i32 = raw_year.parse().ok()?;
    if raw_year.len() == 2 && (0..=99).contains(&y) {
        y += 2000;
    }
    if !(1900..=9999).contains(&y) {
        return None;
    }
    Some((y, m))
}

/// 对密码库条目执行纯本地零知识安全审计
pub fn audit_vault(items: &[VaultItem], current_year: i32, current_month: u32) -> AuditReport {
    let mut total_active_items = 0_usize;
    let mut login_count = 0_usize;
    let mut weak_passwords = Vec::new();
    let mut password_groups: HashMap<[u8; 32], Vec<(Uuid, String)>> = HashMap::new();
    let mut expired_cards = Vec::new();
    let mut expiring_soon_cards = Vec::new();

    let safe_month = current_month.clamp(1, 12) as i32;
    let current_ym = current_year.saturating_mul(12).saturating_add(safe_month);

    for item in items {
        if item.deleted_at.is_some() {
            continue;
        }
        total_active_items += 1;

        match &item.data {
            ItemData::Login { password, .. } => {
                login_count += 1;
                if let Some(pw) = password.as_deref() {
                    if !pw.is_empty() {
                        let entropy = estimate_password_entropy(pw);
                        if entropy < WEAK_ENTROPY_THRESHOLD_BITS {
                            let reason = if pw.chars().count() < 10 {
                                "密码长度过短或复杂度不足".to_string()
                            } else {
                                "密码熵值低于安全阈值或包含常见弱模式".to_string()
                            };
                            weak_passwords.push(WeakPasswordFinding {
                                item_id: item.id,
                                item_name: item.name.clone(),
                                entropy_bits: (entropy * 100.0).round() / 100.0,
                                reason,
                            });
                        }

                        // 仅在内存中使用 SHA-256 临时分组，不进入审计输出
                        let digest: [u8; 32] = Sha256::digest(pw.as_bytes()).into();
                        password_groups
                            .entry(digest)
                            .or_default()
                            .push((item.id, item.name.clone()));
                    }
                }
            }
            ItemData::Card {
                exp_month,
                exp_year,
                ..
            } => {
                if let Some((y, m)) = parse_card_expiry(exp_month.as_deref(), exp_year.as_deref()) {
                    let card_ym = y.saturating_mul(12).saturating_add(m as i32);
                    let finding = CardExpiryFinding {
                        item_id: item.id,
                        item_name: item.name.clone(),
                        exp_month: m,
                        exp_year: y,
                    };
                    if card_ym < current_ym {
                        expired_cards.push(finding);
                    } else if card_ym <= current_ym.saturating_add(3) {
                        expiring_soon_cards.push(finding);
                    }
                }
            }
            _ => {}
        }
    }

    let mut reused_groups: Vec<ReusedPasswordGroup> = password_groups
        .into_values()
        .filter(|entries| entries.len() > 1)
        .map(|entries| {
            let count = entries.len();
            let (item_ids, item_names): (Vec<Uuid>, Vec<String>) = entries.into_iter().unzip();
            ReusedPasswordGroup {
                count,
                item_ids,
                item_names,
            }
        })
        .collect();
    reused_groups.sort_by_key(|a| std::cmp::Reverse(a.count));

    let mut penalty: i32 = 0;
    let weak_pen = i32::try_from(weak_passwords.len()).unwrap_or(i32::MAX).saturating_mul(12);
    penalty = penalty.saturating_add(weak_pen);
    for group in &reused_groups {
        let reuse_pen = i32::try_from(group.count.saturating_sub(1))
            .unwrap_or(i32::MAX)
            .saturating_mul(10);
        penalty = penalty.saturating_add(reuse_pen);
    }
    let exp_pen = i32::try_from(expired_cards.len()).unwrap_or(i32::MAX).saturating_mul(8);
    let soon_pen = i32::try_from(expiring_soon_cards.len()).unwrap_or(i32::MAX).saturating_mul(3);
    penalty = penalty.saturating_add(exp_pen).saturating_add(soon_pen);

    let score = 100_i32.saturating_sub(penalty).clamp(0, 100) as u8;

    AuditReport {
        total_active_items,
        login_count,
        weak_passwords,
        reused_groups,
        expired_cards,
        expiring_soon_cards,
        score,
    }
}
