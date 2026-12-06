use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::error::{Result, ZvError};
use crate::wordlist::WORDLIST;

const UPPERCASE_ALL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPERCASE_CLEAR: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ"; // 排除 I, O
const LOWERCASE_ALL: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const LOWERCASE_CLEAR: &[u8] = b"abcdefghjkmnpqrstuvwxyz"; // 排除 i, l, o
const DIGITS_ALL: &[u8] = b"0123456789";
const DIGITS_CLEAR: &[u8] = b"23456789"; // 排除 0, 1
const SYMBOLS_DEFAULT: &[u8] = b"!@#$%^&*()-_=+[]{}:;,.?/";

/// 随机强密码生成选项
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordOptions {
    #[serde(default = "default_pw_length")]
    pub length: usize,
    #[serde(default = "default_true")]
    pub uppercase: bool,
    #[serde(default = "default_true")]
    pub lowercase: bool,
    #[serde(default = "default_true")]
    pub digits: bool,
    #[serde(default = "default_true")]
    pub symbols: bool,
    #[serde(default)]
    pub exclude_ambiguous: bool,
    #[serde(default = "default_true")]
    pub require_each_selected: bool,
}

fn default_pw_length() -> usize {
    20
}

fn default_true() -> bool {
    true
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
            require_each_selected: true,
        }
    }
}

/// 助记词短语生成选项
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassphraseOptions {
    #[serde(default = "default_word_count")]
    pub words: usize,
    #[serde(default = "default_separator")]
    pub separator: String,
    #[serde(default)]
    pub capitalize: bool,
    #[serde(default)]
    pub include_number: bool,
}

fn default_word_count() -> usize {
    6
}

fn default_separator() -> String {
    "-".to_string()
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 6,
            separator: "-".to_string(),
            capitalize: false,
            include_number: false,
        }
    }
}

/// 助记词生成结果及精确熵值
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PassphraseResult {
    pub passphrase: String,
    pub entropy_bits: f64,
}

/// 使用 OsRng 生成强随机密码
pub fn generate_password(options: &PasswordOptions) -> Result<String> {
    if !(8..=256).contains(&options.length) {
        return Err(ZvError::InvalidInput(format!(
            "密码长度必须在 8..=256 之间，当前为 {}",
            options.length
        )));
    }

    let mut pools: Vec<&[u8]> = Vec::new();
    if options.uppercase {
        pools.push(if options.exclude_ambiguous {
            UPPERCASE_CLEAR
        } else {
            UPPERCASE_ALL
        });
    }
    if options.lowercase {
        pools.push(if options.exclude_ambiguous {
            LOWERCASE_CLEAR
        } else {
            LOWERCASE_ALL
        });
    }
    if options.digits {
        pools.push(if options.exclude_ambiguous {
            DIGITS_CLEAR
        } else {
            DIGITS_ALL
        });
    }
    if options.symbols {
        pools.push(SYMBOLS_DEFAULT);
    }

    if pools.is_empty() {
        return Err(ZvError::InvalidInput(
            "至少需启用一种字符类型（大写/小写/数字/符号）".into(),
        ));
    }
    if options.require_each_selected && options.length < pools.len() {
        return Err(ZvError::InvalidInput(format!(
            "密码长度 {} 小于必选字符集数量 {}",
            options.length,
            pools.len()
        )));
    }

    let mut combined: Vec<u8> = Vec::new();
    for pool in &pools {
        combined.extend_from_slice(pool);
    }

    let mut rng = OsRng;
    let mut chars: Vec<u8> = Vec::with_capacity(options.length);

    if options.require_each_selected {
        for pool in &pools {
            let idx = rng.gen_range(0..pool.len());
            chars.push(pool[idx]);
        }
    }

    while chars.len() < options.length {
        let idx = rng.gen_range(0..combined.len());
        chars.push(combined[idx]);
    }

    chars.shuffle(&mut rng);
    String::from_utf8(chars)
        .map_err(|e| ZvError::CryptoError(format!("构造随机密码 UTF-8 失败: {e}")))
}

/// 使用 OsRng 与内置 2048 词表生成高熵助记词并计算理论熵（bits）
pub fn generate_passphrase(options: &PassphraseOptions) -> Result<PassphraseResult> {
    if !(3..=24).contains(&options.words) {
        return Err(ZvError::InvalidInput(format!(
            "助记词单词数必须在 3..=24 之间，当前为 {}",
            options.words
        )));
    }
    if options.separator.len() > 8 {
        return Err(ZvError::InvalidInput("分隔符长度不能超过 8 字节".into()));
    }

    let mut rng = OsRng;
    let mut selected: Vec<String> = Vec::with_capacity(options.words);
    for _ in 0..options.words {
        let idx = rng.gen_range(0..WORDLIST.len());
        let word = WORDLIST[idx];
        if options.capitalize {
            let mut c = word.chars();
            let cap = match c.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + c.as_str(),
                None => String::new(),
            };
            selected.push(cap);
        } else {
            selected.push(word.to_string());
        }
    }

    let base_entropy = (options.words as f64) * (WORDLIST.len() as f64).log2();
    let extra_entropy = if options.include_number {
        let target_word = rng.gen_range(0..options.words);
        let digit = rng.gen_range(0..10_u8);
        selected[target_word].push(char::from(b'0' + digit));
        (10_f64 * options.words as f64).log2()
    } else {
        0.0
    };

    Ok(PassphraseResult {
        passphrase: selected.join(&options.separator),
        entropy_bits: base_entropy + extra_entropy,
    })
}
