use std::net::IpAddr;

use regex::RegexBuilder;
use url::Url;

use crate::models::{ItemData, UriMatchMode, VaultItem};

/// 正则匹配模式长度上限与引擎内存上限，防止恶意 ReDoS
const MAX_REGEX_LEN: usize = 256;
const MAX_REGEX_SIZE_BYTES: usize = 64 * 1024;

/// 常见两级公共后缀表（用于无需外置完整 PSL 数据库下的标准主域提取）
const TWO_LEVEL_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.cn", "net.cn", "org.cn", "gov.cn",
    "edu.cn", "com.au", "net.au", "org.au", "edu.au", "co.jp", "ne.jp", "or.jp", "ac.jp",
    "go.jp", "com.hk", "org.hk", "edu.hk", "com.tw", "org.tw", "edu.tw", "com.sg", "org.sg",
    "co.kr", "or.kr", "com.br", "com.mx", "co.in", "co.nz", "co.za",
];

fn parse_flexible_url(raw: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        Url::parse(trimmed).ok()
    } else {
        Url::parse(&format!("https://{trimmed}")).ok()
    }
}

fn normalized_host_and_port(raw: &str) -> Option<(String, Option<u16>)> {
    let url = parse_flexible_url(raw)?;
    let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    let port = url.port_or_known_default();
    Some((host, port))
}

/// 从任意域名或主机提取可注册基础主域（eTLD+1）；IP 与 localhost 返回原 host
pub fn extract_registrable_domain(host: &str) -> String {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean == "localhost" || clean.parse::<IpAddr>().is_ok() {
        return clean;
    }

    let labels: Vec<&str> = clean.split('.').collect();
    if labels.len() <= 2 {
        return clean;
    }

    let tail_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if TWO_LEVEL_PUBLIC_SUFFIXES.contains(&tail_two.as_str()) && labels.len() >= 3 {
        return format!("{}.{}", labels[labels.len() - 3], tail_two);
    }
    tail_two
}

/// 按指定匹配模式判定目标 URL 是否匹配保存的 URI 规则（绝不 panic）
pub fn match_uri(stored_uri: &str, target_url: &str, mode: UriMatchMode) -> bool {
    let stored = stored_uri.trim();
    let target = target_url.trim();
    if stored.is_empty() || target.is_empty() {
        return false;
    }

    match mode {
        UriMatchMode::Never => false,
        UriMatchMode::Exact => stored == target,
        UriMatchMode::StartsWith => target.starts_with(stored),
        UriMatchMode::Host => {
            let Some((s_host, s_port)) = normalized_host_and_port(stored) else {
                return false;
            };
            let Some((t_host, t_port)) = normalized_host_and_port(target) else {
                return false;
            };
            s_host == t_host && s_port == t_port
        }
        UriMatchMode::Domain => {
            let Some((s_host, _)) = normalized_host_and_port(stored) else {
                return false;
            };
            let Some((t_host, _)) = normalized_host_and_port(target) else {
                return false;
            };
            extract_registrable_domain(&s_host) == extract_registrable_domain(&t_host)
        }
        UriMatchMode::Regex => {
            if stored.len() > MAX_REGEX_LEN {
                return false;
            }
            let Ok(re) = RegexBuilder::new(stored)
                .size_limit(MAX_REGEX_SIZE_BYTES)
                .dfa_size_limit(MAX_REGEX_SIZE_BYTES)
                .build()
            else {
                return false;
            };
            re.is_match(target)
        }
    }
}

/// 从本地密码库条目中筛选匹配目标 URL 的所有有效 Login 条目
pub fn find_matching_logins<'a>(items: &'a [VaultItem], target_url: &str) -> Vec<&'a VaultItem> {
    items
        .iter()
        .filter(|item| item.deleted_at.is_none())
        .filter(|item| match &item.data {
            ItemData::Login { uris, .. } => uris.iter().any(|u| {
                let mode = u.match_mode.unwrap_or(UriMatchMode::Domain);
                match_uri(&u.uri, target_url, mode)
            }),
            _ => false,
        })
        .collect()
}
