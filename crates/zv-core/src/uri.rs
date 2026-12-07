use std::net::IpAddr;

use regex::RegexBuilder;
use url::{Host, Url};

use crate::models::{ItemData, UriMatchMode, VaultItem};

/// 正则匹配模式长度上限与引擎内存上限，防止恶意 ReDoS
const MAX_REGEX_LEN: usize = 256;
const MAX_REGEX_SIZE_BYTES: usize = 64 * 1024;

const NON_HTTP_SCHEMES: &[&str] = &[
    "javascript",
    "data",
    "vbscript",
    "about",
    "blob",
    "file",
    "mailto",
    "tel",
    "chrome",
    "chrome-extension",
    "moz-extension",
    "edge",
    "view-source",
    "devtools",
    "ws",
    "wss",
    "ftp",
];

/// 判断不带 `://` 且非 IPv6 字面量的字符串是否为显式 `host:port[/...]` 形式
fn looks_like_bare_host_with_port(trimmed: &str) -> bool {
    let authority = trimmed.split(&['/', '?', '#'][..]).next().unwrap_or(trimmed);
    let Some((host_part, port_part)) = authority.split_once(':') else {
        return false;
    };
    if host_part.is_empty()
        || port_part.is_empty()
        || port_part.len() > 5
        || host_part.contains('@')
    {
        return false;
    }
    if NON_HTTP_SCHEMES
        .iter()
        .any(|s| host_part.eq_ignore_ascii_case(s))
    {
        return false;
    }
    port_part.parse::<u16>().is_ok_and(|p| p > 0)
}

fn parse_http_like_url(raw: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let url = if trimmed.contains("://") {
        Url::parse(trimmed).ok()?
    } else if !trimmed.starts_with('[') && looks_like_bare_host_with_port(trimmed) {
        Url::parse(&format!("https://{trimmed}")).ok()?
    } else if !trimmed.starts_with('[')
        && trimmed.contains(':')
        && Url::parse(trimmed)
            .ok()
            .is_some_and(|u| !matches!(u.scheme(), "http" | "https"))
    {
        // 拦截 javascript:alert(1) / data:... / mailto:... 等非 HTTP(S) URI
        return None;
    } else {
        Url::parse(&format!("https://{trimmed}")).ok()?
    };

    match url.scheme() {
        "http" | "https" => Some(url),
        _ => None,
    }
}

/// 防止 HTTPS 凭据降级自动填充到明文 HTTP 页面
fn scheme_compatible(stored_scheme: &str, target_scheme: &str) -> bool {
    matches!(
        (stored_scheme, target_scheme),
        ("https", "https") | ("http", "http") | ("http", "https")
    )
}

fn normalized_host_string(host: Host<&str>) -> String {
    match host {
        Host::Domain(d) => d.trim_end_matches('.').to_ascii_lowercase(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    }
}

/// 从任意域名或主机提取可注册基础主域（eTLD+1，接入完整 Mozilla Public Suffix List）；IP 与 localhost 返回规范化主机
pub fn extract_registrable_domain(host: &str) -> String {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() || clean == "localhost" || clean.parse::<IpAddr>().is_ok() {
        return clean;
    }

    psl::domain(clean.as_bytes())
        .and_then(|d| std::str::from_utf8(d.as_bytes()).ok())
        .map(ToString::to_string)
        .unwrap_or(clean)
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
        UriMatchMode::StartsWith => {
            if !target.starts_with(stored) {
                return false;
            }
            // 若存储前缀或目标为带协议 URL，强制校验 scheme + host + port 一致，杜绝 https://bank.com 误匹配 https://bank.com.evil.example
            if stored.contains("://") || target.contains("://") {
                let (Some(s_url), Some(t_url)) =
                    (parse_http_like_url(stored), parse_http_like_url(target))
                else {
                    return false;
                };
                if s_url.scheme() != t_url.scheme() {
                    return false;
                }
                let (Some(s_host), Some(t_host)) = (s_url.host(), t_url.host()) else {
                    return false;
                };
                if normalized_host_string(s_host) != normalized_host_string(t_host)
                    || s_url.port_or_known_default() != t_url.port_or_known_default()
                {
                    return false;
                }
            }
            true
        }
        UriMatchMode::Host => {
            let Some(s_url) = parse_http_like_url(stored) else {
                return false;
            };
            let Some(t_url) = parse_http_like_url(target) else {
                return false;
            };
            if !scheme_compatible(s_url.scheme(), t_url.scheme()) {
                return false;
            }
            let (Some(s_host), Some(t_host)) = (s_url.host(), t_url.host()) else {
                return false;
            };
            normalized_host_string(s_host) == normalized_host_string(t_host)
                && s_url.port_or_known_default() == t_url.port_or_known_default()
        }
        UriMatchMode::Domain => {
            let Some(s_url) = parse_http_like_url(stored) else {
                return false;
            };
            let Some(t_url) = parse_http_like_url(target) else {
                return false;
            };
            if !scheme_compatible(s_url.scheme(), t_url.scheme()) {
                return false;
            }
            let (Some(s_host), Some(t_host)) = (s_url.host(), t_url.host()) else {
                return false;
            };
            match (s_host, t_host) {
                (Host::Ipv4(a), Host::Ipv4(b)) => a == b,
                (Host::Ipv6(a), Host::Ipv6(b)) => a == b,
                (Host::Domain(sa), Host::Domain(tb)) => {
                    let s_clean = sa.trim_end_matches('.').to_ascii_lowercase();
                    let t_clean = tb.trim_end_matches('.').to_ascii_lowercase();
                    if s_clean == "localhost" || t_clean == "localhost" {
                        s_clean == t_clean
                    } else {
                        extract_registrable_domain(&s_clean) == extract_registrable_domain(&t_clean)
                    }
                }
                _ => false,
            }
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
