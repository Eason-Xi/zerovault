//! Android 扩展 URI 匹配层
//!
//! 在完全复用 `zv-core` Mozilla PSL 与防 HTTPS->HTTP 降级能力的基础上，
//! 增加对 `androidapp://<package.name>` 原生应用包名精确匹配的安全支持：
//! - 严格校验 Android 包名格式（至少两段、字母起始、仅含 ASCII 字母/数字/下划线）
//! - 严禁 `androidapp://` 与 `http://` / `https://` 跨协议互匹配
//! - 严禁前缀欺骗（如 `androidapp://com.bank` 绝不匹配 `androidapp://com.bank.evil`）

use zv_core::models::{ItemData, UriMatchMode, VaultItem};
use zv_core::uri::match_uri as core_match_uri;

const ANDROID_APP_SCHEME: &str = "androidapp://";

/// 校验是否为合法的 Android 应用包名（如 `com.github.android`）
pub fn is_valid_android_package_name(pkg: &str) -> bool {
    if pkg.len() < 3 || pkg.len() > 255 {
        return false;
    }
    let segments: Vec<&str> = pkg.split('.').collect();
    if segments.len() < 2 {
        return false;
    }
    segments.iter().all(|seg| {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !first.is_ascii_alphabetic() {
            return false;
        }
        chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// 协议名忽略大小写，Android 包名按原始大小写精确比较。
pub fn parse_android_app_uri(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() <= ANDROID_APP_SCHEME.len() {
        return None;
    }
    let (prefix, rest) = trimmed.split_at_checked(ANDROID_APP_SCHEME.len())?;
    if !prefix.eq_ignore_ascii_case(ANDROID_APP_SCHEME) {
        return None;
    }
    // 禁止路径/查询参数/用户信息等额外拼接，仅接受纯净包名
    if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return None;
    }
    if is_valid_android_package_name(rest) {
        Some(rest.to_owned())
    } else {
        None
    }
}

fn has_android_app_prefix(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed
        .get(..ANDROID_APP_SCHEME.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(ANDROID_APP_SCHEME))
}

/// 统一 Android 与 Web 的 URI 匹配函数
///
/// 安全保证：
/// 1. 原生应用必须匹配合法 `androidapp://<package>` 的精确包名。
/// 2. 非 `androidapp://` 场景完全委托 `zv_core::uri::match_uri`，强制执行 Mozilla PSL 与防 HTTPS 降级匹配 HTTP。
pub fn match_uri_android(stored_uri: &str, target_url: &str, mode: UriMatchMode) -> bool {
    let stored = stored_uri.trim();
    let target = target_url.trim();
    if stored.is_empty() || target.is_empty() {
        return false;
    }

    if mode == UriMatchMode::Never {
        return false;
    }

    let stored_is_app = has_android_app_prefix(stored);
    let target_is_app = has_android_app_prefix(target);

    if stored_is_app || target_is_app {
        // 严禁 androidapp:// 与网页 URL 跨上下文匹配，且禁止前缀欺骗
        let (Some(stored_pkg), Some(target_pkg)) =
            (parse_android_app_uri(stored), parse_android_app_uri(target))
        else {
            return false;
        };
        return stored_pkg == target_pkg;
    }

    if mode == UriMatchMode::Regex
        && target
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        && !stored.starts_with("^http://")
    {
        return false;
    }

    core_match_uri(stored, target, mode)
}

/// 在本地密码库条目中筛选匹配目标 URL 或 `androidapp://<package>` 的有效 Login 条目
pub fn find_matching_logins_android<'a>(
    items: &'a [VaultItem],
    target_url: &str,
) -> Vec<&'a VaultItem> {
    items
        .iter()
        .filter(|item| item.deleted_at.is_none())
        .filter(|item| match &item.data {
            ItemData::Login { uris, .. } => uris.iter().any(|u| {
                let mode = u.match_mode.unwrap_or(UriMatchMode::Domain);
                match_uri_android(&u.uri, target_url, mode)
            }),
            _ => false,
        })
        .collect()
}
