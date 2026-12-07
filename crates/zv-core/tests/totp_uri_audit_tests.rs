use std::collections::HashSet;

use chrono::Utc;
use zv_core::audit::{audit_vault, estimate_password_entropy};
use zv_core::generator::{
    generate_passphrase, generate_password, PassphraseOptions, PasswordOptions,
};
use zv_core::models::{ItemData, LoginUri, UriMatchMode, VaultItem};
use zv_core::totp::{
    generate_totp_at, parse_otpauth_uri, parse_totp_input, to_otpauth_uri, TotpAlgorithm,
};
use zv_core::uri::{find_matching_logins, match_uri};
use zv_core::wordlist::WORDLIST;

#[test]
fn wordlist_meets_minimum_size_and_cleanliness() {
    assert!(WORDLIST.len() >= 1024);
    let mut seen = HashSet::new();
    for w in WORDLIST {
        assert!(w.len() >= 3, "单词过短: {w}");
        assert!(
            w.bytes().all(|b| b.is_ascii_lowercase()),
            "单词包含非 ASCII 小写字符: {w}"
        );
        assert!(seen.insert(w), "发现重复助记词: {w}");
    }
}

#[test]
fn password_and_passphrase_generators_work() {
    let opts = PasswordOptions {
        length: 24,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
        exclude_ambiguous: true,
        require_each_selected: true,
    };
    let pw = generate_password(&opts).unwrap();
    assert_eq!(pw.len(), 24);
    assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
    assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
    assert!(pw.chars().any(|c| c.is_ascii_digit()));
    assert!(pw.chars().any(|c| !c.is_ascii_alphanumeric()));
    for amb in ['I', 'O', 'i', 'l', 'o', '0', '1'] {
        assert!(!pw.contains(amb), "不应包含易混淆字符 {amb}");
    }

    let pp = generate_passphrase(&PassphraseOptions {
        words: 6,
        separator: "-".into(),
        capitalize: true,
        include_number: true,
    })
    .unwrap();
    assert_eq!(pp.passphrase.split('-').count(), 6);
    assert!(pp.passphrase.chars().any(|c| c.is_ascii_digit()));
    assert!(pp.entropy_bits > 65.0);
}

#[test]
fn totp_uri_roundtrip_and_rfc4226_base() {
    let uri = "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=30";
    let cfg = parse_otpauth_uri(uri).unwrap();
    assert_eq!(cfg.issuer.as_deref(), Some("GitHub"));
    assert_eq!(cfg.account_name.as_deref(), Some("alice@example.com"));
    assert_eq!(cfg.algorithm, TotpAlgorithm::Sha256);
    assert_eq!(cfg.digits, 8);
    assert_eq!(cfg.period, 30);

    let re_uri = to_otpauth_uri(&cfg).unwrap();
    let cfg2 = parse_totp_input(&re_uri).unwrap();
    assert_eq!(cfg2.secret_b32, cfg.secret_b32);
    assert_eq!(cfg2.algorithm, cfg.algorithm);

    let code = generate_totp_at(&cfg, 1_700_000_005).unwrap();
    assert_eq!(code.code.len(), 8);
    assert_eq!(code.remaining_seconds, 5);

    // 支持裸 Base32 输入
    let raw_cfg = parse_totp_input("jbsw y3dp ehpk 3pxp").unwrap();
    assert_eq!(raw_cfg.secret_b32, "JBSWY3DPEHPK3PXP");

    // AUD-11: TotpConfig Debug 脱敏
    let cfg_dbg = format!("{cfg:?}");
    assert!(cfg_dbg.contains("[REDACTED]"));
    assert!(!cfg_dbg.contains("JBSWY3DPEHPK3PXP"));

    // AUD-19: otpauth path 中保留 + 与 &
    let plus_uri = "otpauth://totp/AT%26T:alice%2Btag%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=AT%26T";
    let parsed_plus = parse_otpauth_uri(plus_uri).unwrap();
    assert_eq!(parsed_plus.issuer.as_deref(), Some("AT&T"));
    assert_eq!(
        parsed_plus.account_name.as_deref(),
        Some("alice+tag@example.com")
    );
    let rebuilt = to_otpauth_uri(&parsed_plus).unwrap();
    let reparsed = parse_otpauth_uri(&rebuilt).unwrap();
    assert_eq!(reparsed.issuer.as_deref(), Some("AT&T"));
    assert_eq!(
        reparsed.account_name.as_deref(),
        Some("alice+tag@example.com")
    );
}

#[test]
fn uri_matching_covers_all_modes_and_never_panics() {
    assert!(match_uri("https://github.com/login", "https://gist.github.com/user", UriMatchMode::Domain));
    assert!(match_uri("https://portal.example.co.uk", "https://auth.example.co.uk/a", UriMatchMode::Domain));
    assert!(!match_uri("https://a.co.uk", "https://b.co.uk", UriMatchMode::Domain));
    assert!(match_uri("http://127.0.0.1:8080", "http://127.0.0.1:9000", UriMatchMode::Domain));
    assert!(!match_uri("https://127.0.0.1:8080", "http://127.0.0.1:9000", UriMatchMode::Domain));

    // AUD-06: 禁止 HTTPS 降级到明文 HTTP；拦截非 HTTP(S) 协议
    assert!(!match_uri("https://bank.com", "http://bank.com", UriMatchMode::Domain));
    assert!(!match_uri("https://bank.com", "http://bank.com/login", UriMatchMode::Host));
    assert!(!match_uri("bank.com", "http://bank.com", UriMatchMode::Domain));
    assert!(match_uri("http://bank.com", "https://bank.com", UriMatchMode::Domain));
    assert!(!match_uri("javascript:alert(1)", "javascript:alert(1)", UriMatchMode::Domain));

    // AUD-06: 多租户共享后缀与公开 PSL 防跨站隔离
    assert!(!match_uri("https://corp.github.io", "https://evil.github.io", UriMatchMode::Domain));
    assert!(!match_uri("https://app.pages.dev", "https://phish.pages.dev", UriMatchMode::Domain));
    assert!(!match_uri("https://my.vercel.app", "https://bad.vercel.app", UriMatchMode::Domain));
    assert!(match_uri("https://sub.corp.github.io", "https://corp.github.io", UriMatchMode::Domain));

    // AUD-06: IPv6 方括号解析修复，不同 IPv4-mapped IPv6 不误匹配
    assert!(!match_uri(
        "https://[::ffff:192.0.2.1]/",
        "https://[::ffff:10.0.2.1]/",
        UriMatchMode::Domain
    ));
    assert!(match_uri(
        "https://[::ffff:192.0.2.1]:8443/",
        "https://[::ffff:192.0.2.1]/",
        UriMatchMode::Domain
    ));
    assert!(!match_uri(
        "https://[::ffff:192.0.2.1]:8443/",
        "https://[::ffff:192.0.2.1]/",
        UriMatchMode::Host
    ));

    assert!(match_uri("https://app.example.com/a", "https://app.example.com/b", UriMatchMode::Host));
    assert!(!match_uri("https://app.example.com:8443", "https://app.example.com", UriMatchMode::Host));

    assert!(match_uri("https://example.com/app/", "https://example.com/app/settings", UriMatchMode::StartsWith));
    assert!(!match_uri("https://example.com/app/", "https://example.com/other", UriMatchMode::StartsWith));

    assert!(match_uri("https://example.com/exact", "https://example.com/exact", UriMatchMode::Exact));
    assert!(!match_uri("https://example.com/exact", "https://example.com/exact?a=1", UriMatchMode::Exact));

    assert!(match_uri(r"^https://[a-z]+\.example\.org/auth$", "https://sso.example.org/auth", UriMatchMode::Regex));
    // 非法或过长正则安全返回 false 绝不 panic
    assert!(!match_uri("[unclosed(", "https://example.com", UriMatchMode::Regex));
    let long_re = "a".repeat(300);
    assert!(!match_uri(&long_re, "aaaa", UriMatchMode::Regex));

    assert!(!match_uri("https://example.com", "https://example.com", UriMatchMode::Never));

    // NEW-08: 裸 host:port 不被 Url::parse 误判为自定义 scheme（默认按 https 保护不降级到 http），且 StartsWith 强校验同源边界
    assert!(match_uri(
        "localhost:3000",
        "https://localhost:3000/dashboard",
        UriMatchMode::Host
    ));
    assert!(!match_uri(
        "localhost:3000",
        "http://localhost:3000/dashboard",
        UriMatchMode::Host
    ));
    assert!(!match_uri(
        "localhost:3000",
        "https://localhost:8080/dashboard",
        UriMatchMode::Host
    ));
    assert!(match_uri(
        "git.corp.com:8443",
        "https://git.corp.com:8443/org/repo",
        UriMatchMode::Domain
    ));
    assert!(!match_uri("javascript:123", "https://javascript:123/", UriMatchMode::Domain));
    assert!(!match_uri(
        "https://bank.com",
        "https://bank.com.evil.example/login",
        UriMatchMode::StartsWith
    ));
    assert!(!match_uri(
        "https://bank.com:443/app",
        "https://bank.com:8443/app/home",
        UriMatchMode::StartsWith
    ));
}

#[test]
fn vault_audit_and_matching_logins() {
    let now = Utc::now();
    let weak = VaultItem::new(
        "WeakSite",
        ItemData::Login {
            username: Some("u1".into()),
            password: Some("password".into()),
            uris: vec![LoginUri {
                uri: "https://weak.example.com".into(),
                match_mode: None,
            }],
            totp: None,
            password_history: Vec::new(),
        },
        now,
    );
    let reused1 = VaultItem::new(
        "SiteA",
        ItemData::Login {
            username: Some("u2".into()),
            password: Some("SharedStr0ng!Pass#99".into()),
            uris: vec![LoginUri {
                uri: "https://sitea.com".into(),
                match_mode: Some(UriMatchMode::Host),
            }],
            totp: None,
            password_history: Vec::new(),
        },
        now,
    );
    let reused2 = VaultItem::new(
        "SiteB",
        ItemData::Login {
            username: Some("u3".into()),
            password: Some("SharedStr0ng!Pass#99".into()),
            uris: vec![],
            totp: None,
            password_history: Vec::new(),
        },
        now,
    );
    let expired_card = VaultItem::new(
        "OldCard",
        ItemData::Card {
            cardholder_name: Some("Alice".into()),
            number: Some("4111111111111111".into()),
            brand: Some("Visa".into()),
            exp_month: Some("01".into()),
            exp_year: Some("2025".into()),
            code: Some("123".into()),
        },
        now,
    );
    let soon_card = VaultItem::new(
        "SoonCard",
        ItemData::Card {
            cardholder_name: Some("Alice".into()),
            number: Some("5500000000000004".into()),
            brand: Some("Mastercard".into()),
            exp_month: Some("02".into()),
            exp_year: Some("2027".into()),
            code: Some("456".into()),
        },
        now,
    );

    assert!(estimate_password_entropy("password") < 20.0);
    assert!(estimate_password_entropy("k9#Vm2$qL8!xR4@zT7") > 80.0);

    let items = vec![weak, reused1, reused2, expired_card, soon_card];
    let matched = find_matching_logins(&items, "https://sub.weak.example.com/signin");
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].name, "WeakSite");

    let report = audit_vault(&items, 2026, 12);
    assert_eq!(report.total_active_items, 5);
    assert_eq!(report.login_count, 3);
    assert_eq!(report.weak_passwords.len(), 1);
    assert_eq!(report.reused_groups.len(), 1);
    assert_eq!(report.reused_groups[0].count, 2);
    assert_eq!(report.expired_cards.len(), 1);
    assert_eq!(report.expiring_soon_cards.len(), 1);
    assert!(report.score < 100);

    // AUD-13: 极端到期年份与极限年份入参不触发整数溢出 panic
    let extreme_card = VaultItem::new(
        "ExtremeCard",
        ItemData::Card {
            cardholder_name: None,
            number: None,
            brand: None,
            exp_month: Some("12".into()),
            exp_year: Some("999999999".into()),
            code: None,
        },
        now,
    );
    let r2 = audit_vault(&[extreme_card], i32::MAX, 12);
    assert_eq!(r2.total_active_items, 1);
}
