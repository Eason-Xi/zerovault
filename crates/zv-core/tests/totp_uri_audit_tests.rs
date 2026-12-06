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
}

#[test]
fn uri_matching_covers_all_modes_and_never_panics() {
    assert!(match_uri("https://github.com/login", "https://gist.github.com/user", UriMatchMode::Domain));
    assert!(match_uri("https://portal.example.co.uk", "https://auth.example.co.uk/a", UriMatchMode::Domain));
    assert!(!match_uri("https://a.co.uk", "https://b.co.uk", UriMatchMode::Domain));
    assert!(match_uri("127.0.0.1:8080", "http://127.0.0.1:9000", UriMatchMode::Domain));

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
}
