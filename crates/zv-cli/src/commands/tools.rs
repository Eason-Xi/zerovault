use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Result};
use chrono::{Datelike, Utc};
use serde_json::json;
use uuid::Uuid;
use zv_core::audit::audit_vault;
use zv_core::crypto::{KdfParams, KdfPolicy};
use zv_core::generator::{
    generate_passphrase, generate_password, PassphraseOptions, PasswordOptions,
};
use zv_core::models::ItemData;
use zv_core::totp::{generate_totp, parse_totp_input};
use zv_core::transfer::{
    export_bitwarden_json, export_zvbak, import_bitwarden_json, import_csv, import_zvbak,
    VaultExportData,
};

use crate::cli::{
    AuditArgs, EnvRunArgs, ExportArgs, ExportFormat, GenerateArgs, ImportArgs, ImportFormat,
    TotpArgs,
};
use crate::commands::{
    encrypt_folder_row, encrypt_item_row, find_item, load_all_decrypted, obtain_backup_password,
    unlock_vault_key, ENV_BACKUP_PASSWORD,
};
use crate::store::{write_file_atomic_0600, LocalStore};

pub fn cmd_totp(store: &LocalStore, data_dir: &Path, args: TotpArgs) -> Result<()> {
    let (account, vk) = unlock_vault_key(store, data_dir, args.password.as_deref())?;
    let vault = load_all_decrypted(store, &account, &vk)?;
    let (_, item) = find_item(&vault.items, &args.target, false)?;

    let raw_totp = match &item.data {
        ItemData::Login { totp: Some(t), .. } => t,
        _ => bail!("条目 '{}' 未配置 TOTP", item.name),
    };
    let cfg = parse_totp_input(raw_totp)?;
    let code = generate_totp(&cfg)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&code)?);
    } else {
        println!("{} (剩余 {} 秒)", code.code, code.remaining_seconds);
    }
    Ok(())
}

pub fn cmd_generate(args: GenerateArgs) -> Result<()> {
    if args.passphrase {
        let res = generate_passphrase(&PassphraseOptions {
            words: args.words,
            separator: args.separator,
            capitalize: args.capitalize,
            include_number: args.include_number,
        })?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&res)?);
        } else {
            println!("{} ({:.1} bits)", res.passphrase, res.entropy_bits);
        }
    } else {
        let pw = generate_password(&PasswordOptions {
            length: args.length,
            uppercase: !args.no_upper,
            lowercase: !args.no_lower,
            digits: !args.no_digits,
            symbols: !args.no_symbols,
            exclude_ambiguous: args.exclude_ambiguous,
            require_each_selected: true,
        })?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&json!({ "password": pw }))?);
        } else {
            println!("{pw}");
        }
    }
    Ok(())
}

pub fn cmd_audit(store: &LocalStore, data_dir: &Path, args: AuditArgs) -> Result<()> {
    let (account, vk) = unlock_vault_key(store, data_dir, args.password.as_deref())?;
    let vault = load_all_decrypted(store, &account, &vk)?;
    let items: Vec<_> = vault.items.into_iter().map(|(_, it)| it).collect();
    let now = Utc::now();
    let report = audit_vault(&items, now.year(), now.month());

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "安全审计得分: {}/100（有效条目 {}，登录凭据 {}）",
            report.score, report.total_active_items, report.login_count
        );
        println!("弱密码条目:   {} 个", report.weak_passwords.len());
        for w in &report.weak_passwords {
            println!("  - {} ({}): {:.1} bits - {}", w.item_name, w.item_id, w.entropy_bits, w.reason);
        }
        println!("重复密码分组: {} 组", report.reused_groups.len());
        for g in &report.reused_groups {
            println!("  - 共用 {} 次: {}", g.count, g.item_names.join(", "));
        }
        println!("已过期卡:     {} 张", report.expired_cards.len());
        println!("即将过期卡:   {} 张", report.expiring_soon_cards.len());
    }
    Ok(())
}

pub fn cmd_import(store: &LocalStore, data_dir: &Path, args: ImportArgs) -> Result<()> {
    let (account, vk) = unlock_vault_key(store, data_dir, args.password.as_deref())?;
    let content = fs::read_to_string(&args.file)?;

    let imported = match args.from_format {
        ImportFormat::Bitwarden => import_bitwarden_json(&content)?,
        ImportFormat::Csv => import_csv(&content)?,
        ImportFormat::Zerovault => {
            let bak_pw = obtain_backup_password(
                args.backup_password.as_deref(),
                args.backup_password_stdin,
                "请输入 .zvbak 备份文件解密密码: ",
                false,
            )?;
            import_zvbak(&content, &bak_pw, KdfPolicy::Production)?
        }
    };

    let existing_ids: HashMap<Uuid, i64> = store
        .list_local_records(None)?
        .into_iter()
        .map(|r| (r.id, r.base_revision))
        .collect();

    for folder in &imported.folders {
        let base_rev = existing_ids.get(&folder.id).copied().unwrap_or(0);
        let row = encrypt_folder_row(&account, &vk, folder, base_rev, true)?;
        store.upsert_local_record(&row)?;
    }

    for item in &imported.items {
        let base_rev = existing_ids.get(&item.id).copied().unwrap_or(0);
        let row = encrypt_item_row(&account, &vk, item, base_rev, true)?;
        store.upsert_local_record(&row)?;
    }

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "imported_folders": imported.folders.len(),
                "imported_items": imported.items.len()
            }))?
        );
    } else {
        println!(
            "导入完成: {} 个文件夹，{} 个条目（已加密存入本地队列，运行 `zv sync` 同步至云端）。",
            imported.folders.len(),
            imported.items.len()
        );
    }
    Ok(())
}

pub fn cmd_export(store: &LocalStore, data_dir: &Path, args: ExportArgs) -> Result<()> {
    let (account, vk) = unlock_vault_key(store, data_dir, args.password.as_deref())?;
    let vault = load_all_decrypted(store, &account, &vk)?;
    let data = VaultExportData {
        exported_at: Utc::now(),
        folders: vault.folders.into_iter().map(|(_, f)| f).collect(),
        items: vault.items.into_iter().map(|(_, it)| it).collect(),
    };

    let output = match args.format {
        ExportFormat::Bitwarden => {
            eprintln!("警告: 正在导出未加密明文 Bitwarden JSON，请妥善保管并在迁移后及时安全清除。");
            export_bitwarden_json(&data)?
        }
        ExportFormat::Zerovault => {
            let need_confirm = args.backup_password.is_none()
                && !args.backup_password_stdin
                && std::env::var(ENV_BACKUP_PASSWORD).is_err();
            let bak_pw = obtain_backup_password(
                args.backup_password.as_deref(),
                args.backup_password_stdin,
                "请设置 .zvbak 加密备份密码: ",
                need_confirm,
            )?;
            export_zvbak(&data, &bak_pw, KdfParams::default_production(), KdfPolicy::Production)?
        }
    };

    write_file_atomic_0600(Path::new(&args.file), output.as_bytes())?;
    println!("导出成功: {}", args.file);
    Ok(())
}

const BLOCKED_ENV_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "ZV_",
    "BASH_FUNC_",
    "GLIBC_",
    "GCONV_",
    "HOSTALIASES",
    "_JAVA_",
    "JAVA_",
    "JDK_",
    "DOTNET_",
    "CORECLR_",
    "GIT_",
    "BUN_",
    "DENO_",
    "CARGO_",
    "NPM_CONFIG_",
    "CURL_",
    "PYTHON",
    "NODE_",
    "RUBY",
    "PERL",
    "OPENSSL_",
    "SSL_",
];

const BLOCKED_ENV_NAMES: &[&str] = &[
    "PATH",
    "IFS",
    "ENV",
    "BASH_ENV",
    "ZDOTDIR",
    "FPATH",
    "CDPATH",
    "SHELLOPTS",
    "PS4",
    "PROMPT_COMMAND",
    "_JAVA_OPTIONS",
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "NODE_OPTIONS",
    "NODE_PATH",
    "NODE_EXTRA_CA_CERTS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "WGETRC",
    "NETRC",
    "RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "RUSTC",
    "RUSTC_WRAPPER",
    "CC",
    "CXX",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5OPT",
    "PERL5LIB",
    "OPENSSL_CONF",
    "OPENSSL_ENGINES",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "SSH_ASKPASS",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "HOME",
    "SHELL",
    "USER",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
];

/// P0 (AUD-01): 严格校验待注入子进程的环境变量名，拒绝非法标识符及可劫持动态链接/解释器/ZeroVault 的高危变量
fn validate_injected_env_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        bail!("环境变量名长度必须在 1..=128 之间: '{name}'");
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes[1..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        bail!("环境变量名不符合 POSIX 标识符规范: '{name}'");
    }
    let upper = name.to_ascii_uppercase();
    if BLOCKED_ENV_PREFIXES.iter().any(|p| upper.starts_with(p))
        || BLOCKED_ENV_NAMES.contains(&upper.as_str())
    {
        bail!("安全策略禁止通过 `zv env run` 注入高危环境变量: '{name}'");
    }
    Ok(())
}

pub fn cmd_env_run(store: &LocalStore, data_dir: &Path, args: EnvRunArgs) -> Result<()> {
    let (account, vk) = unlock_vault_key(store, data_dir, args.password.as_deref())?;
    let vault = load_all_decrypted(store, &account, &vk)?;
    let (_, item) = find_item(&vault.items, &args.item, false)?;

    let mut cmd = Command::new(&args.command[0]);
    if args.command.len() > 1 {
        cmd.args(&args.command[1..]);
    }

    // P0 (AUD-01): 剥离全部父进程 ZV_* 上下文变量，彻底防止子进程越权读取 ZV_SESSION / ZV_MASTER_PASSWORD 等秘密
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().to_ascii_uppercase().starts_with("ZV_") {
            cmd.env_remove(&k);
        }
    }

    let allowlist: Vec<String> = args
        .only
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    match &item.data {
        ItemData::ApiKey { env, .. } => {
            for e in env {
                if !allowlist.is_empty() && !allowlist.iter().any(|allowed| allowed == &e.key) {
                    continue;
                }
                validate_injected_env_name(&e.key)?;
                cmd.env(&e.key, &e.value);
            }
        }
        ItemData::Login {
            username,
            password,
            totp,
            ..
        } => {
            if let Some(u) = username {
                if allowlist.is_empty() || allowlist.iter().any(|a| a == "ZV_USERNAME") {
                    cmd.env("ZV_USERNAME", u);
                }
            }
            if let Some(p) = password {
                if allowlist.is_empty() || allowlist.iter().any(|a| a == "ZV_PASSWORD") {
                    cmd.env("ZV_PASSWORD", p);
                }
            }
            if let Some(t) = totp {
                if allowlist.is_empty() || allowlist.iter().any(|a| a == "ZV_TOTP_SECRET") {
                    cmd.env("ZV_TOTP_SECRET", t);
                }
            }
        }
        _ => bail!("`zv env run` 仅支持 ApiKey 或 Login 类型条目"),
    }

    let status = cmd.status()?;
    std::process::exit(status.code().unwrap_or(1));
}
