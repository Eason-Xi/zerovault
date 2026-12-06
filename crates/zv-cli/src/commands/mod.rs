pub mod auth;
pub mod sync;
pub mod tools;
pub mod vault;

use std::path::Path;

use anyhow::{anyhow, bail, Result};
use uuid::Uuid;
use zeroize::Zeroizing;
use zv_core::crypto::{
    decrypt_vault_record, derive_login_material, encrypt_vault_record,
    unwrap_vault_key_with_master, CipherEnvelope, KdfPolicy, VaultKey,
};
use zv_core::models::{Folder, RecordScope, VaultItem};

use crate::session::load_vault_key_from_session;
use crate::store::{AccountRow, LocalRecordRow, LocalStore};

pub const ENV_MASTER_PASSWORD: &str = "ZV_MASTER_PASSWORD";
pub const ENV_BACKUP_PASSWORD: &str = "ZV_BACKUP_PASSWORD";
pub const ENV_RECOVERY_KEY: &str = "ZV_RECOVERY_KEY";

fn read_stdin_secret(label: &str) -> Result<Zeroizing<String>> {
    use std::io::Read;
    let mut buf = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut buf)?;
    let trimmed = buf.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        bail!("{label} 不能为空");
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

#[allow(clippy::too_many_arguments)]
pub fn obtain_secret_value(
    cli_opt: Option<&str>,
    cli_flag: &str,
    from_stdin: bool,
    env_key: Option<&str>,
    prompt: &str,
    confirm: bool,
    label: &str,
    trim_whitespace: bool,
) -> Result<Zeroizing<String>> {
    let normalize = |raw: &str| -> Result<Zeroizing<String>> {
        let val = if trim_whitespace { raw.trim() } else { raw };
        if val.is_empty() {
            bail!("{label} 不能为空");
        }
        Ok(Zeroizing::new(val.to_string()))
    };

    if let Some(p) = cli_opt {
        eprintln!(
            "警告: 通过命令行参数 {cli_flag} 传入{label}会暴露在进程列表与 Shell 历史中，建议改用交互输入、--*-stdin 或环境变量。"
        );
        return normalize(p);
    }
    if from_stdin {
        let s = read_stdin_secret(label)?;
        return normalize(&s);
    }
    if let Some(env_name) = env_key {
        if let Ok(env_p) = std::env::var(env_name) {
            if !env_p.is_empty() {
                return normalize(&env_p);
            }
        }
    }

    let first = Zeroizing::new(rpassword::prompt_password(prompt)?);
    let checked = normalize(&first)?;
    if confirm {
        let second =
            Zeroizing::new(rpassword::prompt_password(format!("请再次确认{label}: "))?);
        let second_norm = normalize(&second)?;
        if checked.as_str() != second_norm.as_str() {
            bail!("两次输入的{label}不一致");
        }
    }
    Ok(checked)
}

/// 获取主密码（优先级：命令行参数 -> `--password-stdin` -> `ZV_MASTER_PASSWORD` -> 终端交互无回显输入）
pub fn obtain_password(
    cli_opt: Option<&str>,
    from_stdin: bool,
    prompt: &str,
    confirm: bool,
) -> Result<Zeroizing<String>> {
    obtain_secret_value(
        cli_opt,
        "--password",
        from_stdin,
        Some(ENV_MASTER_PASSWORD),
        prompt,
        confirm,
        "主密码",
        false,
    )
}

/// 获取 `.zvbak` 独立备份密码（优先级：`--backup-password` -> `--backup-password-stdin` -> `ZV_BACKUP_PASSWORD` -> 交互无回显输入；严禁静默回退 `ZV_MASTER_PASSWORD`）
pub fn obtain_backup_password(
    cli_opt: Option<&str>,
    from_stdin: bool,
    prompt: &str,
    confirm: bool,
) -> Result<Zeroizing<String>> {
    obtain_secret_value(
        cli_opt,
        "--backup-password",
        from_stdin,
        Some(ENV_BACKUP_PASSWORD),
        prompt,
        confirm,
        "备份密码",
        false,
    )
}

/// 获取恢复码（优先级：`--recovery-key` -> `--recovery-key-file` -> `--recovery-key-stdin` -> `ZV_RECOVERY_KEY` -> 交互无回显输入）
pub fn obtain_recovery_key(
    cli_opt: Option<&str>,
    file_opt: Option<&str>,
    from_stdin: bool,
) -> Result<Zeroizing<String>> {
    if cli_opt.is_some() {
        return obtain_secret_value(
            cli_opt,
            "--recovery-key",
            false,
            None,
            "请输入恢复码 (ZV1-...): ",
            false,
            "恢复码",
            true,
        );
    }
    if let Some(path) = file_opt {
        let content = Zeroizing::new(std::fs::read_to_string(path)?);
        let trimmed = content.trim();
        if trimmed.is_empty() {
            bail!("恢复码文件 '{path}' 内容为空");
        }
        return Ok(Zeroizing::new(trimmed.to_string()));
    }
    obtain_secret_value(
        None,
        "--recovery-key",
        from_stdin,
        Some(ENV_RECOVERY_KEY),
        "请输入恢复码 (ZV1-...): ",
        false,
        "恢复码",
        true,
    )
}

/// 解析或获取服务端地址（命令行覆盖 -> 本地配置/已登录账户）
pub fn resolve_server_url(store: &LocalStore, cli_server: Option<&str>) -> Result<String> {
    if let Some(url) = cli_server {
        let trimmed = url.trim().trim_end_matches('/').to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    store.get_server_url()?.ok_or_else(|| {
        anyhow!("未配置服务端地址，请传入 `--server <url>` 或先运行 `zv init --server <url>`")
    })
}

/// 获取当前已解锁的 VaultKey（优先复用 `ZV_SESSION` + `session.enc`，否则交互/环境变量派生产生）
pub fn unlock_vault_key(
    store: &LocalStore,
    data_dir: &Path,
    cli_pw: Option<&str>,
) -> Result<(AccountRow, VaultKey)> {
    let account = store.require_account()?;
    if let Some(vk) = load_vault_key_from_session(data_dir, account.user_id)? {
        return Ok((account, vk));
    }

    let password = obtain_password(cli_pw, false, "请输入主密码解锁密码库: ", false)?;
    let mat = derive_login_material(
        &password,
        &account.kdf_salt,
        &account.kdf,
        KdfPolicy::Production,
    )?;
    let vk = unwrap_vault_key_with_master(
        account.user_id,
        &mat.master_wrap_key,
        &account.master_wrapped_vault_key,
    )?;
    Ok((account, vk))
}

/// 加密并构造本地持久化记录行
pub fn encrypt_item_row(
    account: &AccountRow,
    vk: &VaultKey,
    item: &VaultItem,
    base_revision: i64,
    dirty: bool,
) -> Result<LocalRecordRow> {
    let envelope = encrypt_vault_record(vk, account.user_id, item.id, RecordScope::Item, item)?;
    Ok(LocalRecordRow {
        id: item.id,
        record_scope: RecordScope::Item,
        revision: if dirty { 0 } else { base_revision },
        base_revision,
        deleted: item.deleted_at.is_some(),
        dirty,
        updated_at: item.updated_at,
        envelope,
    })
}

pub fn encrypt_folder_row(
    account: &AccountRow,
    vk: &VaultKey,
    folder: &Folder,
    base_revision: i64,
    dirty: bool,
) -> Result<LocalRecordRow> {
    let envelope =
        encrypt_vault_record(vk, account.user_id, folder.id, RecordScope::Folder, folder)?;
    Ok(LocalRecordRow {
        id: folder.id,
        record_scope: RecordScope::Folder,
        revision: if dirty { 0 } else { base_revision },
        base_revision,
        deleted: folder.deleted_at.is_some(),
        dirty,
        updated_at: folder.updated_at,
        envelope,
    })
}

pub struct DecryptedVault {
    pub folders: Vec<(LocalRecordRow, Folder)>,
    pub items: Vec<(LocalRecordRow, VaultItem)>,
}

/// 解密本地全部文件夹与条目
pub fn load_all_decrypted(
    store: &LocalStore,
    account: &AccountRow,
    vk: &VaultKey,
) -> Result<DecryptedVault> {
    let rows = store.list_local_records(None)?;
    let mut folders = Vec::new();
    let mut items = Vec::new();

    // AUD-24: 校验解密后明文 id 与信封 row.id 一致，且下游始终以明文 deleted_at 作为权威删除态
    for row in rows {
        match row.record_scope {
            RecordScope::Folder => {
                let folder: Folder = decrypt_vault_record(
                    vk,
                    account.user_id,
                    row.id,
                    RecordScope::Folder,
                    &row.envelope,
                )?;
                if folder.id != row.id {
                    bail!(
                        "本地加密文件夹记录 {} 的明文 ID ({}) 不一致",
                        row.id,
                        folder.id
                    );
                }
                folders.push((row, folder));
            }
            RecordScope::Item => {
                let item: VaultItem = decrypt_vault_record(
                    vk,
                    account.user_id,
                    row.id,
                    RecordScope::Item,
                    &row.envelope,
                )?;
                if item.id != row.id {
                    bail!(
                        "本地加密条目记录 {} 的明文 ID ({}) 不一致",
                        row.id,
                        item.id
                    );
                }
                items.push((row, item));
            }
        }
    }

    Ok(DecryptedVault { folders, items })
}

/// 按 UUID 或名称（精确优先，其次不区分大小写）查找单个条目
pub fn find_item<'a>(
    items: &'a [(LocalRecordRow, VaultItem)],
    target: &str,
    include_deleted: bool,
) -> Result<&'a (LocalRecordRow, VaultItem)> {
    let trimmed = target.trim();
    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        if let Some(found) = items
            .iter()
            .find(|(_, it)| it.id == uuid && (include_deleted || it.deleted_at.is_none()))
        {
            return Ok(found);
        }
        bail!("未找到 ID 为 {uuid} 的条目");
    }

    let exact: Vec<_> = items
        .iter()
        .filter(|(_, it)| (include_deleted || it.deleted_at.is_none()) && it.name == trimmed)
        .collect();
    if exact.len() == 1 {
        return Ok(exact[0]);
    }
    if exact.len() > 1 {
        let ids: Vec<String> = exact.iter().map(|(_, it)| it.id.to_string()).collect();
        bail!(
            "存在多个同名条目 '{}'，请改用精确 UUID 指定: {}",
            trimmed,
            ids.join(", ")
        );
    }

    let ci: Vec<_> = items
        .iter()
        .filter(|(_, it)| {
            (include_deleted || it.deleted_at.is_none()) && it.name.eq_ignore_ascii_case(trimmed)
        })
        .collect();
    if ci.len() == 1 {
        return Ok(ci[0]);
    }
    if ci.len() > 1 {
        let ids: Vec<String> = ci.iter().map(|(_, it)| it.id.to_string()).collect();
        bail!(
            "存在多个名称匹配的条目 '{}'，请改用精确 UUID 指定: {}",
            trimmed,
            ids.join(", ")
        );
    }

    bail!("未找到名为 '{trimmed}' 的条目")
}

#[allow(dead_code)]
fn _unused(_: CipherEnvelope) {}
