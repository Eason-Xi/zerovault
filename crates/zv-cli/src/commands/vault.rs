use std::path::Path;

use anyhow::{bail, Result};
use chrono::Utc;
use serde_json::json;
use zv_core::models::{
    EnvEntry, Folder, ItemData, LoginUri, PasswordHistoryEntry, VaultItem,
};

use crate::cli::{
    AddArgs, EditArgs, GetArgs, ItemKindArg, ItemTargetArgs, ListArgs, SearchArgs,
};
use crate::commands::{
    encrypt_folder_row, encrypt_item_row, find_item, load_all_decrypted, unlock_vault_key,
};
use crate::store::LocalStore;

fn parse_env_pairs(raw_pairs: &[String]) -> Result<Vec<EnvEntry>> {
    let mut entries = Vec::with_capacity(raw_pairs.len());
    for pair in raw_pairs {
        let Some((k, v)) = pair.split_once('=') else {
            bail!("--env 参数必须为 KEY=VALUE 格式，收到 '{pair}'");
        };
        let key = k.trim();
        if key.is_empty() {
            bail!("--env 键名不能为空");
        }
        entries.push(EnvEntry {
            key: key.to_string(),
            value: v.to_string(),
            description: None,
        });
    }
    Ok(entries)
}

fn kind_matches(item: &VaultItem, arg: ItemKindArg) -> bool {
    matches!(
        (&item.data, arg),
        (ItemData::Login { .. }, ItemKindArg::Login)
            | (ItemData::SecureNote { .. }, ItemKindArg::SecureNote)
            | (ItemData::Card { .. }, ItemKindArg::Card)
            | (ItemData::Identity { .. }, ItemKindArg::Identity)
            | (ItemData::SshKey { .. }, ItemKindArg::SshKey)
            | (ItemData::ApiKey { .. }, ItemKindArg::ApiKey)
    )
}

pub fn cmd_list(store: &LocalStore, data_dir: &Path, args: ListArgs) -> Result<()> {
    let (account, vk) = unlock_vault_key(store, data_dir, None)?;
    let vault = load_all_decrypted(store, &account, &vk)?;
    let folders = &vault.folders;
    let items = &vault.items;

    let folder_filter_id = if let Some(ref fname) = args.folder {
        folders
            .iter()
            .find(|(_, f)| {
                f.deleted_at.is_none()
                    && (f.id.to_string() == fname.trim()
                        || f.name.eq_ignore_ascii_case(fname.trim()))
            })
            .map(|(_, f)| f.id)
    } else {
        None
    };

    let filtered: Vec<&VaultItem> = items
        .iter()
        .map(|(_, it)| it)
        .filter(|it| args.include_deleted || it.deleted_at.is_none())
        .filter(|it| args.item_type.is_none_or(|k| kind_matches(it, k)))
        .filter(|it| {
            if args.folder.is_some() {
                folder_filter_id.is_some() && it.folder_id == folder_filter_id
            } else {
                true
            }
        })
        .collect();

    if args.json {
        println!("{}", serde_json::to_string_pretty(&filtered)?);
    } else if filtered.is_empty() {
        println!("暂无匹配的密码库条目。");
    } else {
        for it in filtered {
            let mark = if it.deleted_at.is_some() { " [deleted]" } else { "" };
            println!("[{}] {} ({}){mark}", it.id, it.name, it.kind());
        }
    }
    Ok(())
}

pub fn cmd_search(store: &LocalStore, data_dir: &Path, args: SearchArgs) -> Result<()> {
    let (account, vk) = unlock_vault_key(store, data_dir, None)?;
    let vault = load_all_decrypted(store, &account, &vk)?;
    let items = &vault.items;
    let q = args.query.trim().to_lowercase();

    let matched: Vec<&VaultItem> = items
        .iter()
        .map(|(_, it)| it)
        .filter(|it| it.deleted_at.is_none())
        .filter(|it| {
            if it.name.to_lowercase().contains(&q)
                || it.tags.iter().any(|t| t.to_lowercase().contains(&q))
                || it.notes.as_deref().unwrap_or("").to_lowercase().contains(&q)
            {
                return true;
            }
            match &it.data {
                ItemData::Login { username, uris, .. } => {
                    username.as_deref().unwrap_or("").to_lowercase().contains(&q)
                        || uris.iter().any(|u| u.uri.to_lowercase().contains(&q))
                }
                ItemData::ApiKey { service, env } => {
                    service.as_deref().unwrap_or("").to_lowercase().contains(&q)
                        || env.iter().any(|e| e.key.to_lowercase().contains(&q))
                }
                _ => false,
            }
        })
        .collect();

    if args.json {
        println!("{}", serde_json::to_string_pretty(&matched)?);
    } else if matched.is_empty() {
        println!("未搜索到与 '{}' 匹配的条目。", args.query);
    } else {
        for it in matched {
            println!("[{}] {} ({})", it.id, it.name, it.kind());
        }
    }
    Ok(())
}

pub fn cmd_get(store: &LocalStore, data_dir: &Path, args: GetArgs) -> Result<()> {
    let (account, vk) = unlock_vault_key(store, data_dir, args.password.as_deref())?;
    let vault = load_all_decrypted(store, &account, &vk)?;
    let (_, item) = find_item(&vault.items, &args.target, false)?;

    if let Some(ref field) = args.field {
        let val = extract_field(item, field)?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&json!({ field: val }))?);
        } else {
            println!("{val}");
        }
        return Ok(());
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(item)?);
    } else {
        println!("ID:   {}", item.id);
        println!("名称: {}", item.name);
        println!("类型: {}", item.kind());
        match &item.data {
            ItemData::Login {
                username,
                password,
                uris,
                totp,
                ..
            } => {
                if let Some(u) = username {
                    println!("用户名: {u}");
                }
                if let Some(p) = password {
                    println!("密码:   {p}");
                }
                for u in uris {
                    println!("URI:    {}", u.uri);
                }
                if let Some(t) = totp {
                    println!("TOTP:   {t}");
                }
            }
            ItemData::SecureNote { content } => println!("正文:\n{content}"),
            ItemData::ApiKey { service, env } => {
                if let Some(s) = service {
                    println!("服务:   {s}");
                }
                for e in env {
                    println!("ENV:    {}={}", e.key, e.value);
                }
            }
            ItemData::Card {
                cardholder_name,
                number,
                exp_month,
                exp_year,
                ..
            } => {
                println!("持卡人: {}", cardholder_name.as_deref().unwrap_or("-"));
                println!("卡号:   {}", number.as_deref().unwrap_or("-"));
                println!(
                    "有效期: {}/{}",
                    exp_month.as_deref().unwrap_or("--"),
                    exp_year.as_deref().unwrap_or("----")
                );
            }
            ItemData::Identity { email, phone, .. } => {
                println!("邮箱: {}", email.as_deref().unwrap_or("-"));
                println!("电话: {}", phone.as_deref().unwrap_or("-"));
            }
            ItemData::SshKey {
                public_key,
                fingerprint,
                ..
            } => {
                println!("指纹: {}", fingerprint.as_deref().unwrap_or("-"));
                println!("公钥: {public_key}");
            }
        }
        if let Some(notes) = &item.notes {
            println!("备注: {notes}");
        }
    }
    Ok(())
}

fn extract_field(item: &VaultItem, field: &str) -> Result<String> {
    let key = field.trim();
    if key.eq_ignore_ascii_case("notes") {
        return item
            .notes
            .clone()
            .ok_or_else(|| anyhow::anyhow!("条目没有 notes 字段"));
    }
    if let Some(cf) = item.custom_fields.iter().find(|f| f.name == key) {
        return Ok(cf.value.clone());
    }
    match &item.data {
        ItemData::Login {
            username,
            password,
            totp,
            uris,
            ..
        } => match key.to_ascii_lowercase().as_str() {
            "username" => username.clone().ok_or_else(|| anyhow::anyhow!("无 username 字段")),
            "password" => password.clone().ok_or_else(|| anyhow::anyhow!("无 password 字段")),
            "totp" => totp.clone().ok_or_else(|| anyhow::anyhow!("无 totp 字段")),
            "uri" => uris
                .first()
                .map(|u| u.uri.clone())
                .ok_or_else(|| anyhow::anyhow!("无 uri 字段")),
            _ => bail!("Login 条目中未找到字段 '{key}'"),
        },
        ItemData::SecureNote { content } if key.eq_ignore_ascii_case("content") => {
            Ok(content.clone())
        }
        ItemData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => match key.to_ascii_lowercase().as_str() {
            "cardholder_name" => cardholder_name
                .clone()
                .ok_or_else(|| anyhow::anyhow!("无 cardholder_name 字段")),
            "number" => number.clone().ok_or_else(|| anyhow::anyhow!("无 number 字段")),
            "brand" => brand.clone().ok_or_else(|| anyhow::anyhow!("无 brand 字段")),
            "exp_month" => exp_month
                .clone()
                .ok_or_else(|| anyhow::anyhow!("无 exp_month 字段")),
            "exp_year" => exp_year
                .clone()
                .ok_or_else(|| anyhow::anyhow!("无 exp_year 字段")),
            "code" => code.clone().ok_or_else(|| anyhow::anyhow!("无 code 字段")),
            _ => bail!("Card 条目中未找到字段 '{key}'"),
        },
        ItemData::SshKey {
            private_key,
            public_key,
            fingerprint,
            passphrase,
        } => match key.to_ascii_lowercase().as_str() {
            "private_key" => Ok(private_key.clone()),
            "public_key" => Ok(public_key.clone()),
            "fingerprint" => fingerprint
                .clone()
                .ok_or_else(|| anyhow::anyhow!("无 fingerprint 字段")),
            "passphrase" => passphrase
                .clone()
                .ok_or_else(|| anyhow::anyhow!("无 passphrase 字段")),
            _ => bail!("SshKey 条目中未找到字段 '{key}'"),
        },
        ItemData::ApiKey { env, service } => {
            if key.eq_ignore_ascii_case("service") {
                return service
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("无 service 字段"));
            }
            env.iter()
                .find(|e| e.key == key)
                .map(|e| e.value.clone())
                .ok_or_else(|| anyhow::anyhow!("ApiKey 中未找到环境变量 '{key}'"))
        }
        _ => bail!("未找到字段 '{key}'"),
    }
}

pub fn cmd_add(store: &LocalStore, data_dir: &Path, args: AddArgs) -> Result<()> {
    let (account, vk) = unlock_vault_key(store, data_dir, args.password.as_deref())?;
    let vault = load_all_decrypted(store, &account, &vk)?;
    let folders = &vault.folders;
    let now = Utc::now();

    let folder_id = if let Some(ref folder_name) = args.folder {
        let trimmed = folder_name.trim();
        if let Some((_, existing)) = folders.iter().find(|(_, f)| {
            f.deleted_at.is_none()
                && (f.id.to_string() == trimmed || f.name.eq_ignore_ascii_case(trimmed))
        }) {
            Some(existing.id)
        } else {
            let new_folder = Folder::new(trimmed, now);
            let fid = new_folder.id;
            let row = encrypt_folder_row(&account, &vk, &new_folder, 0, true)?;
            store.upsert_local_record(&row)?;
            Some(fid)
        }
    } else {
        None
    };

    let data = match args.item_type {
        ItemKindArg::Login => ItemData::Login {
            username: args.username,
            password: args.item_password,
            uris: args
                .uris
                .into_iter()
                .map(|uri| LoginUri {
                    uri,
                    match_mode: None,
                })
                .collect(),
            totp: args.totp,
            password_history: Vec::new(),
        },
        ItemKindArg::SecureNote => ItemData::SecureNote {
            content: args.content.unwrap_or_default(),
        },
        ItemKindArg::Card => ItemData::Card {
            cardholder_name: args.cardholder_name,
            number: args.card_number,
            brand: args.card_brand,
            exp_month: args.exp_month,
            exp_year: args.exp_year,
            code: args.card_code,
        },
        ItemKindArg::Identity => ItemData::Identity {
            title: None,
            first_name: None,
            middle_name: None,
            last_name: None,
            username: args.username,
            company: None,
            email: None,
            phone: None,
            address1: None,
            address2: None,
            city: None,
            state: None,
            postal_code: None,
            country: None,
            ssn: None,
            passport_number: None,
            license_number: None,
        },
        ItemKindArg::SshKey => ItemData::SshKey {
            private_key: args.private_key.unwrap_or_default(),
            public_key: args.public_key.unwrap_or_default(),
            fingerprint: None,
            passphrase: args.item_password,
        },
        ItemKindArg::ApiKey => ItemData::ApiKey {
            service: args.service,
            env: parse_env_pairs(&args.env_entries)?,
        },
    };

    let mut item = VaultItem::new(args.name, data, now);
    item.folder_id = folder_id;
    item.notes = args.notes;
    item.tags = args.tags;
    item.favorite = args.favorite;

    let row = encrypt_item_row(&account, &vk, &item, 0, true)?;
    store.upsert_local_record(&row)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&item)?);
    } else {
        println!("已添加本地加密条目: [{}] {}", item.id, item.name);
    }
    Ok(())
}

pub fn cmd_edit(store: &LocalStore, data_dir: &Path, args: EditArgs) -> Result<()> {
    let (account, vk) = unlock_vault_key(store, data_dir, args.password.as_deref())?;
    let vault = load_all_decrypted(store, &account, &vk)?;
    let (row, existing) = find_item(&vault.items, &args.target, false)?;

    let mut item = existing.clone();
    let now = Utc::now();

    if let Some(name) = args.name {
        item.name = name;
    }
    if let Some(notes) = args.notes {
        item.notes = Some(notes);
    }
    if let Some(fav) = args.favorite {
        item.favorite = fav;
    }

    match &mut item.data {
        ItemData::Login {
            username,
            password,
            uris,
            totp,
            password_history,
        } => {
            if let Some(u) = args.username {
                *username = Some(u);
            }
            if let Some(new_pw) = args.item_password {
                if let Some(old_pw) = password.take() {
                    if old_pw != new_pw {
                        password_history.push(PasswordHistoryEntry {
                            password: old_pw,
                            changed_at: now,
                        });
                    }
                }
                *password = Some(new_pw);
            }
            for u in args.add_uris {
                uris.push(LoginUri {
                    uri: u,
                    match_mode: None,
                });
            }
            if let Some(t) = args.totp {
                *totp = Some(t);
            }
        }
        ItemData::SecureNote { content } => {
            if let Some(c) = args.content {
                *content = c;
            }
        }
        ItemData::ApiKey { env, .. } if !args.env_entries.is_empty() => {
            let parsed = parse_env_pairs(&args.env_entries)?;
            for entry in parsed {
                if let Some(ex) = env.iter_mut().find(|e| e.key == entry.key) {
                    ex.value = entry.value;
                } else {
                    env.push(entry);
                }
            }
        }
        _ => {}
    }

    item.updated_at = now;
    let updated_row = encrypt_item_row(&account, &vk, &item, row.base_revision, true)?;
    store.upsert_local_record(&updated_row)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&item)?);
    } else {
        println!("已更新条目: [{}] {} (待同步)", item.id, item.name);
    }
    Ok(())
}

pub fn cmd_delete(store: &LocalStore, data_dir: &Path, args: ItemTargetArgs) -> Result<()> {
    let (account, vk) = unlock_vault_key(store, data_dir, args.password.as_deref())?;
    let vault = load_all_decrypted(store, &account, &vk)?;
    let (row, existing) = find_item(&vault.items, &args.target, false)?;

    let mut item = existing.clone();
    let now = Utc::now();
    item.deleted_at = Some(now);
    item.updated_at = now;

    let updated_row = encrypt_item_row(&account, &vk, &item, row.base_revision, true)?;
    store.upsert_local_record(&updated_row)?;
    println!("已软删除条目: [{}] {}", item.id, item.name);
    Ok(())
}

pub fn cmd_restore(store: &LocalStore, data_dir: &Path, args: ItemTargetArgs) -> Result<()> {
    let (account, vk) = unlock_vault_key(store, data_dir, args.password.as_deref())?;
    let vault = load_all_decrypted(store, &account, &vk)?;
    let (row, existing) = find_item(&vault.items, &args.target, true)?;

    let mut item = existing.clone();
    item.deleted_at = None;
    item.updated_at = Utc::now();

    let updated_row = encrypt_item_row(&account, &vk, &item, row.base_revision, true)?;
    store.upsert_local_record(&updated_row)?;
    println!("已恢复条目: [{}] {}", item.id, item.name);
    Ok(())
}
