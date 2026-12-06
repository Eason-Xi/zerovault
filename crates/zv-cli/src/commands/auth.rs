use std::path::Path;

use anyhow::Result;
use serde_json::json;
use zeroize::Zeroizing;
use zv_core::crypto::{
    derive_login_material, derive_recovery_material, prepare_registration,
    recover_and_reset_password, unwrap_vault_key_with_master, KdfParams, KdfPolicy,
};

use crate::cli::{
    InitArgs, LoginArgs, RecoverArgs, RegisterArgs, StatusArgs, UnlockArgs,
};
use crate::client::{ApiClient, RecoverCompleteReq};
use crate::commands::{obtain_password, resolve_server_url, unlock_vault_key};
use crate::session::{clear_session, create_session, load_vault_key_from_session};
use crate::store::{AccountRow, LocalStore};

pub fn cmd_init(store: &LocalStore, args: InitArgs) -> Result<()> {
    store.set_server_url(&args.server)?;
    println!("已保存同步服务端地址: {}", args.server.trim_end_matches('/'));
    Ok(())
}

pub async fn cmd_register(store: &mut LocalStore, args: RegisterArgs) -> Result<()> {
    let server_url = resolve_server_url(store, args.server.as_deref())?;
    let password = obtain_password(
        args.password.as_deref(),
        "请设置主密码: ",
        args.password.is_none() && std::env::var("ZV_MASTER_PASSWORD").is_err(),
    )?;

    let kdf = KdfParams::default_production();
    let out = prepare_registration(&args.email, &password, kdf, KdfPolicy::Production)?;

    let client = ApiClient::new(&server_url)?;
    let resp = client.register(&out.bundle, &args.device_name).await?;

    let account = AccountRow {
        server_url,
        user_id: out.bundle.user_id,
        email: out.bundle.email.clone(),
        device_id: resp.device_id,
        kdf: out.bundle.kdf,
        kdf_salt: out.bundle.kdf_salt,
        master_wrapped_vault_key: out.bundle.master_wrapped_vault_key,
        access_token: resp.access_token,
        refresh_token: resp.refresh_token,
        last_synced_revision: 0,
    };
    store.save_account(&account)?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "user_id": account.user_id,
                "email": account.email,
                "device_id": account.device_id,
                "recovery_key": out.recovery_key_formatted
            }))?
        );
    } else {
        println!("注册成功! 用户: {} ({})", account.email, account.user_id);
        println!("设备 ID: {}", account.device_id);
        println!();
        println!("重要提示：请立即离线抄录并妥善保管以下恢复码（仅此一次展示）：");
        println!("  {}", out.recovery_key_formatted);
    }
    Ok(())
}

pub async fn cmd_login(store: &mut LocalStore, args: LoginArgs) -> Result<()> {
    let server_url = resolve_server_url(store, args.server.as_deref())?;
    let email = zv_core::crypto::canonicalize_email(&args.email)?;
    let password = obtain_password(args.password.as_deref(), "请输入主密码: ", false)?;

    let client = ApiClient::new(&server_url)?;
    let pre = client.prelogin(&email).await?;
    let mat = derive_login_material(&password, &pre.kdf_salt, &pre.kdf, KdfPolicy::Production)?;
    let login_resp = client
        .login(&email, &mat.auth_verifier, &args.device_name)
        .await?;

    // 本地即刻校验能否用派生密钥解封 VaultKey
    let _vk = unwrap_vault_key_with_master(
        login_resp.user_id,
        &mat.master_wrap_key,
        &login_resp.master_wrapped_vault_key,
    )?;

    let account = AccountRow {
        server_url,
        user_id: login_resp.user_id,
        email: email.clone(),
        device_id: login_resp.device_id,
        kdf: login_resp.kdf,
        kdf_salt: login_resp.kdf_salt,
        master_wrapped_vault_key: login_resp.master_wrapped_vault_key,
        access_token: login_resp.access_token,
        refresh_token: login_resp.refresh_token,
        last_synced_revision: 0,
    };
    store.save_account(&account)?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "user_id": account.user_id,
                "email": account.email,
                "device_id": account.device_id
            }))?
        );
    } else {
        println!("登录成功: {} (设备 {})", account.email, account.device_id);
        println!("提示: 请运行 `zv sync` 拉取加密密码库，运行 `zv unlock` 开启快速会话。");
    }
    Ok(())
}

pub async fn cmd_logout(store: &LocalStore, data_dir: &Path) -> Result<()> {
    let account = store.require_account()?;
    let client = ApiClient::new(&account.server_url)?;
    let _ = client.logout(store).await;
    store.clear_tokens()?;
    clear_session(data_dir)?;
    println!("已退出登录并安全擦除本地临时会话。");
    Ok(())
}

pub fn cmd_status(store: &LocalStore, data_dir: &Path, args: StatusArgs) -> Result<()> {
    let server_url = store.get_server_url()?;
    let account = store.load_account()?;
    let unlocked = load_vault_key_from_session(data_dir)?.is_some();
    let dirty_count = store.list_dirty_records()?.len();
    let total_local = store.list_local_records(None)?.len();

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "server_url": server_url,
                "logged_in": account.as_ref().map(|a| !a.access_token.is_empty()).unwrap_or(false),
                "email": account.as_ref().map(|a| a.email.clone()),
                "user_id": account.as_ref().map(|a| a.user_id),
                "device_id": account.as_ref().map(|a| a.device_id),
                "last_synced_revision": account.as_ref().map(|a| a.last_synced_revision).unwrap_or(0),
                "unlocked": unlocked,
                "local_records": total_local,
                "dirty_records": dirty_count
            }))?
        );
    } else {
        println!("服务端地址: {}", server_url.as_deref().unwrap_or("未配置"));
        match account {
            Some(acc) => {
                println!("当前账户:   {} ({})", acc.email, acc.user_id);
                println!("设备 ID:    {}", acc.device_id);
                println!(
                    "在线令牌:   {}",
                    if acc.access_token.is_empty() {
                        "已退出"
                    } else {
                        "已登录"
                    }
                );
                println!("同步修订号: {}", acc.last_synced_revision);
            }
            None => println!("当前账户:   未登录"),
        }
        println!("会话状态:   {}", if unlocked { "已解锁" } else { "已锁定" });
        println!("本地缓存:   {total_local} 条记录（待推送变更 {dirty_count} 条）");
    }
    Ok(())
}

pub fn cmd_unlock(store: &LocalStore, data_dir: &Path, args: UnlockArgs) -> Result<()> {
    let (_acc, vk) = unlock_vault_key(store, data_dir, args.password.as_deref())?;
    let session_b64 = create_session(data_dir, &vk, args.ttl)?;
    if args.raw {
        println!("{session_b64}");
    } else {
        println!("解锁成功！请在当前 Shell 执行以下命令启用会话:");
        println!("export ZV_SESSION={session_b64}");
    }
    Ok(())
}

pub fn cmd_lock(data_dir: &Path) -> Result<()> {
    clear_session(data_dir)?;
    println!("已安全擦除本地临时会话，密码库已锁定。");
    Ok(())
}

pub async fn cmd_recover(store: &LocalStore, data_dir: &Path, args: RecoverArgs) -> Result<()> {
    let server_url = resolve_server_url(store, args.server.as_deref())?;
    let email = zv_core::crypto::canonicalize_email(&args.email)?;
    let new_pw = match args.new_password {
        Some(p) => Zeroizing::new(p),
        None => obtain_password(None, "请输入新的主密码: ", true)?,
    };

    let (rec_auth, _) = derive_recovery_material(&args.recovery_key)?;
    let client = ApiClient::new(&server_url)?;
    let chal = client
        .recover_challenge(&email, &rec_auth.to_base64url())
        .await?;

    let kdf = KdfParams::default_production();
    let (payload, _vk) = recover_and_reset_password(
        chal.user_id,
        &args.recovery_key,
        &chal.recovery_wrapped_vault_key,
        &new_pw,
        kdf,
        KdfPolicy::Production,
    )?;

    client
        .recover_complete(&RecoverCompleteReq {
            email: &email,
            recovery_auth_verifier: &payload.recovery_auth_verifier,
            new_kdf: &payload.new_kdf,
            new_kdf_salt: &payload.new_kdf_salt,
            new_auth_verifier: &payload.new_auth_verifier,
            new_master_wrapped_vault_key: &payload.new_master_wrapped_vault_key,
        })
        .await?;

    clear_session(data_dir)?;
    let _ = store.clear_tokens();

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "recovered": true,
                "email": email,
                "user_id": chal.user_id
            }))?
        );
    } else {
        println!("主密码重置成功！所有旧设备会话已撤销。");
        println!("请使用新主密码执行 `zv login --email {email}` 重新登录。");
    }
    Ok(())
}
