use std::path::Path;

use anyhow::{bail, Result};
use serde_json::json;
use zv_core::crypto::{
    derive_login_material, derive_recovery_material, prepare_registration,
    recover_and_reset_password, recover_and_rotate_recovery_key, unwrap_vault_key_with_master,
    KdfParams, KdfPolicy,
};

use crate::cli::{
    InitArgs, LoginArgs, RecoverArgs, RegisterArgs, StatusArgs, UnlockArgs,
};
use crate::client::{validate_server_url, ApiClient, RecoverCompleteReq};
use crate::commands::{
    obtain_password, obtain_recovery_key, obtain_secret_value, resolve_server_url,
    ENV_MASTER_PASSWORD,
};
use crate::session::{clear_session, create_session, load_vault_key_from_session};
use crate::store::{AccountRow, LocalStore};

pub fn cmd_init(store: &LocalStore, args: InitArgs, allow_insecure_http: bool) -> Result<()> {
    let clean = validate_server_url(&args.server, allow_insecure_http)?;
    store.set_server_url(&clean)?;
    println!("已保存同步服务端地址: {clean}");
    Ok(())
}

pub async fn cmd_register(
    store: &mut LocalStore,
    data_dir: &Path,
    args: RegisterArgs,
    allow_insecure_http: bool,
) -> Result<()> {
    if store.load_account()?.is_some() && store.count_dirty_records()? > 0 && !args.force {
        bail!("当前本地账户存在未同步的离线变更，请先执行 `zv sync`，或传入 `--force` 确认丢弃旧缓存");
    }

    let server_url = resolve_server_url(store, args.server.as_deref())?;
    let client = ApiClient::new(&server_url, allow_insecure_http)?;
    let need_confirm = args.password.is_none()
        && !args.password_stdin
        && std::env::var(ENV_MASTER_PASSWORD).is_err();
    let password = obtain_password(
        args.password.as_deref(),
        args.password_stdin,
        "请设置主密码: ",
        need_confirm,
    )?;

    let kdf = KdfParams::default_production();
    let out = prepare_registration(&args.email, &password, kdf, KdfPolicy::Production)?;
    let reg_code = args
        .registration_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let resp = client
        .register(&out.bundle, reg_code, &args.device_name)
        .await?;

    clear_session(data_dir)?;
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
    store.save_account(&account, true)?;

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

pub async fn cmd_login(
    store: &mut LocalStore,
    data_dir: &Path,
    args: LoginArgs,
    allow_insecure_http: bool,
) -> Result<()> {
    let existing = store.load_account()?;
    let server_url = resolve_server_url(store, args.server.as_deref())?;
    let email = zv_core::crypto::canonicalize_email(&args.email)?;
    let password = obtain_password(
        args.password.as_deref(),
        args.password_stdin,
        "请输入主密码: ",
        false,
    )?;

    let client = ApiClient::new(&server_url, allow_insecure_http)?;
    let pre = client.prelogin(&email).await?;
    let mat = derive_login_material(&password, &pre.kdf_salt, &pre.kdf, KdfPolicy::Production)?;
    let login_resp = client
        .login(&email, &mat.auth_verifier, &args.device_name)
        .await?;

    let switching = existing
        .as_ref()
        .is_some_and(|a| a.user_id != login_resp.user_id);
    if switching && store.count_dirty_records()? > 0 && !args.force {
        bail!("检测到切换账号且原本地账户存在未同步的离线变更，请先执行 `zv sync`，或传入 `--force` 确认丢弃旧缓存");
    }

    // 本地即刻校验能否用派生密钥解封 VaultKey
    let _vk = unwrap_vault_key_with_master(
        login_resp.user_id,
        &mat.master_wrap_key,
        &login_resp.master_wrapped_vault_key,
    )?;

    clear_session(data_dir)?;
    let preserved_revision = if switching {
        0
    } else {
        existing.as_ref().map(|a| a.last_synced_revision).unwrap_or(0)
    };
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
        last_synced_revision: preserved_revision,
    };
    store.save_account(&account, switching)?;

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
        println!("提示: 请运行 `zv sync` 拉取加密密码库，运行 `eval \"$(zv unlock --export)\"` 开启快速会话。");
    }
    Ok(())
}

pub async fn cmd_logout(
    store: &LocalStore,
    data_dir: &Path,
    allow_insecure_http: bool,
) -> Result<()> {
    let account = store.require_account()?;
    let client = ApiClient::new(&account.server_url, allow_insecure_http)?;
    let _ = client.logout(store).await;
    store.clear_tokens()?;
    clear_session(data_dir)?;
    println!("已退出登录并安全擦除本地临时会话。");
    Ok(())
}

pub fn cmd_status(store: &LocalStore, data_dir: &Path, args: StatusArgs) -> Result<()> {
    let server_url = store.get_server_url()?;
    let account = store.load_account()?;
    let unlocked = account
        .as_ref()
        .map(|acc| {
            load_vault_key_from_session(data_dir, acc.user_id)
                .unwrap_or(None)
                .is_some()
        })
        .unwrap_or(false);
    let dirty_count = store.count_dirty_records()?;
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
    let account = store.require_account()?;
    // 安全策略（NEW-08）：签发或刷新临时会话时必须重新验证主密码，禁止仅凭即将过期的旧 ZV_SESSION 无限免密续期
    let password = obtain_password(
        args.password.as_deref(),
        args.password_stdin,
        "请输入主密码解锁密码库: ",
        false,
    )?;
    let mat = zv_core::crypto::derive_login_material(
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

    let session_b64 = create_session(data_dir, account.user_id, &vk, args.ttl)?;
    if args.raw {
        println!("{session_b64}");
    } else if args.export {
        println!("export ZV_SESSION='{session_b64}'");
    } else {
        eprintln!("解锁成功！建议使用 eval \"$(zv unlock --export)\" 避免密钥落入 Shell 历史。");
        println!("export ZV_SESSION='{session_b64}'");
    }
    Ok(())
}

pub fn cmd_lock(data_dir: &Path) -> Result<()> {
    clear_session(data_dir)?;
    println!("已安全擦除本地临时会话，密码库已锁定。");
    Ok(())
}

pub async fn cmd_recover(
    store: &LocalStore,
    data_dir: &Path,
    args: RecoverArgs,
    allow_insecure_http: bool,
) -> Result<()> {
    let server_url = resolve_server_url(store, args.server.as_deref())?;
    let email = zv_core::crypto::canonicalize_email(&args.email)?;
    let recovery_key = obtain_recovery_key(
        args.recovery_key.as_deref(),
        args.recovery_key_file.as_deref(),
        args.recovery_key_stdin,
    )?;
    let new_pw = obtain_secret_value(
        args.new_password.as_deref(),
        "--new-password",
        args.new_password_stdin,
        None,
        "请输入新的主密码: ",
        args.new_password.is_none() && !args.new_password_stdin,
        "新主密码",
        false,
    )?;

    let (rec_auth, _) = derive_recovery_material(&recovery_key)?;
    let client = ApiClient::new(&server_url, allow_insecure_http)?;
    let chal = client
        .recover_challenge(&email, &rec_auth.to_base64url())
        .await?;

    let kdf = KdfParams::default_production();
    let (payload, new_recovery_formatted) = if args.rotate_recovery_key {
        let (p, _vk, rk) = recover_and_rotate_recovery_key(
            chal.user_id,
            &recovery_key,
            &chal.recovery_wrapped_vault_key,
            &new_pw,
            kdf,
            KdfPolicy::Production,
        )?;
        (p, Some(rk))
    } else {
        let (p, _vk) = recover_and_reset_password(
            chal.user_id,
            &recovery_key,
            &chal.recovery_wrapped_vault_key,
            &new_pw,
            kdf,
            KdfPolicy::Production,
        )?;
        (p, None)
    };

    client
        .recover_complete(&RecoverCompleteReq {
            email: &email,
            recovery_auth_verifier: &payload.recovery_auth_verifier,
            new_kdf: &payload.new_kdf,
            new_kdf_salt: &payload.new_kdf_salt,
            new_auth_verifier: &payload.new_auth_verifier,
            new_master_wrapped_vault_key: &payload.new_master_wrapped_vault_key,
            new_recovery_auth_verifier: payload.new_recovery_auth_verifier.as_deref(),
            new_recovery_wrapped_vault_key: payload.new_recovery_wrapped_vault_key.as_ref(),
        })
        .await?;

    clear_session(data_dir)?;
    let _ = store.clear_tokens();

    if args.json {
        let mut out_val = json!({
            "recovered": true,
            "email": email,
            "user_id": chal.user_id
        });
        if let Some(new_rk) = &new_recovery_formatted {
            out_val["new_recovery_key"] = json!(new_rk);
        }
        println!("{}", serde_json::to_string_pretty(&out_val)?);
    } else {
        println!("主密码重置成功！所有旧设备会话已撤销。");
        if let Some(new_rk) = &new_recovery_formatted {
            println!();
            println!("重要提示：旧恢复码已作废，请立即离线保存以下新恢复码（仅此一次展示）：");
            println!("  {new_rk}");
            println!();
        }
        println!("请使用新主密码执行 `zv login --email {email}` 重新登录。");
    }
    Ok(())
}
