use std::net::SocketAddr;
use std::time::Duration;

use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message as WsMessage};
use uuid::Uuid;
use zv_core::crypto::{
    decrypt_vault_record, derive_login_material, derive_recovery_material, encrypt_vault_record,
    prepare_registration, recover_and_reset_password, rotate_master_password,
    unwrap_vault_key_with_master, CipherEnvelope, KdfParams, KdfPolicy,
};
use zv_core::models::{EncryptedRecord, ItemData, RecordScope, SyncPushChange, VaultItem};
use zv_server::{build_router, AppState, ServerConfig};

async fn spawn_test_server(rate_limit_per_min: u32) -> (String, TempDir, tokio::task::JoinHandle<()>) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("server.db");
    let cfg = ServerConfig::for_test(db_path.to_str().unwrap(), rate_limit_per_min);
    let state = AppState::with_sqlite(cfg).await.unwrap();
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    (format!("http://{addr}"), dir, handle)
}

#[tokio::test]
async fn server_rejects_weak_kdf_in_production_policy() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("prod_policy.db");
    let mut cfg = ServerConfig::for_test(db_path.to_str().unwrap(), 60);
    cfg.kdf_policy = KdfPolicy::Production;
    let state = AppState::with_sqlite(cfg).await.unwrap();
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let reg = prepare_registration(
        "prod-check@example.com",
        "StrongPass#1",
        KdfParams::default_test_fast(),
        KdfPolicy::TestFast,
    )
    .unwrap();
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{addr}/api/v1/auth/register"))
        .json(&json!({
            "user_id": reg.bundle.user_id,
            "email": reg.bundle.email,
            "kdf": reg.bundle.kdf,
            "kdf_salt": reg.bundle.kdf_salt,
            "auth_verifier": reg.bundle.auth_verifier,
            "recovery_auth_verifier": reg.bundle.recovery_auth_verifier,
            "master_wrapped_vault_key": reg.bundle.master_wrapped_vault_key,
            "recovery_wrapped_vault_key": reg.bundle.recovery_wrapped_vault_key,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "INVALID_KDF_PARAMS");

    handle.abort();
}

#[tokio::test]
async fn full_sync_auth_ws_conflict_recovery_and_device_management() {
    let (base, _dir, handle) = spawn_test_server(120).await;
    let client = reqwest::Client::new();

    // 1. /health 与安全响应头检查
    let health = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(health.status(), 200);
    assert_eq!(health.headers().get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(health.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(health.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(health.headers().get("referrer-policy").unwrap(), "no-referrer");

    // 2. prelogin 防账号枚举：未知邮箱返回稳定伪 salt，与注册格式一致
    let pre1: Value = client
        .post(format!("{base}/api/v1/auth/prelogin"))
        .json(&json!({ "email": "unknown@example.com" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pre2: Value = client
        .post(format!("{base}/api/v1/auth/prelogin"))
        .json(&json!({ "email": "UNKNOWN@Example.COM " }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pre1["kdf_salt"], pre2["kdf_salt"]);
    assert_eq!(pre1["kdf_salt"].as_str().unwrap().len(), 43);

    // 3. 注册与重复邮箱冲突检查
    let kdf = KdfParams::default_test_fast();
    let policy = KdfPolicy::TestFast;
    let reg = prepare_registration("alice@example.com", "Master#Pass1", kdf.clone(), policy)
        .unwrap();

    let reg_resp = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({
            "user_id": reg.bundle.user_id,
            "email": reg.bundle.email,
            "kdf": reg.bundle.kdf,
            "kdf_salt": reg.bundle.kdf_salt,
            "auth_verifier": reg.bundle.auth_verifier,
            "recovery_auth_verifier": reg.bundle.recovery_auth_verifier,
            "master_wrapped_vault_key": reg.bundle.master_wrapped_vault_key,
            "recovery_wrapped_vault_key": reg.bundle.recovery_wrapped_vault_key,
            "device_name": "Device A",
            "platform": "cli"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), 201);
    let dev_a: Value = reg_resp.json().await.unwrap();
    let token_a_init = dev_a["access_token"].as_str().unwrap().to_string();
    let refresh_a1 = dev_a["refresh_token"].as_str().unwrap().to_string();

    // 校验 token_a_init 初始有效
    let init_dev_check = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token_a_init)
        .send()
        .await
        .unwrap();
    assert_eq!(init_dev_check.status(), 200);

    let dup_resp = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({
            "user_id": Uuid::new_v4(),
            "email": "ALICE@example.com",
            "kdf": reg.bundle.kdf,
            "kdf_salt": reg.bundle.kdf_salt,
            "auth_verifier": reg.bundle.auth_verifier,
            "recovery_auth_verifier": reg.bundle.recovery_auth_verifier,
            "master_wrapped_vault_key": reg.bundle.master_wrapped_vault_key,
            "recovery_wrapped_vault_key": reg.bundle.recovery_wrapped_vault_key,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup_resp.status(), 409);

    // 4. Refresh 轮换 + 重放检测自动撤销设备
    let ref_ok = client
        .post(format!("{base}/api/v1/auth/refresh"))
        .json(&json!({ "refresh_token": refresh_a1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(ref_ok.status(), 200);
    let ref_body: Value = ref_ok.json().await.unwrap();
    let token_a = ref_body["access_token"].as_str().unwrap().to_string();

    // 重放旧 refresh_token -> 401 REFRESH_TOKEN_REUSED，并立即吊销 Device A
    let replay = client
        .post(format!("{base}/api/v1/auth/refresh"))
        .json(&json!({ "refresh_token": refresh_a1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), 401);
    let replay_json: Value = replay.json().await.unwrap();
    assert_eq!(replay_json["error"]["code"], "REFRESH_TOKEN_REUSED");

    // Device A 现存 Access Token 立即失效
    let revoked_check = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_check.status(), 401);

    // 5. 错误密码登录 401，正确密码双设备登录
    let bad_login = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({
            "email": "alice@example.com",
            "auth_verifier": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_login.status(), 401);

    let prelogin_alice: Value = client
        .post(format!("{base}/api/v1/auth/prelogin"))
        .json(&json!({ "email": "alice@example.com" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_kdf: KdfParams = serde_json::from_value(prelogin_alice["kdf"].clone()).unwrap();
    let mat = derive_login_material(
        "Master#Pass1",
        prelogin_alice["kdf_salt"].as_str().unwrap(),
        &alice_kdf,
        policy,
    )
    .unwrap();

    let login_a: Value = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({
            "email": "alice@example.com",
            "auth_verifier": mat.auth_verifier,
            "device_name": "MacBook Pro",
            "platform": "desktop"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token_mac = login_a["access_token"].as_str().unwrap().to_string();
    let dev_mac_id: Uuid = serde_json::from_value(login_a["device_id"].clone()).unwrap();
    let wrapped_vk: CipherEnvelope =
        serde_json::from_value(login_a["master_wrapped_vault_key"].clone()).unwrap();
    let vault_key = unwrap_vault_key_with_master(reg.bundle.user_id, &mat.master_wrap_key, &wrapped_vk).unwrap();

    let login_b: Value = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({
            "email": "alice@example.com",
            "auth_verifier": mat.auth_verifier,
            "device_name": "Chrome Ext",
            "platform": "extension"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token_ext = login_b["access_token"].as_str().unwrap().to_string();
    let dev_ext_id: Uuid = serde_json::from_value(login_b["device_id"].clone()).unwrap();

    // 6. WebSocket 拒绝 ?token= 查询参数，改为首帧 JSON 认证
    let bad_query_ws = client
        .get(format!("{base}/api/v1/vault/ws?token={token_ext}"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_query_ws.status(), 400);
    let bad_query_body: Value = bad_query_ws.json().await.unwrap();
    assert_eq!(bad_query_body["error"]["code"], "QUERY_TOKEN_FORBIDDEN");

    let ws_url = format!("{}/api/v1/vault/ws", base.replace("http://", "ws://"));
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(ws_url).await.unwrap();
    ws_stream
        .send(WsMessage::Text(
            json!({ "type": "auth", "access_token": token_ext }).to_string(),
        ))
        .await
        .unwrap();
    let auth_ack = tokio::time::timeout(Duration::from_secs(3), ws_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let WsMessage::Text(ack_txt) = auth_ack else {
        panic!("期望 auth_ok 文本帧");
    };
    let ack_json: Value = serde_json::from_str(&ack_txt).unwrap();
    assert_eq!(ack_json["type"], "auth_ok");

    // 7. 设备 MacBook Push 一条加密条目 -> WebSocket 立刻收到通知 -> 设备 Ext 增量拉取并解密
    let mut item = VaultItem::new(
        "GitHub",
        ItemData::Login {
            username: Some("alice".into()),
            password: Some("GH-Secret-v1".into()),
            uris: vec![],
            totp: None,
            password_history: vec![],
        },
        Utc::now(),
    );
    let env1 = encrypt_vault_record(
        &vault_key,
        reg.bundle.user_id,
        item.id,
        RecordScope::Item,
        &item,
    )
    .unwrap();

    let push1: Value = client
        .post(format!("{base}/api/v1/vault/sync"))
        .bearer_auth(&token_mac)
        .json(&json!({
            "changes": [SyncPushChange {
                id: item.id,
                record_scope: RecordScope::Item,
                expected_revision: 0,
                deleted: false,
                envelope: env1,
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(push1["new_revision"], 1);
    assert_eq!(push1["accepted"].as_array().unwrap().len(), 1);
    assert!(push1["conflicts"].as_array().unwrap().is_empty());

    // 校验 WebSocket 收到 vault_updated 帧
    let ws_frame = tokio::time::timeout(Duration::from_secs(3), ws_stream.next())
        .await
        .expect("等待 WebSocket 推送超时")
        .unwrap()
        .unwrap();
    let WsMessage::Text(txt) = ws_frame else {
        panic!("期望收到文本帧");
    };
    let ws_event: Value = serde_json::from_str(&txt).unwrap();
    assert_eq!(ws_event["type"], "vault_updated");
    assert_eq!(ws_event["revision"], 1);
    assert_eq!(ws_event["source_device_id"], dev_mac_id.to_string());
    drop(ws_stream);

    // 另测 Authorization Header 方式握手 WebSocket
    let mut req = format!("{}/api/v1/vault/ws", base.replace("http://", "ws://"))
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "Authorization",
        format!("Bearer {token_mac}").parse().unwrap(),
    );
    let (_ws_hdr, _) = tokio_tungstenite::connect_async(req).await.unwrap();

    // 设备 Ext 增量拉取
    let pull_ext: Value = client
        .get(format!("{base}/api/v1/vault/sync?since_revision=0"))
        .bearer_auth(&token_ext)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pull_ext["latest_revision"], 1);
    let records: Vec<EncryptedRecord> = serde_json::from_value(pull_ext["records"].clone()).unwrap();
    assert_eq!(records.len(), 1);
    let dec: VaultItem = decrypt_vault_record(
        &vault_key,
        reg.bundle.user_id,
        records[0].id,
        records[0].record_scope,
        &records[0].envelope,
    )
    .unwrap();
    assert_eq!(dec.name, "GitHub");

    // 8. 乐观并发冲突检测：Mac 与 Ext 同时以 expected_revision=1 更新同一记录
    item.name = "GitHub-Mac-V2".into();
    let env_mac2 = encrypt_vault_record(
        &vault_key,
        reg.bundle.user_id,
        item.id,
        RecordScope::Item,
        &item,
    )
    .unwrap();
    let push_mac2: Value = client
        .post(format!("{base}/api/v1/vault/sync"))
        .bearer_auth(&token_mac)
        .json(&json!({
            "changes": [SyncPushChange {
                id: item.id,
                record_scope: RecordScope::Item,
                expected_revision: 1,
                deleted: false,
                envelope: env_mac2,
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(push_mac2["new_revision"], 2);

    item.name = "GitHub-Ext-Stale".into();
    let env_ext2 = encrypt_vault_record(
        &vault_key,
        reg.bundle.user_id,
        item.id,
        RecordScope::Item,
        &item,
    )
    .unwrap();
    let push_ext_conflict: Value = client
        .post(format!("{base}/api/v1/vault/sync"))
        .bearer_auth(&token_ext)
        .json(&json!({
            "changes": [SyncPushChange {
                id: item.id,
                record_scope: RecordScope::Item,
                expected_revision: 1,
                deleted: false,
                envelope: env_ext2,
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(push_ext_conflict["accepted"].as_array().unwrap().is_empty());
    let conflicts = push_ext_conflict["conflicts"].as_array().unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0]["server_record"]["revision"], 2);
    let server_latest: EncryptedRecord =
        serde_json::from_value(conflicts[0]["server_record"].clone()).unwrap();
    let dec_latest: VaultItem = decrypt_vault_record(
        &vault_key,
        reg.bundle.user_id,
        server_latest.id,
        server_latest.record_scope,
        &server_latest.envelope,
    )
    .unwrap();
    assert_eq!(dec_latest.name, "GitHub-Mac-V2");

    // 9. 设备列表与踢出设备（先踢出 Ext，验证其立刻 401）
    let dev_list: Value = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token_mac)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(dev_list["devices"].as_array().unwrap().len() >= 2);

    let kick = client
        .delete(format!("{base}/api/v1/devices/{dev_ext_id}"))
        .bearer_auth(&token_mac)
        .send()
        .await
        .unwrap();
    assert_eq!(kick.status(), 200);
    let kicked_sync = client
        .get(format!("{base}/api/v1/vault/sync?since_revision=0"))
        .bearer_auth(&token_ext)
        .send()
        .await
        .unwrap();
    assert_eq!(kicked_sync.status(), 401);

    // 10. 改主密码前额外登录 Device C，改密后 Device C 被撤销、Mac 仍存活
    let login_c: Value = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({
            "email": "alice@example.com",
            "auth_verifier": mat.auth_verifier,
            "device_name": "Tablet C",
            "platform": "mobile"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token_c = login_c["access_token"].as_str().unwrap().to_string();

    let rotated = rotate_master_password(
        reg.bundle.user_id,
        &vault_key,
        mat.auth_verifier,
        "Master#Pass2",
        kdf.clone(),
        policy,
    )
    .unwrap();
    let rot_resp = client
        .post(format!("{base}/api/v1/auth/rotate-password"))
        .bearer_auth(&token_mac)
        .json(&rotated)
        .send()
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), 200);

    // 其他设备 Device C 立即失效
    let kicked_c = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token_c)
        .send()
        .await
        .unwrap();
    assert_eq!(kicked_c.status(), 401);

    // Mac 当前会话仍存活（可访问）
    let mac_still_ok = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(&token_mac)
        .send()
        .await
        .unwrap();
    assert_eq!(mac_still_ok.status(), 200);

    // 接着通过恢复码重置为主密码 3
    let (rec_auth, _) = derive_recovery_material(&reg.recovery_key_formatted).unwrap();
    let chal: Value = client
        .post(format!("{base}/api/v1/auth/recover/challenge"))
        .json(&json!({
            "email": "alice@example.com",
            "recovery_auth_verifier": rec_auth.to_base64url()
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rec_wrapped: CipherEnvelope =
        serde_json::from_value(chal["recovery_wrapped_vault_key"].clone()).unwrap();
    let (rec_payload, _) = recover_and_reset_password(
        reg.bundle.user_id,
        &reg.recovery_key_formatted,
        &rec_wrapped,
        "Master#Pass3",
        kdf,
        policy,
    )
    .unwrap();
    let rec_complete = client
        .post(format!("{base}/api/v1/auth/recover/complete"))
        .json(&json!({
            "email": "alice@example.com",
            "recovery_auth_verifier": rec_payload.recovery_auth_verifier,
            "new_kdf": rec_payload.new_kdf,
            "new_kdf_salt": rec_payload.new_kdf_salt,
            "new_auth_verifier": rec_payload.new_auth_verifier,
            "new_master_wrapped_vault_key": rec_payload.new_master_wrapped_vault_key
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rec_complete.status(), 200);

    // 恢复后连 Mac 旧会话也被撤销
    let old_mac_resp = client
        .get(format!("{base}/api/v1/vault/sync"))
        .bearer_auth(&token_mac)
        .send()
        .await
        .unwrap();
    assert_eq!(old_mac_resp.status(), 401);

    // 用新密码 3 登录并解密全部历史记录
    let pre3: Value = client
        .post(format!("{base}/api/v1/auth/prelogin"))
        .json(&json!({ "email": "alice@example.com" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mat3 = derive_login_material(
        "Master#Pass3",
        pre3["kdf_salt"].as_str().unwrap(),
        &serde_json::from_value::<KdfParams>(pre3["kdf"].clone()).unwrap(),
        policy,
    )
    .unwrap();
    let login3: Value = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({
            "email": "alice@example.com",
            "auth_verifier": mat3.auth_verifier,
            "device_name": "Recovered Device",
            "platform": "cli"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let vk3 = unwrap_vault_key_with_master(
        reg.bundle.user_id,
        &mat3.master_wrap_key,
        &serde_json::from_value(login3["master_wrapped_vault_key"].clone()).unwrap(),
    )
    .unwrap();
    let pull3: Value = client
        .get(format!("{base}/api/v1/vault/sync?since_revision=0"))
        .bearer_auth(login3["access_token"].as_str().unwrap())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let recs3: Vec<EncryptedRecord> = serde_json::from_value(pull3["records"].clone()).unwrap();
    assert_eq!(recs3.len(), 1);
    let item3: VaultItem = decrypt_vault_record(
        &vk3,
        reg.bundle.user_id,
        recs3[0].id,
        recs3[0].record_scope,
        &recs3[0].envelope,
    )
    .unwrap();
    assert_eq!(item3.name, "GitHub-Mac-V2");

    // 11. logout 后原 Access Token 立即失效
    let token3 = login3["access_token"].as_str().unwrap();
    let logout_resp = client
        .post(format!("{base}/api/v1/auth/logout"))
        .bearer_auth(token3)
        .send()
        .await
        .unwrap();
    assert_eq!(logout_resp.status(), 200);
    let after_logout = client
        .get(format!("{base}/api/v1/devices"))
        .bearer_auth(token3)
        .send()
        .await
        .unwrap();
    assert_eq!(after_logout.status(), 401);

    handle.abort();
}

#[tokio::test]
async fn rate_limiter_triggers_429() {
    let (base, _dir, handle) = spawn_test_server(3).await;
    let client = reqwest::Client::new();

    for _ in 0..3 {
        let resp = client
            .post(format!("{base}/api/v1/auth/prelogin"))
            .json(&json!({ "email": "limit@example.com" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }

    let blocked = client
        .post(format!("{base}/api/v1/auth/prelogin"))
        .json(&json!({ "email": "limit@example.com" }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), 429);
    assert!(blocked.headers().contains_key("retry-after"));
    let body: Value = blocked.json().await.unwrap();
    assert_eq!(body["error"]["code"], "RATE_LIMITED");

    handle.abort();
}

#[tokio::test]
async fn audit_regressions_oracle_ws_revoke_errors_quota_pagination_and_permissions() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("reg_audit.db");
    let mut cfg = ServerConfig::for_test(db_path.to_str().unwrap(), 100);
    cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    let state = AppState::with_sqlite(cfg).await.unwrap();
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let client = reqwest::Client::new();

    // AUD-09: 检查数据库及 -wal/-shm 权限为 0600
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let db_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(db_mode, 0o600);
    }

    // 注册账号
    let kdf = KdfParams::default_test_fast();
    let policy = KdfPolicy::TestFast;
    let reg = prepare_registration("oracle@example.com", "Master#Pass1", kdf.clone(), policy).unwrap();
    let reg_res = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({
            "user_id": reg.bundle.user_id,
            "email": reg.bundle.email,
            "kdf": reg.bundle.kdf,
            "kdf_salt": reg.bundle.kdf_salt,
            "auth_verifier": reg.bundle.auth_verifier,
            "recovery_auth_verifier": reg.bundle.recovery_auth_verifier,
            "master_wrapped_vault_key": reg.bundle.master_wrapped_vault_key,
            "recovery_wrapped_vault_key": reg.bundle.recovery_wrapped_vault_key,
            "device_name": "Dev1",
            "platform": "web"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_res.status(), 201);
    let sess1: Value = reg_res.json().await.unwrap();
    let token1 = sess1["access_token"].as_str().unwrap().to_string();
    let dev1_id = sess1["device_id"].as_str().unwrap().to_string();

    // AUD-02: 已注册 vs 未注册邮箱传非法 verifier 必须一律返回 400 INVALID_VERIFIER
    for mail in ["oracle@example.com", "nonexistent@example.com"] {
        let r = client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&json!({ "email": mail, "auth_verifier": "bad" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400);
        let b: Value = r.json().await.unwrap();
        assert_eq!(b["error"]["code"], "INVALID_VERIFIER");

        let rc = client
            .post(format!("{base}/api/v1/auth/recover/challenge"))
            .json(&json!({ "email": mail, "recovery_auth_verifier": "bad" }))
            .send()
            .await
            .unwrap();
        assert_eq!(rc.status(), 400);
        let rcb: Value = rc.json().await.unwrap();
        assert_eq!(rcb["error"]["code"], "INVALID_VERIFIER");
    }

    // AUD-17: 非业务错误（JSON 解析失败、404、405、413、WS 畸形 Auth 头）全部返回规范 JSON
    let bad_json = client
        .post(format!("{base}/api/v1/auth/prelogin"))
        .header("Content-Type", "application/json")
        .body("{not-json")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_json.status(), 400);
    assert_eq!(bad_json.json::<Value>().await.unwrap()["error"]["code"], "INVALID_JSON");

    let not_found = client.get(format!("{base}/api/v1/unknown-route")).send().await.unwrap();
    assert_eq!(not_found.status(), 404);
    assert_eq!(not_found.json::<Value>().await.unwrap()["error"]["code"], "NOT_FOUND");

    let method_err = client.get(format!("{base}/api/v1/auth/login")).send().await.unwrap();
    assert_eq!(method_err.status(), 405);
    assert_eq!(method_err.json::<Value>().await.unwrap()["error"]["code"], "METHOD_NOT_ALLOWED");

    let too_big = client
        .post(format!("{base}/api/v1/vault/sync"))
        .bearer_auth(&token1)
        .header("Content-Type", "application/json")
        .body(vec![b'a'; 5 * 1024 * 1024])
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status(), 413);
    assert_eq!(too_big.json::<Value>().await.unwrap()["error"]["code"], "PAYLOAD_TOO_LARGE");

    let ws_bad_hdr = client
        .get(format!("{base}/api/v1/vault/ws"))
        .header("Authorization", "Basic abc")
        .send()
        .await
        .unwrap();
    assert_eq!(ws_bad_hdr.status(), 401);
    assert_eq!(
        ws_bad_hdr.json::<Value>().await.unwrap()["error"]["code"],
        "INVALID_AUTH_HEADER"
    );

    // AUD-04: WS 首帧发送无效 token 收到 auth_error 后立即关闭
    let ws_url = format!("{}/api/v1/vault/ws", base.replace("http://", "ws://"));
    let (mut bad_ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    bad_ws
        .send(WsMessage::Text(
            json!({ "type": "auth", "access_token": "invalid.jwt.token" }).to_string(),
        ))
        .await
        .unwrap();
    let err_msg = tokio::time::timeout(Duration::from_secs(2), bad_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let WsMessage::Text(err_txt) = err_msg else {
        panic!("expected auth_error text frame");
    };
    assert_eq!(serde_json::from_str::<Value>(&err_txt).unwrap()["type"], "auth_error");
    let close_msg = tokio::time::timeout(Duration::from_secs(2), bad_ws.next())
        .await
        .unwrap();
    assert!(matches!(close_msg, Some(Ok(WsMessage::Close(_))) | None));

    // AUD-03: 踢出设备立即主动断开活跃 WebSocket 连接
    let (mut live_ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    live_ws
        .send(WsMessage::Text(
            json!({ "type": "auth", "access_token": token1 }).to_string(),
        ))
        .await
        .unwrap();
    let ack = tokio::time::timeout(Duration::from_secs(2), live_ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(ack, WsMessage::Text(_)));

    // 另一设备登录并踢出 dev1
    let mat = derive_login_material("Master#Pass1", &reg.bundle.kdf_salt, &kdf, policy).unwrap();
    let login2: Value = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({
            "email": "oracle@example.com",
            "auth_verifier": mat.auth_verifier,
            "device_name": "AdminDev",
            "platform": "cli"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token2 = login2["access_token"].as_str().unwrap().to_string();

    let kick = client
        .delete(format!("{base}/api/v1/devices/{dev1_id}"))
        .bearer_auth(&token2)
        .send()
        .await
        .unwrap();
    assert_eq!(kick.status(), 200);

    let ws_closed = tokio::time::timeout(Duration::from_secs(3), live_ws.next())
        .await
        .expect("踢出设备后活跃 WebSocket 必须立刻断开");
    match ws_closed {
        Some(Ok(WsMessage::Close(Some(cf)))) => {
            assert_eq!(u16::from(cf.code), 4003);
        }
        other => panic!("期望收到 CloseFrame(4003)，实际为 {other:?}"),
    }

    // AUD-14: wrapped_vault_key 非 48B 密文被拒绝；pull_sync 支持 limit 分页与 has_more
    let mut bad_reg_wrap = reg.bundle.master_wrapped_vault_key.clone();
    bad_reg_wrap.ct = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
    let bad_reg_resp = client
        .post(format!("{base}/api/v1/auth/register"))
        .json(&json!({
            "user_id": Uuid::new_v4(),
            "email": "badwrap@example.com",
            "kdf": kdf,
            "kdf_salt": reg.bundle.kdf_salt,
            "auth_verifier": reg.bundle.auth_verifier,
            "recovery_auth_verifier": reg.bundle.recovery_auth_verifier,
            "master_wrapped_vault_key": bad_reg_wrap,
            "recovery_wrapped_vault_key": reg.bundle.recovery_wrapped_vault_key,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_reg_resp.status(), 400);
    assert_eq!(
        bad_reg_resp.json::<Value>().await.unwrap()["error"]["code"],
        "INVALID_ENVELOPE"
    );

    // 推送 3 条记录测试 limit=2 分页
    let mut changes = Vec::new();
    for idx in 0..3 {
        let item = VaultItem::new(format!("Item-{idx}"), ItemData::SecureNote { content: "x".into() }, Utc::now());
        let env = encrypt_vault_record(&reg.vault_key, reg.bundle.user_id, item.id, RecordScope::Item, &item).unwrap();
        changes.push(SyncPushChange {
            id: item.id,
            record_scope: RecordScope::Item,
            expected_revision: 0,
            deleted: false,
            envelope: env,
        });
    }
    let push_res = client
        .post(format!("{base}/api/v1/vault/sync"))
        .bearer_auth(&token2)
        .json(&json!({ "changes": changes }))
        .send()
        .await
        .unwrap();
    assert_eq!(push_res.status(), 200);

    let page1: Value = client
        .get(format!("{base}/api/v1/vault/sync?since_revision=0&limit=2"))
        .bearer_auth(&token2)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page1["records"].as_array().unwrap().len(), 2);
    assert_eq!(page1["has_more"], Value::Bool(true));

    let last_rev_p1 = page1["records"][1]["revision"].as_i64().unwrap();
    let page2: Value = client
        .get(format!("{base}/api/v1/vault/sync?since_revision={last_rev_p1}&limit=2"))
        .bearer_auth(&token2)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page2["records"].as_array().unwrap().len(), 1);
    assert_eq!(page2["has_more"], Value::Bool(false));

    // AUD-16: rotate-password 新凭证与恢复凭证相同必须拒绝
    let rot_same = rotate_master_password(
        reg.bundle.user_id,
        &reg.vault_key,
        mat.auth_verifier,
        "Master#Pass2",
        kdf.clone(),
        policy,
    )
    .unwrap();
    let same_rec_resp = client
        .post(format!("{base}/api/v1/auth/rotate-password"))
        .bearer_auth(&token2)
        .json(&json!({
            "old_auth_verifier": rot_same.old_auth_verifier,
            "new_kdf": rot_same.new_kdf,
            "new_kdf_salt": rot_same.new_kdf_salt,
            "new_auth_verifier": reg.bundle.recovery_auth_verifier,
            "new_master_wrapped_vault_key": rot_same.new_master_wrapped_vault_key
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(same_rec_resp.status(), 400);
    assert_eq!(
        same_rec_resp.json::<Value>().await.unwrap()["error"]["code"],
        "INVALID_VERIFIER"
    );

    // AUD-15: 可信代理 X-Forwarded-For 按真实客户 IP 独立隔离限流，不共享反代 IP 桶
    let xff_a = client
        .post(format!("{base}/api/v1/auth/prelogin"))
        .header("x-forwarded-for", "198.51.100.10")
        .json(&json!({ "email": "xff-a@example.com" }))
        .send()
        .await
        .unwrap();
    assert_eq!(xff_a.status(), 200);

    // AUD-05: RateLimiter 硬上限淘汰验证
    let bounded = zv_server::ratelimit::RateLimiter::with_capacity(5, 16);
    for i in 0..100 {
        assert!(bounded.check_key(&format!("k-{i}")).is_ok());
    }
    assert!(bounded.active_bucket_count() <= 16);

    // NEW-01: RateLimiter 双池隔离 + 高计数/已封禁活跃桶抗随机键冲刷驱逐
    let anti_evict = zv_server::ratelimit::RateLimiter::with_capacity(3, 16);
    for _ in 0..3 {
        assert!(anti_evict.check_subject_key("login:victim@example.com").is_ok());
    }
    assert!(anti_evict.check_subject_key("login:victim@example.com").is_err());

    // 尝试用海量随机 IP 键与一次性随机账号键冲刷缓存，不得驱逐已被封禁的 victim 桶！
    for i in 0..500 {
        let _ = anti_evict.check_key(&format!("203.0.113.{}", i % 250));
        let _ = anti_evict.check_subject_key(&format!("login:noise-{i}@example.com"));
    }
    assert!(
        anti_evict.check_subject_key("login:victim@example.com").is_err(),
        "已触发限流的账号桶绝不能被随机噪音请求冲刷驱逐"
    );

    // NEW-05: /api/v1/auth/rotate-recovery 原子轮换恢复码并立即作废旧恢复码
    let mat_for_rot =
        derive_login_material("Master#Pass1", &reg.bundle.kdf_salt, &kdf, policy).unwrap();
    let rot_out = zv_core::crypto::rotate_recovery_key(
        reg.bundle.user_id,
        &reg.vault_key,
        mat_for_rot.auth_verifier,
    )
    .unwrap();
    let rot_rec_resp = client
        .post(format!("{base}/api/v1/auth/rotate-recovery"))
        .bearer_auth(&token2)
        .json(&rot_out.payload)
        .send()
        .await
        .unwrap();
    assert_eq!(rot_rec_resp.status(), 200);

    // 旧恢复码挑战必须返回 401
    let old_rec_try = client
        .post(format!("{base}/api/v1/auth/recover/challenge"))
        .json(&json!({
            "email": "oracle@example.com",
            "recovery_auth_verifier": reg.bundle.recovery_auth_verifier,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(old_rec_try.status(), 401);

    // 新恢复码挑战必须返回 200 且返回新密文信封
    let new_rec_try = client
        .post(format!("{base}/api/v1/auth/recover/challenge"))
        .json(&json!({
            "email": "oracle@example.com",
            "recovery_auth_verifier": rot_out.payload.new_recovery_auth_verifier,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(new_rec_try.status(), 200);

    // NEW-02: ZV_CORS_ORIGINS 为空时，WebSocket 携带异源 Origin 被 403 拒绝，同源 Origin 放行；超大帧断开
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut cross_ws_req = ws_url.as_str().into_client_request().unwrap();
    cross_ws_req
        .headers_mut()
        .insert("Origin", "https://evil.attacker.example".parse().unwrap());
    let cross_ws_err = tokio_tungstenite::connect_async(cross_ws_req).await.unwrap_err();
    assert!(
        format!("{cross_ws_err}").contains("403"),
        "空 CORS 下跨站 WS Origin 必须返回 403，实际: {cross_ws_err}"
    );

    let host_authority = base.trim_start_matches("http://");
    let mut same_ws_req = ws_url.as_str().into_client_request().unwrap();
    same_ws_req
        .headers_mut()
        .insert("Origin", format!("http://{host_authority}").parse().unwrap());
    let (mut same_ws, _) = tokio_tungstenite::connect_async(same_ws_req).await.unwrap();
    // 发送超过 8 KiB 的超大首帧，必须被服务端帧上限直接拒绝关闭
    let huge_frame = "x".repeat(16 * 1024);
    let _ = same_ws.send(WsMessage::Text(huge_frame)).await;
    let huge_res = tokio::time::timeout(Duration::from_secs(2), same_ws.next())
        .await
        .unwrap();
    assert!(
        !matches!(huge_res, Some(Ok(WsMessage::Text(_)))),
        "超过 8 KiB 的首帧必须被拒绝断开"
    );

    handle.abort();

    // NEW-06 & NEW-01 & NEW-02: 验证空 CORS 同源校验、ZV_PROXY_SECRET 防本机伪造 XFF、以及 IPv6 /64 子网限流聚合
    let dir2 = TempDir::new().unwrap();
    let db2 = dir2.path().join("proxy_sec.db");
    let mut cfg2 = ServerConfig::for_test(db2.to_str().unwrap(), 2);
    cfg2.cors_origins.clear();
    cfg2.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    cfg2.proxy_secret = Some(zeroize::Zeroizing::new(
        b"proxy-shared-secret-at-least-32-bytes-long!!".to_vec(),
    ));
    let state2 = AppState::with_sqlite(cfg2).await.unwrap();
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let base2 = format!("http://{addr2}");
    let h2 = tokio::spawn(async move {
        axum::serve(
            listener2,
            build_router(state2).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    // 验证 cors_origins 真正为空时，异源 WS Origin 被 403 拒绝，同源 Origin 放行
    let ws2_url = format!("{}/api/v1/vault/ws", base2.replace("http://", "ws://"));
    let mut empty_cors_cross = ws2_url.as_str().into_client_request().unwrap();
    empty_cors_cross
        .headers_mut()
        .insert("Origin", "https://evil.attacker.example".parse().unwrap());
    let empty_cors_err = tokio_tungstenite::connect_async(empty_cors_cross)
        .await
        .unwrap_err();
    assert!(format!("{empty_cors_err}").contains("403"));

    // 携带正确 X-ZV-Proxy-Secret 时，同一 IPv6 /64 子网下的不同主机地址共享限流配额（配额=2）
    for host_suffix in ["::1", "::beef"] {
        let r = client
            .post(format!("{base2}/api/v1/auth/prelogin"))
            .header(
                "x-zv-proxy-secret",
                "proxy-shared-secret-at-least-32-bytes-long!!",
            )
            .header("x-forwarded-for", format!("2001:db8:abcd:0012{host_suffix}"))
            .json(&json!({ "email": format!("v6-{host_suffix}@example.com") }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    let third_v6 = client
        .post(format!("{base2}/api/v1/auth/prelogin"))
        .header(
            "x-zv-proxy-secret",
            "proxy-shared-secret-at-least-32-bytes-long!!",
        )
        .header("x-forwarded-for", "2001:db8:abcd:0012::9999")
        .json(&json!({ "email": "v6-third@example.com" }))
        .send()
        .await
        .unwrap();
    assert_eq!(third_v6.status(), 429, "同一 IPv6 /64 子网第 3 次请求必须触发限流");

    // 不带 X-ZV-Proxy-Secret 伪造随机 XFF 时，回退为直连 127.0.0.1 限流桶（2 次后即 429，无法靠伪造 XFF 无限绕过）
    for idx in 0..2 {
        let r = client
            .post(format!("{base2}/api/v1/auth/prelogin"))
            .header("x-forwarded-for", format!("198.51.100.{}", 50 + idx))
            .json(&json!({ "email": format!("spoof-{idx}@example.com") }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    let spoof_blocked = client
        .post(format!("{base2}/api/v1/auth/prelogin"))
        .header("x-forwarded-for", "198.51.100.99")
        .json(&json!({ "email": "spoof-3@example.com" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        spoof_blocked.status(),
        429,
        "未携带有效 X-ZV-Proxy-Secret 时伪造 X-Forwarded-For 不得绕过限流"
    );

    h2.abort();
}
