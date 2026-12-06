use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;
use zv_core::crypto::KdfPolicy;
use zv_server::{build_router, AppState, ServerConfig};

struct RunOut {
    code: i32,
    stdout: String,
    stderr: String,
}

async fn run_zv(data_dir: &Path, session: Option<&str>, args: &[&str]) -> RunOut {
    let dir = data_dir.to_path_buf();
    let sess = session.map(ToString::to_string);
    let owned_args: Vec<String> = args.iter().map(|s| s.to_string()).collect();

    tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zv"));
        cmd.env("ZV_DATA_DIR", &dir);
        if let Some(s) = &sess {
            cmd.env("ZV_SESSION", s);
        } else {
            cmd.env_remove("ZV_SESSION");
        }
        cmd.env_remove("ZV_MASTER_PASSWORD");
        cmd.args(&owned_args);
        let out = cmd.output().expect("无法执行 zv 二进制");
        RunOut {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        }
    })
    .await
    .unwrap()
}

fn assert_ok(out: &RunOut, context: &str) {
    assert_eq!(
        out.code, 0,
        "[{context}] 命令返回非零退出码 {}\nstdout:\n{}\nstderr:\n{}",
        out.code, out.stdout, out.stderr
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_full_end_to_end_lifecycle() {
    let server_dir = TempDir::new().unwrap();
    let db_path = server_dir.path().join("e2e_server.db");
    let mut cfg = ServerConfig::for_test(db_path.to_str().unwrap(), 300);
    // CLI 使用真实生产 Argon2id 默认参数，服务端也开启严格生产策略验证全链路
    cfg.kdf_policy = KdfPolicy::Production;
    let state = AppState::with_sqlite(cfg).await.unwrap();
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server_handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let dev_a = TempDir::new().unwrap();
    let dev_b = TempDir::new().unwrap();

    // 1. 设备 A init + register + unlock
    let out = run_zv(dev_a.path(), None, &["init", "--server", &base_url]).await;
    assert_ok(&out, "dev_a init");

    let out = run_zv(
        dev_a.path(),
        None,
        &[
            "register",
            "--email",
            "cli-user@example.com",
            "--password",
            "CliMaster#Pass1",
            "--device-name",
            "DevA",
            "--json",
        ],
    )
    .await;
    assert_ok(&out, "dev_a register");
    let reg_json: Value = serde_json::from_str(&out.stdout).unwrap();
    let recovery_key = reg_json["recovery_key"].as_str().unwrap().to_string();
    assert!(recovery_key.starts_with("ZV1-"));

    let out = run_zv(
        dev_a.path(),
        None,
        &["unlock", "--password", "CliMaster#Pass1", "--raw"],
    )
    .await;
    assert_ok(&out, "dev_a unlock");
    let sess_a = out.stdout.trim().to_string();

    // 验证 Unix 下数据库与会话文件权限为 0600
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let db_mode = std::fs::metadata(dev_a.path().join("vault.db"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let sess_mode = std::fs::metadata(dev_a.path().join("session.enc"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(db_mode, 0o600);
        assert_eq!(sess_mode, 0o600);
    }

    // 2. 设备 A 添加 Login 与 ApiKey 条目并同步
    let out = run_zv(
        dev_a.path(),
        Some(&sess_a),
        &[
            "add",
            "--type",
            "login",
            "--name",
            "GitHub",
            "--username",
            "octocat",
            "--item-password",
            "Weak1",
            "--uri",
            "https://github.com",
            "--totp",
            "JBSWY3DPEHPK3PXP",
            "--folder",
            "Dev",
            "--json",
        ],
    )
    .await;
    assert_ok(&out, "dev_a add login");

    let out = run_zv(
        dev_a.path(),
        Some(&sess_a),
        &[
            "add",
            "--type",
            "api_key",
            "--name",
            "MyApiKey",
            "--service",
            "openai",
            "--env",
            "API_TOKEN=secret_val_42",
            "--env",
            "API_REGION=us-east-1",
            "--json",
        ],
    )
    .await;
    assert_ok(&out, "dev_a add api_key");

    let out = run_zv(dev_a.path(), Some(&sess_a), &["sync", "--json"]).await;
    assert_ok(&out, "dev_a sync1");
    let sync_a1: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(sync_a1["pushed"], 3); // 1 folder + 2 items

    // 3. 本地离线读取、搜索、TOTP 与生成器
    let out = run_zv(dev_a.path(), Some(&sess_a), &["list", "--json"]).await;
    assert_ok(&out, "dev_a offline list");
    let items_list: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(items_list.as_array().unwrap().len(), 2);

    let out = run_zv(dev_a.path(), Some(&sess_a), &["search", "github", "--json"]).await;
    assert_ok(&out, "dev_a offline search");
    assert_eq!(
        serde_json::from_str::<Value>(&out.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let out = run_zv(
        dev_a.path(),
        Some(&sess_a),
        &["get", "GitHub", "--field", "password"],
    )
    .await;
    assert_ok(&out, "dev_a offline get password");
    assert_eq!(out.stdout.trim(), "Weak1");

    let out = run_zv(dev_a.path(), Some(&sess_a), &["totp", "GitHub", "--json"]).await;
    assert_ok(&out, "dev_a offline totp");
    let totp_json: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(totp_json["code"].as_str().unwrap().len(), 6);

    let out = run_zv(
        dev_a.path(),
        None,
        &["generate", "--passphrase", "--words", "5", "--json"],
    )
    .await;
    assert_ok(&out, "generate passphrase");
    let gen_json: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(gen_json["passphrase"].as_str().unwrap().split('-').count(), 5);

    // 4. 设备 B 登录、解锁并增量同步
    let out = run_zv(
        dev_b.path(),
        None,
        &[
            "login",
            "--server",
            &base_url,
            "--email",
            "cli-user@example.com",
            "--password",
            "CliMaster#Pass1",
            "--device-name",
            "DevB",
            "--json",
        ],
    )
    .await;
    assert_ok(&out, "dev_b login");

    let out = run_zv(
        dev_b.path(),
        None,
        &["unlock", "--password", "CliMaster#Pass1", "--raw"],
    )
    .await;
    assert_ok(&out, "dev_b unlock");
    let sess_b = out.stdout.trim().to_string();

    let out = run_zv(dev_b.path(), Some(&sess_b), &["sync", "--json"]).await;
    assert_ok(&out, "dev_b sync1");
    let sync_b1: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(sync_b1["pulled"], 3);

    let out = run_zv(
        dev_b.path(),
        Some(&sess_b),
        &["get", "GitHub", "--field", "password"],
    )
    .await;
    assert_ok(&out, "dev_b get password");
    assert_eq!(out.stdout.trim(), "Weak1");

    // 5. 双设备同时修改同一条目制造冲突并验证保留冲突副本
    let out = run_zv(
        dev_a.path(),
        Some(&sess_a),
        &["edit", "GitHub", "--item-password", "MacNewPass#99"],
    )
    .await;
    assert_ok(&out, "dev_a edit");

    let out = run_zv(
        dev_b.path(),
        Some(&sess_b),
        &["edit", "GitHub", "--item-password", "BStalePass#88"],
    )
    .await;
    assert_ok(&out, "dev_b edit");

    let out = run_zv(dev_a.path(), Some(&sess_a), &["sync", "--json"]).await;
    assert_ok(&out, "dev_a sync conflict winner");

    let out = run_zv(dev_b.path(), Some(&sess_b), &["sync", "--json"]).await;
    assert_ok(&out, "dev_b sync conflict loser");
    let sync_b2: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(sync_b2["conflicts"], 1);

    // 验证原条目已是设备 A 的 MacNewPass#99 且历史记录包含 Weak1，同时存在 [Conflict ...] 副本
    let out = run_zv(dev_b.path(), Some(&sess_b), &["get", "GitHub", "--json"]).await;
    assert_ok(&out, "dev_b get GitHub after conflict");
    let gh_after: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(gh_after["data"]["password"], "MacNewPass#99");
    assert_eq!(gh_after["data"]["password_history"][0]["password"], "Weak1");

    let out = run_zv(dev_b.path(), Some(&sess_b), &["list", "--json"]).await;
    assert_ok(&out, "dev_b list with conflict copy");
    let list_after: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(list_after.as_array().unwrap().len(), 3);
    assert!(list_after
        .as_array()
        .unwrap()
        .iter()
        .any(|it| it["name"].as_str().unwrap().contains("[Conflict")));

    // 6. 安全审计 + .zvbak / Bitwarden JSON 导出与导入往返
    let out = run_zv(dev_a.path(), Some(&sess_a), &["audit", "--json"]).await;
    assert_ok(&out, "dev_a audit");
    let audit_json: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(audit_json["total_active_items"], 2);

    let zvbak_file = dev_a.path().join("backup.zvbak");
    let bw_file = dev_a.path().join("bw.json");

    let out = run_zv(
        dev_a.path(),
        Some(&sess_a),
        &[
            "export",
            "--format",
            "zerovault",
            "--backup-password",
            "BakSecret#123",
            zvbak_file.to_str().unwrap(),
        ],
    )
    .await;
    assert_ok(&out, "dev_a export zvbak");

    let out = run_zv(
        dev_a.path(),
        Some(&sess_a),
        &["export", "--format", "bitwarden", bw_file.to_str().unwrap()],
    )
    .await;
    assert_ok(&out, "dev_a export bitwarden");

    // 用独立设备 C 导入验证往返
    let dev_c = TempDir::new().unwrap();
    let out = run_zv(
        dev_c.path(),
        None,
        &[
            "register",
            "--server",
            &base_url,
            "--email",
            "import-check@example.com",
            "--password",
            "ImportPass#1",
            "--json",
        ],
    )
    .await;
    assert_ok(&out, "dev_c register");
    let out = run_zv(
        dev_c.path(),
        None,
        &["unlock", "--password", "ImportPass#1", "--raw"],
    )
    .await;
    assert_ok(&out, "dev_c unlock");
    let sess_c = out.stdout.trim().to_string();

    let out = run_zv(
        dev_c.path(),
        Some(&sess_c),
        &[
            "import",
            "--from",
            "zerovault",
            "--backup-password",
            "BakSecret#123",
            zvbak_file.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert_ok(&out, "dev_c import zvbak");
    let imp_zv: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(imp_zv["imported_items"], 2);

    // 7. env run 环境变量注入测试
    let out = run_zv(
        dev_a.path(),
        Some(&sess_a),
        &[
            "env",
            "run",
            "--item",
            "MyApiKey",
            "--",
            "sh",
            "-c",
            "printf '%s:%s' \"$API_TOKEN\" \"$API_REGION\"",
        ],
    )
    .await;
    assert_ok(&out, "dev_a env run");
    assert_eq!(out.stdout, "secret_val_42:us-east-1");

    // 8. 恢复码重置密码并重新登录解密原有条目
    let out = run_zv(
        dev_a.path(),
        None,
        &[
            "recover",
            "--email",
            "cli-user@example.com",
            "--recovery-key",
            &recovery_key,
            "--new-password",
            "RecoveredMaster#2026",
            "--json",
        ],
    )
    .await;
    assert_ok(&out, "dev_a recover");

    let out = run_zv(
        dev_a.path(),
        None,
        &[
            "login",
            "--email",
            "cli-user@example.com",
            "--password",
            "RecoveredMaster#2026",
        ],
    )
    .await;
    assert_ok(&out, "dev_a relogin after recover");

    let out = run_zv(
        dev_a.path(),
        None,
        &["unlock", "--password", "RecoveredMaster#2026", "--raw"],
    )
    .await;
    assert_ok(&out, "dev_a unlock after recover");
    let sess_a2 = out.stdout.trim().to_string();

    let out = run_zv(
        dev_a.path(),
        Some(&sess_a2),
        &["get", "GitHub", "--field", "password"],
    )
    .await;
    assert_ok(&out, "dev_a get after recover");
    assert_eq!(out.stdout.trim(), "MacNewPass#99");

    // lock 测试：锁定后 session.enc 应被删除
    let out = run_zv(dev_a.path(), None, &["lock"]).await;
    assert_ok(&out, "dev_a lock");
    assert!(!dev_a.path().join("session.enc").exists());

    server_handle.abort();
}
