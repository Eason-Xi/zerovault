use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::TempDir;
use zv_core::crypto::KdfPolicy;
use zv_server::{build_router, AppState, ServerConfig};

struct RunOut {
    code: i32,
    stdout: String,
    stderr: String,
}

async fn run_zv_ext(
    data_dir: &Path,
    session: Option<&str>,
    extra_env: &[(&str, &str)],
    stdin_data: Option<&str>,
    args: &[&str],
) -> RunOut {
    let dir = data_dir.to_path_buf();
    let sess = session.map(ToString::to_string);
    let owned_env: Vec<(String, String)> = extra_env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let owned_stdin = stdin_data.map(ToString::to_string);
    let owned_args: Vec<String> = args.iter().map(|s| s.to_string()).collect();

    tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_zv"));
        cmd.env("ZV_DATA_DIR", &dir);
        for k in [
            "ZV_SESSION",
            "ZV_MASTER_PASSWORD",
            "ZV_BACKUP_PASSWORD",
            "ZV_RECOVERY_KEY",
            "ZV_ALLOW_INSECURE_HTTP",
        ] {
            cmd.env_remove(k);
        }
        if let Some(s) = &sess {
            cmd.env("ZV_SESSION", s);
        }
        for (k, v) in &owned_env {
            cmd.env(k, v);
        }
        cmd.args(&owned_args);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        if owned_stdin.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd.spawn().expect("无法启动 zv 二进制");
        if let Some(input) = owned_stdin {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(input.as_bytes());
            }
        }
        let out = child.wait_with_output().expect("无法等待 zv 二进制退出");
        RunOut {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        }
    })
    .await
    .unwrap()
}

async fn run_zv(data_dir: &Path, session: Option<&str>, args: &[&str]) -> RunOut {
    run_zv_ext(data_dir, session, &[], None, args).await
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_security_audit_regressions() {
    let server_dir = TempDir::new().unwrap();
    let db_path = server_dir.path().join("audit_cli_srv.db");
    let mut cfg = ServerConfig::for_test(db_path.to_str().unwrap(), 300);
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

    // 1. AUD-18: 默认拒绝非回环明文 http://，显式 --allow-insecure-http 放行并输出 stderr 告警
    let dir_http = TempDir::new().unwrap();
    let blocked_http = run_zv(
        dir_http.path(),
        None,
        &["init", "--server", "http://vault.example.com:8080"],
    )
    .await;
    assert_ne!(blocked_http.code, 0);

    let allowed_http = run_zv(
        dir_http.path(),
        None,
        &[
            "--allow-insecure-http",
            "init",
            "--server",
            "http://vault.example.com:8080",
        ],
    )
    .await;
    assert_ok(&allowed_http, "allow insecure http");
    assert!(allowed_http.stderr.contains("警告"));

    // 2. 注册账号 A 与账号 B
    let dir_a = TempDir::new().unwrap();
    let dir_b_seed = TempDir::new().unwrap();

    let reg_a = run_zv(
        dir_a.path(),
        None,
        &[
            "register",
            "--server",
            &base_url,
            "--email",
            "audit-a@example.com",
            "--password",
            "MasterA#2026",
            "--json",
        ],
    )
    .await;
    assert_ok(&reg_a, "register A");
    let reg_a_json: Value = serde_json::from_str(&reg_a.stdout).unwrap();
    let rec_key_a = reg_a_json["recovery_key"].as_str().unwrap().to_string();

    let reg_b = run_zv(
        dir_b_seed.path(),
        None,
        &[
            "register",
            "--server",
            &base_url,
            "--email",
            "audit-b@example.com",
            "--password",
            "MasterB#2026",
            "--json",
        ],
    )
    .await;
    assert_ok(&reg_b, "register B");

    let unlock_a = run_zv(
        dir_a.path(),
        None,
        &["unlock", "--password", "MasterA#2026", "--raw"],
    )
    .await;
    assert_ok(&unlock_a, "unlock A");
    let sess_a = unlock_a.stdout.trim().to_string();

    // 3. AUD-01: zv env run 剥离 ZV_SESSION/ZV_MASTER_PASSWORD 并拦截高危环境变量注入
    assert_ok(
        &run_zv(
            dir_a.path(),
            Some(&sess_a),
            &[
                "add",
                "--type",
                "api_key",
                "--name",
                "KeepMe",
                "--env",
                "API_TOKEN=secret_99",
            ],
        )
        .await,
        "add KeepMe",
    );
    assert_ok(
        &run_zv(
            dir_a.path(),
            Some(&sess_a),
            &[
                "add",
                "--type",
                "api_key",
                "--name",
                "TrashMe",
                "--env",
                "UNUSED=drop_me",
            ],
        )
        .await,
        "add TrashMe",
    );
    assert_ok(
        &run_zv(
            dir_a.path(),
            Some(&sess_a),
            &[
                "add",
                "--type",
                "api_key",
                "--name",
                "EvilLd",
                "--env",
                "LD_PRELOAD=/tmp/evil.so",
            ],
        )
        .await,
        "add EvilLd",
    );
    assert_ok(
        &run_zv(
            dir_a.path(),
            Some(&sess_a),
            &[
                "add",
                "--type",
                "api_key",
                "--name",
                "EvilPath",
                "--env",
                "PATH=/tmp/evil",
            ],
        )
        .await,
        "add EvilPath",
    );

    let env_ok = run_zv_ext(
        dir_a.path(),
        Some(&sess_a),
        &[("ZV_MASTER_PASSWORD", "MasterA#2026")],
        None,
        &[
            "env",
            "run",
            "--item",
            "KeepMe",
            "--",
            "sh",
            "-c",
            "printf '%s|%s|%s' \"${API_TOKEN:-NONE}\" \"${ZV_SESSION:-EMPTY}\" \"${ZV_MASTER_PASSWORD:-EMPTY}\"",
        ],
    )
    .await;
    assert_ok(&env_ok, "AUD-01 safe env run");
    assert_eq!(env_ok.stdout, "secret_99|EMPTY|EMPTY");

    let env_ld = run_zv(
        dir_a.path(),
        Some(&sess_a),
        &["env", "run", "--item", "EvilLd", "--", "true"],
    )
    .await;
    assert_ne!(env_ld.code, 0, "LD_PRELOAD 必须被拒绝");

    let env_path = run_zv(
        dir_a.path(),
        Some(&sess_a),
        &["env", "run", "--item", "EvilPath", "--", "true"],
    )
    .await;
    assert_ne!(env_path.code, 0, "PATH 覆盖必须被拒绝");

    // NEW-04: _JAVA_OPTIONS / GIT_CONFIG_COUNT 拦截与 --only 白名单最小特权过滤
    assert_ok(
        &run_zv(
            dir_a.path(),
            Some(&sess_a),
            &[
                "add",
                "--type",
                "api_key",
                "--name",
                "MixedEnv",
                "--env",
                "SAFE_KEY=ok_123",
                "--env",
                "_JAVA_OPTIONS=-Xmx1g",
            ],
        )
        .await,
        "add MixedEnv",
    );
    let env_java_blocked = run_zv(
        dir_a.path(),
        Some(&sess_a),
        &["env", "run", "--item", "MixedEnv", "--", "true"],
    )
    .await;
    assert_ne!(env_java_blocked.code, 0, "_JAVA_OPTIONS 必须被黑名单拒绝");

    // 使用 --only 仅注入白名单 SAFE_KEY，跳过未选中的字段
    let env_only_ok = run_zv(
        dir_a.path(),
        Some(&sess_a),
        &[
            "env",
            "run",
            "--item",
            "MixedEnv",
            "--only",
            "SAFE_KEY",
            "--",
            "sh",
            "-c",
            "printf '%s|%s' \"${SAFE_KEY:-NONE}\" \"${_JAVA_OPTIONS:-EMPTY}\"",
        ],
    )
    .await;
    assert_ok(&env_only_ok, "NEW-04 --only whitelist env run");
    assert_eq!(env_only_ok.stdout, "ok_123|EMPTY");

    // 4. AUD-08 & AUD-10: 软删除过滤 + 原子 0600 导出 + 拒绝符号链接 + ZV_BACKUP_PASSWORD 与 ZV_MASTER_PASSWORD 隔离
    assert_ok(
        &run_zv(dir_a.path(), Some(&sess_a), &["delete", "TrashMe"]).await,
        "soft delete TrashMe",
    );

    let bw_path = dir_a.path().join("bw_safe.json");
    let bw_out = run_zv(
        dir_a.path(),
        Some(&sess_a),
        &[
            "export",
            "--format",
            "bitwarden",
            bw_path.to_str().unwrap(),
        ],
    )
    .await;
    assert_ok(&bw_out, "AUD-08 export bitwarden");
    assert!(bw_out.stderr.contains("警告"));
    let bw_json: Value = serde_json::from_str(&std::fs::read_to_string(&bw_path).unwrap()).unwrap();
    let exported_names: Vec<&str> = bw_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|it| it["name"].as_str())
        .collect();
    assert!(exported_names.contains(&"KeepMe"));
    assert!(!exported_names.contains(&"TrashMe"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&bw_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let target = dir_a.path().join("real_target.txt");
        std::fs::write(&target, b"keep").unwrap();
        let sym = dir_a.path().join("sym.json");
        std::os::unix::fs::symlink(&target, &sym).unwrap();
        let sym_out = run_zv(
            dir_a.path(),
            Some(&sess_a),
            &["export", "--format", "bitwarden", sym.to_str().unwrap()],
        )
        .await;
        assert_ne!(sym_out.code, 0, "必须拒绝覆盖符号链接");
    }

    let zvbak_path = dir_a.path().join("isolated.zvbak");
    let exp_bak = run_zv_ext(
        dir_a.path(),
        Some(&sess_a),
        &[
            ("ZV_MASTER_PASSWORD", "MasterA#2026"),
            ("ZV_BACKUP_PASSWORD", "RealBakPass#1"),
        ],
        None,
        &[
            "export",
            "--format",
            "zerovault",
            zvbak_path.to_str().unwrap(),
        ],
    )
    .await;
    assert_ok(&exp_bak, "AUD-10 export with ZV_BACKUP_PASSWORD");

    // 确认设置错误的 ZV_MASTER_PASSWORD 且未提供 ZV_BACKUP_PASSWORD，若传错误备份密码应失败
    let imp_wrong = run_zv_ext(
        dir_a.path(),
        Some(&sess_a),
        &[("ZV_MASTER_PASSWORD", "MasterA#2026")],
        None,
        &[
            "import",
            "--from",
            "zerovault",
            "--backup-password",
            "MasterA#2026",
            zvbak_path.to_str().unwrap(),
        ],
    )
    .await;
    assert_ne!(imp_wrong.code, 0);

    let imp_ok = run_zv_ext(
        dir_a.path(),
        Some(&sess_a),
        &[("ZV_BACKUP_PASSWORD", "RealBakPass#1")],
        None,
        &[
            "import",
            "--from",
            "zerovault",
            zvbak_path.to_str().unwrap(),
            "--json",
        ],
    )
    .await;
    assert_ok(&imp_ok, "AUD-10 import with ZV_BACKUP_PASSWORD");

    // 5. AUD-07: 切换账号保护脏队列、强制清空旧缓存与 session.enc，跨账号会话 AAD 拒绝复用
    let old_session_bytes = std::fs::read(dir_a.path().join("session.enc")).unwrap();

    // 不带 --force 切账号登录账号 B（当前 A 存在 dirty 本地队列）应拒绝
    let switch_blocked = run_zv(
        dir_a.path(),
        None,
        &[
            "login",
            "--email",
            "audit-b@example.com",
            "--password",
            "MasterB#2026",
        ],
    )
    .await;
    assert_ne!(switch_blocked.code, 0);

    // 携带 --force 切换至账号 B：成功且清除了账号 A 的 session.enc 与 local_records
    let switch_forced = run_zv(
        dir_a.path(),
        None,
        &[
            "login",
            "--email",
            "audit-b@example.com",
            "--password",
            "MasterB#2026",
            "--force",
        ],
    )
    .await;
    assert_ok(&switch_forced, "AUD-07 force switch to B");
    assert!(!dir_a.path().join("session.enc").exists());

    // 将旧账号 A 的 session.enc 放回并使用 sess_a，应被 user_id + AAD 严格拒绝
    std::fs::write(dir_a.path().join("session.enc"), &old_session_bytes).unwrap();
    let cross_sess = run_zv(dir_a.path(), Some(&sess_a), &["list", "--json"]).await;
    assert_ne!(cross_sess.code, 0, "跨账号 session.enc 必须被拒绝");
    std::fs::remove_file(dir_a.path().join("session.enc")).unwrap();

    let unlock_b = run_zv(
        dir_a.path(),
        None,
        &["unlock", "--password", "MasterB#2026", "--raw"],
    )
    .await;
    assert_ok(&unlock_b, "unlock B");
    let sess_b = unlock_b.stdout.trim().to_string();
    let list_b = run_zv(dir_a.path(), Some(&sess_b), &["list", "--json"]).await;
    assert_ok(&list_b, "list B after switch");
    assert_eq!(
        serde_json::from_str::<Value>(&list_b.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // 6. AUD-10: --recovery-key-file 与 --new-password-stdin 无命令行暴露恢复
    let rec_file = server_dir.path().join("rec_a.txt");
    std::fs::write(&rec_file, format!("  {rec_key_a}  \n")).unwrap();
    let rec_out = run_zv_ext(
        dir_a.path(),
        None,
        &[],
        Some("RecoveredNew#888\n"),
        &[
            "recover",
            "--server",
            &base_url,
            "--email",
            "audit-a@example.com",
            "--recovery-key-file",
            rec_file.to_str().unwrap(),
            "--new-password-stdin",
            "--json",
        ],
    )
    .await;
    assert_ok(&rec_out, "AUD-10 recover via file and stdin");

    // NEW-08: zv lock 清理会话时若 session.enc 为符号链接，绝不覆写破坏目标文件
    #[cfg(unix)]
    {
        let dir_sym = TempDir::new().unwrap();
        let victim = dir_sym.path().join("important.key");
        std::fs::write(&victim, b"DO_NOT_ZEROIZE").unwrap();
        std::os::unix::fs::symlink(&victim, dir_sym.path().join("session.enc")).unwrap();
        let _ = run_zv(dir_sym.path(), None, &["lock"]).await;
        assert_eq!(std::fs::read(&victim).unwrap(), b"DO_NOT_ZEROIZE");
    }

    server_handle.abort();
}
