#!/usr/bin/env python3
"""安装 ZeroVault 独立试用实例及其 macOS 用户级 LaunchAgent。"""

import os
from pathlib import Path
import plistlib
import secrets
import shutil
import subprocess
import tempfile

os.umask(0o077)
repo = Path(__file__).resolve().parents[2]
home = Path.home()
runtime = home / "Library/Application Support/ZeroVault-Cloudflare"
hostname = "zerovault.aiwfg.cc"
domain = f"gui/{os.getuid()}"
launch_agents = home / "Library/LaunchAgents"
cloudflared = shutil.which("cloudflared")
if not cloudflared or not (runtime / "tunnel.token").is_file():
    raise SystemExit("请先安装 cloudflared 并准备私有隧道令牌文件")

runtime.chmod(0o700)
(runtime / "tunnel.token").chmod(0o600)

jobs = {
    "server": [str(runtime / "server.sh")],
    "origin": [
        str(runtime / "origin"),
        "-hostname",
        hostname,
        "-web",
        str(runtime / "web"),
        "-proxy-secret-file",
        str(runtime / "proxy-secret"),
    ],
    "tunnel": [cloudflared, "tunnel", "--no-autoupdate", "--protocol", "quic",
               "--metrics", "127.0.0.1:17983", "run", "--token-file", str(runtime / "tunnel.token")],
}
labels = {role: f"cc.aiwfg.zerovault.{role}" for role in jobs}
if (runtime / "server.env").exists() or any(
    (launch_agents / f"{label}.plist").exists() for label in labels.values()
):
    raise SystemExit("已存在实例配置，请使用升级流程")

with tempfile.TemporaryDirectory(dir=runtime) as stage_dir:
    stage = Path(stage_dir)
    subprocess.run(["go", "build", "-o", str(stage / "origin"),
                    str(repo / "deploy/cloudflare/origin.go")], check=True)
    shutil.copy2(repo / "target/release/zv-server", stage / "zv-server")
    shutil.copy2(repo / "deploy/cloudflare/server.sh", stage / "server.sh")
    (stage / "server.sh").chmod(0o700)
    shutil.copytree(repo / "apps/web/dist", stage / "web")
    for artifact in stage.iterdir():
        artifact.rename(runtime / artifact.name)

reg_code_file = runtime / "registration-code"
reg_code_file.write_text(secrets.token_urlsafe(48) + "\n")
reg_code_file.chmod(0o600)

proxy_secret_file = runtime / "proxy-secret"
proxy_secret_file.write_text(secrets.token_urlsafe(48) + "\n")
proxy_secret_file.chmod(0o600)

server_env_file = runtime / "server.env"
server_env_file.write_text(
    "ZV_ENV=production\n"
    "ZV_BIND=127.0.0.1:17982\n"
    "ZV_DB_PATH=./zerovault.sqlite3\n"
    f"ZV_JWT_SECRET={secrets.token_urlsafe(48)}\n"
    f"ZV_PRELOGIN_PEPPER={secrets.token_urlsafe(48)}\n"
    f"ZV_CORS_ORIGINS=https://{hostname},tauri://localhost\n"
    "ZV_TRUSTED_PROXIES=127.0.0.1/32\n"
    "ZV_ALLOW_REGISTRATION=true\n"
    "ZV_RATE_LIMIT_PER_MIN=30\n"
)
server_env_file.chmod(0o600)
for role, arguments in jobs.items():
    label = labels[role]
    plist = launch_agents / f"{label}.plist"
    with plist.open("xb") as output:
        plistlib.dump({
            "Label": label,
            "ProgramArguments": arguments,
            "WorkingDirectory": str(runtime),
            "KeepAlive": True,
            "ThrottleInterval": 10,
            "Umask": 0o077,
            "StandardOutPath": str(runtime / f"{role}.log"),
            "StandardErrorPath": str(runtime / f"{role}.log"),
        }, output)
    subprocess.run(["launchctl", "bootstrap", domain, str(plist)], check=True)
print("已安装三个 ZeroVault LaunchAgent")
