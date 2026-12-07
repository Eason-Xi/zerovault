use std::fs;
use std::io::Write;
use std::path::Path;

use serde::Serialize;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;
use tokio::sync::oneshot;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{DesktopError, DesktopResult};

const MAX_IMPORT_FILE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopDeviceInfo {
    pub platform: &'static str,
    pub device_name: String,
    pub os: &'static str,
    pub arch: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PickedTextFile {
    pub name: String,
    pub content: String,
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

pub fn validate_external_http_url(raw_url: &str) -> DesktopResult<Url> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(DesktopError::platform("INVALID_URL", "链接地址不能为空"));
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = Url::parse(&candidate)
        .map_err(|e| DesktopError::platform("INVALID_URL", format!("无效的 URL 格式: {e}")))?;
    match parsed.scheme() {
        "http" | "https" => Ok(parsed),
        other => Err(DesktopError::platform(
            "UNSAFE_URL_SCHEME",
            format!("安全策略禁止打开非 HTTP(S) 协议链接: {other}"),
        )),
    }
}

#[tauri::command]
pub fn desktop_get_device_info() -> DesktopDeviceInfo {
    let os_label = if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "windows") {
        "Windows"
    } else if cfg!(target_os = "linux") {
        "Linux"
    } else {
        std::env::consts::OS
    };
    DesktopDeviceInfo {
        platform: "desktop",
        device_name: format!("ZeroVault 桌面端 ({os_label})"),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
    }
}

#[tauri::command]
pub fn desktop_open_external_url(app: AppHandle, url: String) -> DesktopResult<()> {
    let safe_url = validate_external_http_url(&url)?;
    app.opener()
        .open_url(safe_url.as_str(), None::<&str>)
        .map_err(|e| DesktopError::platform("OPEN_URL_FAILED", format!("打开系统浏览器失败: {e}")))?;
    Ok(())
}

fn write_text_file_secure(path: &Path, content: &str) -> DesktopResult<()> {
    // 1. 拒绝符号链接覆盖攻击（symlink_metadata 不跟随符号链接）
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DesktopError::platform(
                    "UNSAFE_SYMLINK",
                    "安全策略拒绝向符号链接路径写入导出文件",
                ));
            }
            if meta.is_dir() {
                return Err(DesktopError::platform(
                    "INVALID_FILE_PATH",
                    "保存目标不能是目录",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(DesktopError::platform(
                "FILE_WRITE_FAILED",
                format!("检查目标文件状态失败: {e}"),
            ));
        }
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let tmp_name = format!(".zv-desktop-tmp-{}", Uuid::new_v4());
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> DesktopResult<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path).map_err(|e| {
            DesktopError::platform("FILE_WRITE_FAILED", format!("创建安全临时文件失败: {e}"))
        })?;
        file.write_all(content.as_bytes()).map_err(|e| {
            DesktopError::platform("FILE_WRITE_FAILED", format!("写入导出内容失败: {e}"))
        })?;
        file.sync_all().map_err(|e| {
            DesktopError::platform("FILE_WRITE_FAILED", format!("刷新导出文件磁盘缓冲失败: {e}"))
        })?;
        drop(file);

        fs::rename(&tmp_path, path).map_err(|e| {
            DesktopError::platform("FILE_WRITE_FAILED", format!("原子替换导出文件失败: {e}"))
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[tauri::command]
pub async fn desktop_save_text_file(
    app: AppHandle,
    filename: String,
    content: String,
) -> DesktopResult<bool> {
    let content = Zeroizing::new(content);
    let clean_name = filename.trim();
    let default_name = if clean_name.is_empty() {
        "zerovault-export.txt".to_string()
    } else {
        clean_name.to_string()
    };

    let (tx, rx) = oneshot::channel();
    let mut builder = app
        .dialog()
        .file()
        .set_title("保存 ZeroVault 导出文件")
        .set_file_name(&default_name);

    if let Some(ext) = std::path::Path::new(&default_name)
        .extension()
        .and_then(|s| s.to_str())
    {
        builder = builder.add_filter("导出文件", &[ext]);
    }
    if let Some(win) = app.get_webview_window("main") {
        builder = builder.set_parent(&win);
    }

    builder.save_file(move |picked| {
        let _ = tx.send(picked);
    });

    let Some(file_path) = rx
        .await
        .map_err(|_| DesktopError::platform("DIALOG_FAILED", "保存文件对话框异常关闭"))?
    else {
        return Ok(false);
    };

    let path = file_path
        .into_path()
        .map_err(|e| DesktopError::platform("INVALID_FILE_PATH", format!("无法解析保存路径: {e}")))?;

    tokio::task::spawn_blocking(move || write_text_file_secure(&path, &content))
        .await
        .map_err(|e| DesktopError::platform("FILE_WRITE_FAILED", format!("文件写入任务失败: {e}")))??;

    Ok(true)
}

#[tauri::command]
pub async fn desktop_pick_text_file(
    app: AppHandle,
    extensions: Option<Vec<String>>,
) -> DesktopResult<Option<PickedTextFile>> {
    let (tx, rx) = oneshot::channel();
    let mut builder = app.dialog().file().set_title("选择要导入的文件");

    if let Some(exts) = extensions {
        let cleaned: Vec<String> = exts
            .into_iter()
            .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty() && e.len() <= 16)
            .collect();
        if !cleaned.is_empty() {
            let ext_refs: Vec<&str> = cleaned.iter().map(String::as_str).collect();
            builder = builder.add_filter("支持的文件", &ext_refs);
        }
    }
    if let Some(win) = app.get_webview_window("main") {
        builder = builder.set_parent(&win);
    }

    builder.pick_file(move |picked| {
        let _ = tx.send(picked);
    });

    let Some(file_path) = rx
        .await
        .map_err(|_| DesktopError::platform("DIALOG_FAILED", "文件选择对话框异常关闭"))?
    else {
        return Ok(None);
    };

    let path = file_path
        .into_path()
        .map_err(|e| DesktopError::platform("INVALID_FILE_PATH", format!("无法解析文件路径: {e}")))?;

    tokio::task::spawn_blocking(move || -> DesktopResult<Option<PickedTextFile>> {
        let meta = fs::metadata(&path)
            .map_err(|e| DesktopError::platform("FILE_READ_FAILED", format!("读取文件元信息失败: {e}")))?;
        if !meta.is_file() {
            return Err(DesktopError::platform(
                "INVALID_FILE_PATH",
                "仅支持导入常规文本文件",
            ));
        }
        if meta.len() > MAX_IMPORT_FILE_BYTES {
            return Err(DesktopError::platform(
                "FILE_TOO_LARGE",
                "导入文件超过 32 MiB 大小上限",
            ));
        }
        let content = fs::read_to_string(&path)
            .map_err(|e| DesktopError::platform("FILE_READ_FAILED", format!("读取文本文件内容失败: {e}")))?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("import.txt")
            .to_string();
        Ok(Some(PickedTextFile { name, content }))
    })
    .await
    .map_err(|e| DesktopError::platform("FILE_READ_FAILED", format!("文件读取任务异常: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_url_validation_allows_http_https_and_blocks_dangerous_schemes() {
        assert_eq!(
            validate_external_http_url("https://github.com/login")
                .unwrap()
                .as_str(),
            "https://github.com/login"
        );
        assert_eq!(
            validate_external_http_url("example.com/path")
                .unwrap()
                .as_str(),
            "https://example.com/path"
        );
        assert!(validate_external_http_url("javascript:alert(1)").is_err());
        assert!(validate_external_http_url("file:///etc/passwd").is_err());
        assert!(validate_external_http_url("data:text/html,hi").is_err());
        assert!(validate_external_http_url("   ").is_err());
    }

    #[test]
    fn secure_file_write_is_atomic_and_rejects_symlinks() {
        let dir = std::env::temp_dir().join(format!("zv-desktop-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("export.zvbak");

        write_text_file_secure(&target, "{\"secret\":1}").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"secret\":1}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            let victim = dir.join("victim.txt");
            fs::write(&victim, "keep-safe").unwrap();
            let link = dir.join("link.zvbak");
            symlink(&victim, &link).unwrap();

            let err = write_text_file_secure(&link, "overwritten").unwrap_err();
            assert_eq!(err.code, "UNSAFE_SYMLINK");
            assert_eq!(fs::read_to_string(&victim).unwrap(), "keep-safe");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
