use std::sync::Arc;

use serde::Serialize;
use tauri::State;
use zeroize::Zeroizing;

use crate::error::{DesktopError, DesktopResult};
use crate::AppState;

const KEYCHAIN_SERVICE_NAME: &str = "app.zerovault.desktop";
const KEYCHAIN_PROBE_ACCOUNT: &str = "probe:zerovault-desktop-availability";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeychainStatus {
    pub available: bool,
    pub backend: String,
    pub detail: String,
}

/// 系统钥匙串底层抽象（CI / 无秘钥服务环境可优雅降级，并支持测试注入）
pub trait KeychainBackend: Send + Sync + 'static {
    fn backend_name(&self) -> &'static str;
    fn probe_available(&self) -> Result<(), String>;
    fn set_secret(&self, account: &str, secret: &str) -> DesktopResult<()>;
    fn get_secret(&self, account: &str) -> DesktopResult<Option<Zeroizing<String>>>;
    fn delete_secret(&self, account: &str) -> DesktopResult<()>;
}

/// 基于 `keyring` crate 的跨平台操作系统钥匙串实现（macOS Keychain / Windows Credential Manager / Linux Secret Service）
#[derive(Debug, Default)]
pub struct OsKeychainBackend;

impl OsKeychainBackend {
    fn entry(account: &str) -> DesktopResult<keyring::Entry> {
        keyring::Entry::new(KEYCHAIN_SERVICE_NAME, account).map_err(|e| {
            DesktopError::keychain("KEYCHAIN_UNAVAILABLE", format!("无法访问系统钥匙串: {e}"))
        })
    }
}

impl KeychainBackend for OsKeychainBackend {
    fn backend_name(&self) -> &'static str {
        #[cfg(target_os = "macos")]
        {
            "macOS Keychain"
        }
        #[cfg(target_os = "windows")]
        {
            "Windows Credential Manager"
        }
        #[cfg(target_os = "linux")]
        {
            "Linux Secret Service"
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
        {
            "OS Keyring"
        }
    }

    fn probe_available(&self) -> Result<(), String> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE_NAME, KEYCHAIN_PROBE_ACCOUNT)
            .map_err(|e| e.to_string())?;
        match entry.get_password() {
            Ok(_) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn set_secret(&self, account: &str, secret: &str) -> DesktopResult<()> {
        let entry = Self::entry(account)?;
        entry.set_password(secret).map_err(|e| {
            DesktopError::keychain("KEYCHAIN_UNAVAILABLE", format!("写入系统钥匙串失败: {e}"))
        })
    }

    fn get_secret(&self, account: &str) -> DesktopResult<Option<Zeroizing<String>>> {
        let entry = Self::entry(account)?;
        match entry.get_password() {
            Ok(val) => Ok(Some(Zeroizing::new(val))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(DesktopError::keychain(
                "KEYCHAIN_UNAVAILABLE",
                format!("读取系统钥匙串失败: {e}"),
            )),
        }
    }

    fn delete_secret(&self, account: &str) -> DesktopResult<()> {
        let entry = Self::entry(account)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(DesktopError::keychain(
                "KEYCHAIN_UNAVAILABLE",
                format!("删除系统钥匙串凭据失败: {e}"),
            )),
        }
    }
}

/// 钥匙串服务（绝不阻塞启动，严格校验 key 命名白名单）
#[derive(Clone)]
pub struct KeychainService {
    backend: Arc<dyn KeychainBackend>,
}

impl KeychainService {
    pub fn new(backend: Arc<dyn KeychainBackend>) -> Self {
        Self { backend }
    }

    pub fn os_default() -> Self {
        Self::new(Arc::new(OsKeychainBackend))
    }

    pub fn validate_account_key(account: &str) -> DesktopResult<&str> {
        let trimmed = account.trim();
        if trimmed.len() < 8 || trimmed.len() > 160 {
            return Err(DesktopError::keychain(
                "INVALID_KEYCHAIN_KEY",
                "钥匙串键长度超出合法范围",
            ));
        }
        if !(trimmed.starts_with("unlock:") || trimmed.starts_with("refresh:")) {
            return Err(DesktopError::keychain(
                "INVALID_KEYCHAIN_KEY",
                "钥匙串键仅允许 unlock: 或 refresh: 前缀",
            ));
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@' | ':'))
        {
            return Err(DesktopError::keychain(
                "INVALID_KEYCHAIN_KEY",
                "钥匙串键包含非法字符",
            ));
        }
        Ok(trimmed)
    }

    pub async fn status(&self) -> KeychainStatus {
        let backend = Arc::clone(&self.backend);
        let name = backend.backend_name().to_string();
        match tokio::task::spawn_blocking(move || backend.probe_available()).await {
            Ok(Ok(())) => KeychainStatus {
                available: true,
                backend: name,
                detail: "系统安全钥匙串就绪".to_string(),
            },
            Ok(Err(reason)) => KeychainStatus {
                available: false,
                backend: name,
                detail: format!("系统钥匙串不可用，已自动降级为仅密码解锁模式（{reason}）"),
            },
            Err(e) => KeychainStatus {
                available: false,
                backend: name,
                detail: format!("探测系统钥匙串状态失败，已优雅降级（{e}）"),
            },
        }
    }

    pub async fn set_secret(&self, account: String, secret: Zeroizing<String>) -> DesktopResult<()> {
        let validated = Self::validate_account_key(&account)?.to_string();
        if secret.is_empty() {
            return Err(DesktopError::keychain(
                "INVALID_SECRET",
                "不能向系统钥匙串写入空凭据",
            ));
        }
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.set_secret(&validated, &secret))
            .await
            .map_err(|e| DesktopError::keychain("KEYCHAIN_UNAVAILABLE", format!("任务异常: {e}")))?
    }

    pub async fn get_secret(&self, account: String) -> DesktopResult<Option<Zeroizing<String>>> {
        let validated = Self::validate_account_key(&account)?.to_string();
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.get_secret(&validated))
            .await
            .map_err(|e| DesktopError::keychain("KEYCHAIN_UNAVAILABLE", format!("任务异常: {e}")))?
    }

    pub async fn has_secret(&self, account: String) -> DesktopResult<bool> {
        let secret = self.get_secret(account).await?;
        Ok(secret.is_some())
    }

    pub async fn delete_secret(&self, account: String) -> DesktopResult<()> {
        let validated = Self::validate_account_key(&account)?.to_string();
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.delete_secret(&validated))
            .await
            .map_err(|e| DesktopError::keychain("KEYCHAIN_UNAVAILABLE", format!("任务异常: {e}")))?
    }
}

// ==================== Tauri IPC 命令 ====================

#[tauri::command]
pub async fn keychain_status(state: State<'_, AppState>) -> DesktopResult<KeychainStatus> {
    Ok(state.keychain.status().await)
}

#[tauri::command]
pub async fn keychain_set_secret(
    account: String,
    secret: String,
    state: State<'_, AppState>,
) -> DesktopResult<()> {
    state
        .keychain
        .set_secret(account, Zeroizing::new(secret))
        .await
}

#[tauri::command]
pub async fn keychain_get_secret(
    account: String,
    state: State<'_, AppState>,
) -> DesktopResult<Option<String>> {
    let val = state.keychain.get_secret(account).await?;
    Ok(val.map(|s| s.to_string()))
}

#[tauri::command]
pub async fn keychain_has_secret(
    account: String,
    state: State<'_, AppState>,
) -> DesktopResult<bool> {
    state.keychain.has_secret(account).await
}

#[tauri::command]
pub async fn keychain_delete_secret(
    account: String,
    state: State<'_, AppState>,
) -> DesktopResult<()> {
    state.keychain.delete_secret(account).await
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct MockKeychain {
        available: bool,
        entries: Mutex<HashMap<String, String>>,
    }

    impl KeychainBackend for MockKeychain {
        fn backend_name(&self) -> &'static str {
            "MockKeychain"
        }

        fn probe_available(&self) -> Result<(), String> {
            if self.available {
                Ok(())
            } else {
                Err("headless CI without secret service".to_string())
            }
        }

        fn set_secret(&self, account: &str, secret: &str) -> DesktopResult<()> {
            if !self.available {
                return Err(DesktopError::keychain("KEYCHAIN_UNAVAILABLE", "不可用"));
            }
            self.entries
                .lock()
                .unwrap()
                .insert(account.to_string(), secret.to_string());
            Ok(())
        }

        fn get_secret(&self, account: &str) -> DesktopResult<Option<Zeroizing<String>>> {
            if !self.available {
                return Err(DesktopError::keychain("KEYCHAIN_UNAVAILABLE", "不可用"));
            }
            Ok(self
                .entries
                .lock()
                .unwrap()
                .get(account)
                .map(|s| Zeroizing::new(s.clone())))
        }

        fn delete_secret(&self, account: &str) -> DesktopResult<()> {
            if !self.available {
                return Err(DesktopError::keychain("KEYCHAIN_UNAVAILABLE", "不可用"));
            }
            self.entries.lock().unwrap().remove(account);
            Ok(())
        }
    }

    #[test]
    fn validates_keys_and_handles_store_and_graceful_degradation() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            // 可用环境：增删查 + 非法 key 拦截
            let ok_svc = KeychainService::new(Arc::new(MockKeychain {
                available: true,
                entries: Mutex::new(HashMap::new()),
            }));
            let st = ok_svc.status().await;
            assert!(st.available);

            assert!(ok_svc
                .set_secret("bad:key".to_string(), Zeroizing::new("x".to_string()))
                .await
                .is_err());

            let key = "unlock:user-123".to_string();
            ok_svc
                .set_secret(key.clone(), Zeroizing::new("secret-val".to_string()))
                .await
                .unwrap();
            assert!(ok_svc.has_secret(key.clone()).await.unwrap());
            assert_eq!(
                ok_svc.get_secret(key.clone()).await.unwrap().as_deref().map(|s| s.as_str()),
                Some("secret-val")
            );
            ok_svc.delete_secret(key.clone()).await.unwrap();
            assert!(!ok_svc.has_secret(key.clone()).await.unwrap());
            assert!(ok_svc.get_secret(key).await.unwrap().is_none());

            // 不可用环境（如无 Secret Service 的 Linux CI）：优雅降级不 panic
            let degraded_svc = KeychainService::new(Arc::new(MockKeychain {
                available: false,
                entries: Mutex::new(HashMap::new()),
            }));
            let degraded = degraded_svc.status().await;
            assert!(!degraded.available);
            assert!(degraded.detail.contains("降级"));
            let err = degraded_svc
                .get_secret("unlock:user-123".to_string())
                .await
                .unwrap_err();
            assert_eq!(err.code, "KEYCHAIN_UNAVAILABLE");
        });
    }
}
