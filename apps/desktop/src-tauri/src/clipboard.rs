use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tauri::State;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{DesktopError, DesktopResult};
use crate::AppState;

/// 剪贴板底层抽象（便于在无桌面 GUI 的 CI 中进行内存级单元测试）
pub trait ClipboardBackend: Send + Sync + 'static {
    fn write_text(&self, text: &str) -> DesktopResult<()>;
    fn read_text(&self) -> DesktopResult<Option<Zeroizing<String>>>;
    fn clear_clipboard(&self) -> DesktopResult<()>;
}

/// 基于 `arboard` 的全平台原生剪贴板实现
#[derive(Debug, Default)]
pub struct SystemClipboardBackend;

impl ClipboardBackend for SystemClipboardBackend {
    fn write_text(&self, text: &str) -> DesktopResult<()> {
        let mut cb = arboard::Clipboard::new()
            .map_err(|e| DesktopError::clipboard(format!("初始化系统剪贴板失败: {e}")))?;
        cb.set_text(text.to_owned())
            .map_err(|e| DesktopError::clipboard(format!("写入系统剪贴板失败: {e}")))?;
        Ok(())
    }

    fn read_text(&self) -> DesktopResult<Option<Zeroizing<String>>> {
        let mut cb = arboard::Clipboard::new()
            .map_err(|e| DesktopError::clipboard(format!("读取系统剪贴板失败: {e}")))?;
        match cb.get_text() {
            Ok(val) => Ok(Some(Zeroizing::new(val))),
            // 剪贴板为空或当前存放非文本内容（如图片）时返回 None，避免误清用户内容
            Err(arboard::Error::ContentNotAvailable) => Ok(None),
            Err(_) => Ok(None),
        }
    }

    fn clear_clipboard(&self) -> DesktopResult<()> {
        let mut cb = arboard::Clipboard::new()
            .map_err(|e| DesktopError::clipboard(format!("清理系统剪贴板失败: {e}")))?;
        if cb.clear().is_err() {
            cb.set_text(String::new())
                .map_err(|e| DesktopError::clipboard(format!("清空系统剪贴板失败: {e}")))?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct ClipboardState {
    last_digest: Option<[u8; 32]>,
    generation: u64,
    clear_task: Option<tokio::task::AbortHandle>,
}

impl ClipboardState {
    fn zeroize_digest(&mut self) {
        if let Some(ref mut digest) = self.last_digest {
            digest.zeroize();
        }
        self.last_digest = None;
    }

    fn cancel_timer(&mut self) {
        if let Some(handle) = self.clear_task.take() {
            handle.abort();
        }
    }
}

impl Drop for ClipboardState {
    fn drop(&mut self) {
        self.cancel_timer();
        self.zeroize_digest();
    }
}

/// 安全剪贴板服务：仅驻留最近写入内容的 SHA-256 摘要，并在到期/锁定时比对一致后才清空
#[derive(Clone)]
pub struct SecureClipboardService {
    backend: Arc<dyn ClipboardBackend>,
    state: Arc<Mutex<ClipboardState>>,
}

impl SecureClipboardService {
    pub fn new(backend: Arc<dyn ClipboardBackend>) -> Self {
        Self {
            backend,
            state: Arc::new(Mutex::new(ClipboardState::default())),
        }
    }

    pub fn system() -> Self {
        Self::new(Arc::new(SystemClipboardBackend))
    }

    fn sha256_bytes(text: &str) -> [u8; 32] {
        Sha256::digest(text.as_bytes()).into()
    }

    /// 写入敏感文本并启动后台自动清理定时器（seconds == 0 时关闭自动清理）
    pub async fn write_secret(
        &self,
        text: Zeroizing<String>,
        auto_clear_seconds: u64,
    ) -> DesktopResult<()> {
        let delay = Duration::from_secs(auto_clear_seconds.min(86_400));
        self.write_secret_with_duration(text, delay).await
    }

    pub async fn write_secret_with_duration(
        &self,
        text: Zeroizing<String>,
        delay: Duration,
    ) -> DesktopResult<()> {
        let digest = Self::sha256_bytes(&text);
        let backend = Arc::clone(&self.backend);

        tokio::task::spawn_blocking(move || backend.write_text(&text))
            .await
            .map_err(|e| DesktopError::clipboard(format!("剪贴板写入任务异常: {e}")))??;

        let expected_gen = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| DesktopError::clipboard("剪贴板状态锁异常"))?;
            guard.cancel_timer();
            guard.zeroize_digest();
            guard.generation = guard.generation.saturating_add(1);
            guard.last_digest = Some(digest);
            guard.generation
        };

        if !delay.is_zero() {
            let service = self.clone();
            let handle = tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = service.clear_if_matching_for_gen(Some(expected_gen)).await;
            })
            .abort_handle();

            let mut guard = self
                .state
                .lock()
                .map_err(|_| DesktopError::clipboard("剪贴板状态锁异常"))?;
            if guard.generation == expected_gen {
                guard.clear_task = Some(handle);
            } else {
                handle.abort();
            }
        }

        Ok(())
    }

    fn check_and_clear_backend(
        backend: &dyn ClipboardBackend,
        expected_digest: &mut [u8; 32],
    ) -> DesktopResult<bool> {
        let current = backend.read_text()?;
        let matched = match current {
            Some(ref txt) if !txt.is_empty() => {
                let mut current_digest = Self::sha256_bytes(txt);
                let eq = bool::from(current_digest.ct_eq(expected_digest));
                current_digest.zeroize();
                eq
            }
            _ => false,
        };
        expected_digest.zeroize();
        if matched {
            backend.clear_clipboard()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// 同步版条件清理：用于应用退出等同步路径，避免依赖异步运行时 block_on
    pub fn clear_if_matching_sync(&self) -> DesktopResult<bool> {
        let (active_gen, mut expected_digest) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| DesktopError::clipboard("剪贴板状态锁异常"))?;
            let Some(digest) = guard.last_digest else {
                return Ok(false);
            };
            guard.cancel_timer();
            (guard.generation, digest)
        };

        let cleared = Self::check_and_clear_backend(self.backend.as_ref(), &mut expected_digest)?;
        if let Ok(mut guard) = self.state.lock() {
            if guard.generation == active_gen {
                guard.zeroize_digest();
                guard.clear_task = None;
            }
        }
        Ok(cleared)
    }

    /// 仅当当前剪贴板文本与最近一次写入的敏感值 SHA-256 常量时间比对一致时才清空剪贴板
    pub async fn clear_if_matching(&self) -> DesktopResult<bool> {
        self.clear_if_matching_for_gen(None).await
    }

    async fn clear_if_matching_for_gen(&self, expected_gen: Option<u64>) -> DesktopResult<bool> {
        let snapshot = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| DesktopError::clipboard("剪贴板状态锁异常"))?;
            if let Some(target_gen) = expected_gen {
                if guard.generation != target_gen {
                    return Ok(false);
                }
            }
            let Some(digest) = guard.last_digest else {
                return Ok(false);
            };
            if expected_gen.is_none() {
                guard.cancel_timer();
            } else {
                guard.clear_task = None;
            }
            (guard.generation, digest)
        };

        let (active_gen, mut expected_digest) = snapshot;
        let backend = Arc::clone(&self.backend);

        let cleared = tokio::task::spawn_blocking(move || {
            Self::check_and_clear_backend(backend.as_ref(), &mut expected_digest)
        })
        .await
        .map_err(|e| DesktopError::clipboard(format!("剪贴板清理任务异常: {e}")))??;

        // 清理已比对过的摘要，避免重复清理或状态残留
        if let Ok(mut guard) = self.state.lock() {
            if guard.generation == active_gen {
                guard.zeroize_digest();
                guard.clear_task = None;
            }
        }

        Ok(cleared)
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardClearOutcome {
    pub cleared: bool,
}

// ==================== Tauri IPC 命令 ====================

#[tauri::command]
pub async fn desktop_clipboard_write(
    text: String,
    auto_clear_seconds: Option<u64>,
    state: State<'_, AppState>,
) -> DesktopResult<()> {
    let secret = Zeroizing::new(text);
    let secs = auto_clear_seconds.unwrap_or(30);
    state.clipboard.write_secret(secret, secs).await
}

#[tauri::command]
pub async fn desktop_clipboard_clear_if_matching(
    state: State<'_, AppState>,
) -> DesktopResult<ClipboardClearOutcome> {
    let cleared = state.clipboard.clear_if_matching().await?;
    Ok(ClipboardClearOutcome { cleared })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MemoryClipboardBackend {
        content: Mutex<Option<String>>,
        clear_calls: Mutex<usize>,
    }

    impl MemoryClipboardBackend {
        fn snapshot(&self) -> Option<String> {
            self.content.lock().unwrap().clone()
        }

        fn set_external(&self, value: &str) {
            *self.content.lock().unwrap() = Some(value.to_string());
        }

        fn clear_count(&self) -> usize {
            *self.clear_calls.lock().unwrap()
        }
    }

    impl ClipboardBackend for MemoryClipboardBackend {
        fn write_text(&self, text: &str) -> DesktopResult<()> {
            *self.content.lock().unwrap() = Some(text.to_string());
            Ok(())
        }

        fn read_text(&self) -> DesktopResult<Option<Zeroizing<String>>> {
            Ok(self
                .content
                .lock()
                .unwrap()
                .as_ref()
                .map(|s| Zeroizing::new(s.clone())))
        }

        fn clear_clipboard(&self) -> DesktopResult<()> {
            *self.clear_calls.lock().unwrap() += 1;
            *self.content.lock().unwrap() = None;
            Ok(())
        }
    }

    #[test]
    fn auto_clears_when_unchanged_and_skips_when_user_copied_other_text() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let backend = Arc::new(MemoryClipboardBackend::default());
            let svc = SecureClipboardService::new(backend.clone());

            // 1. 到期且内容未被覆盖 -> 自动清空
            svc.write_secret_with_duration(
                Zeroizing::new("secret-pw-1".to_string()),
                Duration::from_millis(60),
            )
            .await
            .unwrap();
            assert_eq!(backend.snapshot().as_deref(), Some("secret-pw-1"));

            tokio::time::sleep(Duration::from_millis(140)).await;
            assert_eq!(backend.snapshot(), None);
            assert_eq!(backend.clear_count(), 1);

            // 2. 到期前用户复制了新文本 -> 摘要不一致 -> 绝不误清用户内容
            svc.write_secret_with_duration(
                Zeroizing::new("secret-pw-2".to_string()),
                Duration::from_millis(60),
            )
            .await
            .unwrap();
            backend.set_external("user-copied-article-link");

            tokio::time::sleep(Duration::from_millis(140)).await;
            assert_eq!(
                backend.snapshot().as_deref(),
                Some("user-copied-article-link")
            );
            assert_eq!(backend.clear_count(), 1);
        });
    }

    #[test]
    fn consecutive_writes_invalidate_previous_timer_and_clear_if_matching_checks_hash() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let backend = Arc::new(MemoryClipboardBackend::default());
            let svc = SecureClipboardService::new(backend.clone());

            // 第一次写入 50ms 清理，紧接着覆盖写入 250ms 清理
            svc.write_secret_with_duration(
                Zeroizing::new("first-secret".to_string()),
                Duration::from_millis(50),
            )
            .await
            .unwrap();
            svc.write_secret_with_duration(
                Zeroizing::new("second-secret".to_string()),
                Duration::from_millis(250),
            )
            .await
            .unwrap();

            // 100ms 时第一次定时器应已被取消，第二次秘密仍保留
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(backend.snapshot().as_deref(), Some("second-secret"));

            // 主动调用 clear_if_matching 匹配并清理
            let cleared = svc.clear_if_matching().await.unwrap();
            assert!(cleared);
            assert_eq!(backend.snapshot(), None);

            // 再次调用应幂等返回 false
            assert!(!svc.clear_if_matching().await.unwrap());

            // 同步路径 clear_if_matching_sync 校验
            svc.write_secret_with_duration(
                Zeroizing::new("sync-exit-secret".to_string()),
                Duration::from_secs(30),
            )
            .await
            .unwrap();
            assert!(svc.clear_if_matching_sync().unwrap());
            assert_eq!(backend.snapshot(), None);
            assert!(!svc.clear_if_matching_sync().unwrap());
        });
    }
}
