use serde::Serialize;
use zv_core::ZvError;

/// Tauri IPC 统一结构化错误（与 @zerovault/client `ZvCryptoError` 对齐）
#[derive(Debug, Clone, Serialize)]
pub struct DesktopError {
    pub code: String,
    pub message: String,
}

impl DesktopError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("DESKTOP_INTERNAL_ERROR", message)
    }

    pub fn storage(message: impl Into<String>) -> Self {
        Self::new("STORAGE_ERROR", message)
    }

    pub fn clipboard(message: impl Into<String>) -> Self {
        Self::new("CLIPBOARD_ERROR", message)
    }

    pub fn keychain(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, message)
    }

    pub fn platform(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, message)
    }
}

impl From<ZvError> for DesktopError {
    fn from(err: ZvError) -> Self {
        Self {
            code: err.code().to_string(),
            message: err.to_string(),
        }
    }
}

pub type DesktopResult<T> = std::result::Result<T, DesktopError>;
