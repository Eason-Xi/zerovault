use serde::Serialize;
use tauri::{AppHandle, State};

use crate::AppState;

pub const SHORTCUT_LOCK_VAULT: &str = "CmdOrCtrl+Shift+L";
pub const SHORTCUT_SHOW_WINDOW: &str = "CmdOrCtrl+Alt+V";

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ShortcutStatus {
    pub lock_shortcut: String,
    pub lock_registered: bool,
    pub show_shortcut: String,
    pub show_registered: bool,
    pub degraded_reason: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopRuntimeStatus {
    pub session_key_in_memory: bool,
    pub shortcuts: ShortcutStatus,
}

#[cfg(desktop)]
pub fn register_global_shortcuts(app: &AppHandle) -> ShortcutStatus {
    use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

    let mut status = ShortcutStatus {
        lock_shortcut: SHORTCUT_LOCK_VAULT.to_string(),
        lock_registered: false,
        show_shortcut: SHORTCUT_SHOW_WINDOW.to_string(),
        show_registered: false,
        degraded_reason: None,
    };

    let mut reasons: Vec<String> = Vec::new();
    let gs = app.global_shortcut();

    match gs.on_shortcut(SHORTCUT_LOCK_VAULT, |app_handle, _shortcut, event| {
        if event.state == ShortcutState::Pressed {
            crate::tray::trigger_lock(app_handle);
        }
    }) {
        Ok(()) => status.lock_registered = true,
        Err(err) => reasons.push(format!("锁定热键注册降级({SHORTCUT_LOCK_VAULT}): {err}")),
    }

    match gs.on_shortcut(SHORTCUT_SHOW_WINDOW, |app_handle, _shortcut, event| {
        if event.state == ShortcutState::Pressed {
            crate::platform::show_main_window(app_handle);
        }
    }) {
        Ok(()) => status.show_registered = true,
        Err(err) => reasons.push(format!("唤醒热键注册降级({SHORTCUT_SHOW_WINDOW}): {err}")),
    }

    if !reasons.is_empty() {
        status.degraded_reason = Some(reasons.join("；"));
    }

    status
}

#[cfg(not(desktop))]
pub fn register_global_shortcuts(_app: &AppHandle) -> ShortcutStatus {
    ShortcutStatus {
        lock_shortcut: SHORTCUT_LOCK_VAULT.to_string(),
        lock_registered: false,
        show_shortcut: SHORTCUT_SHOW_WINDOW.to_string(),
        show_registered: false,
        degraded_reason: Some("当前平台不支持全局热键".to_string()),
    }
}

#[tauri::command]
pub fn desktop_get_runtime_status(state: State<'_, AppState>) -> DesktopRuntimeStatus {
    let shortcuts = state
        .shortcuts
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default();
    DesktopRuntimeStatus {
        session_key_in_memory: state.session_key.is_unlocked(),
        shortcuts,
    }
}
