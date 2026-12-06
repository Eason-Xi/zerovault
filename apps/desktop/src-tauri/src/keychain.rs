use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

use crate::error::{DesktopError, DesktopResult};
use crate::AppState;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalUnlockStatus {
    supported: bool,
    touch_configured: bool,
    touch_state: &'static str,
    pin_configured: bool,
    pin_available: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    TouchId,
    Pin,
}

fn unsupported() -> DesktopError {
    DesktopError::keychain("LOCAL_UNLOCK_UNAVAILABLE", "请使用主密码解锁")
}

#[tauri::command]
pub fn local_unlock_status(state: State<'_, AppState>) -> DesktopResult<LocalUnlockStatus> {
    #[cfg(target_os = "macos")]
    return mac::status(&state);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = state;
        Ok(LocalUnlockStatus {
            supported: false,
            touch_configured: false,
            touch_state: "unavailable",
            pin_configured: false,
            pin_available: false,
        })
    }
}

#[tauri::command]
pub async fn local_unlock_enable(
    app: AppHandle,
    method: Method,
    master_password: String,
    pin: Option<String>,
    confirmation: Option<String>,
) -> DesktopResult<()> {
    let password = Zeroizing::new(master_password);
    #[cfg(target_os = "macos")]
    let epoch = app.state::<AppState>().session_key.epoch();
    let pin = Zeroizing::new(pin.unwrap_or_default());
    let confirmation = Zeroizing::new(confirmation.unwrap_or_default());
    run_local(app, move |state| {
        #[cfg(target_os = "macos")]
        return mac::enable(state, epoch, method, password, &pin, &confirmation);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (state, method, password, pin, confirmation);
            Err(unsupported())
        }
    })
    .await
}

#[tauri::command]
pub async fn local_unlock_open(
    app: AppHandle,
    method: Method,
    pin: Option<String>,
) -> DesktopResult<String> {
    #[cfg(target_os = "macos")]
    let epoch = app.state::<AppState>().session_key.epoch();
    let pin = Zeroizing::new(pin.unwrap_or_default());
    run_local(app, move |state| {
        #[cfg(target_os = "macos")]
        return mac::unlock(state, epoch, method, &pin);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (state, method, pin);
            Err(unsupported())
        }
    })
    .await
}

#[tauri::command]
pub async fn local_unlock_disable(
    app: AppHandle,
    method: Method,
    master_password: Option<String>,
) -> DesktopResult<()> {
    #[cfg(target_os = "macos")]
    let epoch = app.state::<AppState>().session_key.epoch();
    let password = Zeroizing::new(master_password.unwrap_or_default());
    run_local(app, move |state| {
        #[cfg(target_os = "macos")]
        return mac::disable(state, epoch, method, password);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (state, method, password);
            Err(unsupported())
        }
    })
    .await
}

async fn run_local<T: Send + 'static>(
    app: AppHandle,
    f: impl FnOnce(&AppState) -> DesktopResult<T> + Send + 'static,
) -> DesktopResult<T> {
    tokio::task::spawn_blocking(move || f(&app.state::<AppState>()))
        .await
        .map_err(|_| unsupported())?
}

#[cfg(target_os = "macos")]
#[path = "keychain_macos.rs"]
pub mod mac;
