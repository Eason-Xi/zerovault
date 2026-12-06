use std::sync::atomic::Ordering;

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Emitter, Manager};

use crate::platform::show_main_window;
use crate::AppState;

pub const EVENT_LOCK_VAULT: &str = "zv://lock";
pub const EVENT_SYNC_VAULT: &str = "zv://sync";

const TRAY_MENU_SHOW: &str = "tray_show";
const TRAY_MENU_SYNC: &str = "tray_sync";
const TRAY_MENU_LOCK: &str = "tray_lock";
const TRAY_MENU_QUIT: &str = "tray_quit";

/// 触发应用立即锁定：清空 Rust 侧内存密钥态、条件清理剪贴板，并通知前端锁定工作台
pub fn trigger_lock(app: &AppHandle) {
    if let Some(state) = app.try_state::<AppState>() {
        state.session_key.clear();
        let clipboard = state.clipboard.clone();
        tauri::async_runtime::spawn(async move {
            let _ = clipboard.clear_if_matching().await;
        });
    }
    let _ = app.emit(EVENT_LOCK_VAULT, ());
}

/// 触发前端执行增量同步
pub fn trigger_sync(app: &AppHandle) {
    let _ = app.emit(EVENT_SYNC_VAULT, ());
}

/// 安全退出整个桌面应用：清理内存密钥态及匹配剪贴板后退出进程
pub fn quit_application(app: &AppHandle) {
    if let Some(state) = app.try_state::<AppState>() {
        state.quitting.store(true, Ordering::SeqCst);
        state.session_key.clear();
        let _ = state.clipboard.clear_if_matching_sync();
    }
    app.exit(0);
}

pub fn setup_tray(app: &App) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, TRAY_MENU_SHOW, "显示 ZeroVault", true, None::<&str>)?;
    let sync_item = MenuItem::with_id(app, TRAY_MENU_SYNC, "立即同步", true, None::<&str>)?;
    let lock_item = MenuItem::with_id(app, TRAY_MENU_LOCK, "立即锁定密码库", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, TRAY_MENU_QUIT, "退出 ZeroVault", true, None::<&str>)?;

    let menu = Menu::with_items(app, &[&show_item, &sync_item, &lock_item, &sep, &quit_item])?;

    let icon = Image::from_bytes(include_bytes!("../icons/tray-icon.png"))?;

    let builder = TrayIconBuilder::with_id("zerovault-tray")
        .icon_templated(icon)
        .tooltip("ZeroVault — 零知识密码库")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            TRAY_MENU_SHOW => show_main_window(app),
            TRAY_MENU_SYNC => trigger_sync(app),
            TRAY_MENU_LOCK => trigger_lock(app),
            TRAY_MENU_QUIT => quit_application(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    builder.build(app)?;
    Ok(())
}
