mod clipboard;
mod crypto;
mod error;
mod keychain;
mod platform;
mod shortcuts;
mod storage;
mod tray;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use tauri::{Manager, RunEvent, WindowEvent};

use crate::clipboard::SecureClipboardService;
use crate::crypto::SessionKeyGuard;
use crate::shortcuts::ShortcutStatus;
use crate::storage::LocalVaultStore;

pub struct AppState {
    pub store: LocalVaultStore,
    pub session_key: SessionKeyGuard,
    pub clipboard: SecureClipboardService,
    #[cfg(target_os = "macos")]
    pub local_unlock_transition: Mutex<()>,
    pub shortcuts: Mutex<ShortcutStatus>,
    pub quitting: AtomicBool,
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let mut builder = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init());

    #[cfg(desktop)]
    {
        builder = builder.plugin(tauri_plugin_global_shortcut::Builder::new().build());
    }

    let app = builder
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .map_err(|e| format!("无法获取系统应用数据目录: {e}"))?;
            let store = LocalVaultStore::open_in_dir(&data_dir)
                .map_err(|e| format!("初始化本地加密缓存数据库失败: {}", e.message))?;

            let shortcuts_status = shortcuts::register_global_shortcuts(app.handle());

            app.manage(AppState {
                store,
                session_key: SessionKeyGuard::new(),
                clipboard: SecureClipboardService::system(),
                #[cfg(target_os = "macos")]
                local_unlock_transition: Mutex::new(()),
                shortcuts: Mutex::new(shortcuts_status),
                quitting: AtomicBool::new(false),
            });

            // 托盘初始化失败不应导致无法开启桌面端，允许优雅降级
            if let Err(err) = tray::setup_tray(app) {
                eprintln!("ZeroVault 托盘初始化降级: {err}");
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    let quitting = window
                        .app_handle()
                        .try_state::<AppState>()
                        .map(|s| s.quitting.load(Ordering::SeqCst))
                        .unwrap_or(false);
                    if !quitting {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            // zv-core 原生密码学与业务指令（21 个核心 + 1 个敏感态清理）
            crypto::crypto_prepare_register,
            crypto::crypto_derive_login_keys,
            crypto::crypto_unwrap_vault_key,
            crypto::crypto_prepare_rotate_password,
            crypto::crypto_derive_recovery_keys,
            crypto::crypto_prepare_recovery_complete,
            crypto::crypto_prepare_rotate_recovery,
            crypto::crypto_encrypt_record,
            crypto::crypto_decrypt_record,
            crypto::crypto_totp_generate,
            crypto::crypto_totp_parse_uri,
            crypto::crypto_totp_build_uri,
            crypto::crypto_generate_password,
            crypto::crypto_generate_passphrase,
            crypto::crypto_audit_vault,
            crypto::crypto_match_uri,
            crypto::crypto_find_matching_items,
            crypto::crypto_export_zvbak,
            crypto::crypto_import_zvbak,
            crypto::crypto_export_bitwarden_json,
            crypto::crypto_import_bitwarden_json,
            crypto::crypto_import_csv,
            crypto::desktop_clear_session_secrets,
            // SQLite 本地离线安全存储（StorageProvider）
            storage::storage_get_server_url,
            storage::storage_set_server_url,
            storage::storage_get_account,
            storage::storage_set_account,
            storage::storage_get_preferences,
            storage::storage_set_preferences,
            storage::storage_list_records,
            storage::storage_get_record,
            storage::storage_upsert_records,
            storage::storage_delete_record,
            storage::storage_list_pending_ops,
            storage::storage_upsert_pending_op,
            storage::storage_remove_pending_ops,
            storage::storage_list_conflicts,
            storage::storage_upsert_conflicts,
            storage::storage_remove_conflict,
            storage::storage_clear_vault_data,
            // 原生剪贴板、系统钥匙串与平台桥接
            clipboard::desktop_clipboard_write,
            clipboard::desktop_clipboard_clear_if_matching,
            keychain::local_unlock_status,
            keychain::local_unlock_enable,
            keychain::local_unlock_open,
            keychain::local_unlock_disable,
            platform::desktop_get_device_info,
            platform::desktop_open_external_url,
            platform::desktop_save_text_file,
            platform::desktop_pick_text_file,
            shortcuts::desktop_get_runtime_status,
        ])
        .build(tauri::generate_context!())
        .expect("构建 ZeroVault Tauri 应用上下文失败");

    app.run(|app_handle, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen {
            has_visible_windows,
            ..
        } => {
            if !has_visible_windows {
                platform::show_main_window(app_handle);
            }
        }
        RunEvent::Exit => {
            if let Some(state) = app_handle.try_state::<AppState>() {
                state.session_key.clear();
                let _ = state.clipboard.clear_if_matching_sync();
            }
        }
        _ => {}
    });
}
