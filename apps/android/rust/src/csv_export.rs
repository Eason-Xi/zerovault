//! 可由共享核心 CSV 导入器读取的 Bitwarden CSV 导出。
use std::collections::HashMap;

use zv_core::models::ItemData;
use zv_core::transfer::VaultExportData;
use zv_core::{Result, ZvError};

pub fn export_csv(data: &VaultExportData) -> Result<String> {
    let folders: HashMap<_, _> = data
        .folders
        .iter()
        .filter(|folder| folder.deleted_at.is_none())
        .map(|folder| (folder.id, folder.name.as_str()))
        .collect();
    let mut writer = csv::Writer::from_writer(Vec::new());
    let invalid_csv = || ZvError::TransferError("无法写入 CSV 导出数据".into());
    writer
        .write_record([
            "folder",
            "favorite",
            "type",
            "name",
            "notes",
            "login_uri",
            "login_username",
            "login_password",
            "login_totp",
        ])
        .map_err(|_| invalid_csv())?;
    let mut count = 0;
    let mut value_bytes = 0;
    for item in data.items.iter().filter(|item| item.deleted_at.is_none()) {
        let uris;
        let (kind, notes, uri, username, password, totp) = match &item.data {
            ItemData::Login {
                username,
                password,
                uris: entries,
                totp,
                ..
            } => {
                uris = entries
                    .iter()
                    .map(|entry| entry.uri.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                (
                    "login",
                    item.notes.as_deref().unwrap_or(""),
                    uris.as_str(),
                    username.as_deref().unwrap_or(""),
                    password.as_deref().unwrap_or(""),
                    totp.as_deref().unwrap_or(""),
                )
            }
            ItemData::SecureNote { content } => ("note", content.as_str(), "", "", "", ""),
            _ => continue,
        };
        let folder = item
            .folder_id
            .and_then(|id| folders.get(&id))
            .copied()
            .unwrap_or("");
        let cells = [
            folder,
            if item.favorite { "1" } else { "0" },
            kind,
            &item.name,
            notes,
            uri,
            username,
            password,
            totp,
        ];
        count += 1;
        value_bytes += cells.iter().map(|value| value.len()).sum::<usize>();
        if count > 50_000 || value_bytes > 32 * 1024 * 1024 {
            return Err(ZvError::TransferError(
                "CSV 导出超过大小或条目数量限制".into(),
            ));
        }
        writer.write_record(cells).map_err(|_| invalid_csv())?;
    }
    let bytes = writer.into_inner().map_err(|_| invalid_csv())?;
    if bytes.len() > 32 * 1024 * 1024 {
        return Err(ZvError::TransferError("CSV 文件超过 32 MiB".into()));
    }
    String::from_utf8(bytes).map_err(|_| invalid_csv())
}
