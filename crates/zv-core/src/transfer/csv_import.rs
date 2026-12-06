use std::collections::HashMap;

use chrono::Utc;
use uuid::Uuid;

use crate::error::{Result, ZvError};
use crate::models::{CustomField, CustomFieldType, Folder, ItemData, LoginUri, VaultItem};
use crate::transfer::VaultExportData;

const MAX_CSV_BYTES: usize = 32 * 1024 * 1024;
const MAX_CSV_RECORDS: usize = 50_000;

fn get_col(row: &csv::StringRecord, headers: &HashMap<String, usize>, names: &[&str]) -> Option<String> {
    for &name in names {
        if let Some(&idx) = headers.get(name) {
            if let Some(val) = row.get(idx) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

/// 读取敏感列（如密码、正文）时保留原始首尾空白，仅当完全为空串时返回 None
fn get_col_preserve_whitespace(
    row: &csv::StringRecord,
    headers: &HashMap<String, usize>,
    names: &[&str],
) -> Option<String> {
    for &name in names {
        if let Some(&idx) = headers.get(name) {
            if let Some(val) = row.get(idx) {
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn parse_bw_fields(raw: &str) -> Vec<CustomField> {
    raw.lines()
        .filter_map(|line| {
            let (k, v) = line.split_once(": ")?;
            Some(CustomField {
                name: k.trim().to_string(),
                value: v.trim().to_string(),
                field_type: CustomFieldType::Text,
            })
        })
        .collect()
}

/// 从通用 CSV（自动兼容 Chrome 密码导出与 Bitwarden CSV 格式）导入为密码库数据
pub fn import_csv(csv_str: &str) -> Result<VaultExportData> {
    if csv_str.len() > MAX_CSV_BYTES {
        return Err(ZvError::TransferError(
            "CSV 文件大小超过 32 MiB 安全上限".into(),
        ));
    }
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(csv_str.as_bytes());

    let raw_headers = reader
        .headers()
        .map_err(|e| ZvError::TransferError(format!("解析 CSV 表头失败: {e}")))?
        .clone();

    let mut headers: HashMap<String, usize> = HashMap::new();
    for (idx, name) in raw_headers.iter().enumerate() {
        headers.insert(name.trim().to_ascii_lowercase(), idx);
    }

    if !headers.contains_key("name") && !headers.contains_key("title") {
        return Err(ZvError::TransferError(
            "CSV 缺少必需列（name 或 title）".into(),
        ));
    }

    let now = Utc::now();
    let mut folder_map: HashMap<String, Uuid> = HashMap::new();
    let mut folders: Vec<Folder> = Vec::new();
    let mut items: Vec<VaultItem> = Vec::new();

    for record_res in reader.records() {
        if items.len() >= MAX_CSV_RECORDS {
            return Err(ZvError::TransferError(
                "CSV 导入行数超过 50,000 条安全上限".into(),
            ));
        }
        let row = record_res
            .map_err(|e| ZvError::TransferError(format!("解析 CSV 数据行失败: {e}")))?;

        let name = get_col(&row, &headers, &["name", "title"])
            .unwrap_or_else(|| "Untitled".to_string());

        let folder_id = if let Some(folder_name) = get_col(&row, &headers, &["folder"]) {
            if let Some(&id) = folder_map.get(&folder_name) {
                Some(id)
            } else {
                let folder = Folder::new(folder_name.clone(), now);
                let id = folder.id;
                folder_map.insert(folder_name, id);
                folders.push(folder);
                Some(id)
            }
        } else {
            None
        };

        let favorite = get_col(&row, &headers, &["favorite"])
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        let item_type = get_col(&row, &headers, &["type"])
            .unwrap_or_else(|| "login".to_string())
            .to_ascii_lowercase();

        let notes = get_col_preserve_whitespace(&row, &headers, &["notes", "note"]);
        let custom_fields = get_col(&row, &headers, &["fields"])
            .map(|f| parse_bw_fields(&f))
            .unwrap_or_default();

        let (data, item_notes) = if item_type == "note" {
            (
                ItemData::SecureNote {
                    content: notes.unwrap_or_default(),
                },
                None,
            )
        } else {
            let username = get_col(&row, &headers, &["login_username", "username"]);
            let password =
                get_col_preserve_whitespace(&row, &headers, &["login_password", "password"]);
            let uri_raw = get_col(&row, &headers, &["login_uri", "url"]);
            let totp = get_col(&row, &headers, &["login_totp", "totp"]);
            let uris = uri_raw
                .map(|raw_uris| {
                    raw_uris
                        .split([',', '\n'])
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|u| LoginUri {
                            uri: u.to_string(),
                            match_mode: None,
                        })
                        .collect()
                })
                .unwrap_or_default();

            (
                ItemData::Login {
                    username,
                    password,
                    uris,
                    totp,
                    password_history: Vec::new(),
                },
                notes,
            )
        };

        items.push(VaultItem {
            id: Uuid::new_v4(),
            name,
            folder_id,
            tags: Vec::new(),
            favorite,
            custom_fields,
            notes: item_notes,
            data,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        });
    }

    Ok(VaultExportData {
        exported_at: now,
        folders,
        items,
    })
}
