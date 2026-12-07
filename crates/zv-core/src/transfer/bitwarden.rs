use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, ZvError};
use crate::models::{
    CustomField, CustomFieldType, EnvEntry, Folder, ItemData, LoginUri, PasswordHistoryEntry,
    UriMatchMode, VaultItem,
};
use crate::transfer::VaultExportData;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Vec<BwFolder>,
    #[serde(default)]
    items: Vec<BwItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwFolder {
    id: String,
    name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwUri {
    uri: String,
    #[serde(rename = "match", default)]
    match_mode: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwField {
    name: String,
    #[serde(default)]
    value: Option<String>,
    #[serde(rename = "type", default)]
    field_type: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwPasswordHistory {
    password: String,
    last_used_date: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwLogin {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    uris: Vec<BwUri>,
    #[serde(default)]
    totp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwCard {
    #[serde(default)]
    cardholder_name: Option<String>,
    #[serde(default)]
    brand: Option<String>,
    #[serde(default)]
    number: Option<String>,
    #[serde(default)]
    exp_month: Option<String>,
    #[serde(default)]
    exp_year: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwIdentity {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    first_name: Option<String>,
    #[serde(default)]
    middle_name: Option<String>,
    #[serde(default)]
    last_name: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    company: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    phone: Option<String>,
    #[serde(default)]
    address1: Option<String>,
    #[serde(default)]
    address2: Option<String>,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    postal_code: Option<String>,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    ssn: Option<String>,
    #[serde(default)]
    passport_number: Option<String>,
    #[serde(default)]
    license_number: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwSshKey {
    #[serde(default)]
    private_key: Option<String>,
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    key_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwItem {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(rename = "type")]
    item_type: u8,
    name: String,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    fields: Vec<BwField>,
    #[serde(default)]
    login: Option<BwLogin>,
    #[serde(default)]
    card: Option<BwCard>,
    #[serde(default)]
    identity: Option<BwIdentity>,
    #[serde(default)]
    ssh_key: Option<BwSshKey>,
    #[serde(default)]
    password_history: Vec<BwPasswordHistory>,
    #[serde(default)]
    creation_date: Option<DateTime<Utc>>,
    #[serde(default)]
    revision_date: Option<DateTime<Utc>>,
    #[serde(default)]
    deleted_date: Option<DateTime<Utc>>,
}

fn bw_match_to_zv(m: Option<u8>) -> Option<UriMatchMode> {
    match m {
        Some(0) => Some(UriMatchMode::Domain),
        Some(1) => Some(UriMatchMode::Host),
        Some(2) => Some(UriMatchMode::StartsWith),
        Some(3) => Some(UriMatchMode::Exact),
        Some(4) => Some(UriMatchMode::Regex),
        Some(5) => Some(UriMatchMode::Never),
        _ => None,
    }
}

fn zv_match_to_bw(m: Option<UriMatchMode>) -> Option<u8> {
    m.map(|mode| match mode {
        UriMatchMode::Domain => 0,
        UriMatchMode::Host => 1,
        UriMatchMode::StartsWith => 2,
        UriMatchMode::Exact => 3,
        UriMatchMode::Regex => 4,
        UriMatchMode::Never => 5,
    })
}

/// 导出为标准 Bitwarden 未加密 JSON 格式
pub fn export_bitwarden_json(data: &VaultExportData) -> Result<String> {
    let folders = data
        .folders
        .iter()
        .filter(|f| f.deleted_at.is_none())
        .map(|f| BwFolder {
            id: f.id.to_string(),
            name: f.name.clone(),
        })
        .collect();

    let mut items = Vec::with_capacity(data.items.len());
    for item in data.items.iter().filter(|item| item.deleted_at.is_none()) {
        let mut bw_fields: Vec<BwField> = item
            .custom_fields
            .iter()
            .map(|cf| BwField {
                name: cf.name.clone(),
                value: Some(cf.value.clone()),
                field_type: match cf.field_type {
                    CustomFieldType::Text => 0,
                    CustomFieldType::Hidden => 1,
                    CustomFieldType::Boolean => 2,
                },
            })
            .collect();

        let (item_type, login, card, identity, ssh_key, pw_hist) = match &item.data {
            ItemData::Login {
                username,
                password,
                uris,
                totp,
                password_history,
            } => (
                1,
                Some(BwLogin {
                    username: username.clone(),
                    password: password.clone(),
                    uris: uris
                        .iter()
                        .map(|u| BwUri {
                            uri: u.uri.clone(),
                            match_mode: zv_match_to_bw(u.match_mode),
                        })
                        .collect(),
                    totp: totp.clone(),
                }),
                None,
                None,
                None,
                password_history
                    .iter()
                    .map(|p| BwPasswordHistory {
                        password: p.password.clone(),
                        last_used_date: p.changed_at,
                    })
                    .collect(),
            ),
            ItemData::SecureNote { content } => {
                // Bitwarden SecureNote 的正文存在 notes，若外层已有 notes 则保留自定义字段
                if item.notes.is_none() {
                    // 在外层统一填 notes
                } else {
                    bw_fields.push(BwField {
                        name: "zv_note_content".to_string(),
                        value: Some(content.clone()),
                        field_type: 0,
                    });
                }
                (2, None, None, None, None, Vec::new())
            }
            ItemData::Card {
                cardholder_name,
                number,
                brand,
                exp_month,
                exp_year,
                code,
            } => (
                3,
                None,
                Some(BwCard {
                    cardholder_name: cardholder_name.clone(),
                    brand: brand.clone(),
                    number: number.clone(),
                    exp_month: exp_month.clone(),
                    exp_year: exp_year.clone(),
                    code: code.clone(),
                }),
                None,
                None,
                Vec::new(),
            ),
            ItemData::Identity {
                title,
                first_name,
                middle_name,
                last_name,
                username,
                company,
                email,
                phone,
                address1,
                address2,
                city,
                state,
                postal_code,
                country,
                ssn,
                passport_number,
                license_number,
            } => (
                4,
                None,
                None,
                Some(BwIdentity {
                    title: title.clone(),
                    first_name: first_name.clone(),
                    middle_name: middle_name.clone(),
                    last_name: last_name.clone(),
                    username: username.clone(),
                    company: company.clone(),
                    email: email.clone(),
                    phone: phone.clone(),
                    address1: address1.clone(),
                    address2: address2.clone(),
                    city: city.clone(),
                    state: state.clone(),
                    postal_code: postal_code.clone(),
                    country: country.clone(),
                    ssn: ssn.clone(),
                    passport_number: passport_number.clone(),
                    license_number: license_number.clone(),
                }),
                None,
                Vec::new(),
            ),
            ItemData::SshKey {
                private_key,
                public_key,
                fingerprint,
                passphrase,
            } => {
                if let Some(pp) = passphrase {
                    bw_fields.push(BwField {
                        name: "zv_ssh_passphrase".to_string(),
                        value: Some(pp.clone()),
                        field_type: 1,
                    });
                }
                (
                    5,
                    None,
                    None,
                    None,
                    Some(BwSshKey {
                        private_key: Some(private_key.clone()),
                        public_key: Some(public_key.clone()),
                        key_fingerprint: fingerprint.clone(),
                    }),
                    Vec::new(),
                )
            }
            ItemData::ApiKey { service, env } => {
                bw_fields.push(BwField {
                    name: "zv_item_type".to_string(),
                    value: Some("api_key".to_string()),
                    field_type: 0,
                });
                if let Some(svc) = service {
                    bw_fields.push(BwField {
                        name: "zv_api_service".to_string(),
                        value: Some(svc.clone()),
                        field_type: 0,
                    });
                }
                for entry in env {
                    bw_fields.push(BwField {
                        name: entry.key.clone(),
                        value: Some(entry.value.clone()),
                        field_type: 1,
                    });
                }
                (2, None, None, None, None, Vec::new())
            }
        };

        let notes = match &item.data {
            ItemData::SecureNote { content } if item.notes.is_none() => Some(content.clone()),
            _ => item.notes.clone(),
        };

        items.push(BwItem {
            id: Some(item.id.to_string()),
            folder_id: item.folder_id.map(|id| id.to_string()),
            item_type,
            name: item.name.clone(),
            notes,
            favorite: item.favorite,
            fields: bw_fields,
            login,
            card,
            identity,
            ssh_key,
            password_history: pw_hist,
            creation_date: Some(item.created_at),
            revision_date: Some(item.updated_at),
            deleted_date: item.deleted_at,
        });
    }

    let payload = BwExport {
        encrypted: false,
        folders,
        items,
    };
    Ok(serde_json::to_string_pretty(&payload)?)
}

/// 从 Bitwarden 未加密 JSON 导入为 ZeroVault 密码库数据（统一生成新 UUID，防止外部撞车覆盖既有记录）
pub fn import_bitwarden_json(json_str: &str) -> Result<VaultExportData> {
    if json_str.len() > 32 * 1024 * 1024 {
        return Err(ZvError::TransferError(
            "Bitwarden JSON 文件大小超过 32 MiB 安全上限".into(),
        ));
    }
    let bw: BwExport = serde_json::from_str(json_str)?;
    if bw.encrypted {
        return Err(ZvError::TransferError(
            "不支持直接导入 Bitwarden 加密 JSON，请导出为未加密 JSON 后再导入".into(),
        ));
    }
    if bw.items.len() > 50_000 || bw.folders.len() > 50_000 {
        return Err(ZvError::TransferError(
            "Bitwarden JSON 中的条目或文件夹数量超过 50,000 上限".into(),
        ));
    }

    let now = Utc::now();
    let mut folder_id_map: HashMap<String, Uuid> = HashMap::new();
    let mut folders = Vec::with_capacity(bw.folders.len());

    for f in bw.folders {
        let uuid = Uuid::new_v4();
        folder_id_map.insert(f.id, uuid);
        folders.push(Folder {
            id: uuid,
            name: f.name,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        });
    }

    let mut items = Vec::with_capacity(bw.items.len());
    for raw in bw.items {
        let item_id = Uuid::new_v4();
        let folder_id = raw
            .folder_id
            .as_deref()
            .and_then(|fid| folder_id_map.get(fid).copied());

        let mut custom_fields = Vec::new();
        let mut is_api_key = raw.fields.iter().any(|f| {
            f.name == "zv_api_service"
                || (f.name == "zv_item_type" && f.value.as_deref() == Some("api_key"))
        });
        let mut api_service: Option<String> = None;
        let mut api_env: Vec<EnvEntry> = Vec::new();
        let mut ssh_passphrase: Option<String> = None;
        let mut explicit_note_content: Option<String> = None;

        for f in raw.fields {
            let val = f.value.unwrap_or_default();
            match f.name.as_str() {
                "zv_item_type" if val == "api_key" => is_api_key = true,
                "zv_api_service" => {
                    is_api_key = true;
                    api_service = Some(val);
                }
                "zv_ssh_passphrase" => ssh_passphrase = Some(val),
                "zv_note_content" => explicit_note_content = Some(val),
                _ => {
                    if f.field_type == 1 && is_api_key {
                        api_env.push(EnvEntry {
                            key: f.name,
                            value: val,
                            description: None,
                        });
                    } else {
                        custom_fields.push(CustomField {
                            name: f.name,
                            value: val,
                            field_type: match f.field_type {
                                1 => CustomFieldType::Hidden,
                                2 => CustomFieldType::Boolean,
                                _ => CustomFieldType::Text,
                            },
                        });
                    }
                }
            }
        }

        let (data, notes) = match raw.item_type {
            1 => {
                let login = raw.login.unwrap_or(BwLogin {
                    username: None,
                    password: None,
                    uris: Vec::new(),
                    totp: None,
                });
                (
                    ItemData::Login {
                        username: login.username,
                        password: login.password,
                        uris: login
                            .uris
                            .into_iter()
                            .map(|u| LoginUri {
                                uri: u.uri,
                                match_mode: bw_match_to_zv(u.match_mode),
                            })
                            .collect(),
                        totp: login.totp,
                        password_history: raw
                            .password_history
                            .into_iter()
                            .map(|p| PasswordHistoryEntry {
                                password: p.password,
                                changed_at: p.last_used_date,
                            })
                            .collect(),
                    },
                    raw.notes,
                )
            }
            2 => {
                if is_api_key {
                    (
                        ItemData::ApiKey {
                            service: api_service,
                            env: api_env,
                        },
                        raw.notes,
                    )
                } else if let Some(content) = explicit_note_content {
                    (ItemData::SecureNote { content }, raw.notes)
                } else {
                    (
                        ItemData::SecureNote {
                            content: raw.notes.unwrap_or_default(),
                        },
                        None,
                    )
                }
            }
            3 => {
                let card = raw.card.unwrap_or(BwCard {
                    cardholder_name: None,
                    brand: None,
                    number: None,
                    exp_month: None,
                    exp_year: None,
                    code: None,
                });
                (
                    ItemData::Card {
                        cardholder_name: card.cardholder_name,
                        number: card.number,
                        brand: card.brand,
                        exp_month: card.exp_month,
                        exp_year: card.exp_year,
                        code: card.code,
                    },
                    raw.notes,
                )
            }
            4 => {
                let idn = raw.identity.unwrap_or(BwIdentity {
                    title: None,
                    first_name: None,
                    middle_name: None,
                    last_name: None,
                    username: None,
                    company: None,
                    email: None,
                    phone: None,
                    address1: None,
                    address2: None,
                    city: None,
                    state: None,
                    postal_code: None,
                    country: None,
                    ssn: None,
                    passport_number: None,
                    license_number: None,
                });
                (
                    ItemData::Identity {
                        title: idn.title,
                        first_name: idn.first_name,
                        middle_name: idn.middle_name,
                        last_name: idn.last_name,
                        username: idn.username,
                        company: idn.company,
                        email: idn.email,
                        phone: idn.phone,
                        address1: idn.address1,
                        address2: idn.address2,
                        city: idn.city,
                        state: idn.state,
                        postal_code: idn.postal_code,
                        country: idn.country,
                        ssn: idn.ssn,
                        passport_number: idn.passport_number,
                        license_number: idn.license_number,
                    },
                    raw.notes,
                )
            }
            5 => {
                let ssh = raw.ssh_key.unwrap_or(BwSshKey {
                    private_key: None,
                    public_key: None,
                    key_fingerprint: None,
                });
                (
                    ItemData::SshKey {
                        private_key: ssh.private_key.unwrap_or_default(),
                        public_key: ssh.public_key.unwrap_or_default(),
                        fingerprint: ssh.key_fingerprint,
                        passphrase: ssh_passphrase,
                    },
                    raw.notes,
                )
            }
            other => {
                return Err(ZvError::TransferError(format!(
                    "不支持的 Bitwarden 条目类型: {other}"
                )))
            }
        };

        items.push(VaultItem {
            id: item_id,
            name: raw.name,
            folder_id,
            tags: Vec::new(),
            favorite: raw.favorite,
            custom_fields,
            notes,
            data,
            created_at: raw.creation_date.unwrap_or(now),
            updated_at: raw.revision_date.unwrap_or(now),
            deleted_at: raw.deleted_date,
        });
    }

    Ok(VaultExportData {
        exported_at: now,
        folders,
        items,
    })
}
