use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// URI 自动填充与匹配模式
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UriMatchMode {
    /// 主域匹配（eTLD+1，IP 或 localhost 精确 host 匹配）
    #[default]
    Domain,
    /// 精确主机名（含端口）匹配
    Host,
    /// 前缀匹配
    StartsWith,
    /// 完全字符串匹配
    Exact,
    /// 安全受限正则匹配
    Regex,
    /// 永不自动匹配
    Never,
}

/// 登录条目关联的单个 URI 规则
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginUri {
    pub uri: String,
    #[serde(default)]
    pub match_mode: Option<UriMatchMode>,
}

/// 密码历史记录
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordHistoryEntry {
    pub password: String,
    pub changed_at: DateTime<Utc>,
}

/// API Key 环境变量键值对
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvEntry {
    pub key: String,
    pub value: String,
    #[serde(default)]
    pub description: Option<String>,
}

/// 自定义字段展示类型
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CustomFieldType {
    #[default]
    Text,
    Hidden,
    Boolean,
}

/// 条目扩展自定义字段
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub field_type: CustomFieldType,
}

/// 密码库条目载荷（支持 6 种核心凭据模型）
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ItemData {
    Login {
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        uris: Vec<LoginUri>,
        #[serde(default)]
        totp: Option<String>,
        #[serde(default)]
        password_history: Vec<PasswordHistoryEntry>,
    },
    SecureNote {
        content: String,
    },
    Card {
        #[serde(default)]
        cardholder_name: Option<String>,
        #[serde(default)]
        number: Option<String>,
        #[serde(default)]
        brand: Option<String>,
        #[serde(default)]
        exp_month: Option<String>,
        #[serde(default)]
        exp_year: Option<String>,
        #[serde(default)]
        code: Option<String>,
    },
    Identity {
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
    },
    SshKey {
        private_key: String,
        public_key: String,
        #[serde(default)]
        fingerprint: Option<String>,
        #[serde(default)]
        passphrase: Option<String>,
    },
    ApiKey {
        #[serde(default)]
        service: Option<String>,
        #[serde(default)]
        env: Vec<EnvEntry>,
    },
}

/// 密码库明文条目完整模型（仅在客户端内存中存在或被信封加密后存储）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItem {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub folder_id: Option<Uuid>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    #[serde(default)]
    pub notes: Option<String>,
    pub data: ItemData,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub deleted_at: Option<DateTime<Utc>>,
}

impl VaultItem {
    /// 构建一个带当前时间戳与默认元数据的新条目
    pub fn new(name: impl Into<String>, data: ItemData, now: DateTime<Utc>) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            folder_id: None,
            tags: Vec::new(),
            favorite: false,
            custom_fields: Vec::new(),
            notes: None,
            data,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        }
    }

    /// 返回条目类型的短标签
    pub fn kind(&self) -> &'static str {
        match &self.data {
            ItemData::Login { .. } => "login",
            ItemData::SecureNote { .. } => "secure_note",
            ItemData::Card { .. } => "card",
            ItemData::Identity { .. } => "identity",
            ItemData::SshKey { .. } => "ssh_key",
            ItemData::ApiKey { .. } => "api_key",
        }
    }
}
