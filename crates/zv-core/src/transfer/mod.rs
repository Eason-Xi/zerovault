pub mod bitwarden;
pub mod csv_import;
pub mod zvbak;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::models::{Folder, VaultItem};

/// 跨格式导入/导出的统一密码库明文容器
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultExportData {
    pub exported_at: DateTime<Utc>,
    #[serde(default)]
    pub folders: Vec<Folder>,
    #[serde(default)]
    pub items: Vec<VaultItem>,
}

pub use bitwarden::{export_bitwarden_json, import_bitwarden_json};
pub use csv_import::import_csv;
pub use zvbak::{export_zvbak, import_zvbak, ZvbakFile};
