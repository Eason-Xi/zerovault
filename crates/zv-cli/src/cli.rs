use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser, Debug)]
#[command(name = "zv", version, about = "ZeroVault 零知识加密密码管理器 CLI")]
pub struct Cli {
    /// 允许连接非回环明文 http:// 服务端（不安全，仅限内网/调试使用）
    #[arg(long, global = true)]
    pub allow_insecure_http: bool,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// 初始化配置默认同步服务端地址
    Init(InitArgs),
    /// 注册新零知识账号（在本地生成主密钥、VaultKey 与恢复码）
    Register(RegisterArgs),
    /// 登录已有账号并拉取封装后的 VaultKey
    Login(LoginArgs),
    /// 退出当前设备会话并清除本地令牌
    Logout,
    /// 查看本地账户、同步进度与会话解锁状态
    Status(StatusArgs),
    /// 解锁密码库并生成加密临时会话文件（通过 ZV_SESSION 环境变量鉴权）
    Unlock(UnlockArgs),
    /// 锁定密码库并安全擦除临时会话文件
    Lock,
    /// 执行双向零知识增量同步（先推本地变更并处理冲突，再拉远端增量）
    Sync(SyncArgs),
    /// 列出本地密码库条目
    List(ListArgs),
    /// 按名称、用户名、URI 或标签搜索本地条目
    Search(SearchArgs),
    /// 读取单条密码库记录明细或特定字段
    Get(GetArgs),
    /// 新增密码库条目（离线加密写入本地队列）
    Add(Box<AddArgs>),
    /// 编辑已有条目（自动维护 Login 密码历史）
    Edit(EditArgs),
    /// 软删除条目
    Delete(ItemTargetArgs),
    /// 恢复已软删除条目
    Restore(ItemTargetArgs),
    /// 计算并输出条目当前 TOTP 动态验证码
    Totp(TotpArgs),
    /// 生成强随机密码或高熵助记词
    Generate(GenerateArgs),
    /// 对本地密码库执行零知识安全审计
    Audit(AuditArgs),
    /// 从加密备份、Bitwarden JSON 或 CSV 导入条目
    Import(ImportArgs),
    /// 导出密码库为加密 .zvbak 备份或 Bitwarden JSON
    Export(ExportArgs),
    /// 将密码库条目中的密钥注入子进程环境变量执行命令
    Env(EnvCmd),
    /// 使用离线恢复码重置主密码（不丢失既有密码库数据）
    Recover(RecoverArgs),
}

#[derive(Args, Debug)]
pub struct InitArgs {
    #[arg(long)]
    pub server: String,
}

#[derive(Args, Debug)]
pub struct RegisterArgs {
    #[arg(long)]
    pub email: String,
    #[arg(long)]
    pub server: Option<String>,
    /// 可选：注册邀请码（亦可通过环境变量 ZV_REGISTRATION_CODE 提供）
    #[arg(long, env = "ZV_REGISTRATION_CODE")]
    pub registration_code: Option<String>,
    #[arg(long)]
    pub password: Option<String>,
    #[arg(long)]
    pub password_stdin: bool,
    /// 若本地既有账号存在未同步脏记录，强制丢弃并注册新账号
    #[arg(long)]
    pub force: bool,
    #[arg(long, default_value = "zv-cli")]
    pub device_name: String,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct LoginArgs {
    #[arg(long)]
    pub email: String,
    #[arg(long)]
    pub server: Option<String>,
    #[arg(long)]
    pub password: Option<String>,
    #[arg(long)]
    pub password_stdin: bool,
    /// 切换账号时若原账号存在未同步脏记录，强制丢弃并清理旧本地缓存
    #[arg(long)]
    pub force: bool,
    #[arg(long, default_value = "zv-cli")]
    pub device_name: String,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct StatusArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct UnlockArgs {
    #[arg(long)]
    pub password: Option<String>,
    #[arg(long)]
    pub password_stdin: bool,
    /// 仅输出原始 ZV_SESSION 密钥字符串（便于脚本中 `export ZV_SESSION=$(zv unlock --raw)`）
    #[arg(long)]
    pub raw: bool,
    /// 仅向 stdout 输出 `export ZV_SESSION='...'` 语句（便于 `eval "$(zv unlock --export)"`）
    #[arg(long)]
    pub export: bool,
    /// 会话有效期（秒），默认 3600 秒
    #[arg(long, default_value_t = 3600)]
    pub ttl: i64,
}

#[derive(Args, Debug)]
pub struct SyncArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum ItemKindArg {
    Login,
    #[value(name = "secure_note", alias = "note")]
    SecureNote,
    Card,
    Identity,
    #[value(name = "ssh_key", alias = "ssh")]
    SshKey,
    #[value(name = "api_key", alias = "apikey")]
    ApiKey,
}

#[derive(Args, Debug)]
pub struct ListArgs {
    #[arg(long = "type", value_enum)]
    pub item_type: Option<ItemKindArg>,
    #[arg(long)]
    pub folder: Option<String>,
    #[arg(long)]
    pub include_deleted: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct SearchArgs {
    pub query: String,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct GetArgs {
    pub target: String,
    #[arg(long)]
    pub field: Option<String>,
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub password: Option<String>,
}

#[derive(Args, Debug)]
pub struct ItemTargetArgs {
    pub target: String,
    #[arg(long)]
    pub password: Option<String>,
}

#[derive(Args, Debug)]
pub struct AddArgs {
    #[arg(long = "type", value_enum, default_value = "login")]
    pub item_type: ItemKindArg,
    #[arg(long)]
    pub name: String,
    #[arg(long)]
    pub username: Option<String>,
    #[arg(long = "item-password")]
    pub item_password: Option<String>,
    #[arg(long = "uri")]
    pub uris: Vec<String>,
    #[arg(long)]
    pub totp: Option<String>,
    #[arg(long)]
    pub content: Option<String>,
    #[arg(long)]
    pub service: Option<String>,
    /// KEY=VALUE 形式环境变量（可重复传入）
    #[arg(long = "env")]
    pub env_entries: Vec<String>,
    #[arg(long)]
    pub cardholder_name: Option<String>,
    #[arg(long)]
    pub card_number: Option<String>,
    #[arg(long)]
    pub card_brand: Option<String>,
    #[arg(long)]
    pub exp_month: Option<String>,
    #[arg(long)]
    pub exp_year: Option<String>,
    #[arg(long)]
    pub card_code: Option<String>,
    #[arg(long)]
    pub private_key: Option<String>,
    #[arg(long)]
    pub public_key: Option<String>,
    #[arg(long)]
    pub notes: Option<String>,
    #[arg(long = "tag")]
    pub tags: Vec<String>,
    #[arg(long)]
    pub folder: Option<String>,
    #[arg(long)]
    pub favorite: bool,
    #[arg(long)]
    pub password: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct EditArgs {
    pub target: String,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub username: Option<String>,
    #[arg(long = "item-password")]
    pub item_password: Option<String>,
    #[arg(long = "add-uri")]
    pub add_uris: Vec<String>,
    #[arg(long)]
    pub totp: Option<String>,
    #[arg(long)]
    pub content: Option<String>,
    #[arg(long = "env")]
    pub env_entries: Vec<String>,
    #[arg(long)]
    pub notes: Option<String>,
    #[arg(long)]
    pub favorite: Option<bool>,
    #[arg(long)]
    pub password: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct TotpArgs {
    pub target: String,
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub password: Option<String>,
}

#[derive(Args, Debug)]
pub struct GenerateArgs {
    #[arg(long, default_value_t = 20)]
    pub length: usize,
    #[arg(long)]
    pub no_upper: bool,
    #[arg(long)]
    pub no_lower: bool,
    #[arg(long)]
    pub no_digits: bool,
    #[arg(long)]
    pub no_symbols: bool,
    #[arg(long)]
    pub exclude_ambiguous: bool,
    /// 切换为高熵助记词模式
    #[arg(long)]
    pub passphrase: bool,
    #[arg(long, default_value_t = 6)]
    pub words: usize,
    #[arg(long, default_value = "-")]
    pub separator: String,
    #[arg(long)]
    pub capitalize: bool,
    #[arg(long)]
    pub include_number: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Debug)]
pub struct AuditArgs {
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub password: Option<String>,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum ImportFormat {
    Bitwarden,
    Zerovault,
    Csv,
}

#[derive(Args, Debug)]
pub struct ImportArgs {
    #[arg(long = "from", value_enum)]
    pub from_format: ImportFormat,
    pub file: String,
    #[arg(long)]
    pub backup_password: Option<String>,
    #[arg(long)]
    pub backup_password_stdin: bool,
    #[arg(long)]
    pub password: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum ExportFormat {
    Zerovault,
    Bitwarden,
}

#[derive(Args, Debug)]
pub struct ExportArgs {
    #[arg(long, value_enum)]
    pub format: ExportFormat,
    pub file: String,
    #[arg(long)]
    pub backup_password: Option<String>,
    #[arg(long)]
    pub backup_password_stdin: bool,
    #[arg(long)]
    pub password: Option<String>,
}

#[derive(Args, Debug)]
pub struct EnvCmd {
    #[command(subcommand)]
    pub sub: EnvSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum EnvSubcommand {
    /// 读取指定条目凭据并注入子进程环境变量后执行命令
    Run(EnvRunArgs),
}

#[derive(Args, Debug)]
pub struct EnvRunArgs {
    #[arg(long)]
    pub item: String,
    /// 可选白名单：仅允许向子进程注入指定的逗号分隔环境变量名（如 --only API_TOKEN,API_REGION）
    #[arg(long, value_delimiter = ',')]
    pub only: Vec<String>,
    #[arg(long)]
    pub password: Option<String>,
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Args, Debug)]
pub struct RecoverArgs {
    #[arg(long)]
    pub email: String,
    #[arg(long)]
    pub recovery_key: Option<String>,
    #[arg(long)]
    pub recovery_key_file: Option<String>,
    #[arg(long)]
    pub recovery_key_stdin: bool,
    #[arg(long)]
    pub new_password: Option<String>,
    #[arg(long)]
    pub new_password_stdin: bool,
    /// 重置密码的同时轮换生成新恢复码并使旧恢复码立即作废
    #[arg(long)]
    pub rotate_recovery_key: bool,
    #[arg(long)]
    pub server: Option<String>,
    #[arg(long)]
    pub json: bool,
}
