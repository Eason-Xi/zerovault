export default async function initWasmStub(): Promise<void> {
  throw new Error('ZeroVault 桌面端已启用原生 Rust zv-core 密码学引擎，不支持加载 WASM 模块');
}

export function prepare_register(_reqJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function derive_login_keys(_reqJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function unwrap_vault_key(_reqJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function prepare_rotate_password(_reqJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function derive_recovery_keys(_reqJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function prepare_recovery_complete(_reqJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function encrypt_record(_reqJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function decrypt_record(_reqJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function totp_generate(_reqJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function totp_parse_uri(_uri: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function totp_build_uri(_cfgJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function generate_password(_optsJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function generate_passphrase(_optsJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function audit_vault(_reqJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function match_uri(_reqJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function find_matching_items(_reqJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function export_zvbak(_reqJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function import_zvbak(_reqJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function export_bitwarden_json(_dataJson: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function import_bitwarden_json(_jsonStr: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
export function import_csv(_csvStr: string): string {
  throw new Error('ZeroVault 桌面端请使用 TauriCryptoProvider');
}
