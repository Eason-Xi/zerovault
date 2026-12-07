use std::{
    ffi::{c_char, c_void, CString},
    fs::{File, OpenOptions},
    io::ErrorKind,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use zv_core::crypto::{
    decrypt_with_key, derive_login_material, derive_master_key, encrypt_with_key, generate_salt,
    unwrap_vault_key_with_master, AadContext, CipherEnvelope, KdfParams, KdfPolicy, VaultKey,
};

use super::{unsupported, LocalUnlockStatus, Method};
use crate::{
    error::{DesktopError, DesktopResult},
    storage::AccountMeta,
    AppState,
};

const NOT_FOUND: i32 = -25300;
const MAX_FAILURES: u8 = 5;

extern "C" {
    fn zv_touch_status(scope: *const c_char, configured: *mut bool) -> i32;
    fn zv_touch_authorize(authorization: *mut *mut c_void) -> i32;
    fn zv_touch_release(authorization: *mut c_void);
    fn zv_touch_delete(scope: *const c_char) -> i32;
    fn zv_touch_store(scope: *const c_char, key: *const u8, authorization: *mut c_void) -> i32;
    fn zv_touch_unlock(scope: *const c_char, key: *mut u8) -> i32;
    fn zv_pin_status(scope: *const c_char) -> i32;
    fn zv_pin_read(scope: *const c_char, buffer: *mut u8, len: *mut usize) -> i32;
    fn zv_pin_write(scope: *const c_char, buffer: *const u8, len: usize, create: bool) -> i32;
    fn zv_pin_delete(scope: *const c_char) -> i32;
    fn zv_delete_legacy_unlock(account: *const c_char) -> i32;
}

struct Authorization(*mut c_void);
impl Drop for Authorization {
    fn drop(&mut self) {
        unsafe { zv_touch_release(self.0) }
    }
}

fn check_status(status: i32) -> DesktopResult<()> {
    let (code, message) = match status {
        0 => return Ok(()),
        NOT_FOUND | -26275 | -91002 | -91004 => (
            "LOCAL_UNLOCK_REENROLL",
            "本机凭据缺失、已失效或指纹录入已变化，请使用主密码后重新开启",
        ),
        -34018 => (
            "LOCAL_UNLOCK_SIGNING",
            "当前客户端缺少受保护钥匙串所需的签名授权，请使用主密码",
        ),
        -128 => ("LOCAL_UNLOCK_RETRY", "已取消 Touch ID，可重试或使用主密码"),
        -25293 => (
            "LOCAL_UNLOCK_RETRY",
            "Touch ID 验证失败或凭据已失效，请重试，或使用主密码后重新开启 Touch ID",
        ),
        -25308 => (
            "LOCAL_UNLOCK_RETRY",
            "系统当前无法进行 Touch ID 验证，请重试或使用主密码",
        ),
        -91003 => (
            "LOCAL_UNLOCK_RETRY",
            "系统已暂时锁定 Touch ID，请使用主密码",
        ),
        _ => return Err(unsupported()),
    };
    Err(DesktopError::keychain(code, message))
}

fn scope(account: &AccountMeta) -> CString {
    CString::new(format!(
        "{:x}",
        Sha256::digest(format!(
            "zv:local-unlock:v1\0{}\0{}\0{}",
            account.server_url, account.user_id, account.device_id
        ))
    ))
    .unwrap()
}

fn current(state: &AppState) -> DesktopResult<AccountMeta> {
    let account = state.store.get_account()?.ok_or_else(unsupported)?;
    if state
        .store
        .get_server_url()?
        .is_some_and(|url| url != account.server_url)
    {
        return Err(unsupported());
    }
    Ok(account)
}

fn require_session(account: &AccountMeta) -> DesktopResult<()> {
    if account.refresh_token.is_empty()
        || !DateTime::parse_from_rfc3339(&account.refresh_expires_at)
            .is_ok_and(|date| date > Utc::now())
    {
        return Err(DesktopError::new(
            "LOCAL_UNLOCK_SESSION_EXPIRED",
            "设备会话已过期，请退出后使用主密码重新登录",
        ));
    }
    Ok(())
}

// 独立文件负责进程互斥，避免与 SQLite 在库文件上的锁重叠。
fn operation_lock(state: &AppState) -> DesktopResult<File> {
    let directory = state.store.db_path().parent().ok_or_else(unsupported)?;
    acquire_operation_lock(&directory.join("local-unlock.lock"))
}

fn acquire_operation_lock(path: &Path) -> DesktopResult<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| unsupported())?;
    if !file.metadata().map_err(|_| unsupported())?.is_file() {
        return Err(unsupported());
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(file);
    }
    match std::io::Error::last_os_error().kind() {
        ErrorKind::WouldBlock => Err(DesktopError::new(
            "LOCAL_UNLOCK_RETRY",
            "另一项本机认证正在进行，请稍后重试",
        )),
        _ => Err(unsupported()),
    }
}

pub fn status(state: &AppState) -> DesktopResult<LocalUnlockStatus> {
    let mut result = LocalUnlockStatus {
        supported: true,
        touch_configured: false,
        touch_state: "unavailable",
        pin_configured: false,
        pin_available: false,
    };
    if let Ok(account) = current(state) {
        let scope = scope(&account);
        let touch = unsafe { zv_touch_status(scope.as_ptr(), &mut result.touch_configured) };
        result.touch_state = match touch {
            0 => "ready",
            -91002 | -91004 => "reenroll",
            -91003 => "retry",
            -34018 => "signing",
            _ => "unavailable",
        };
        let pin = unsafe { zv_pin_status(scope.as_ptr()) };
        result.pin_configured = pin == 0;
        result.pin_available = pin == 0 || pin == NOT_FOUND;
    }
    Ok(result)
}

fn unchanged(state: &AppState, account: &AccountMeta) -> DesktopResult<()> {
    let now = current(state)?;
    if scope(&now) != scope(account)
        || now.master_wrapped_vault_key != account.master_wrapped_vault_key
    {
        return Err(DesktopError::new(
            "LOCAL_UNLOCK_STALE",
            "账户已变化，请重新操作",
        ));
    }
    require_session(&now)
}

fn verify_master_password(
    account: &AccountMeta,
    password: Zeroizing<String>,
) -> DesktopResult<VaultKey> {
    let mut material = derive_login_material(
        &password,
        &account.kdf_salt,
        &account.kdf,
        KdfPolicy::Production,
    )?;
    drop(password);
    material.auth_verifier.zeroize();
    let key = unwrap_vault_key_with_master(
        account.user_id,
        &material.master_wrap_key,
        &account.master_wrapped_vault_key,
    )
    .map_err(|_| DesktopError::new("LOCAL_UNLOCK_WRONG_PASSWORD", "主密码验证失败"))?;
    drop(material);
    Ok(key)
}

pub fn enable(
    state: &AppState,
    epoch: u64,
    method: Method,
    password: Zeroizing<String>,
    pin: &str,
    confirmation: &str,
) -> DesktopResult<()> {
    if method == Method::Pin {
        validate_pin(pin, confirmation)?;
    }
    let _operation = operation_lock(state)?;
    state.session_key.while_current(epoch, || Ok(()))?;
    let account = current(state)?;
    require_session(&account)?;
    let key = verify_master_password(&account, password)?;
    let scope = scope(&account);
    match method {
        Method::TouchId => {
            let mut auth = Authorization(std::ptr::null_mut());
            check_status(unsafe { zv_touch_authorize(&mut auth.0) })?;
            let _transition = state.local_unlock_transition.lock().unwrap();
            state.session_key.while_current(epoch, || {
                unchanged(state, &account)?;
                check_status(unsafe {
                    zv_touch_store(scope.as_ptr(), key.as_bytes().as_ptr(), auth.0)
                })?;
                delete_legacy(&account);
                Ok(())
            })
        }
        Method::Pin => {
            let pin_record = PinRecord::new(&scope, pin, &key)?;
            let _transition = state.local_unlock_transition.lock().unwrap();
            state.session_key.while_current(epoch, || {
                unchanged(state, &account)?;
                pin_record.write(&scope, true)
            })
        }
    }
}

pub fn unlock(state: &AppState, epoch: u64, method: Method, pin: &str) -> DesktopResult<String> {
    let _operation = operation_lock(state)?;
    state.session_key.while_current(epoch, || Ok(()))?;
    let account = current(state)?;
    require_session(&account)?;
    let scope = scope(&account);
    let key = match method {
        Method::TouchId => {
            let mut bytes = Zeroizing::new([0u8; 32]);
            check_status(unsafe { zv_touch_unlock(scope.as_ptr(), bytes.as_mut_ptr()) })?;
            VaultKey::from_bytes(*bytes)
        }
        Method::Pin => {
            let mut record = PinRecord::read(&scope)?;
            let key = record.try_open(&scope, pin, |record| record.write(&scope, false))?;
            // 只有成功确认次数状态已保存后，才允许使用钥匙。
            record.failures = 0;
            record.write(&scope, false)?;
            key
        }
    };
    let _transition = state.local_unlock_transition.lock().unwrap();
    unchanged(state, &account)?;
    state
        .session_key
        .accept_local_key(epoch, account.user_id, key)
}

pub fn disable(
    state: &AppState,
    epoch: u64,
    method: Method,
    password: Zeroizing<String>,
) -> DesktopResult<()> {
    let _operation = operation_lock(state)?;
    let account = current(state)?;
    if method == Method::Pin {
        verify_master_password(&account, password)?;
    }
    let _transition = state.local_unlock_transition.lock().unwrap();
    state.session_key.while_current(epoch, || {
        let current = current(state)?;
        let scope = scope(&account);
        if self::scope(&current) != scope
            || current.master_wrapped_vault_key != account.master_wrapped_vault_key
        {
            return Err(DesktopError::new(
                "LOCAL_UNLOCK_STALE",
                "账户已变化，请重新操作",
            ));
        }
        let result = match method {
            Method::TouchId => unsafe { zv_touch_delete(scope.as_ptr()) },
            Method::Pin => unsafe { zv_pin_delete(scope.as_ptr()) },
        };
        check_status(result)
    })
}

fn delete_legacy(account: &AccountMeta) {
    let legacy = CString::new(format!("unlock:{}", account.user_id)).unwrap();
    unsafe {
        zv_delete_legacy_unlock(legacy.as_ptr());
    }
}

pub fn revoke(account: &AccountMeta) {
    let scope = scope(account);
    // 退出后旧设备标识随账户元数据移除。钥匙串不可访问时旧项无法供新登录使用。
    unsafe {
        zv_touch_delete(scope.as_ptr());
        zv_pin_delete(scope.as_ptr());
    }
    delete_legacy(account);
}

fn validate_pin(pin: &str, confirmation: &str) -> DesktopResult<()> {
    let digits = pin.as_bytes();
    if !(6..=12).contains(&digits.len()) || !digits.iter().all(u8::is_ascii_digit) {
        return Err(DesktopError::new(
            "LOCAL_PIN_FORMAT",
            "请输入 6 至 12 位数字 PIN",
        ));
    }
    let common = digits.windows(2).all(|w| w[0] == w[1])
        || digits
            .windows(2)
            .all(|w| (w[0] - b'0' + 1) % 10 == w[1] - b'0')
        || digits
            .windows(2)
            .all(|w| (w[0] - b'0' + 9) % 10 == w[1] - b'0')
        || matches!(
            pin,
            "112233" | "121212" | "654321" | "123123" | "123321" | "159753" | "8675309"
        )
        || (1..=3).any(|period| {
            digits
                .iter()
                .skip(period)
                .enumerate()
                .all(|(i, d)| *d == digits[i % period])
        });
    if common {
        return Err(DesktopError::new(
            "LOCAL_PIN_FORMAT",
            "请避开连续、重复和常见 PIN",
        ));
    }
    if pin != confirmation {
        return Err(DesktopError::new(
            "LOCAL_PIN_FORMAT",
            "两次输入的 PIN 不一致",
        ));
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct PinRecord {
    secret: [u8; 32],
    salt: [u8; 32],
    failures: u8,
    #[zeroize(skip)]
    sealed: CipherEnvelope,
}

impl PinRecord {
    fn derive(
        scope: &CString,
        pin: &str,
        secret: &[u8; 32],
        salt: &[u8; 32],
    ) -> DesktopResult<zv_core::crypto::MasterKey> {
        let mut digest: Zeroizing<[u8; 32]> = Zeroizing::new(
            Sha256::new()
                .chain_update(b"zv:local-pin:kdf:v1\0")
                .chain_update(scope.as_bytes())
                .chain_update(secret)
                .chain_update(pin.as_bytes())
                .finalize()
                .into(),
        );
        let input = Zeroizing::new(VaultKey::from_bytes(*digest).to_base64url());
        digest.zeroize();
        Ok(derive_master_key(
            &input,
            salt,
            &KdfParams::default(),
            KdfPolicy::Production,
        )?)
    }

    fn new(scope: &CString, pin: &str, vault: &VaultKey) -> DesktopResult<Self> {
        let secret = VaultKey::generate()?;
        let salt = generate_salt()?;
        let key = Self::derive(scope, pin, secret.as_bytes(), &salt)?;
        let sealed = encrypt_with_key(
            key.as_bytes(),
            vault.as_bytes(),
            &AadContext::LocalPin {
                scope: scope.to_str().unwrap(),
            },
        )?;
        Ok(Self {
            secret: *secret.as_bytes(),
            salt,
            failures: 0,
            sealed,
        })
    }

    fn read(scope: &CString) -> DesktopResult<Self> {
        let mut bytes = Zeroizing::new([0u8; 2048]);
        let mut len = bytes.len();
        check_status(unsafe { zv_pin_read(scope.as_ptr(), bytes.as_mut_ptr(), &mut len) })?;
        serde_json::from_slice(&bytes[..len]).map_err(|_| unsupported())
    }

    fn write(&self, scope: &CString, create: bool) -> DesktopResult<()> {
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| unsupported())?);
        check_status(unsafe { zv_pin_write(scope.as_ptr(), bytes.as_ptr(), bytes.len(), create) })
    }

    fn try_open(
        &mut self,
        scope: &CString,
        pin: &str,
        persist_attempt: impl FnOnce(&Self) -> DesktopResult<()>,
    ) -> DesktopResult<VaultKey> {
        if self.failures >= MAX_FAILURES {
            return Err(pin_locked());
        }
        // 先持久扣减尝试额度。退出进程或存储失败均无法释放钥匙。
        self.failures += 1;
        persist_attempt(self)?;
        let key = Self::derive(scope, pin, &self.secret, &self.salt)?;
        let plaintext = decrypt_with_key(
            key.as_bytes(),
            &self.sealed,
            &AadContext::LocalPin {
                scope: scope.to_str().unwrap(),
            },
        )
        .map_err(|_| {
            if self.failures >= MAX_FAILURES {
                pin_locked()
            } else {
                DesktopError::new(
                    "LOCAL_PIN_RETRY",
                    format!("PIN 错误，还可重试 {} 次", MAX_FAILURES - self.failures),
                )
            }
        })?;
        Ok(VaultKey::from_bytes(
            plaintext.as_slice().try_into().map_err(|_| unsupported())?,
        ))
    }
}

fn pin_locked() -> DesktopError {
    DesktopError::new("LOCAL_PIN_LOCKED", "PIN 已暂停，请用主密码解锁后重新设置")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn operation_lock_excludes_other_descriptors_until_released() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("local-unlock.lock");
        let first = acquire_operation_lock(&path).unwrap();
        let error = acquire_operation_lock(&path).unwrap_err();
        assert_eq!(error.code, "LOCAL_UNLOCK_RETRY");
        drop(first);
        assert!(acquire_operation_lock(&path).is_ok());
    }

    #[test]
    fn validates_pin_and_keeps_leading_zero() {
        for value in [
            "12345",
            "１２３４５６",
            "123456",
            "123123",
            "112233",
            "000000",
            "0-14569",
        ] {
            assert!(validate_pin(value, value).is_err());
        }
        assert!(validate_pin("091456", "091456").is_ok());
        assert!(validate_pin("091456", "091457").is_err());
    }

    #[test]
    fn pins_are_scope_bound_and_persist_before_checking() {
        let first = CString::new("server-account-device-one").unwrap();
        let second = CString::new("server-account-device-two").unwrap();
        let key = VaultKey::generate().unwrap();
        let mut record = PinRecord::new(&first, "091456", &key).unwrap();
        let rejected_store = record.try_open(&first, "091456", |_| Err(unsupported()));
        assert!(rejected_store.is_err());
        assert_eq!(record.failures, 1);
        assert!(record.try_open(&second, "091456", |_| Ok(())).is_err());
        let opened = record.try_open(&first, "091456", |_| Ok(())).unwrap();
        assert_eq!(opened.as_bytes(), key.as_bytes());
    }

    #[test]
    fn exhausted_pin_budget_survives_reload_and_refuses_even_correct_pin() {
        let scope = CString::new("server-account-device").unwrap();
        let key = VaultKey::generate().unwrap();
        let mut record = PinRecord::new(&scope, "091456", &key).unwrap();
        let count = Cell::new(0u8);
        for attempt in 0..MAX_FAILURES {
            // 每轮重新反序列化计数，模拟重启后从钥匙串恢复状态。
            let bytes = Zeroizing::new(serde_json::to_vec(&record).unwrap());
            record = serde_json::from_slice(&bytes).unwrap();
            let result = record.try_open(&scope, "555552", |record| {
                count.set(record.failures);
                Ok(())
            });
            assert!(result.is_err());
            assert_eq!(count.get(), attempt + 1);
        }
        let err = record
            .try_open(&scope, "091456", |_| panic!("配额耗尽时不得更新"))
            .unwrap_err();
        assert_eq!(err.code, "LOCAL_PIN_LOCKED");
    }
}
