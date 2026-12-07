//! ZeroVault Android 原生 JNI 桥接入口
//!
//! 对应 Kotlin 侧 `cc.aiwfg.zerovault.crypto.NativeCryptoBridge`。
//! 所有 JNI 入口均通过 `catch_unwind` 防止 panic 跨越 FFI 边界导致进程崩溃，
//! 并对所有敏感输入字符串在消费后执行零化擦除。

pub mod android_uri;
pub mod api;
mod csv_export;
pub mod pin;

use std::panic::{catch_unwind, AssertUnwindSafe};

use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use zeroize::Zeroizing;

fn invoke_jni<F>(mut env: JNIEnv, input: JString, handler: F) -> jstring
where
    F: FnOnce(&str) -> String,
{
    let response = Zeroizing::new(
        match catch_unwind(AssertUnwindSafe(|| {
            let raw_input: Zeroizing<String> = match env.get_string(&input) {
                Ok(java_str) => Zeroizing::new(java_str.into()),
                Err(err) => {
                    return api::err_code_json(
                        "JNI_STRING_ERROR",
                        format!("读取 JNI UTF-8 字符串参数失败: {err}"),
                    );
                }
            };
            handler(&raw_input)
        })) {
            Ok(res) => res,
            Err(_) => api::err_code_json("NATIVE_PANIC", "原生密码学桥接层发生未预期异常"),
        },
    );

    match env.new_string(&response) {
        Ok(jstr) => jstr.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

macro_rules! export_jni_fn {
    ($jni_name:ident => $api_fn:path) => {
        #[no_mangle]
        pub extern "system" fn $jni_name(env: JNIEnv, _class: JClass, input: JString) -> jstring {
            invoke_jni(env, input, $api_fn)
        }
    };
}

export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativePrepareRegister => api::prepare_register);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeDeriveLoginKeys => api::derive_login_keys);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeUnwrapVaultKey => api::unwrap_vault_key);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativePrepareRotatePassword => api::prepare_rotate_password);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeDeriveRecoveryKeys => api::derive_recovery_keys);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeVerifyRecoveryKey => api::verify_recovery_key);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativePrepareRecoveryComplete => api::prepare_recovery_complete);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativePrepareRotateRecovery => api::prepare_rotate_recovery);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeEncryptRecord => api::encrypt_record);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeDecryptRecord => api::decrypt_record);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeWrapVaultKeyWithPin => api::wrap_vault_key_with_pin);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeUnwrapVaultKeyWithPin => api::unwrap_vault_key_with_pin);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeTotpGenerate => api::totp_generate);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeTotpParseUri => api::totp_parse_uri);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeTotpBuildUri => api::totp_build_uri);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeGeneratePassword => api::generate_password);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeGeneratePassphrase => api::generate_passphrase);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeAuditVault => api::audit_vault);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeMatchUri => api::match_uri);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeFindMatchingItems => api::find_matching_items);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeExportZvbak => api::export_zvbak);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeImportZvbak => api::import_zvbak);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeExportBitwardenJson => api::export_bitwarden_json);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeImportBitwardenJson => api::import_bitwarden_json);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeImportCsv => api::import_csv);
export_jni_fn!(Java_cc_aiwfg_zerovault_crypto_NativeCryptoBridge_nativeExportCsv => api::export_csv);
