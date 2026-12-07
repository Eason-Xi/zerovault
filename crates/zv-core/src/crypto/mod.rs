pub mod aead;
pub mod hkdf;
pub mod kdf;
pub mod keys;
pub mod protocol;
pub mod recovery;

#[cfg(any(test, feature = "deterministic-test-vectors"))]
pub use aead::encrypt_with_nonce;
pub use aead::{
    decrypt_with_key, encrypt_with_key, AadContext, CipherEnvelope, AEAD_ALGORITHM,
    ENVELOPE_VERSION, NONCE_LEN,
};
pub use hkdf::{
    derive_master_subkeys, derive_recovery_subkeys, INFO_MASTER_AUTH, INFO_MASTER_WRAP,
    INFO_RECOVERY_AUTH, INFO_RECOVERY_WRAP,
};
pub use kdf::{
    decode_salt_b64, derive_master_key, generate_salt, generate_salt_b64, KdfParams, KdfPolicy,
    SALT_LEN,
};
pub use keys::{
    canonicalize_email, constant_time_eq, MasterKey, MasterWrapKey, RecoveryAuthKey, RecoveryKey,
    RecoveryWrapKey, ServerAuthKey, VaultKey, KEY_LEN,
};
pub use protocol::{
    decrypt_vault_record, derive_login_material, derive_recovery_material, encrypt_vault_record,
    prepare_registration, recover_and_reset_password, recover_and_rotate_recovery_key,
    rotate_master_password, rotate_recovery_key, unwrap_vault_key_with_master,
    unwrap_vault_key_with_recovery, LoginMaterial, PasswordRotationPayload, RecoveryResetPayload,
    RecoveryRotationOutput, RecoveryRotationPayload, RegistrationBundle, RegistrationOutput,
};
pub use recovery::{format_recovery_key, generate_recovery_key, parse_recovery_key};
