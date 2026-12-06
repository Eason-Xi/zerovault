use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use sha2::Sha256;

const PRELOGIN_DOMAIN: &[u8] = b"zerovault-v1-prelogin-salt|";

/// 为不存在的账号生成确定性伪 Salt（HMAC-SHA256 + Base64url），防止邮箱枚举攻击
pub fn compute_pseudo_salt(pepper: &[u8], canonical_email: &str) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(pepper)
        .expect("HMAC-SHA256 accepts key of any size");
    mac.update(PRELOGIN_DOMAIN);
    mac.update(canonical_email.as_bytes());
    let out = mac.finalize().into_bytes();
    URL_SAFE_NO_PAD.encode(out)
}
