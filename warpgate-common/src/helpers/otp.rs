use std::time::SystemTime;

use rand::RngExt;
use totp_rs::{Algorithm, TOTP};

use super::rng::get_crypto_rng;
use crate::types::Secret;

pub type OtpExposedSecretKey = Vec<u8>;
pub type OtpSecretKey = Secret<OtpExposedSecretKey>;

pub const OTP_DIGITS: usize = 6;

pub fn generate_key() -> OtpSecretKey {
    Secret::new(get_crypto_rng().random::<[u8; 32]>().into())
}

fn get_totp(key: &OtpSecretKey) -> TOTP {
    TOTP {
        algorithm: Algorithm::SHA1,
        digits: OTP_DIGITS,
        skew: 1,
        step: 30,
        secret: key.expose_secret().clone(),
        issuer: Some("Warpgate".to_string()),
        account_name: String::new(),
    }
}

pub fn verify_totp(code: &str, key: &OtpSecretKey) -> bool {
    #[allow(clippy::unwrap_used)]
    let time = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    get_totp(key).check(code, time)
}
