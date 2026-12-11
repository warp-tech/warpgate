use sha1::{Digest, Sha1};
use sha2::Sha256;
use warpgate_common::Protocol;

pub const PROTOCOL_NAME: Protocol = Protocol::MySql;

/// mysql_native_password scramble:
/// SHA1(password) XOR SHA1(challenge || SHA1(SHA1(password)))
pub fn compute_auth_challenge_response(challenge: [u8; 20], password: &str) -> [u8; 20] {
    let password_sha: [u8; 20] = Sha1::digest(password).into();
    let password_sha_sha: [u8; 20] = Sha1::digest(password_sha).into();
    let password_seed_2sha_sha: [u8; 20] =
        Sha1::digest([challenge, password_sha_sha].concat()).into();

    let mut result = password_sha;
    result
        .iter_mut()
        .zip(password_seed_2sha_sha.iter())
        .for_each(|(x1, x2)| *x1 ^= *x2);
    result
}

/// caching_sha2_password scramble:
/// SHA256(password) XOR SHA256(SHA256(SHA256(password)) || challenge)
///
/// The challenge goes last, unlike mysql_native_password. A wrong order is not
/// rejected: the server silently falls back to full authentication.
pub fn compute_sha2_auth_challenge_response(challenge: &[u8], password: &str) -> [u8; 32] {
    let password_sha: [u8; 32] = Sha256::digest(password).into();
    let password_sha_sha: [u8; 32] = Sha256::digest(password_sha).into();
    let challenge_hash: [u8; 32] =
        Sha256::digest([&password_sha_sha[..], challenge].concat()).into();

    let mut result = password_sha;
    result
        .iter_mut()
        .zip(challenge_hash.iter())
        .for_each(|(x1, x2)| *x1 ^= *x2);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_challenge_response() {
        let challenge: [u8; 20] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            compute_auth_challenge_response(challenge, "123"),
            [
                175, 47, 63, 96, 21, 233, 168, 162, 47, 157, 142, 246, 208, 83, 83, 95, 77, 43,
                192, 65
            ]
        );
    }

    /// Expected bytes from PyMySQL's `scramble_caching_sha2`, not from this implementation.
    #[test]
    fn test_sha2_auth_challenge_response() {
        let challenge: Vec<u8> = (0..20).collect();
        assert_eq!(
            compute_sha2_auth_challenge_response(&challenge, "123"),
            [
                244, 229, 127, 87, 78, 207, 53, 30, 222, 223, 143, 99, 214, 161, 58, 189, 144, 5,
                19, 4, 228, 66, 29, 216, 41, 129, 140, 67, 203, 204, 91, 128
            ]
        );
    }
}
