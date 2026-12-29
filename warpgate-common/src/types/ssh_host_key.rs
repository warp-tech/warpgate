use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, HashAlg, PrivateKey, decode_secret_key};

use crate::WarpgateError;
use crate::helpers::rng::get_crypto_rng;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshHostKeyKind {
    Ed25519,
    Rsa,
    MlDsa44Ed25519,
}

impl SshHostKeyKind {
    pub const ALL: [Self; 3] = [Self::Ed25519, Self::Rsa, Self::MlDsa44Ed25519];

    /// matching both host-xxx filenames and ssh_host_key_xxx columns
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Rsa => "rsa",
            Self::MlDsa44Ed25519 => "mldsa44_ed25519",
        }
    }

    pub const fn algorithm(self) -> Algorithm {
        match self {
            Self::Ed25519 => Algorithm::Ed25519,
            Self::Rsa => Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Self::MlDsa44Ed25519 => Algorithm::MlDsa44Ed25519,
        }
    }

    pub fn generate_openssh(self) -> Result<String, WarpgateError> {
        let key = PrivateKey::random(&mut get_crypto_rng(), self.algorithm())
            .map_err(russh::keys::Error::from)?;
        private_key_openssh(&key)
    }
}

/// PKCS#8 has no settled encoding for the hybrid post-quantum keys
pub fn private_key_openssh(key: &PrivateKey) -> Result<String, WarpgateError> {
    Ok(key
        .to_openssh(LineEnding::LF)
        .map_err(russh::keys::Error::from)?
        .to_string())
}

/// `<algo> <base64>` only — the OpenSSH comment is dropped so that the same
/// key always serializes identically for de-duplication.
pub fn public_key_line(key: &PrivateKey) -> Result<String, WarpgateError> {
    Ok(key
        .public_key()
        .to_openssh()
        .map_err(russh::keys::Error::from)?
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" "))
}

/// The [`public_key_line`] of a private key in OpenSSH or PKCS#8 PEM format
pub fn public_key_of_private_key(private_key: &str) -> Result<String, WarpgateError> {
    public_key_line(&decode_secret_key(private_key, None)?)
}

#[cfg(test)]
mod tests {
    use russh::keys::{Algorithm, decode_secret_key};

    use super::SshHostKeyKind;

    #[test]
    fn the_post_quantum_key_is_generated_in_a_format_that_loads_back() {
        let openssh_key = SshHostKeyKind::MlDsa44Ed25519.generate_openssh().unwrap();
        let key = decode_secret_key(&openssh_key, None).unwrap();
        assert_eq!(key.algorithm(), Algorithm::MlDsa44Ed25519);
    }
}
