use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, HashAlg, PrivateKey, decode_secret_key, encode_pkcs8_pem};

use crate::WarpgateError;
use crate::helpers::rng::get_crypto_rng;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshHostKeyKind {
    Ed25519,
    Rsa,
    /// Post-quantum hybrid `ssh-mldsa44-ed25519`
    MlDsa44Ed25519,
    /// Post-quantum hybrid `ssh-mldsa87-p384`
    MlDsa87P384,
}

impl SshHostKeyKind {
    pub const ALL: [Self; 4] = [
        Self::Ed25519,
        Self::Rsa,
        Self::MlDsa44Ed25519,
        Self::MlDsa87P384,
    ];

    /// matching both host-xxx filenames and ssh_host_key_xxx columns
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Rsa => "rsa",
            Self::MlDsa44Ed25519 => "mldsa44_ed25519",
            Self::MlDsa87P384 => "mldsa87_p384",
        }
    }

    pub const fn algorithm(self) -> Algorithm {
        match self {
            Self::Ed25519 => Algorithm::Ed25519,
            Self::Rsa => Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Self::MlDsa44Ed25519 => Algorithm::MlDsa44Ed25519,
            Self::MlDsa87P384 => Algorithm::MlDsa87P384,
        }
    }

    pub fn generate_pem(self) -> Result<String, WarpgateError> {
        let key = PrivateKey::random(&mut get_crypto_rng(), self.algorithm())
            .map_err(russh::keys::Error::from)?;
        match self {
            Self::Ed25519 | Self::Rsa => pkcs8_pem_string(&key),
            // There is no PKCS#8 encoding for the hybrid keys, so they are
            // stored in the OpenSSH format, which `decode_secret_key` also reads
            Self::MlDsa44Ed25519 | Self::MlDsa87P384 => Ok(key
                .to_openssh(LineEnding::LF)
                .map_err(russh::keys::Error::from)?
                .to_string()),
        }
    }
}

pub fn pkcs8_pem_string(key: &PrivateKey) -> Result<String, WarpgateError> {
    let mut buf = Vec::new();
    encode_pkcs8_pem(key, &mut buf)?;
    Ok(String::from_utf8(buf)?)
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
pub fn public_key_of_pem(pem: &str) -> Result<String, WarpgateError> {
    public_key_line(&decode_secret_key(pem, None)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every generated host key must load back as the algorithm it was made for
    #[test]
    fn generated_host_keys_round_trip() {
        for kind in SshHostKeyKind::ALL {
            let pem = kind.generate_pem().unwrap();
            let key = decode_secret_key(&pem, None).unwrap();
            assert!(
                matches!(
                    (kind, key.algorithm()),
                    (SshHostKeyKind::Ed25519, Algorithm::Ed25519)
                        | (SshHostKeyKind::Rsa, Algorithm::Rsa { .. })
                        | (SshHostKeyKind::MlDsa44Ed25519, Algorithm::MlDsa44Ed25519)
                        | (SshHostKeyKind::MlDsa87P384, Algorithm::MlDsa87P384)
                ),
                "{kind:?} loaded as {:?}",
                key.algorithm()
            );
        }
    }
}
