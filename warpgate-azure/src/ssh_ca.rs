//! SSH user certificates signed by a Key Vault key. Warpgate builds the
//! certificate and Key Vault signs its digest

use std::cell::RefCell;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use azure_security_keyvault_keys::models::{CurveName, JsonWebKey, KeyType, SignatureAlgorithm};
use rand::RngExt;
use russh::keys::signature::{self, Signer};
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::ssh_key::encoding::Encode;
use russh::keys::ssh_key::public::{EcdsaPublicKey, KeyData, RsaPublicKey};
use russh::keys::ssh_key::sha2::{Digest, Sha256, Sha384, Sha512};
use russh::keys::ssh_key::{Error, Mpint, Signature};
use russh::keys::{Algorithm, Certificate, EcdsaCurve, HashAlg};
use warpgate_common::helpers::rng::get_crypto_rng;

/// Validity starts this long in the past, for targets whose clock is behind
const CLOCK_SKEW: Duration = Duration::from_secs(5 * 60);
/// A certificate is only needed for one handshake
const LIFETIME: Duration = Duration::from_secs(10 * 60);

/// A Key Vault key as an SSH certificate authority
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CaKey {
    pub public: KeyData,
    curve: Option<EcdsaCurve>,
}

impl CaKey {
    pub fn from_jwk(jwk: &JsonWebKey) -> Result<Self, String> {
        match &jwk.kty {
            Some(KeyType::Rsa | KeyType::RsaHsm) => {
                let (Some(e), Some(n)) = (&jwk.e, &jwk.n) else {
                    return Err("the RSA key has no public exponent or modulus".into());
                };
                let unusable = |e: Error| format!("unusable RSA key: {e}");
                let key = RsaPublicKey::new(
                    Mpint::from_bytes(e).map_err(|e| unusable(e.into()))?,
                    Mpint::from_bytes(n).map_err(|e| unusable(e.into()))?,
                )
                .map_err(unusable)?;
                Ok(Self {
                    public: KeyData::Rsa(key),
                    curve: None,
                })
            }
            Some(KeyType::Ec | KeyType::EcHsm) => {
                let curve = match &jwk.crv {
                    Some(CurveName::P256) => EcdsaCurve::NistP256,
                    Some(CurveName::P384) => EcdsaCurve::NistP384,
                    Some(CurveName::P521) => EcdsaCurve::NistP521,
                    other => return Err(format!("SSH has no ECDSA curve {other:?}")),
                };
                let (Some(x), Some(y)) = (&jwk.x, &jwk.y) else {
                    return Err("the EC key has no public point".into());
                };
                let size = field_size(curve);
                let mut point = vec![0x04];
                point.extend(left_pad(x, size)?);
                point.extend(left_pad(y, size)?);
                let key = EcdsaPublicKey::from_sec1_bytes(&point)
                    .map_err(|e| format!("unusable EC key: {e}"))?;
                Ok(Self {
                    public: KeyData::Ecdsa(key),
                    curve: Some(curve),
                })
            }
            other => Err(format!("an SSH CA needs an RSA or EC key, not {other:?}")),
        }
    }

    pub fn algorithm(&self) -> SignatureAlgorithm {
        match self.curve {
            None => SignatureAlgorithm::Rs512,
            Some(EcdsaCurve::NistP256) => SignatureAlgorithm::Es256,
            Some(EcdsaCurve::NistP384) => SignatureAlgorithm::Es384,
            Some(EcdsaCurve::NistP521) => SignatureAlgorithm::Es512,
        }
    }

    /// The digest for Key Vault to sign, using the hash that SSH uses with this algorithm
    pub fn digest(&self, message: &[u8]) -> Vec<u8> {
        match self.curve {
            Some(EcdsaCurve::NistP256) => Sha256::digest(message).to_vec(),
            Some(EcdsaCurve::NistP384) => Sha384::digest(message).to_vec(),
            None | Some(EcdsaCurve::NistP521) => Sha512::digest(message).to_vec(),
        }
    }

    /// Converts Key Vault's signature to SSH format. Key Vault returns ECDSA
    /// signatures as `r || s`, SSH encodes each number as an mpint
    pub fn signature(&self, raw: &[u8]) -> Result<Signature, String> {
        let bad = |e: Error| format!("Key Vault returned an unusable signature: {e}");
        let Some(curve) = self.curve else {
            return Signature::new(
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                },
                raw,
            )
            .map_err(bad);
        };
        let size = field_size(curve);
        if raw.len() != 2 * size {
            return Err(format!(
                "Key Vault returned a {}-byte ECDSA signature, expected {}",
                raw.len(),
                2 * size
            ));
        }
        let mut data = Vec::new();
        for half in raw.chunks(size) {
            Mpint::from_bytes(half)
                .and_then(|half| half.encode(&mut data))
                .map_err(|e| bad(e.into()))?;
        }
        Signature::new(Algorithm::Ecdsa { curve }, data).map_err(bad)
    }
}

fn field_size(curve: EcdsaCurve) -> usize {
    match curve {
        EcdsaCurve::NistP256 => 32,
        EcdsaCurve::NistP384 => 48,
        EcdsaCurve::NistP521 => 66,
    }
}

fn left_pad(bytes: &[u8], size: usize) -> Result<Vec<u8>, String> {
    let start = bytes.iter().take_while(|b| **b == 0).count();
    let bytes = bytes.get(start..).unwrap_or_default();
    if bytes.len() > size {
        return Err("the EC point does not fit its curve".into());
    }
    let mut out = vec![0; size - bytes.len()];
    out.extend_from_slice(bytes);
    Ok(out)
}

/// An unsigned user certificate for one principal. It is built twice with the same
/// nonce and fields: first to get the bytes to sign, then with the signature
pub(crate) struct Unsigned {
    nonce: [u8; 32],
    serial: u64,
    subject: KeyData,
    principal: String,
    key_id: String,
    valid_after: u64,
    valid_before: u64,
}

impl Unsigned {
    pub fn new(subject: &KeyData, principal: &str, key_id: &str, now: SystemTime) -> Self {
        let mut rng = get_crypto_rng();
        let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
        Self {
            nonce: rng.random(),
            serial: rng.random(),
            subject: subject.clone(),
            principal: principal.to_owned(),
            key_id: key_id.to_owned(),
            valid_after: now.saturating_sub(CLOCK_SKEW).as_secs(),
            valid_before: (now + LIFETIME).as_secs(),
        }
    }

    fn build(&self, signer: &Fixed<'_>) -> Result<Certificate, Error> {
        let mut builder = Builder::new(
            self.nonce,
            self.subject.clone(),
            self.valid_after,
            self.valid_before,
        )?;
        builder.serial(self.serial)?;
        builder.cert_type(CertType::User)?;
        builder.key_id(&self.key_id)?;
        builder.valid_principal(&self.principal)?;
        // sshd refuses each feature without its extension, and Warpgate offers them all
        builder.extension("permit-pty", "")?;
        builder.extension("permit-port-forwarding", "")?;
        builder.extension("permit-X11-forwarding", "")?;
        builder.extension("permit-agent-forwarding", "")?;
        builder.sign(signer)
    }

    pub fn to_be_signed(&self, ca: &CaKey) -> Result<Vec<u8>, String> {
        let signer = Fixed {
            ca: &ca.public,
            signature: None,
            message: RefCell::default(),
        };
        // This always fails for lack of a signature, but `signer` has the message by then
        let _ = self.build(&signer);
        let message = signer.message.take();
        if message.is_empty() {
            return Err("could not encode the certificate".into());
        }
        Ok(message)
    }

    /// Fails unless the signature verifies with the CA key
    pub fn sign(&self, ca: &CaKey, signature: Signature) -> Result<Certificate, String> {
        let signer = Fixed {
            ca: &ca.public,
            signature: Some(signature),
            message: RefCell::default(),
        };
        let certificate = self
            .build(&signer)
            .map_err(|e| format!("could not assemble the certificate: {e}"))?;
        certificate
            .validate_at(self.valid_after, &[ca.public.fingerprint(HashAlg::Sha256)])
            .map_err(|e| format!("Key Vault's signature does not verify: {e}"))?;
        Ok(certificate)
    }
}

/// Records the message to sign and returns a signature made elsewhere
#[derive(Debug)]
struct Fixed<'a> {
    ca: &'a KeyData,
    signature: Option<Signature>,
    message: RefCell<Vec<u8>>,
}

impl Signer<Signature> for Fixed<'_> {
    fn try_sign(&self, message: &[u8]) -> Result<Signature, signature::Error> {
        *self.message.borrow_mut() = message.to_vec();
        self.signature.clone().ok_or_else(signature::Error::new)
    }
}

impl From<&Fixed<'_>> for KeyData {
    fn from(signer: &Fixed<'_>) -> Self {
        signer.ca.clone()
    }
}

#[cfg(test)]
mod tests {
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::encoding::{Decode, Decoder};
    use russh::keys::ssh_key::private::RsaKeypair;

    use super::*;

    fn subject() -> KeyData {
        PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .key_data()
            .clone()
    }

    fn jwk(key: &KeyData) -> JsonWebKey {
        let mut jwk = JsonWebKey::default();
        match key {
            KeyData::Rsa(rsa) => {
                jwk.kty = Some(KeyType::RsaHsm);
                jwk.e = Some(rsa.e().as_bytes().to_vec());
                jwk.n = Some(rsa.n().as_bytes().to_vec());
            }
            KeyData::Ecdsa(ec) => {
                jwk.kty = Some(KeyType::Ec);
                jwk.crv = Some(match ec.curve() {
                    EcdsaCurve::NistP256 => CurveName::P256,
                    EcdsaCurve::NistP384 => CurveName::P384,
                    EcdsaCurve::NistP521 => CurveName::P521,
                });
                let point = ec.as_sec1_bytes();
                let size = (point.len() - 1) / 2;
                jwk.x = Some(point[1..=size].to_vec());
                jwk.y = Some(point[1 + size..].to_vec());
            }
            _ => unreachable!(),
        }
        jwk
    }

    /// Converts a local signature to Key Vault's format: ECDSA as fixed-width
    /// `r || s`, RSA unchanged
    fn as_key_vault_would(signature: &Signature, size: Option<usize>) -> Vec<u8> {
        let Some(size) = size else {
            return signature.as_bytes().to_vec();
        };
        let mut data = Decoder::new(signature.as_bytes()).unwrap();
        let mut raw = Vec::new();
        for _ in 0..2 {
            let half = Mpint::decode(&mut data).unwrap();
            raw.extend(left_pad(half.as_bytes(), size).unwrap());
        }
        raw
    }

    fn round_trip(local: &PrivateKey, size: Option<usize>, expected: SignatureAlgorithm) {
        let ca = CaKey::from_jwk(&jwk(local.public_key().key_data())).unwrap();
        assert_eq!(&ca.public, local.public_key().key_data());
        assert_eq!(ca.algorithm(), expected);

        let unsigned = Unsigned::new(&subject(), "wgadmin", "warpgate:alice:1", SystemTime::now());
        let message = unsigned.to_be_signed(&ca).unwrap();
        assert_eq!(
            message,
            unsigned.to_be_signed(&ca).unwrap(),
            "the signed bytes are stable"
        );

        let signature: Signature = Signer::<Signature>::try_sign(local, &message).unwrap();
        let raw = as_key_vault_would(&signature, size);
        let certificate = unsigned.sign(&ca, ca.signature(&raw).unwrap()).unwrap();

        assert_eq!(certificate.key_id(), "warpgate:alice:1");
        assert_eq!(certificate.valid_principals(), ["wgadmin"]);
        assert_eq!(certificate.cert_type(), CertType::User);
        for feature in [
            "pty",
            "port-forwarding",
            "X11-forwarding",
            "agent-forwarding",
        ] {
            assert!(
                certificate
                    .extensions()
                    .contains_key(&format!("permit-{feature}"))
            );
        }
        assert!(certificate.valid_before() - certificate.valid_after() <= 15 * 60);
        let line = certificate.to_openssh().unwrap();
        assert_eq!(Certificate::from_openssh(&line).unwrap(), certificate);
    }

    #[test]
    fn rsa_keys_sign_certificates() {
        // Key Vault's RS512 is OpenSSH's rsa-sha2-512
        let local = PrivateKey::from(RsaKeypair::random(&mut get_crypto_rng(), 2048).unwrap());
        round_trip(&local, None, SignatureAlgorithm::Rs512);
    }

    #[test]
    fn ecdsa_keys_sign_certificates() {
        for (curve, size, expected) in [
            (EcdsaCurve::NistP256, 32, SignatureAlgorithm::Es256),
            (EcdsaCurve::NistP384, 48, SignatureAlgorithm::Es384),
            (EcdsaCurve::NistP521, 66, SignatureAlgorithm::Es512),
        ] {
            let local =
                PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ecdsa { curve }).unwrap();
            round_trip(&local, Some(size), expected);
        }
    }

    #[test]
    fn a_signature_over_other_bytes_is_refused() {
        let local = PrivateKey::random(
            &mut get_crypto_rng(),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        )
        .unwrap();
        let ca = CaKey::from_jwk(&jwk(local.public_key().key_data())).unwrap();
        let unsigned = Unsigned::new(&subject(), "wgadmin", "warpgate:alice:1", SystemTime::now());
        let wrong: Signature = Signer::<Signature>::try_sign(&local, b"something else").unwrap();
        let raw = as_key_vault_would(&wrong, Some(32));
        assert!(unsigned.sign(&ca, ca.signature(&raw).unwrap()).is_err());
        assert!(ca.signature(&raw[1..]).is_err());
    }

    #[test]
    fn keys_ssh_cannot_use_are_refused() {
        let oct = JsonWebKey {
            kty: Some(KeyType::Oct),
            ..Default::default()
        };
        assert!(CaKey::from_jwk(&oct).is_err());
        let k256 = JsonWebKey {
            kty: Some(KeyType::Ec),
            crv: Some(CurveName::P256K),
            x: Some(vec![1; 32]),
            y: Some(vec![1; 32]),
            ..Default::default()
        };
        assert!(CaKey::from_jwk(&k256).is_err());
    }

    #[test]
    fn digests_match_the_curve() {
        let p256 = PrivateKey::random(
            &mut get_crypto_rng(),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        )
        .unwrap();
        let ca = CaKey::from_jwk(&jwk(p256.public_key().key_data())).unwrap();
        assert_eq!(ca.digest(b"x").len(), 32);
    }
}
