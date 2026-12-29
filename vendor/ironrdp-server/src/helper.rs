use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use rustls_pemfile::{certs, pkcs8_private_keys};
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::pki_types::pem::PemObject as _;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::{TlsAcceptor, rustls};

use crate::error::{ServerError, ServerErrorExt as _, ServerResult};

pub struct TlsIdentityCtx {
    pub certs: Vec<CertificateDer<'static>>,
    pub priv_key: PrivateKeyDer<'static>,
    pub pub_key: Vec<u8>,
}

impl TlsIdentityCtx {
    /// A constructor to create a `TlsIdentityCtx` from the given certificate and key paths.
    ///
    /// The file format can be either PEM (if the file extension ends with .pem) or DER.
    pub fn init_from_paths(cert_path: &Path, key_path: &Path) -> ServerResult<Self> {
        let certs = if cert_path.extension().is_some_and(|ext| ext == "pem") {
            CertificateDer::pem_file_iter(cert_path)
                .map_err(|e| ServerError::custom("reading server cert", e))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| ServerError::custom("collecting server cert", e))?
        } else {
            certs(&mut BufReader::new(
                File::open(cert_path).map_err(|e| ServerError::io("opening server cert", e))?,
            ))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ServerError::io("collecting server cert", e))?
        };

        let priv_key = if key_path.extension().is_some_and(|ext| ext == "pem") {
            PrivateKeyDer::from_pem_file(key_path).map_err(|e| ServerError::custom("reading server key", e))?
        } else {
            pkcs8_private_keys(&mut BufReader::new(
                File::open(key_path).map_err(|e| ServerError::io("opening server key", e))?,
            ))
            .next()
            .ok_or_else(|| ServerError::reason("server key", "no private key"))?
            .map(PrivateKeyDer::from)
            .map_err(|e| ServerError::io("reading server key", e))?
        };

        let pub_key = {
            use x509_cert::der::Decode as _;

            let cert = certs
                .first()
                .ok_or_else(|| ServerError::reason("server cert", "invalid cert"))?;
            let cert =
                x509_cert::Certificate::from_der(cert).map_err(|e| ServerError::custom("parsing server cert", e))?;
            cert.tbs_certificate()
                .subject_public_key_info()
                .subject_public_key
                .as_bytes()
                .ok_or_else(|| ServerError::reason("server cert", "subject public key BIT STRING is not aligned"))?
                .to_owned()
        };

        Ok(Self {
            certs,
            priv_key,
            pub_key,
        })
    }

    /// Builds a TLS acceptor for this identity.
    ///
    /// Uses the process-level default crypto provider if one is installed.
    /// Otherwise uses the provider selected by this crate's features (`aws-lc-rs` with `rustls-aws-lc-rs`,
    /// including when both features are on; `ring` with `rustls-ring` alone).
    /// Returns an error when neither feature is enabled and no process-level default is installed.
    ///
    /// Passes the provider to rustls explicitly so providers compiled in by other dependencies do not affect it.
    /// Does not install a process-level default.
    pub fn make_acceptor(&self) -> ServerResult<TlsAcceptor> {
        let mut server_config = rustls::ServerConfig::builder_with_provider(crypto_provider()?)
            .with_safe_default_protocol_versions()
            .map_err(|e| ServerError::custom("TLS protocol versions", e))?
            .with_no_client_auth()
            .with_single_cert(self.certs.clone(), self.priv_key.clone_key())
            .map_err(|e| ServerError::custom("bad certificate/key", e))?;

        // This adds support for the SSLKEYLOGFILE env variable (https://wiki.wireshark.org/TLS#using-the-pre-master-secret)
        server_config.key_log = Arc::new(rustls::KeyLogFile::new());

        Ok(TlsAcceptor::from(Arc::new(server_config)))
    }
}

/// The process-level default provider if installed, otherwise the one this crate's features name.
///
/// `ServerConfig::builder()` is not used because, with no process-level default, it panics unless
/// exactly one provider is compiled into rustls, and Cargo unifies rustls' features across the
/// whole dependency graph.
fn crypto_provider() -> ServerResult<Arc<CryptoProvider>> {
    if let Some(provider) = CryptoProvider::get_default() {
        return Ok(Arc::clone(provider));
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    {
        Ok(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
    }

    #[cfg(all(feature = "rustls-ring", not(feature = "rustls-aws-lc-rs")))]
    {
        Ok(Arc::new(rustls::crypto::ring::default_provider()))
    }

    #[cfg(not(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring")))]
    {
        Err(ServerError::reason(
            "TLS crypto provider",
            "no process-level default is installed and this crate's `rustls-aws-lc-rs` and `rustls-ring` features are both off: enable one of them, or install a provider with `CryptoProvider::install_default`",
        ))
    }
}
