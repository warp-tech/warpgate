use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
    SupportedProtocolVersion,
};
use rustls_pki_types::pem::PemObject;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::LazyConfigAcceptor;
use tracing::info;
use warpgate_ca::ClusterTlsIdentity;

use super::{ROOT_CERT_STORE, RustlsSetupError, TlsCertificateAndPrivateKey, TlsCryptoLevel};

fn post_quantum_groups() -> [&'static dyn SupportedKxGroup; 4] {
    [
        kx_group::X25519MLKEM768,
        kx_group::SECP256R1MLKEM768,
        kx_group::MLKEM768,
        kx_group::MLKEM1024,
    ]
}

/// `group` is one of the groups that [`TlsCryptoLevel::PostQuantumOnly`]
/// allows
pub fn is_post_quantum_group(group: rustls::NamedGroup) -> bool {
    post_quantum_groups()
        .iter()
        .any(|post_quantum| post_quantum.name() == group)
}

impl TlsCryptoLevel {
    /// The provider to build a client or server config from. Used together
    /// with [`Self::protocol_versions`]
    pub fn crypto_provider(self) -> Arc<CryptoProvider> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        if self == Self::PostQuantumOnly {
            provider.kx_groups = post_quantum_groups().to_vec();
            // Grover's algorithm halves the strength of a cipher key. AES-128 is
            // left with 64 bits
            provider.cipher_suites = vec![
                cipher_suite::TLS13_AES_256_GCM_SHA384,
                cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ];
        }
        Arc::new(provider)
    }

    /// TLS 1.2 has no post-quantum key exchange and is left out of that level
    pub fn protocol_versions(self) -> &'static [&'static SupportedProtocolVersion] {
        static TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
        match self {
            Self::Normal => rustls::DEFAULT_VERSIONS,
            Self::PostQuantumOnly => TLS13_ONLY,
        }
    }
}

#[derive(Debug)]
pub struct ResolveServerCert(pub Arc<CertifiedKey>);

impl ResolvesServerCert for ResolveServerCert {
    fn resolve(&self, _: ClientHello) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Picks the certificate whose SAN matches the requested SNI name, falling back
/// to the first certificate for clients that send no SNI or an unknown name.
#[derive(Debug)]
pub struct SniCertResolver {
    fallback: Arc<CertifiedKey>,
    by_name: HashMap<String, Arc<CertifiedKey>>,
}

impl SniCertResolver {
    /// The first certificate is the fallback; every certificate (including the
    /// first) is also registered under each of its SAN names.
    pub fn new(
        mut certificates: impl Iterator<Item = TlsCertificateAndPrivateKey>,
    ) -> Result<Self, RustlsSetupError> {
        let primary = certificates
            .next()
            .ok_or(RustlsSetupError::NoCertificates)?;
        let fallback = Arc::new(CertifiedKey::from(primary.clone()));
        let mut by_name = HashMap::new();
        for cert in std::iter::once(primary).chain(certificates) {
            let names = cert.certificate.sni_names()?;
            let key = Arc::new(CertifiedKey::from(cert));
            for name in names {
                by_name.insert(name, key.clone());
            }
        }
        Ok(Self { fallback, by_name })
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        Some(
            client_hello
                .server_name()
                .and_then(|name| self.by_name.get(name))
                .unwrap_or(&self.fallback)
                .clone(),
        )
    }
}

/// Client certificate verifier that proves the peer holds the presented
/// certificate's private key (by verifying the handshake signature) but does
/// **not** validate the certificate chain against a trust anchor. Who the
/// certificate belongs to is decided after the handshake: by Warpgate's
/// credential database for Kubernetes clients, by the `nodes` SPKI pins for
/// cluster peers.
#[derive(Debug)]
pub struct PossessionOnlyClientCertVerifier {
    provider: Arc<CryptoProvider>,
    mandatory: bool,
}

impl PossessionOnlyClientCertVerifier {
    /// A client may connect without a certificate.
    pub const fn optional(provider: Arc<CryptoProvider>) -> Self {
        Self {
            provider,
            mandatory: false,
        }
    }

    /// The handshake fails unless the client presents a certificate.
    pub const fn mandatory(provider: Arc<CryptoProvider>) -> Self {
        Self {
            provider,
            mandatory: true,
        }
    }
}

impl ClientCertVerifier for PossessionOnlyClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }
}

/// The identity's certificate chain and key in rustls form.
pub fn cluster_identity_certified_key(
    identity: &ClusterTlsIdentity,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), RustlsSetupError> {
    let certs = CertificateDer::pem_slice_iter(identity.certificate_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(identity.private_key_pem.as_bytes())?;
    Ok((certs, key))
}

/// A step of a server handshake that may have to wait, such as for the
/// database
pub type HandshakeFuture<T> = Pin<Box<dyn Future<Output = std::io::Result<T>> + Send>>;

/// Runs a server handshake with the config that `config_for` picks from the
/// client's ClientHello. An error from `config_for` refuses the client
pub async fn accept_with_config_for<S>(
    stream: S,
    config_for: impl FnOnce(&ClientHello<'_>) -> HandshakeFuture<Arc<rustls::ServerConfig>>,
) -> std::io::Result<tokio_rustls::server::TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream).await?;
    let config = config_for(&start.client_hello()).await?;
    start.into_stream(config).await
}

/// A server's TLS config that prefers a post-quantum key exchange and can be
/// told to accept nothing else.
///
/// rustls negotiates the first group in the client's order that the server
/// also has. A client that lists a classical group first would get it even
/// if it also offers a post-quantum one. Such a client gets a second build of
/// the config that has only post-quantum groups
#[derive(Clone)]
pub struct PostQuantumPreferringServerConfig {
    normal: Arc<rustls::ServerConfig>,
    post_quantum_only: Arc<rustls::ServerConfig>,
    /// Called on every handshake. The answer may change while the listener
    /// runs. An error refuses the client
    post_quantum_required: Arc<dyn Fn() -> HandshakeFuture<bool> + Send + Sync>,
}

impl PostQuantumPreferringServerConfig {
    /// `build` makes the config from a level's
    /// [`TlsCryptoLevel::crypto_provider`] and
    /// [`TlsCryptoLevel::protocol_versions`]. While `post_quantum_required`
    /// returns true, a client without a post-quantum key exchange is refused
    pub fn new<E>(
        build: impl Fn(TlsCryptoLevel) -> Result<rustls::ServerConfig, E>,
        post_quantum_required: impl Fn() -> HandshakeFuture<bool> + Send + Sync + 'static,
    ) -> Result<Self, E> {
        let build = |level| {
            let mut config = build(level)?;
            // 0-RTT data can be replayed
            config.max_early_data_size = 0;
            Ok(Arc::new(config))
        };
        Ok(Self {
            normal: build(TlsCryptoLevel::Normal)?,
            post_quantum_only: build(TlsCryptoLevel::PostQuantumOnly)?,
            post_quantum_required: Arc::new(post_quantum_required),
        })
    }

    /// Clients without a post-quantum key exchange are currently refused.
    /// Exposed for listeners that also accept clients without TLS
    pub async fn post_quantum_required(&self) -> std::io::Result<bool> {
        (self.post_quantum_required)().await
    }

    /// For a listener that asks the client for no certificate
    pub fn without_client_auth(
        resolver: Arc<dyn ResolvesServerCert>,
        post_quantum_required: impl Fn() -> HandshakeFuture<bool> + Send + Sync + 'static,
    ) -> Result<Self, RustlsSetupError> {
        Self::new(
            move |level| {
                Ok(
                    rustls::ServerConfig::builder_with_provider(level.crypto_provider())
                        .with_protocol_versions(level.protocol_versions())?
                        .with_no_client_auth()
                        .with_cert_resolver(resolver.clone()),
                )
            },
            post_quantum_required,
        )
    }

    /// For a listener that presents one certificate and asks the client for
    /// none
    pub fn with_single_certificate(
        certificate_and_key: TlsCertificateAndPrivateKey,
        post_quantum_required: impl Fn() -> HandshakeFuture<bool> + Send + Sync + 'static,
    ) -> Result<Self, RustlsSetupError> {
        Self::without_client_auth(
            Arc::new(ResolveServerCert(Arc::new(certificate_and_key.into()))),
            post_quantum_required,
        )
    }

    pub async fn accept<S>(&self, stream: S) -> std::io::Result<tokio_rustls::server::TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        accept_with_config_for(stream, |client_hello| self.for_client(client_hello)).await
    }

    pub fn for_client(
        &self,
        client_hello: &ClientHello<'_>,
    ) -> HandshakeFuture<Arc<rustls::ServerConfig>> {
        let offers_post_quantum = client_hello
            .named_groups()
            .unwrap_or_default()
            .iter()
            .any(|group| is_post_quantum_group(*group));
        let this = self.clone();
        Box::pin(async move {
            if offers_post_quantum {
                return Ok(this.post_quantum_only);
            }
            if this.post_quantum_required().await? {
                // The handshake fails on this config. The client only sees a
                // generic alert, and this line is the only record of the reason
                info!("Refusing a client that offers no post-quantum key exchange");
                return Ok(this.post_quantum_only);
            }
            Ok(this.normal)
        })
    }
}

/// Adds every certificate in a PEM bundle as a trust anchor. A bundle without
/// any certificate is an error: text that is not PEM would otherwise add
/// nothing and go unnoticed until a handshake fails
pub fn add_pem_certificates(store: &mut RootCertStore, pem: &[u8]) -> Result<(), RustlsSetupError> {
    let mut added = false;
    for cert in CertificateDer::pem_slice_iter(pem) {
        store.add(cert?)?;
        added = true;
    }
    if !added {
        return Err(RustlsSetupError::NoCertificates);
    }
    Ok(())
}

/// How a client checks the server's certificate
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerVerification<'a> {
    /// Chain and hostname, against the system roots and the PEM
    /// certificates in `extra_roots`
    Roots { extra_roots: Option<&'a [u8]> },
    /// Any certificate is accepted
    Skip,
}

impl ServerVerification<'_> {
    pub const SYSTEM_ROOTS: Self = Self::Roots { extra_roots: None };

    /// [`Self::SYSTEM_ROOTS`], or no check when `verify` is off
    pub const fn system_roots_if(verify: bool) -> Self {
        if verify {
            Self::SYSTEM_ROOTS
        } else {
            Self::Skip
        }
    }
}

pub fn configure_tls_connector(
    verification: ServerVerification<'_>,
    crypto_level: TlsCryptoLevel,
) -> Result<ClientConfig, RustlsSetupError> {
    let config = ClientConfig::builder_with_provider(crypto_level.crypto_provider())
        .with_protocol_versions(crypto_level.protocol_versions())?;

    let config = match verification {
        ServerVerification::Skip => config
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(DummyTlsVerifier))
            .with_no_client_auth(),
        ServerVerification::Roots { extra_roots } => {
            let mut cert_store = ROOT_CERT_STORE.clone();
            if let Some(pem) = extra_roots {
                add_pem_certificates(&mut cert_store, pem)?;
            }
            config
                .with_root_certificates(cert_store)
                .with_no_client_auth()
        }
    };

    Ok(config)
}

/// A finished config for an HTTP client library. The library's default setup
/// picks a different trust store and key exchange groups
pub fn configure_http_tls_connector(
    verification: ServerVerification<'_>,
    crypto_level: TlsCryptoLevel,
    http1_only: bool,
) -> Result<ClientConfig, RustlsSetupError> {
    let mut config = configure_tls_connector(verification, crypto_level)?;
    config.alpn_protocols = if http1_only {
        vec![b"http/1.1".to_vec()]
    } else {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    };
    Ok(config)
}

/// Makes a finished client config present this certificate
pub fn set_client_certificate(
    config: &mut ClientConfig,
    certificate_pem: &[u8],
    private_key_pem: &[u8],
) -> Result<(), RustlsSetupError> {
    let certs = CertificateDer::pem_slice_iter(certificate_pem).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(private_key_pem)?;
    let certified = CertifiedKey::from_der(certs, key, config.crypto_provider())?;
    config.client_auth_cert_resolver = Arc::new(SingleCertAndKey::from(certified));
    Ok(())
}

#[derive(Debug)]
pub struct DummyTlsVerifier;

impl ServerCertVerifier for DummyTlsVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_SHA1_Legacy,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ]
    }
}

/// TLS verifier used for cluster peer to peer connections
/// Verifies that a cert is issued by the own warpgate-ca
/// and SPKI matches the pinned value
#[derive(Debug)]
pub struct ClusterPeerVerifier {
    verifier: Arc<WebPkiServerVerifier>,
    expected_spki_sha256_hex: String,
}

impl ClusterPeerVerifier {
    pub fn new(
        ca_certificate_pem: &[u8],
        expected_spki_sha256_hex: String,
    ) -> Result<Self, RustlsSetupError> {
        let mut cert_store = RootCertStore::empty();
        add_pem_certificates(&mut cert_store, ca_certificate_pem)?;
        Ok(Self {
            verifier: WebPkiServerVerifier::builder(Arc::new(cert_store)).build()?,
            expected_spki_sha256_hex,
        })
    }
}

/// A TLS client config trusting only the cluster peer with the pinned
/// certificate, and presenting this node's own identity so the peer can pin
/// us in turn.
pub fn configure_cluster_tls_connector(
    ca_certificate_pem: &[u8],
    expected_spki_sha256_hex: String,
    identity: &ClusterTlsIdentity,
) -> Result<ClientConfig, RustlsSetupError> {
    let (certs, key) = cluster_identity_certified_key(identity)?;
    let level = TlsCryptoLevel::PostQuantumOnly;
    let mut config = ClientConfig::builder_with_provider(level.crypto_provider())
        .with_protocol_versions(level.protocol_versions())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ClusterPeerVerifier::new(
            ca_certificate_pem,
            expected_spki_sha256_hex,
        )?))
        .with_client_auth_cert(certs, key)?;
    // 0-RTT data can be replayed
    config.enable_early_data = false;
    Ok(config)
}

impl ServerCertVerifier for ClusterPeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // Verify the certificate against CA
        let verified = self.verifier.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;

        // Verify the SPKI against pin
        let spki = warpgate_ca::certificate_der_spki_sha256_hex(end_entity.as_ref())
            .map_err(|e| TlsError::General(e.to_string()))?;
        if spki != self.expected_spki_sha256_hex {
            return Err(TlsError::General(
                "peer certificate key does not match the node's registered pin".into(),
            ));
        }
        Ok(verified)
    }

    // Delegate the rest
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.verifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.verifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use rustls::{ClientConnection, ServerConnection};

    use super::*;
    use crate::{TlsCertificateBundle, TlsPrivateKey};

    /// Every client built on the default provider, reqwest included, sends a
    /// key share for its first group. The `prefer-post-quantum` feature of
    /// rustls makes that group a post-quantum one
    #[test]
    fn default_provider_prefers_a_post_quantum_key_exchange() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(
            provider.kx_groups.first().map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }

    fn install_crypto_provider() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    fn handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> Result<(), TlsError> {
        while client.is_handshaking() || server.is_handshaking() {
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            let mut slice = &buf[..];
            while !slice.is_empty() {
                server.read_tls(&mut slice).unwrap();
            }
            server.process_new_packets()?;

            let mut buf = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            let mut slice = &buf[..];
            while !slice.is_empty() {
                client.read_tls(&mut slice).unwrap();
            }
            client.process_new_packets()?;
        }
        Ok(())
    }

    /// The server's identity, the client's identity (same CA) and a client
    /// connection expecting the given pin (empty = the server's real pin).
    fn connections(
        expected_pin: String,
    ) -> (ClusterTlsIdentity, ClusterTlsIdentity, ClientConnection) {
        let (ca_cert, ca_key) = warpgate_ca::issue_ca_root_certificate().unwrap();
        let server_identity = ClusterTlsIdentity::issue(&ca_cert, &ca_key).unwrap();
        let client_identity = ClusterTlsIdentity::issue(&ca_cert, &ca_key).unwrap();

        let pin = if expected_pin.is_empty() {
            server_identity.spki_sha256_hex.clone()
        } else {
            expected_pin
        };
        let client_config =
            configure_cluster_tls_connector(ca_cert.as_bytes(), pin, &client_identity).unwrap();
        let client = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from(warpgate_ca::CLUSTER_TLS_SNI_NAME).unwrap(),
        )
        .unwrap();
        (server_identity, client_identity, client)
    }

    fn server(identity: &ClusterTlsIdentity) -> ServerConnection {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let (certs, key) = cluster_identity_certified_key(identity).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(Arc::new(PossessionOnlyClientCertVerifier::mandatory(
                provider,
            )))
            .with_single_cert(certs, key)
            .unwrap();
        ServerConnection::new(Arc::new(config)).unwrap()
    }

    fn server_at(level: TlsCryptoLevel) -> ServerConnection {
        server_with(level.crypto_provider(), level.protocol_versions())
    }

    fn server_with(
        provider: Arc<CryptoProvider>,
        versions: &[&'static SupportedProtocolVersion],
    ) -> ServerConnection {
        let (ca_cert, ca_key) = warpgate_ca::issue_ca_root_certificate().unwrap();
        let identity = ClusterTlsIdentity::issue(&ca_cert, &ca_key).unwrap();
        server_presenting(&identity, provider, versions)
    }

    fn server_presenting(
        identity: &ClusterTlsIdentity,
        provider: Arc<CryptoProvider>,
        versions: &[&'static SupportedProtocolVersion],
    ) -> ServerConnection {
        let (certs, key) = cluster_identity_certified_key(identity).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        ServerConnection::new(Arc::new(config)).unwrap()
    }

    fn client_at(level: TlsCryptoLevel) -> ClientConnection {
        let config = configure_tls_connector(ServerVerification::Skip, level).unwrap();
        ClientConnection::new(Arc::new(config), ServerName::try_from("target").unwrap()).unwrap()
    }

    #[test]
    fn a_configured_ca_verifies_a_privately_issued_certificate() {
        let (ca_cert, ca_key) = warpgate_ca::issue_ca_root_certificate().unwrap();
        let (other_ca_cert, _) = warpgate_ca::issue_ca_root_certificate().unwrap();
        let identity = ClusterTlsIdentity::issue(&ca_cert, &ca_key).unwrap();
        let connect = |root_cert: Option<&str>| {
            let level = TlsCryptoLevel::Normal;
            let verification = ServerVerification::Roots {
                extra_roots: root_cert.map(str::as_bytes),
            };
            let config = configure_tls_connector(verification, level)?;
            let mut client = ClientConnection::new(
                Arc::new(config),
                ServerName::try_from(warpgate_ca::CLUSTER_TLS_SNI_NAME).unwrap(),
            )
            .unwrap();
            let mut server = server_presenting(
                &identity,
                level.crypto_provider(),
                level.protocol_versions(),
            );
            handshake(&mut client, &mut server).map_err(RustlsSetupError::from)
        };

        assert!(connect(None).is_err());
        assert!(connect(Some(&other_ca_cert)).is_err());
        connect(Some(&ca_cert)).unwrap();
        connect(Some(&format!("{other_ca_cert}{ca_cert}"))).unwrap();
    }

    #[test]
    fn a_ca_bundle_without_a_valid_certificate_is_rejected() {
        for pem in [
            "",
            "/etc/ssl/ca.pem",
            "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n",
        ] {
            let result = add_pem_certificates(&mut RootCertStore::empty(), pem.as_bytes());
            assert!(result.is_err(), "{pem}");
        }
    }

    #[test]
    fn post_quantum_only_negotiates_a_post_quantum_key_exchange_with_a_normal_peer() {
        use TlsCryptoLevel::{Normal, PostQuantumOnly};
        for (client_level, server_level) in [
            (PostQuantumOnly, Normal),
            (Normal, PostQuantumOnly),
            (PostQuantumOnly, PostQuantumOnly),
        ] {
            let mut client = client_at(client_level);
            let mut server = server_at(server_level);
            handshake(&mut client, &mut server).unwrap();
            let group = client.negotiated_key_exchange_group().unwrap().name();
            assert!(is_post_quantum_group(group), "{group:?}");
            let suite = client.negotiated_cipher_suite().unwrap().suite();
            assert_ne!(suite, rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
            assert_eq!(
                client.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
        }
    }

    /// A single-certificate listener, and the flag that its post-quantum
    /// requirement reads
    fn listener(required: bool) -> (PostQuantumPreferringServerConfig, Arc<AtomicBool>) {
        let (certificate, key) = warpgate_ca::issue_ca_root_certificate().unwrap();
        let required = Arc::new(AtomicBool::new(required));
        let server = PostQuantumPreferringServerConfig::with_single_certificate(
            TlsCertificateAndPrivateKey {
                certificate: TlsCertificateBundle::from_bytes(certificate.into_bytes()).unwrap(),
                private_key: TlsPrivateKey::from_bytes(key.into_bytes()).unwrap(),
            },
            {
                let required = required.clone();
                move || {
                    let required = required.load(Ordering::Relaxed);
                    Box::pin(async move { Ok(required) })
                }
            },
        )
        .unwrap();
        (server, required)
    }

    fn client_offering(
        offered: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        versions: &[&'static SupportedProtocolVersion],
    ) -> Arc<ClientConfig> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = offered;
        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(DummyTlsVerifier))
                .with_no_client_auth(),
        )
    }

    /// The client's end of a connection to `server`, or `None` if the server
    /// refused it
    async fn connect(
        server: &PostQuantumPreferringServerConfig,
        client: Arc<ClientConfig>,
    ) -> Option<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_io, server_io) = tokio::io::duplex(65536);
        let (client, accepted) = tokio::join!(
            tokio_rustls::TlsConnector::from(client)
                .connect(ServerName::try_from("target").unwrap(), client_io),
            server.accept(server_io),
        );
        let mut accepted = accepted.ok()?;
        let mut client = client.unwrap();
        // A TLS 1.3 client stores the session once it reads past the
        // handshake
        accepted.write_all(b"x").await.unwrap();
        accepted.flush().await.unwrap();
        client.read_exact(&mut [0]).await.unwrap();
        Some(client)
    }

    /// The group that the client negotiated with `server`, or `None` if the
    /// server refused it
    async fn connect_offering(
        server: &PostQuantumPreferringServerConfig,
        offered: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> Option<rustls::NamedGroup> {
        let client = connect(server, client_offering(offered, rustls::DEFAULT_VERSIONS)).await?;
        let (_, connection) = client.get_ref();
        Some(connection.negotiated_key_exchange_group().unwrap().name())
    }

    /// A resumed TLS 1.2 session runs no key exchange at all
    #[tokio::test]
    async fn a_session_from_before_the_requirement_cannot_be_resumed() {
        for versions in [rustls::DEFAULT_VERSIONS, &[&rustls::version::TLS12]] {
            let (server, required) = listener(false);
            let client = client_offering(vec![kx_group::X25519], versions);

            connect(&server, client.clone()).await.unwrap();
            let resumed = connect(&server, client.clone()).await.unwrap();
            assert_eq!(
                resumed.get_ref().1.handshake_kind(),
                Some(rustls::HandshakeKind::Resumed)
            );

            required.store(true, Ordering::Relaxed);
            assert!(connect(&server, client).await.is_none());
        }
    }

    #[tokio::test]
    async fn single_certificate_listener_prefers_post_quantum_over_the_clients_own_order() {
        let (server, _) = listener(false);
        assert_eq!(
            connect_offering(&server, vec![kx_group::X25519, kx_group::X25519MLKEM768]).await,
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }

    #[tokio::test]
    async fn a_listener_requiring_post_quantum_turns_a_classical_client_away() {
        let (server, required) = listener(true);
        assert_eq!(
            connect_offering(&server, vec![kx_group::X25519]).await,
            None
        );
        assert_eq!(
            connect_offering(&server, vec![kx_group::X25519MLKEM768]).await,
            Some(rustls::NamedGroup::X25519MLKEM768)
        );

        required.store(false, Ordering::Relaxed);
        assert_eq!(
            connect_offering(&server, vec![kx_group::X25519]).await,
            Some(rustls::NamedGroup::X25519)
        );
    }

    #[test]
    fn post_quantum_only_refuses_a_peer_without_a_post_quantum_key_exchange() {
        let classical = vec![kx_group::X25519, kx_group::SECP256R1];

        let mut client = ClientConnection::new(
            client_offering(classical.clone(), rustls::DEFAULT_VERSIONS),
            ServerName::try_from("target").unwrap(),
        )
        .unwrap();
        let mut server = server_at(TlsCryptoLevel::PostQuantumOnly);
        assert!(handshake(&mut client, &mut server).is_err());

        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = classical;
        let mut client = client_at(TlsCryptoLevel::PostQuantumOnly);
        let mut server = server_with(Arc::new(provider), rustls::DEFAULT_VERSIONS);
        assert!(handshake(&mut client, &mut server).is_err());

        let mut aes_128_only = rustls::crypto::aws_lc_rs::default_provider();
        aes_128_only.cipher_suites = vec![cipher_suite::TLS13_AES_128_GCM_SHA256];
        let mut client = ClientConnection::new(
            Arc::new(
                ClientConfig::builder_with_provider(Arc::new(aes_128_only))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(DummyTlsVerifier))
                    .with_no_client_auth(),
            ),
            ServerName::try_from("target").unwrap(),
        )
        .unwrap();
        let mut server = server_at(TlsCryptoLevel::PostQuantumOnly);
        assert!(handshake(&mut client, &mut server).is_err());
    }

    #[test]
    fn cluster_handshake_succeeds_and_exposes_the_client_certificate() {
        install_crypto_provider();
        let (server_identity, client_identity, mut client) = connections(String::new());
        let mut srv = server(&server_identity);
        handshake(&mut client, &mut srv).unwrap();
        let peer = srv.peer_certificates().unwrap().first().unwrap();
        assert_eq!(
            warpgate_ca::certificate_der_spki_sha256_hex(peer.as_ref()).unwrap(),
            client_identity.spki_sha256_hex,
        );
    }

    #[test]
    fn cluster_handshake_rejects_wrong_pin() {
        install_crypto_provider();
        let (server_identity, _, mut client) = connections("00".repeat(32));
        let mut srv = server(&server_identity);
        assert!(handshake(&mut client, &mut srv).is_err());
    }

    #[test]
    fn mandatory_verifier_rejects_a_client_without_a_certificate() {
        install_crypto_provider();
        let (ca_cert, ca_key) = warpgate_ca::issue_ca_root_certificate().unwrap();
        let identity = ClusterTlsIdentity::issue(&ca_cert, &ca_key).unwrap();
        let client_config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(DummyTlsVerifier))
        .with_no_client_auth();
        let mut client = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from(warpgate_ca::CLUSTER_TLS_SNI_NAME).unwrap(),
        )
        .unwrap();
        let mut srv = server(&identity);
        assert!(handshake(&mut client, &mut srv).is_err());
    }
}
