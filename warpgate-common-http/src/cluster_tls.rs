//! Inbound half of cluster peer authentication.
//!
//! Peers connect to the ordinary HTTPS listener with the SNI name
//! [`CLUSTER_TLS_SNI_NAME`]. Only for that name does the listener demand a
//! client certificate; the certificate's key must be the one a live `nodes`
//! row has pinned. Browsers and other clients, which send a real host name,
//! never see a certificate request.
//!
//! The acceptor marks an authenticated peer connection in its `RemoteAddr`
//! (see [`crate::mtls_acceptor`]), and [`cluster_peer_extension`] turns that
//! into a [`ClusterPeer`] request extension that the auth code reads through
//! [`cluster_peer`].

use std::sync::Arc;

use anyhow::Context;
use poem::Request;
use poem::listener::Acceptor;
use poem::web::RemoteAddr;
use rustls::ServerConfig;
use tracing::warn;
use uuid::Uuid;
use warpgate_ca::{CLUSTER_TLS_SNI_NAME, ClusterTlsIdentity, certificate_der_spki_sha256_hex};
use warpgate_common::NodeId;
use warpgate_common::helpers::concurrent_acceptor::ConcurrentAcceptor;
use warpgate_core::cluster::Cluster;
use warpgate_tls::{
    HandshakeFuture, PossessionOnlyClientCertVerifier, PostQuantumPreferringServerConfig,
    RustlsSetupError, ServerTlsStream, SniCertResolver, TlsCertificateAndPrivateKey,
    TlsCryptoLevel, cluster_identity_certified_key,
};

use crate::mtls_acceptor::{
    RemoteAddrExtension, Verified, annotate_remote_addr, extracting_mtls_acceptor,
    remote_addr_annotation,
};

/// A request from another cluster node, authenticated by its pinned TLS
/// client certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterPeer {
    pub node_id: NodeId,
}

const CLUSTER_PEER_ADDR_SCHEME: &str = "cluster-peer";
const CLUSTER_PEER_PAYLOAD_PREFIX: &str = "node-uuid:";

/// Resolves a connecting peer's TLS pin to a cluster node.
pub trait PeerRegistry: Send + Sync + 'static {
    fn node_for_pin(&self, spki_sha256_hex: String) -> impl Future<Output = Option<NodeId>> + Send;
}

impl PeerRegistry for Cluster {
    async fn node_for_pin(&self, spki_sha256_hex: String) -> Option<NodeId> {
        match self.lookup_by_mtls_fingerprint(&spki_sha256_hex).await {
            Ok(node) => node,
            // A registry we can't read is a peer we can't vouch for.
            Err(error) => {
                warn!(%error, "Failed to look up a cluster peer's TLS pin");
                None
            }
        }
    }
}

/// The two server configurations the listener switches between by SNI.
#[derive(Clone)]
pub struct ClusterAwareTlsConfigs {
    public: PostQuantumPreferringServerConfig,
    cluster: Arc<ServerConfig>,
}

impl ClusterAwareTlsConfigs {
    /// `post_quantum_required` is called for every public connection
    pub fn new(
        certificates: Vec<TlsCertificateAndPrivateKey>,
        identity: &ClusterTlsIdentity,
        post_quantum_required: impl Fn() -> HandshakeFuture<bool> + Send + Sync + 'static,
    ) -> Result<Self, RustlsSetupError> {
        let resolver = Arc::new(SniCertResolver::new(certificates.into_iter())?);
        let public = PostQuantumPreferringServerConfig::without_client_auth(
            resolver,
            post_quantum_required,
        )?;

        let level = TlsCryptoLevel::PostQuantumOnly;
        let provider = level.crypto_provider();
        let (certs, key) = cluster_identity_certified_key(identity)?;
        let mut cluster = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(level.protocol_versions())?
            .with_client_cert_verifier(Arc::new(PossessionOnlyClientCertVerifier::mandatory(
                provider,
            )))
            .with_single_cert(certs, key)?;
        // 0-RTT data can be replayed
        cluster.max_early_data_size = 0;
        Ok(Self {
            public,
            cluster: Arc::new(cluster),
        })
    }
}

/// TLS acceptor for the HTTPS listener: serves public certificates by SNI and,
/// for the cluster SNI name, requires a client certificate pinned by a live
/// node. A peer that proves a key nobody has pinned is dropped before poem
/// ever sees a request from it.
///
/// Nodes connect to each other directly, so a pinned peer may omit the PROXY
/// header
pub fn cluster_aware_tls_acceptor<A, R>(
    inner: A,
    proxy_protocol: bool,
    configs: ClusterAwareTlsConfigs,
    registry: Arc<R>,
) -> ConcurrentAcceptor<ServerTlsStream<A::Io>>
where
    A: Acceptor + 'static,
    R: PeerRegistry,
{
    extracting_mtls_acceptor(
        "HTTP",
        inner,
        proxy_protocol,
        move |client_hello| {
            if client_hello.server_name() == Some(CLUSTER_TLS_SNI_NAME) {
                let cluster = configs.cluster.clone();
                Box::pin(async move { Ok(cluster) })
            } else {
                configs.public.for_client(client_hello)
            }
        },
        move |handshake, remote_addr| {
            // certificate present = configs.cluster was used
            let registry = registry.clone();
            async move {
                let Some(certificate) = handshake.client_certificate else {
                    return Ok(Verified::Ordinary(handshake.tls.annotate(&remote_addr)));
                };
                let spki = certificate_der_spki_sha256_hex(certificate.as_ref())?;
                let node_id = registry
                    .node_for_pin(spki)
                    .await
                    .context("unknown cluster peer certificate")?;
                Ok(Verified::HeaderExempt(annotate_remote_addr(
                    &remote_addr,
                    CLUSTER_PEER_ADDR_SCHEME,
                    &format!("{CLUSTER_PEER_PAYLOAD_PREFIX}{node_id}"),
                )))
            }
        },
    )
}

fn peer_from_remote_addr(remote_addr: &RemoteAddr) -> Option<ClusterPeer> {
    let node_id = remote_addr_annotation(remote_addr, CLUSTER_PEER_ADDR_SCHEME)?
        .strip_prefix(CLUSTER_PEER_PAYLOAD_PREFIX)?
        .parse::<Uuid>()
        .ok()?;
    Some(ClusterPeer {
        node_id: NodeId(node_id),
    })
}

/// The authenticated cluster peer this request arrived from, if any.
pub fn cluster_peer(req: &Request) -> Option<&ClusterPeer> {
    req.extensions().get::<ClusterPeer>()
}

/// True if the request was forwarded by another node over a connection that
/// proved the node's pinned TLS identity. Gates every `x-warpgate-cluster-*`
/// header.
pub fn is_cluster_peer_request(req: &Request) -> bool {
    cluster_peer(req).is_some()
}

/// Middleware copying the acceptor's peer marker into a [`ClusterPeer`]
/// request extension.
pub fn cluster_peer_extension() -> RemoteAddrExtension<fn(&RemoteAddr) -> Option<ClusterPeer>> {
    RemoteAddrExtension::new(peer_from_remote_addr)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use poem::listener::{Acceptor, Listener, TcpListener};
    use rustls::ClientConfig;
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;
    use tokio_rustls::TlsConnector;
    use warpgate_ca::{CLUSTER_TLS_SNI_NAME, ClusterTlsIdentity};
    use warpgate_common::NodeId;
    use warpgate_tls::{
        DummyTlsVerifier, TlsCertificateAndPrivateKey, TlsCertificateBundle, TlsPrivateKey,
        cluster_identity_certified_key,
    };

    use super::*;
    use crate::TlsConnectionInfo;
    use crate::logging::remote_socket_addr;

    impl PeerRegistry for HashMap<String, NodeId> {
        async fn node_for_pin(&self, spki_sha256_hex: String) -> Option<NodeId> {
            self.get(&spki_sha256_hex).copied()
        }
    }

    struct Rig {
        address: std::net::SocketAddr,
        acceptor: ConcurrentAcceptor<ServerTlsStream<TcpStream>>,
        ca_cert: String,
        ca_key: String,
        peer: ClusterTlsIdentity,
        peer_node: NodeId,
        public_cert: rustls::pki_types::CertificateDer<'static>,
        post_quantum_required: Arc<AtomicBool>,
    }

    async fn rig() -> Rig {
        rig_with_proxy_protocol(false).await
    }

    async fn rig_with_proxy_protocol(proxy_protocol: bool) -> Rig {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (ca_cert, ca_key) = warpgate_ca::issue_ca_root_certificate().unwrap();
        let own = ClusterTlsIdentity::issue(&ca_cert, &ca_key).unwrap();
        let peer = ClusterTlsIdentity::issue(&ca_cert, &ca_key).unwrap();
        let peer_node = NodeId(Uuid::new_v4());
        let registry = Arc::new(HashMap::from([(peer.spki_sha256_hex.clone(), peer_node)]));

        let public = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let public_cert = rustls::pki_types::CertificateDer::from(public.cert.der().to_vec());
        let public_pair = TlsCertificateAndPrivateKey {
            certificate: TlsCertificateBundle::from_bytes(public.cert.pem().into_bytes()).unwrap(),
            private_key: TlsPrivateKey::from_bytes(public.signing_key.serialize_pem().into_bytes())
                .unwrap(),
        };
        let post_quantum_required = Arc::new(AtomicBool::new(false));
        let configs = ClusterAwareTlsConfigs::new(vec![public_pair], &own, {
            let required = post_quantum_required.clone();
            move || {
                let required = required.load(Ordering::Relaxed);
                Box::pin(async move { Ok(required) })
            }
        })
        .unwrap();

        let tcp = TcpListener::bind("127.0.0.1:0".to_string())
            .into_acceptor()
            .await
            .unwrap();
        let address = tcp
            .local_addr()
            .into_iter()
            .find_map(|a| a.0.as_socket_addr().copied())
            .unwrap();
        Rig {
            address,
            acceptor: cluster_aware_tls_acceptor(tcp, proxy_protocol, configs, registry),
            ca_cert,
            ca_key,
            peer,
            peer_node,
            public_cert,
            post_quantum_required,
        }
    }

    fn client_config(identity: Option<&ClusterTlsIdentity>) -> ClientConfig {
        client_config_offering(rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS, identity)
    }

    /// A client offering exactly these key exchange groups, in this order
    fn client_config_offering(
        kx_groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
        identity: Option<&ClusterTlsIdentity>,
    ) -> ClientConfig {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = kx_groups.to_vec();
        let builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(DummyTlsVerifier));
        match identity {
            Some(identity) => {
                let (certs, key) = cluster_identity_certified_key(identity).unwrap();
                builder.with_client_auth_cert(certs, key).unwrap()
            }
            None => builder.with_no_client_auth(),
        }
    }

    /// Connects with `sni` and the given client identity while the acceptor
    /// accepts; returns what the acceptor produced (if it kept the connection)
    /// and the client's handshake result.
    async fn connect(
        rig: &mut Rig,
        sni: &'static str,
        identity: Option<&ClusterTlsIdentity>,
    ) -> (Option<Kept>, ClientResult) {
        connect_after(rig, b"", sni, identity).await
    }

    type Kept = (ServerTlsStream<TcpStream>, RemoteAddr);
    type ClientResult = Result<tokio_rustls::client::TlsStream<TcpStream>, std::io::Error>;

    async fn connect_after(
        rig: &mut Rig,
        preamble: &'static [u8],
        sni: &'static str,
        identity: Option<&ClusterTlsIdentity>,
    ) -> (Option<Kept>, ClientResult) {
        connect_using(rig, preamble, sni, client_config(identity)).await
    }

    async fn connect_using(
        rig: &mut Rig,
        preamble: &'static [u8],
        sni: &'static str,
        config: ClientConfig,
    ) -> (Option<Kept>, ClientResult) {
        let connector = TlsConnector::from(Arc::new(config));
        let mut tcp = TcpStream::connect(rig.address).await.unwrap();
        let server_name = ServerName::try_from(sni).unwrap();
        let client = async move {
            tcp.write_all(preamble).await?;
            let mut stream = connector.connect(server_name, tcp).await?;
            // The server only learns whether it keeps the connection after the
            // handshake, so a dropped connection shows up on the first read.
            stream.write_all(b"x").await?;
            let mut buf = [0u8; 1];
            match timeout(Duration::from_millis(500), stream.read(&mut buf)).await {
                Ok(Ok(0)) => Err(std::io::Error::other("connection closed by server")),
                Ok(Err(e)) => Err(e),
                _ => Ok(stream),
            }
        };
        // The accepted stream is handed back (not dropped here) so the client
        // probe above only sees EOF when the acceptor itself dropped the peer.
        let server = async {
            timeout(Duration::from_secs(1), rig.acceptor.accept())
                .await
                .ok()
                .and_then(Result::ok)
                .map(|(io, _, remote_addr, _)| (io, remote_addr))
        };
        tokio::join!(server, client)
    }

    fn key_exchange(client: ClientResult) -> rustls::NamedGroup {
        let stream = client.expect("handshake");
        stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name()
    }

    #[tokio::test]
    async fn cluster_sni_refuses_a_classical_key_exchange() {
        use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, X25519};
        let mut rig = rig().await;
        let config = client_config_offering(&[X25519, SECP256R1], Some(&rig.peer.clone()));
        let (accepted, client) = connect_using(&mut rig, b"", CLUSTER_TLS_SNI_NAME, config).await;
        assert!(accepted.is_none());
        assert!(client.is_err());
    }

    #[tokio::test]
    async fn pinned_peer_is_marked_on_the_cluster_sni() {
        let mut rig = rig().await;
        let peer = rig.peer.clone();
        let (accepted, client) = connect(&mut rig, CLUSTER_TLS_SNI_NAME, Some(&peer)).await;
        client.expect("pinned peer handshake");
        let (_io, remote_addr) = accepted.expect("connection kept");
        let marker = peer_from_remote_addr(&remote_addr).unwrap();
        assert_eq!(marker.node_id, rig.peer_node);
    }

    #[tokio::test]
    async fn unpinned_certificate_from_the_same_ca_is_dropped() {
        let mut rig = rig().await;
        let rogue = ClusterTlsIdentity::issue(&rig.ca_cert, &rig.ca_key).unwrap();
        let (accepted, client) = connect(&mut rig, CLUSTER_TLS_SNI_NAME, Some(&rogue)).await;
        assert!(accepted.is_none(), "an unpinned peer must not reach poem");
        assert!(client.is_err());
    }

    #[tokio::test]
    async fn cluster_sni_without_a_certificate_fails_the_handshake() {
        let mut rig = rig().await;
        let (accepted, client) = connect(&mut rig, CLUSTER_TLS_SNI_NAME, None).await;
        assert!(accepted.is_none());
        assert!(client.is_err());
    }

    #[tokio::test]
    async fn public_sni_never_asks_for_a_certificate() {
        let mut rig = rig().await;
        // A client holding an identity would present it if asked; the public
        // path must not ask, and must serve the public certificate.
        let peer = rig.peer.clone();
        let (accepted, client) = connect(&mut rig, "localhost", Some(&peer)).await;
        let client = client.expect("public handshake");
        let (_, connection) = client.get_ref();
        assert_eq!(
            connection.peer_certificates().unwrap().first().unwrap(),
            &rig.public_cert
        );
        let (_io, remote_addr) = accepted.expect("connection kept");
        assert!(peer_from_remote_addr(&remote_addr).is_none());
        assert!(remote_socket_addr(&remote_addr).is_some());
        let tls = TlsConnectionInfo::from_remote_addr(&remote_addr).unwrap();
        assert_eq!(tls.version, "TLS 1.3");
        assert_eq!(tls.key_exchange.as_deref(), Some("X25519MLKEM768"));
        assert!(tls.post_quantum);
    }

    const PROXY_HEADER: &[u8] = b"PROXY TCP4 203.0.113.10 10.0.0.2 42300 443\r\n";
    // PROXY over TCP4, 203.0.113.10:42300 to 10.0.0.2:443
    const PROXY_V2_HEADER: &[u8] = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c\
        \xcb\x00\x71\x0a\x0a\x00\x00\x02\xa5\x3c\x01\xbb";

    #[tokio::test]
    async fn pinned_peer_needs_no_proxy_header() {
        let mut rig = rig_with_proxy_protocol(true).await;
        let peer = rig.peer.clone();
        let (accepted, client) = connect(&mut rig, CLUSTER_TLS_SNI_NAME, Some(&peer)).await;
        client.expect("pinned peer handshake");
        let (_io, remote_addr) = accepted.expect("connection kept");
        assert_eq!(
            peer_from_remote_addr(&remote_addr).unwrap().node_id,
            rig.peer_node
        );
    }

    #[tokio::test]
    async fn pinned_peer_behind_a_proxy_header_keeps_both_address_and_marker() {
        let mut rig = rig_with_proxy_protocol(true).await;
        let peer = rig.peer.clone();
        let (accepted, client) =
            connect_after(&mut rig, PROXY_HEADER, CLUSTER_TLS_SNI_NAME, Some(&peer)).await;
        client.expect("pinned peer handshake");
        let (_io, remote_addr) = accepted.expect("connection kept");
        assert_eq!(
            peer_from_remote_addr(&remote_addr).unwrap().node_id,
            rig.peer_node
        );
        assert!(remote_addr.to_string().contains("203.0.113.10:42300"));
    }

    #[tokio::test]
    async fn public_client_without_a_proxy_header_is_dropped() {
        let mut rig = rig_with_proxy_protocol(true).await;
        let (accepted, client) = connect(&mut rig, "localhost", None).await;
        assert!(
            accepted.is_none(),
            "a header-less client must not reach poem"
        );
        assert!(client.is_err());
    }

    #[tokio::test]
    async fn unpinned_certificate_without_a_proxy_header_is_dropped() {
        let mut rig = rig_with_proxy_protocol(true).await;
        let rogue = ClusterTlsIdentity::issue(&rig.ca_cert, &rig.ca_key).unwrap();
        let (accepted, client) = connect(&mut rig, CLUSTER_TLS_SNI_NAME, Some(&rogue)).await;
        assert!(accepted.is_none());
        assert!(client.is_err());
    }

    #[tokio::test]
    async fn public_client_address_comes_from_the_proxy_header() {
        for header in [PROXY_HEADER, PROXY_V2_HEADER] {
            let mut rig = rig_with_proxy_protocol(true).await;
            let (accepted, client) = connect_after(&mut rig, header, "localhost", None).await;
            client.expect("public handshake");
            let (_io, remote_addr) = accepted.expect("connection kept");
            assert_eq!(
                remote_socket_addr(&remote_addr),
                Some("203.0.113.10:42300".parse().unwrap())
            );
        }
    }

    #[tokio::test]
    async fn classical_public_clients_are_refused_while_post_quantum_is_required() {
        use rustls::crypto::aws_lc_rs::kx_group::X25519;
        let mut rig = rig().await;

        rig.post_quantum_required.store(true, Ordering::Relaxed);
        let classical = client_config_offering(&[X25519], None);
        let (accepted, client) = connect_using(&mut rig, b"", "localhost", classical).await;
        assert!(accepted.is_none());
        assert!(client.is_err());
        let (_kept, client) = connect(&mut rig, "localhost", None).await;
        assert_eq!(key_exchange(client), rustls::NamedGroup::X25519MLKEM768);

        rig.post_quantum_required.store(false, Ordering::Relaxed);
        let classical = client_config_offering(&[X25519], None);
        let (accepted, client) = connect_using(&mut rig, b"", "localhost", classical).await;
        assert!(accepted.is_some());
        assert_eq!(key_exchange(client), rustls::NamedGroup::X25519);
    }

    #[test]
    fn marker_round_trip() {
        let node_id = NodeId(Uuid::new_v4());
        let plain = RemoteAddr(poem::Addr::SocketAddr("127.0.0.1:4000".parse().unwrap()));
        let addr = annotate_remote_addr(
            &plain,
            CLUSTER_PEER_ADDR_SCHEME,
            &format!("{CLUSTER_PEER_PAYLOAD_PREFIX}{node_id}"),
        );
        assert_eq!(peer_from_remote_addr(&addr), Some(ClusterPeer { node_id }));
        assert_eq!(peer_from_remote_addr(&plain), None);
        let other = annotate_remote_addr(&plain, "captured-cert", "cert:AAAA");
        assert_eq!(peer_from_remote_addr(&other), None);
    }
}
