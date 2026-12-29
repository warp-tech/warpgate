use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use poem::http::uri::Scheme;
use poem::listener::Acceptor;
use poem::web::RemoteAddr;
use poem::{Addr, Endpoint, Middleware, Request};
use rustls::ServerConfig;
use rustls::pki_types::CertificateDer;
use rustls::server::ClientHello;
use tokio::time::timeout;
use tracing::{Instrument, info_span};
use warpgate_common::helpers::concurrent_acceptor::ConcurrentAcceptor;
use warpgate_common::helpers::proxy_protocol::{ProxyHeader, read_header_before_tls};
use warpgate_tls::{HandshakeFuture, ServerTlsStream, accept_with_config_for};

use crate::TlsConnectionInfo;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Facts from a finished handshake, passed to a listener's `verify`
pub struct Handshake {
    pub client_certificate: Option<CertificateDer<'static>>,
    pub tls: TlsConnectionInfo,
}

/// The result of a listener's `verify`, with the `RemoteAddr` poem will see
pub enum Verified {
    /// Must have sent a PROXY header if the listener expects one
    Ordinary(RemoteAddr),
    /// Authenticated as a client that connects directly, so it may omit the
    /// PROXY header
    HeaderExempt(RemoteAddr),
}

/// Accepts TLS connections with a dynamic per-connection rustls config and a per-connection
/// mTLS verifier procedure
///
/// It lets `verify` smuggle connection-specific data (e.g. mTLS peer cert) through the peer's RemoteAddr
/// since this is the only thing that is readable in a poem request handler
///
/// With `proxy_protocol`, a client that sent no PROXY header is dropped
/// unless `verify` returns [`Verified::HeaderExempt`]
pub fn extracting_mtls_acceptor<A, S, V, Fut>(
    listener: &'static str,
    inner: A,
    proxy_protocol: bool,
    config_for: S,
    verify: V,
) -> ConcurrentAcceptor<ServerTlsStream<A::Io>>
where
    A: Acceptor + 'static,
    S: Fn(&ClientHello<'_>) -> HandshakeFuture<Arc<ServerConfig>> + Send + Sync + 'static,
    V: Fn(Handshake, RemoteAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = anyhow::Result<Verified>> + Send + 'static,
{
    let config_for = Arc::new(config_for);
    let verify = Arc::new(verify);
    ConcurrentAcceptor::new(inner, move |(stream, local_addr, remote_addr, _)| {
        let config_for = config_for.clone();
        let verify = verify.clone();
        async move {
            let (stream, proxy_header) = read_header_before_tls(stream, proxy_protocol).await?;
            let remote_addr = match proxy_header {
                ProxyHeader::Present(Some(address)) => RemoteAddr(address.into()),
                _ => remote_addr,
            };

            // `config_for` logs about the client inside this span
            let tls_stream = timeout(
                HANDSHAKE_TIMEOUT,
                accept_with_config_for(stream, |client_hello| config_for(client_hello)),
            )
            .instrument(info_span!("TLS", listener, client = %remote_addr))
            .await
            .context("TLS handshake timed out")?
            .context("TLS handshake failed")?;

            let connection = tls_stream.get_ref().1;
            let handshake = Handshake {
                client_certificate: connection
                    .peer_certificates()
                    .and_then(|chain| chain.first())
                    .map(|cert| cert.clone().into_owned()),
                tls: TlsConnectionInfo::of(connection),
            };

            let remote_addr = match verify(handshake, remote_addr).await? {
                Verified::Ordinary(_) if proxy_header == ProxyHeader::Missing => {
                    bail!("client sent no PROXY protocol header")
                }
                Verified::Ordinary(remote_addr) | Verified::HeaderExempt(remote_addr) => {
                    remote_addr
                }
            };
            Ok((tls_stream, local_addr, remote_addr, Scheme::HTTPS))
        }
    })
}

pub fn annotate_remote_addr(
    remote_addr: &RemoteAddr,
    scheme: &'static str,
    payload: &str,
) -> RemoteAddr {
    let addr = match &remote_addr.0 {
        Addr::SocketAddr(addr) => addr.to_string(),
        other => other.to_string(),
    };
    RemoteAddr(Addr::Custom(scheme, format!("{addr}|{payload}").into()))
}

pub fn remote_addr_annotation<'a>(remote_addr: &'a RemoteAddr, scheme: &str) -> Option<&'a str> {
    match &remote_addr.0 {
        Addr::Custom(found, value) if *found == scheme => {
            value.split_once('|').map(|(_, payload)| payload)
        }
        _ => None,
    }
}

/// Middleware that extracts and parses RemoteAddr annotations
pub struct RemoteAddrExtension<F> {
    parse: Arc<F>,
}

impl<F> RemoteAddrExtension<F> {
    pub fn new(parse: F) -> Self {
        Self {
            parse: Arc::new(parse),
        }
    }
}

impl<E, F, T> Middleware<E> for RemoteAddrExtension<F>
where
    E: Endpoint,
    F: Fn(&RemoteAddr) -> Option<T> + Send + Sync + 'static,
    T: Clone + Send + Sync + 'static,
{
    type Output = RemoteAddrExtensionEndpoint<E, F>;

    fn transform(&self, ep: E) -> Self::Output {
        RemoteAddrExtensionEndpoint {
            inner: ep,
            parse: self.parse.clone(),
        }
    }
}

pub struct RemoteAddrExtensionEndpoint<E, F> {
    inner: E,
    parse: Arc<F>,
}

impl<E, F, T> Endpoint for RemoteAddrExtensionEndpoint<E, F>
where
    E: Endpoint,
    F: Fn(&RemoteAddr) -> Option<T> + Send + Sync + 'static,
    T: Clone + Send + Sync + 'static,
{
    type Output = E::Output;

    async fn call(&self, mut req: Request) -> poem::Result<Self::Output> {
        if let Some(value) = (self.parse)(req.remote_addr()) {
            req.extensions_mut().insert(value);
        }
        self.inner.call(req).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn annotation_round_trip() {
        let plain = RemoteAddr(Addr::SocketAddr("127.0.0.1:4000".parse().unwrap()));
        let annotated = annotate_remote_addr(&plain, "thing", "key:value");
        assert_eq!(
            remote_addr_annotation(&annotated, "thing"),
            Some("key:value")
        );
        assert_eq!(remote_addr_annotation(&annotated, "other"), None);
        assert_eq!(remote_addr_annotation(&plain, "thing"), None);
        // The address survives for raw_remote_ip
        assert!(matches!(
            &annotated.0,
            Addr::Custom("thing", value) if value.starts_with("127.0.0.1:4000|")
        ));
    }
}
