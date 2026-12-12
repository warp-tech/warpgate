use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use futures::FutureExt;
use futures::future::BoxFuture;
use poem::{EndpointExt, Route, Server};
use rustls::ServerConfig;
use tracing::info;
use warpgate_common::{ListenEndpoint, Protocol, TargetId, TargetKubernetesOptions};
use warpgate_common_http::HTTP2_MAX_CONCURRENT_STREAMS_PER_CONN;
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_core::Services;
use warpgate_tls::{
    PossessionOnlyClientCertVerifier, PostQuantumPreferringServerConfig, ResolveServerCert,
    TlsCertificateAndPrivateKey,
};

use crate::correlator::RequestCorrelator;
use crate::server::client_certs::{certificate_capturing_acceptor, client_certificate_extension};
use crate::server::handlers::handle_api_request;

pub mod auth;
mod client_certs;
mod handlers;

use warpgate_common_http::errors::render_errors;

/// Cached client reuse time limit, itself limited by the credential lifetime (e.g. EKS token)
const UPSTREAM_CLIENT_MAX_AGE: Duration = Duration::from_mins(5);

/// Key = target ID
type UpstreamClientCache =
    warpgate_common_cache::Cache<TargetId, TargetKubernetesOptions, reqwest::Client>;

pub async fn bind_server(
    services: Services,
    address: ListenEndpoint,
    proxy_protocol: bool,
    tls: Vec<TlsCertificateAndPrivateKey>,
) -> Result<BoxFuture<'static, Result<()>>> {
    let correlator = RequestCorrelator::new(&services);
    let upstream_clients = UpstreamClientCache::new(UPSTREAM_CLIENT_MAX_AGE);

    let app = Route::new()
        .at("/", handle_api_request)
        .at("/*path", handle_api_request)
        .with(poem::middleware::Cors::new())
        .with(client_certificate_extension())
        .data(UnauthenticatedRequestContext::new(services.clone()).await)
        .data(correlator)
        .data(upstream_clients)
        .around(render_errors);

    info!(?address, "Kubernetes protocol listening");

    let certificate_and_key = tls
        .into_iter()
        .next()
        .context("Kubernetes requires a TLS certificate and key")?;

    // Create TLS configuration with client certificate verification. The
    // verifier shares the config's provider so it validates handshake
    // signatures with the same algorithms the server negotiates.
    let resolver = Arc::new(ResolveServerCert(Arc::new(certificate_and_key.into())));
    let tls_config = PostQuantumPreferringServerConfig::new(
        |level| {
            let provider = level.crypto_provider();
            Ok::<_, rustls::Error>(
                ServerConfig::builder_with_provider(provider.clone())
                    .with_protocol_versions(level.protocol_versions())?
                    .with_client_cert_verifier(Arc::new(
                        PossessionOnlyClientCertVerifier::optional(provider),
                    ))
                    .with_cert_resolver(resolver.clone()),
            )
        },
        services.post_quantum_required_for_clients(Protocol::Kubernetes),
    )
    .context("Failed to configure TLS")?;

    let tcp_acceptor = address.poem_acceptor().await?;
    let cert_capturing_acceptor =
        certificate_capturing_acceptor(tcp_acceptor, proxy_protocol, tls_config);

    Ok(async move {
        Server::new_with_acceptor(cert_capturing_acceptor)
            .http2_max_concurrent_streams(HTTP2_MAX_CONCURRENT_STREAMS_PER_CONN)
            .run(app)
            .await
            .context("Kubernetes server error")?;
        Ok(())
    }
    .boxed())
}
