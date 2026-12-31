mod client;
mod common;
mod error;
mod session;
mod stream;

use std::fmt::Debug;

use anyhow::{Context, Result};
use futures::FutureExt;
use futures::future::BoxFuture;
use session::PostgresSession;
use tracing::{Instrument, error, info, warn};
use warpgate_common::helpers::net::{SpeaksFirst, accept_loop, enable_tcp_keepalive};
use warpgate_common::{ListenEndpoint, Protocol};
use warpgate_core::{AbortSessionHandle, ProtocolServer, Services, State, UserSessionStateInit};
use warpgate_tls::{PostQuantumPreferringServerConfig, TlsCertificateAndPrivateKey};

pub struct PostgresProtocolServer {
    services: Services,
}

impl PostgresProtocolServer {
    pub fn new(services: &Services) -> Self {
        Self {
            services: services.clone(),
        }
    }
}

impl ProtocolServer for PostgresProtocolServer {
    async fn bind(
        self,
        address: ListenEndpoint,
        proxy_protocol: bool,
        tls: Vec<TlsCertificateAndPrivateKey>,
    ) -> Result<BoxFuture<'static, Result<()>>> {
        let certificate_and_key = tls
            .into_iter()
            .next()
            .context("PostgreSQL requires a TLS certificate and key")?;

        let tls_config = PostQuantumPreferringServerConfig::with_single_certificate(
            certificate_and_key,
            self.services
                .post_quantum_required_for_clients(Protocol::Postgres),
        )?;

        let listener = address
            .tcp_accept_stream()
            .await
            .context("accepting connection")?;
        let services = self.services;
        Ok(async move {
            accept_loop(
                "PostgreSQL connection",
                listener,
                proxy_protocol,
                SpeaksFirst::Client,
                services.login_protection.clone(),
                move |stream, remote_address, pre_auth| {
                    let tls_config = tls_config.clone();
                    let services = services.clone();
                    async move {
                        // A login can wait for a web approval for a long time
                        if let Err(error) = enable_tcp_keepalive(&stream) {
                            warn!(%error, "Failed to set up an accepted connection");
                            return Ok(());
                        }

                        let (session_handle, mut abort_rx) = AbortSessionHandle::new();

                        let (server_handle, wrapped_stream) =
                            State::register_user_session_with_stream(
                                &services.state,
                                crate::common::PROTOCOL_NAME,
                                UserSessionStateInit {
                                    remote_address: Some(remote_address),
                                    handle: Box::new(session_handle),
                                },
                                stream,
                                pre_auth,
                            )
                            .await?;

                        let session = PostgresSession::new(
                            server_handle,
                            services,
                            wrapped_stream,
                            tls_config,
                            remote_address,
                        )
                        .await;

                        let span = session.make_logging_span();
                        tokio::select! {
                            result = session.run().instrument(span) => match result {
                                Ok(()) => info!("Session ended"),
                                Err(e) => error!(error=%e, "Session failed"),
                            },
                            _ = abort_rx.recv() => {
                                warn!("Session aborted by admin");
                            },
                        }

                        Ok(())
                    }
                },
            )
            .await;
            Ok(())
        }
        .boxed())
    }

    fn name(&self) -> &'static str {
        "PostgreSQL"
    }
}

impl Debug for PostgresProtocolServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresProtocolServer").finish()
    }
}
