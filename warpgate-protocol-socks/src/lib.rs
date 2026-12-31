mod relay;
mod session;

use std::fmt::Debug;

use anyhow::{Context, Result};
use futures::FutureExt;
use futures::future::BoxFuture;
use tracing::{Instrument, error, info, info_span, warn};
use warpgate_common::helpers::net::{
    ConnectionCloseWatcher, SpeaksFirst, accept_loop, enable_tcp_keepalive,
};
use warpgate_common::{ListenEndpoint, Protocol};
use warpgate_core::{AbortSessionHandle, ProtocolServer, Services, State, UserSessionStateInit};
use warpgate_tls::TlsCertificateAndPrivateKey;

pub const PROTOCOL_NAME: Protocol = Protocol::Socks;

pub struct SocksProtocolServer {
    services: Services,
}

impl SocksProtocolServer {
    pub fn new(services: &Services) -> Self {
        Self {
            services: services.clone(),
        }
    }
}

impl ProtocolServer for SocksProtocolServer {
    async fn bind(
        self,
        address: ListenEndpoint,
        proxy_protocol: bool,
        _tls: Vec<TlsCertificateAndPrivateKey>,
    ) -> Result<BoxFuture<'static, Result<()>>> {
        let listener = address.tcp_accept_stream().await?;

        let services = self.services;
        Ok(async move {
            accept_loop(
                "SOCKS connection",
                listener,
                proxy_protocol,
                SpeaksFirst::Client,
                services.login_protection.clone(),
                move |stream, remote_address, pre_auth| {
                    let services = services.clone();
                    async move {
                        let policy = services.post_quantum_policy().await?;
                        if policy.clients.contains(PROTOCOL_NAME) {
                            warn!(
                                client_ip = %remote_address.ip(),
                                "Refused a SOCKS connection: the post-quantum policy is on for SOCKS clients"
                            );
                            return Ok(());
                        }

                        // A login can wait for an administrator, and a tunnel can idle
                        let client = enable_tcp_keepalive(&stream).and_then(|()| ConnectionCloseWatcher::new(&stream));
                        let client = match client {
                            Ok(client) => client,
                            Err(error) => {
                                warn!(%error, "Failed to set up an accepted connection");
                                return Ok(());
                            }
                        };

                        let (session_handle, mut abort_rx) = AbortSessionHandle::new();

                        let (server_handle, stream) = State::register_user_session_with_stream(
                            &services.state,
                            PROTOCOL_NAME,
                            UserSessionStateInit {
                                remote_address: Some(remote_address),
                                handle: Box::new(session_handle),
                            },
                            stream,
                            pre_auth,
                        )
                        .await
                        .context("registering session")?;

                        let session_id = server_handle.lock().await.user_session_id();
                        let span = info_span!(
                            "SOCKS",
                            session = %session_id,
                            client_ip = %remote_address.ip()
                        );
                        let session = session::run(services, server_handle, stream, client, remote_address);
                        tokio::select! {
                            result = session.instrument(span.clone()) => match result {
                                Ok(()) => span.in_scope(|| info!("Session ended")),
                                Err(error) => span.in_scope(|| error!(%error, "Session failed")),
                            },
                            _ = abort_rx.recv() => {
                                span.in_scope(|| warn!("Session aborted by admin"));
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
        "SOCKS"
    }
}

impl Debug for SocksProtocolServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocksProtocolServer").finish()
    }
}
