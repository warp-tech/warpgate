mod auth;
mod channel_registry;
mod client_link;
mod event_intake;
mod exec_recording;
mod russh_handler;
mod service_output;
mod session;
mod session_handle;
mod target_menu;
mod target_phase;
use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use futures::FutureExt;
use futures::future::BoxFuture;
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::{MethodKind, MethodSet, Preferred};
pub use russh_handler::ServerHandler;
pub use session::ServerSession;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::task::AbortOnDropHandle;
use tracing::*;
use warpgate_common::helpers::net::{PreAuth, accept_loop};
use warpgate_common::{ListenEndpoint, Protocol};
use warpgate_core::{Services, State, UserSessionStateInit};
use warpgate_db_entities::Parameters;

use crate::keys::load_host_keys;
use crate::post_quantum_only_algorithms;
use crate::server::session_handle::SSHSessionHandle;

const CLASSICAL_HOST_KEY_ALGORITHMS: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
    Algorithm::Rsa { hash: None },
];

/// The host key algorithms offered to clients. The server holds a
/// post-quantum host key either way; leaving its algorithm out keeps russh
/// from serving it.
fn host_key_algorithms(post_quantum: bool) -> Cow<'static, [Algorithm]> {
    if post_quantum {
        std::iter::once(Algorithm::MlDsa44Ed25519)
            .chain(CLASSICAL_HOST_KEY_ALGORITHMS.iter().cloned())
            .collect()
    } else {
        Cow::Borrowed(CLASSICAL_HOST_KEY_ALGORITHMS)
    }
}

fn algorithms_for_clients(post_quantum_only: bool) -> Preferred {
    if post_quantum_only {
        post_quantum_only_algorithms()
    } else {
        Preferred::DEFAULT
    }
}

#[derive(Clone)]
struct RusshConfigInit {
    keys: Vec<PrivateKey>,
}

pub async fn bind_server(
    services: Services,
    address: ListenEndpoint,
    proxy_protocol: bool,
) -> Result<BoxFuture<'static, Result<()>>> {
    let russh_config_init = Arc::new({
        RusshConfigInit {
            keys: load_host_keys(&services.db).await?,
        }
    });

    let listener = address.tcp_accept_stream().await?;

    Ok(async move {
        accept_loop(
            "SSH connection",
            listener,
            proxy_protocol,
            services.login_protection.clone(),
            move |stream, remote_address, pre_auth| {
                let russh_config_init = russh_config_init.clone();
                let services = services.clone();
                async move {
                    _handle_connection(
                        services,
                        russh_config_init,
                        stream,
                        remote_address,
                        pre_auth,
                    )
                    .await
                }
            },
        )
        .await;
        Ok(())
    }
    .boxed())
}

async fn _handle_connection(
    services: Services,
    russh_config_init: Arc<RusshConfigInit>,
    stream: TcpStream,
    remote_address: SocketAddr,
    pre_auth: PreAuth,
) -> Result<()> {
    let (session_handle, session_handle_rx) = SSHSessionHandle::new();

    let (server_handle, wrapped_stream) = State::register_user_session_with_stream(
        &services.state,
        crate::PROTOCOL_NAME,
        UserSessionStateInit {
            remote_address: Some(remote_address),
            handle: Box::new(session_handle),
        },
        stream,
        pre_auth.clone(),
    )
    .await
    .context("registering session")?;

    let id = server_handle.lock().await.user_session_id();

    let (event_tx, event_rx) = unbounded_channel();

    let parameters = Parameters::Entity::get(&services.db).await?;
    // Normalize line endings for terminal display.
    let banner = parameters
        .banner_text()
        .map(|text| format!("{}\r\n", text.replace("\r\n", "\n").replace('\n', "\r\n")));

    let handler = ServerHandler { event_tx, banner };

    let russh_config = {
        let config = services.config.lock().await;

        russh::server::Config {
            auth_rejection_time: Duration::from_secs(1),
            auth_rejection_time_initial: Some(Duration::from_secs(0)),
            inactivity_timeout: Some(
                config.store.ssh.inactivity_timeout
                // There is no traffic during admin approval hold that would
                // reset the inactivity timer, so the timeout needs to be at least that long
                + services.admin_approval_timeout().await?
                // Extra time for the "closing due to inactivity" message to be sent
                + Duration::from_secs(10),
            ),
            keepalive_interval: config.store.ssh.keepalive_interval,
            methods: get_allowed_auth_methods(&services).await?,
            keys: russh_config_init.keys.clone(),
            event_buffer_size: 100,
            nodelay: true,
            preferred: Preferred {
                key: host_key_algorithms(parameters.ssh_post_quantum_host_key_enabled),
                ..algorithms_for_clients(
                    services
                        .post_quantum_policy()
                        .await?
                        .clients
                        .contains(Protocol::Ssh),
                )
            },
            ..<_>::default()
        }
    };

    let russh_config = Arc::new(russh_config);

    // The protocol task owns the client socket. The session ends the
    // connection by dropping this handle
    let protocol_task = AbortOnDropHandle::new(
        tokio::task::Builder::new()
            .name(&format!("SSH {id} protocol"))
            .spawn(_run_stream(russh_config, wrapped_stream, handler))?,
    );

    let session = match ServerSession::start(
        remote_address,
        &services,
        server_handle,
        session_handle_rx,
        event_rx,
        protocol_task,
        pre_auth,
    )
    .await
    {
        Ok(session) => session,
        Err(error) => {
            error!(%error, "Error setting up session");
            return Err(error);
        }
    };

    // The listener drops this future to close a connection that didn't
    // authenticate in time. That aborts the session task, which drops the
    // protocol task's handle
    let session = AbortOnDropHandle::new(
        tokio::task::Builder::new()
            .name(&format!("SSH {id} session"))
            .spawn(session)?,
    );
    let _ = session.await;

    Ok(())
}

async fn _run_stream<R>(
    config: Arc<russh::server::Config>,
    socket: R,
    handler: ServerHandler,
) -> Result<()>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ret = async move {
        let (_, session) = russh::server::start_stream(config, socket, handler).await?;
        session.await?;
        Ok(())
    }
    .await;

    if let Err(ref error) = ret {
        error!(%error, "Session failed");
    }

    ret
}

pub async fn get_allowed_auth_methods(services: &Services) -> Result<MethodSet> {
    let parameters = {
        let db = &services.db;
        Parameters::Entity::get(db).await?
    };

    let mut methods_vec: Vec<MethodKind> = Vec::new();
    if parameters.ssh_client_auth_publickey {
        methods_vec.push(MethodKind::PublicKey);
    }
    if parameters.ssh_client_auth_password {
        methods_vec.push(MethodKind::Password);
    }
    if parameters.ssh_client_auth_keyboard_interactive {
        methods_vec.push(MethodKind::KeyboardInteractive);
    }

    if methods_vec.is_empty() {
        warn!(
            "All SSH authentication methods are disabled in parameters. Enabling all methods as fallback."
        );
        methods_vec = vec![
            MethodKind::PublicKey,
            MethodKind::Password,
            MethodKind::KeyboardInteractive,
        ];
    }

    Ok(MethodSet::from(&methods_vec[..]))
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::sync::{Arc, Mutex};

    use russh::Preferred;
    use russh::keys::{Algorithm, PublicKeyOrCertificate, decode_secret_key};
    use warpgate_common::SshHostKeyKind;

    use super::{algorithms_for_clients, host_key_algorithms};

    struct NoAuthServer;

    impl russh::server::Handler for NoAuthServer {
        type Error = russh::Error;
    }

    struct RecordingClient(Arc<Mutex<Option<Algorithm>>>);

    impl russh::client::Handler for RecordingClient {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            server_public_key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            *self.0.lock().unwrap() = Some(server_public_key.public_key().algorithm());
            Ok(true)
        }
    }

    /// The host key algorithm that a client ends up with, or the error that
    /// ended its handshake
    async fn handshake(server: Preferred, client: Preferred) -> Result<Algorithm, russh::Error> {
        let keys = [SshHostKeyKind::Ed25519, SshHostKeyKind::MlDsa44Ed25519]
            .map(|kind| decode_secret_key(&kind.generate_openssh().unwrap(), None).unwrap());
        let server = Arc::new(russh::server::Config {
            keys: keys.into(),
            preferred: server,
            ..<_>::default()
        });
        let client = Arc::new(russh::client::Config {
            preferred: client,
            ..<_>::default()
        });

        let (client_stream, server_stream) = tokio::io::duplex(65536);
        tokio::spawn(async move {
            if let Ok(session) =
                russh::server::run_stream(server, server_stream, NoAuthServer).await
            {
                let _ = session.await;
            }
        });
        let seen = Arc::new(Mutex::new(None));
        russh::client::connect_stream(client, client_stream, RecordingClient(seen.clone())).await?;
        let algorithm = seen.lock().unwrap().take();
        Ok(algorithm.unwrap())
    }

    async fn negotiated_host_key(
        post_quantum_enabled: bool,
        client_asks_for: &'static [Algorithm],
    ) -> Algorithm {
        handshake(
            Preferred {
                key: host_key_algorithms(post_quantum_enabled),
                ..<_>::default()
            },
            Preferred {
                key: Cow::Borrowed(client_asks_for),
                ..<_>::default()
            },
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn a_client_without_a_post_quantum_key_exchange_is_refused_when_required() {
        let server = algorithms_for_clients;
        let classical_client = || Preferred {
            kex: Cow::Borrowed(&[russh::kex::CURVE25519]),
            ..<_>::default()
        };
        let aes_128_client = || Preferred {
            cipher: Cow::Borrowed(&[russh::cipher::AES_128_CTR]),
            ..<_>::default()
        };

        assert!(handshake(server(false), classical_client()).await.is_ok());
        assert!(handshake(server(true), classical_client()).await.is_err());
        assert!(handshake(server(true), aes_128_client()).await.is_err());
        assert!(handshake(server(true), Preferred::default()).await.is_ok());
    }

    #[tokio::test]
    async fn the_post_quantum_host_key_is_served_only_when_enabled_and_preferred() {
        const POST_QUANTUM_FIRST: &[Algorithm] = &[Algorithm::MlDsa44Ed25519, Algorithm::Ed25519];
        const CLASSICAL_FIRST: &[Algorithm] = &[Algorithm::Ed25519, Algorithm::MlDsa44Ed25519];

        assert_eq!(
            negotiated_host_key(true, POST_QUANTUM_FIRST).await,
            Algorithm::MlDsa44Ed25519
        );
        assert_eq!(
            negotiated_host_key(true, CLASSICAL_FIRST).await,
            Algorithm::Ed25519
        );
        assert_eq!(
            negotiated_host_key(false, POST_QUANTUM_FIRST).await,
            Algorithm::Ed25519
        );
    }
}
