use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fast_socks5::server::{
    AuthMethodSuccessState, PasswordAuthentication, Socks5ServerProtocol, SocksServerError,
};
use fast_socks5::{ReplyError, Socks5Command};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;
use tokio::time::timeout;
use tracing::{info, warn};
use warpgate_common::auth::{AuthSelector, AuthStateUserInfo};
use warpgate_common::helpers::net::ConnectionCloseWatcher;
use warpgate_common::{
    Protocol, Secret, TargetId, TargetSessionId, TargetTcpOptions, WarpgateError,
};
use warpgate_core::logging::AuditEvent;
use warpgate_core::recordings::{ConnectionRecorder, TrafficConnectionParams, TrafficRecorder};
use warpgate_core::{
    AuthOkPermit, HandshakeLoginTransport, Services, WarpgateServerHandle, connect_tcp_target,
    run_handshake_login,
};

use crate::relay::{Transferred, relay};

/// An authenticated client must send its request within this time. The
/// pre-auth limits no longer apply after the login
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(thiserror::Error, Debug)]
pub enum SocksError {
    #[error(transparent)]
    Warpgate(#[from] WarpgateError),
    #[error(transparent)]
    Protocol(#[from] SocksServerError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("recording: {0}")]
    Recording(#[source] anyhow::Error),
    #[error("no request received after the login")]
    CommandTimeout,
    #[error("closed due to inactivity")]
    Inactivity,
}

#[derive(Serialize, Debug)]
#[serde(tag = "type")]
enum SocksRecordingMetadata {
    #[serde(rename = "socks-connect")]
    Connect { host: String, port: u16 },
}

/// Emits the event when dropped
struct ClosedConnectionAudit {
    session_id: TargetSessionId,
    target_id: TargetId,
    target_name: String,
    user: AuthStateUserInfo,
    transferred: Transferred,
    reason: &'static str,
}

impl Drop for ClosedConnectionAudit {
    fn drop(&mut self) {
        AuditEvent::SocksConnectionClosed {
            session_id: self.session_id.0,
            target_name: self.target_name.clone(),
            target_id: self.target_id,
            user_id: self.user.id,
            username: self.user.username.clone(),
            bytes_sent: self.transferred.sent.load(Ordering::Relaxed),
            bytes_received: self.transferred.received.load(Ordering::Relaxed),
            reason: self.reason,
        }
        .emit();
    }
}

struct Login {
    password: Option<Secret<String>>,
    client: ConnectionCloseWatcher,
}

impl HandshakeLoginTransport for Login {
    type Error = SocksError;

    const PROTOCOL: Protocol = crate::PROTOCOL_NAME;

    const SUPPORTS_WEB_APPROVAL: bool = false;

    async fn prompt_password(&mut self) -> Result<Option<Secret<String>>, SocksError> {
        Ok(self.password.take())
    }

    async fn send_auth_ok(&mut self, _permit: AuthOkPermit) -> Result<(), SocksError> {
        Ok(())
    }

    async fn send_denied(&mut self) -> Result<(), SocksError> {
        Ok(())
    }

    async fn client_closed(&mut self) -> SocksError {
        self.client.wait_until_closed().await.into()
    }
}

fn reply_for(error: &io::Error) -> ReplyError {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => ReplyError::ConnectionRefused,
        io::ErrorKind::NetworkUnreachable => ReplyError::NetworkUnreachable,
        io::ErrorKind::HostUnreachable | io::ErrorKind::TimedOut => ReplyError::HostUnreachable,
        _ => ReplyError::GeneralFailure,
    }
}

async fn start_recording(
    services: &Services,
    id: TargetSessionId,
    options: &TargetTcpOptions,
    remote_address: SocketAddr,
) -> Result<Option<ConnectionRecorder>, SocksError> {
    let metadata = SocksRecordingMetadata::Connect {
        host: options.host.clone(),
        port: options.port,
    };
    let Some(recorder) = services
        .recordings
        .start::<TrafficRecorder, _>(&id, metadata)
        .await
        .map_err(|error| SocksError::Recording(error.into()))?
    else {
        return Ok(None);
    };
    let params = TrafficConnectionParams::tcp(remote_address.port(), options.port);
    let mut connection = Arc::new(recorder).connection(params);
    connection
        .write_connection_setup()
        .await
        .map_err(SocksError::Recording)?;
    Ok(Some(connection))
}

pub async fn run<S>(
    services: Services,
    server_handle: Arc<Mutex<WarpgateServerHandle>>,
    stream: S,
    client: ConnectionCloseWatcher,
    remote_address: SocketAddr,
) -> Result<(), SocksError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let auth = Socks5ServerProtocol::start(stream)
        .negotiate_auth(&[PasswordAuthentication])
        .await?;
    let (username, password, auth) = auth.read_username_password().await?;

    let session_id = server_handle.lock().await.user_session_id();
    let selector = AuthSelector::from(username.as_str());
    let approved = run_handshake_login(
        &mut Login {
            password: Some(Secret::new(password)),
            client,
        },
        &services,
        session_id,
        selector,
        remote_address.ip(),
    )
    .await;
    // Every refusal looks the same to the client
    let approved = match approved {
        Ok(Some(approved)) => approved.narrow::<TargetTcpOptions>().ok(),
        Ok(None) => None,
        Err(error) => {
            let _ = auth.reject().await;
            return Err(error);
        }
    };
    let Some(approved) = approved else {
        auth.reject().await?;
        return Ok(());
    };

    let request = timeout(
        COMMAND_TIMEOUT,
        auth.accept().await?.finish_auth().read_command(),
    );
    let (request, command, requested) = request.await.map_err(|_| SocksError::CommandTimeout)??;
    if command != Socks5Command::TCPConnect {
        request
            .reply_error(&ReplyError::CommandNotSupported)
            .await?;
        return Ok(());
    }

    let admitted = server_handle
        .lock()
        .await
        .register_approved_target_session(approved)
        .await?;
    let options = admitted.options();

    info!(%requested, host = %options.host, port = options.port, "Connecting to the target");
    let target = match connect_tcp_target(options).await {
        Ok(target) => target,
        Err(error) => {
            warn!(%error, "Target connection failed");
            request.reply_error(&reply_for(&error)).await?;
            return Ok(());
        }
    };

    let recorder = match start_recording(&services, admitted.id(), options, remote_address).await {
        Ok(recorder) => recorder,
        Err(error) => {
            let _ = request.reply_error(&ReplyError::GeneralFailure).await;
            return Err(error);
        }
    };

    let client = request
        .reply_success(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        .await?;
    let inactivity_timeout = options.inactivity_timeout_seconds.map(Duration::from_secs);
    let mut closed = ClosedConnectionAudit {
        session_id: admitted.id(),
        target_id: admitted.target().id,
        target_name: admitted.target().name.clone(),
        user: admitted.user_info().clone(),
        transferred: Transferred::default(),
        reason: "aborted",
    };
    let result = relay(
        client,
        target,
        recorder,
        inactivity_timeout,
        &closed.transferred,
    )
    .await;
    closed.reason = match &result {
        Ok(()) => "closed",
        Err(SocksError::Inactivity) => "inactivity",
        Err(_) => "error",
    };
    result
}
