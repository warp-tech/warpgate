mod certificate;
mod channel_direct_tcpip;
mod channel_session;
mod error;
mod handler;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use std::{fmt, io};

use anyhow::Result;
use bytes::Bytes;
use channel_direct_tcpip::DirectTCPIPChannel;
use channel_session::SessionChannel;
pub use error::SshClientError;
use futures::future::BoxFuture;
use futures::{FutureExt, pin_mut};
use handler::ClientHandler;
use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{PrivateKeyWithHashAlg, PublicKey};
use russh::{MethodKind, Preferred, Sig, kex, mac};
use serde::Serialize;
use tokio::sync::mpsc::{
    Receiver, Sender, UnboundedReceiver, UnboundedSender, channel, unbounded_channel,
};
use tokio::sync::{Mutex, oneshot};
use tokio::task::JoinHandle;
use tracing::*;
use uuid::Uuid;
use warpgate_aws::AwsError;
use warpgate_common::{
    FromTargetOptions, PostQuantumService, SSHTargetAuth, SshCryptoLevel, TargetId, TargetOptions,
    TargetOptionsVariant, TargetSSHOptions, UserFacingReason, UserSessionId, WarpgateError,
    io_connect_reason,
};
use warpgate_core::access_control::{
    AccessError, ConnectingUser, ConnectionAccess, apply_account, primary_account, remote_username,
    resolve_connection,
};
use warpgate_core::{AdmittedTarget, ConfigProvider, Services};
use warpgate_db_entities::TargetAccount;

use self::handler::ClientHandlerEvent;
use super::{ChannelOperation, DirectTCPIPParams};
use crate::{
    ForwardedStreamlocalParams, ForwardedTcpIpParams, load_client_keys,
    post_quantum_only_algorithms,
};

const MAX_KEYBOARD_INTERACTIVE_ROUNDS: usize = 10;

#[derive(Debug, thiserror::Error)]
pub enum ConnectionError {
    #[error("Host key mismatch")]
    HostKeyMismatch {
        received_key_type: russh::keys::Algorithm,
        received_key_base64: String,
        known_key_type: String,
        known_key_base64: String,
    },

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Key(#[from] russh::keys::Error),

    #[error(transparent)]
    Ssh(#[from] russh::Error),

    #[error("AWS: {0}")]
    Aws(#[from] AwsError),

    #[error("Could not resolve address")]
    Resolve,

    #[error("Internal error")]
    Internal,

    #[error("Aborted")]
    Aborted,

    #[error("Authentication failed")]
    Authentication,

    #[error("Jump host target not found")]
    JumpHostTargetNotFound,

    /// Warpgate refused the issued certificate before offering it, so the
    /// target never saw a request.
    #[error("Certificate refused by Warpgate: {0}")]
    CertificateRefusedLocally(String),

    #[error("SSH handshake timed out after {timeout:?}")]
    HandshakeTimeout { timeout: Duration },

    #[error(transparent)]
    Warpgate(#[from] WarpgateError),
}

impl UserFacingReason for ConnectionError {
    fn user_facing_reason(&self) -> String {
        match self {
            Self::HostKeyMismatch { .. }
            | Self::Resolve
            | Self::Internal
            | Self::Aborted
            | Self::Authentication
            | Self::HandshakeTimeout { .. }
            | Self::JumpHostTargetNotFound => self.to_string(),
            Self::CertificateRefusedLocally(_) => "Certificate refused by Warpgate".into(),
            Self::Io(e) | Self::Ssh(russh::Error::IO(e)) => io_connect_reason(e).into(),
            Self::Key(_) | Self::Ssh(_) => "SSH protocol error".into(),
            Self::Aws(_) => "AWS authentication for the SSH target failed".into(),
            Self::Warpgate(e) => e.user_facing_reason(),
        }
    }
}

pub struct ResolvedSshChainHost {
    pub name: String,
    pub ssh_options: TargetSSHOptions,
}

/// A jump host that names a deleted or non-SSH target: a broken configuration
/// that must fail the connection rather than silently shorten the chain, which
/// would dial the target more directly than the operator intended.
fn unresolvable_jump_host(id: TargetId) -> WarpgateError {
    WarpgateError::InconsistentState(format!(
        "SSH jump host {id} does not resolve to an SSH target"
    ))
}

/// Follow `jump_host` links from `start`, returning the ordered target ids of
/// the chain (the target itself first, then each successive jump host).
///
/// `lookup` resolves a target id: `Some(Some(jump))` — an SSH target that jumps
/// through `jump`; `Some(None)` — an SSH target with no jump host, ending the
/// chain; `None` — the id does not resolve to an SSH target. An unresolvable id,
/// or one that repeats (a cycle), fails resolution.
fn resolve_chain_ids(
    start: TargetId,
    lookup: impl Fn(TargetId) -> Option<Option<TargetId>>,
) -> Result<Vec<TargetId>, WarpgateError> {
    let mut ids = vec![];
    let mut visited = HashSet::new();
    let mut current = Some(start);
    while let Some(id) = current {
        if !visited.insert(id) {
            return Err(WarpgateError::InconsistentState(format!(
                "SSH jump host chain contains a cycle at target {id}"
            )));
        }
        let Some(jump_host) = lookup(id) else {
            return Err(unresolvable_jump_host(id));
        };
        ids.push(id);
        current = jump_host;
    }
    Ok(ids)
}

/// Sign a hop of the chain in as `account`: its name (or the Warpgate username, for an
/// account that names none) and its credential.
fn sign_in_as(
    options: TargetSSHOptions,
    username: &str,
    account: &TargetAccount::Model,
) -> Result<TargetSSHOptions, WarpgateError> {
    let mut options = TargetOptions::Ssh(options);
    apply_account(&mut options, username, account).map_err(WarpgateError::from)?;
    match options {
        TargetOptions::Ssh(options) => Ok(options),
        _ => Err(WarpgateError::InvalidTarget),
    }
}

/// Resolve the full ordered SSH jump chain for a target.
///
/// The destination signs in as `destination` (the account Access Control authorized, and
/// the name it signs in with); without one (the administrators' diagnostic), as its primary
/// account. Each jump host signs in as its own primary account: a hop is infrastructure the
/// target's configuration routes through, not a target the user connects to.
/// `logged_in_username` stands in for an account that names none.
async fn resolve_ssh_chain(
    services: &Services,
    target_id: TargetId,
    logged_in_username: Option<&String>,
    destination: Option<(String, TargetAccount::Model)>,
) -> Result<Vec<ResolvedSshChainHost>, WarpgateError> {
    let targets = services.config_provider.list_targets().await?;

    let chain_ids = resolve_chain_ids(target_id, |id| {
        targets
            .iter()
            .find(|t| t.id == id)
            .and_then(|t| TargetSSHOptions::extract(&t.options).map(|opts| opts.jump_host))
    })?;

    let mut destination = destination;
    let mut jumps = vec![];
    for (index, id) in chain_ids.into_iter().enumerate() {
        let Some(t) = targets.iter().find(|t| t.id == id) else {
            return Err(unresolvable_jump_host(id));
        };
        let Some(opts) = TargetSSHOptions::extract(&t.options) else {
            return Err(unresolvable_jump_host(id));
        };
        let (username, account) = match (index, destination.take()) {
            (0, Some((username, account))) => (username, account),
            _ => {
                let Some(account) = primary_account(&services.db, id.0).await? else {
                    return Err(WarpgateError::InvalidRequest(format!(
                        "The SSH target {} has no primary account to sign in with as a jump host. Set one in its Accounts.",
                        t.name
                    )));
                };
                let username = if account.name.trim().is_empty() {
                    logged_in_username.cloned().unwrap_or_default()
                } else {
                    account.name.trim().to_owned()
                };
                (username, account)
            }
        };

        jumps.push(ResolvedSshChainHost {
            name: t.name.clone(),
            ssh_options: sign_in_as(opts.clone(), &username, &account)?,
        });
    }
    jumps.reverse();
    Ok(jumps)
}

/// Resolve a chain for the administrator-only host-key diagnostic, signing in as each
/// target's primary account. User connection paths must use [`resolve_approved_ssh_chain`].
pub async fn resolve_ssh_chain_for_admin(
    services: &Services,
    target_id: TargetId,
    admin_username: Option<&String>,
) -> Result<Vec<ResolvedSshChainHost>, WarpgateError> {
    resolve_ssh_chain(services, target_id, admin_username, None).await
}

/// Resolve the target-side connection plan while consuming the capability
/// minted for this target session.
///
/// The destination signs in as the account Access Control authorized for the user there
/// ([`warpgate_core::access_control::resolve_connection`], decided now, after any approval):
/// the only one they have, or the one the client asked for (native SSH `user:target:account`,
/// or the browser's choice), and only ever one of their own. Several, and none asked for, is
/// a refusal that says how to choose. SCP, SFTP and port forwarding run over this same
/// connection, so they are held to the same account.
pub async fn resolve_approved_ssh_chain(
    services: &Services,
    admitted: AdmittedTarget<TargetSSHOptions>,
) -> Result<Vec<ResolvedSshChainHost>, WarpgateError> {
    let user_info = admitted.user_info();
    let target = admitted.target();
    let user = ConnectingUser {
        id: user_info.id.0,
        username: &user_info.username,
    };
    let refused = |error: AccessError| match error {
        AccessError::Database(error) => WarpgateError::from(error),
        error => {
            warn!(user = %user_info.username, target = %target.name, %error, "No account to sign in to the SSH target with");
            WarpgateError::InvalidRequest(error.user_message(&target.name))
        }
    };
    let access = resolve_connection(
        &services.db,
        user,
        target,
        admitted.account_request(),
        admitted.ticket_id().is_some(),
    )
    .await
    .map_err(refused)?;
    let ConnectionAccess::Account(authorized) = access else {
        return Err(WarpgateError::InvalidTarget);
    };
    let username = remote_username(&services.db, user, &authorized.account)
        .await
        .map_err(refused)?;
    info!(
        user = %user_info.username,
        target = %target.name,
        target_account = %username,
        account_id = %authorized.account.id,
        source = %authorized.describe_sources(),
        "Signing in to the SSH target as the account Access Control authorized"
    );
    resolve_ssh_chain(
        services,
        target.id,
        Some(&user_info.username),
        Some((username, authorized.account)),
    )
    .await
}

#[derive(Debug)]
pub enum RCEvent {
    State(RCState),
    Output(Uuid, Bytes),
    Eof(Uuid),
    Close(Uuid),
    Error(SshClientError),
    ExitStatus(Uuid, u32),
    ExitSignal {
        channel: Uuid,
        signal_name: Sig,
        core_dumped: bool,
        error_message: String,
        lang_tag: String,
    },
    ExtendedData {
        channel: Uuid,
        data: Bytes,
        ext: u32,
    },
    ConnectionError(ConnectionError),
    HopConnected,
    // ForwardedTCPIP(Uuid, DirectTCPIPParams),
    Done,
    HostKeyReceived(PublicKey, String, u16),
    HostKeyUnknown(PublicKey, String, u16, oneshot::Sender<bool>),
    ForwardedTcpIp(Uuid, ForwardedTcpIpParams),
    ForwardedStreamlocal(Uuid, ForwardedStreamlocalParams),
    ForwardedAgent(Uuid),
    X11(Uuid, String, u32),
}

impl RCEvent {
    /// The already-open channel this event refers to, if any.
    ///
    /// Deliberately a total match: event deferral during pending channel
    /// opens keys off this (#1459), so a new variant must explicitly decide
    /// whether it names a channel rather than silently defaulting to "no".
    pub(crate) const fn channel(&self) -> Option<Uuid> {
        match self {
            Self::Output(channel, _)
            | Self::Eof(channel)
            | Self::Close(channel)
            | Self::ExitStatus(channel, _)
            | Self::ExitSignal { channel, .. }
            | Self::ExtendedData { channel, .. } => Some(*channel),
            // The Forwarded*/X11 variants carry a channel id but *establish*
            // the channel — they must not wait for their own open to resolve.
            Self::State(_)
            | Self::Error(_)
            | Self::ConnectionError(_)
            | Self::HopConnected
            | Self::Done
            | Self::HostKeyReceived(..)
            | Self::HostKeyUnknown(..)
            | Self::ForwardedTcpIp(..)
            | Self::ForwardedStreamlocal(..)
            | Self::ForwardedAgent(_)
            | Self::X11(..) => None,
        }
    }
}

pub type RCCommandReply = oneshot::Sender<Result<(), SshClientError>>;

/// A forwarding request and the reply channel for its result. The reply is
/// `None` for a request that was acknowledged before the target connected
type ForwardRequest = (
    BoxFuture<'static, Result<(), russh::Error>>,
    Option<RCCommandReply>,
);

/// subset of ChannelOperation
enum ChannelOpen {
    Session,
    DirectTcpIp(DirectTCPIPParams),
    DirectStreamlocal(String),
}

#[derive(Clone, Debug)]
pub enum RCCommand {
    Connect(Vec<TargetSSHOptions>),
    /// Connects as far as the last hop's host key, reports it and stops before
    /// authenticating to that hop. Jump hosts before it are still
    /// authenticated, and `requested_by` names who asked in the key ID of a
    /// certificate-auth jump host.
    CheckHostKey {
        chain: Vec<TargetSSHOptions>,
        requested_by: String,
    },
    Channel(Uuid, ChannelOperation),
    ForwardTCPIP(String, u32),
    CancelTCPIPForward(String, u32),
    StreamlocalForward(String),
    CancelStreamlocalForward(String),
    Disconnect,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum RCState {
    NotInitialized,
    Connecting,
    Connected,
    Disconnected,
}

#[derive(Debug)]
enum InnerEvent {
    RCCommand(RCCommand, Option<RCCommandReply>),
    ClientHandlerEvent(ClientHandlerEvent),
    /// `None` = host key check that stopped before auth
    Connected(Result<Option<Connection>, ConnectionError>),
    /// The target refused a forward that was already acknowledged to the client
    ForwardFailed(SshClientError),
}

struct Connection(Handle<ClientHandler>, UnboundedReceiver<ClientHandlerEvent>);

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Connection")
    }
}

struct Connector {
    id: UserSessionId,
    tx: Sender<RCEvent>,
    services: Services,
    /// Who to name in a certificate key ID when `id` is not a session.
    requested_by: Option<String>,
}

pub struct RemoteClient {
    id: UserSessionId,
    tx: Sender<RCEvent>,
    session: Option<Arc<Handle<ClientHandler>>>,
    channel_pipes: Arc<Mutex<HashMap<Uuid, UnboundedSender<ChannelOperation>>>>,
    pending_ops: Vec<(Uuid, ChannelOperation)>,
    pending_forwards: Vec<(String, u32)>,
    pending_streamlocal_forwards: Vec<String>,
    forward_requests: UnboundedSender<ForwardRequest>,
    state: RCState,
    abort_rx: UnboundedReceiver<()>,
    connecting: Option<JoinHandle<()>>,
    inner_event_rx: UnboundedReceiver<InnerEvent>,
    inner_event_tx: UnboundedSender<InnerEvent>,
    child_tasks: Vec<JoinHandle<Result<(), SshClientError>>>,
    services: Services,
}

pub struct RemoteClientHandles {
    pub event_rx: Receiver<RCEvent>,
    pub command_tx: UnboundedSender<(RCCommand, Option<RCCommandReply>)>,
    pub abort_tx: UnboundedSender<()>,
}

impl RemoteClient {
    pub fn create(id: UserSessionId, services: Services) -> io::Result<RemoteClientHandles> {
        let (event_tx, event_rx) = channel(1024);
        let (command_tx, mut command_rx) = unbounded_channel();
        let (abort_tx, abort_rx) = unbounded_channel();

        let (inner_event_tx, inner_event_rx) = unbounded_channel();
        let (forward_requests, forward_requests_rx) = unbounded_channel();

        let mut this = Self {
            id,
            tx: event_tx,
            session: None,
            channel_pipes: Arc::new(Mutex::new(HashMap::new())),
            pending_ops: vec![],
            pending_forwards: vec![],
            pending_streamlocal_forwards: vec![],
            forward_requests,
            state: RCState::NotInitialized,
            inner_event_rx,
            inner_event_tx: inner_event_tx.clone(),
            child_tasks: vec![],
            services,
            abort_rx,
            connecting: None,
        };

        tokio::spawn(
            {
                async move {
                    while let Some((e, response)) = command_rx.recv().await {
                        inner_event_tx.send(InnerEvent::RCCommand(e, response))?;
                    }
                    Ok::<(), anyhow::Error>(())
                }
            }
            .instrument(Span::current()),
        );

        this.child_tasks.push(
            tokio::task::Builder::new()
                .name(&format!("SSH {id} forward requests"))
                .spawn(run_forward_requests(
                    forward_requests_rx,
                    this.inner_event_tx.clone(),
                ))?,
        );

        this.start()?;

        Ok(RemoteClientHandles {
            event_rx,
            command_tx,
            abort_tx,
        })
    }

    async fn set_disconnected(&mut self) {
        self.session = None;
        for (id, op) in self.pending_ops.drain(..) {
            if matches!(op, ChannelOperation::OpenShell) {
                let _ = self.tx.try_send(RCEvent::Close(id));
            }
            if let ChannelOperation::OpenDirectTCPIP { .. } = op {
                let _ = self.tx.try_send(RCEvent::Close(id));
            }
        }
        let _ = self.set_state(RCState::Disconnected).await;
        let _ = self.tx.send(RCEvent::Done).await;
    }

    async fn set_state(&mut self, state: RCState) -> Result<(), SshClientError> {
        self.state = state.clone();
        self.tx
            .send(RCEvent::State(state))
            .await
            .map_err(|_| SshClientError::MpscError)?;
        Ok(())
    }

    // fn map_channel(&self, ch: &ChannelId) -> Result<Uuid> {
    //     self.channel_map
    //         .get_by_left(ch)
    //         .cloned()
    //         .ok_or_else(|| anyhow::anyhow!("Channel not known"))
    // }

    // fn map_channel_reverse(&self, ch: &Uuid) -> Result<ChannelId> {
    //     self.channel_map
    //         .get_by_right(ch)
    //         .cloned()
    //         .ok_or_else(|| anyhow::anyhow!("Channel not known"))
    // }

    async fn apply_channel_op(
        &mut self,
        channel_id: Uuid,
        op: ChannelOperation,
        reply: &mut Option<RCCommandReply>,
    ) -> Result<(), SshClientError> {
        if self.state != RCState::Connected {
            self.pending_ops.push((channel_id, op));
            return Ok(());
        }

        match op {
            ChannelOperation::OpenShell => {
                self.open_channel(channel_id, ChannelOpen::Session, reply.take())
                    .await?;
            }
            ChannelOperation::OpenDirectTCPIP(params) => {
                self.open_channel(channel_id, ChannelOpen::DirectTcpIp(params), reply.take())
                    .await?;
            }
            ChannelOperation::OpenDirectStreamlocal(path) => {
                self.open_channel(
                    channel_id,
                    ChannelOpen::DirectStreamlocal(path),
                    reply.take(),
                )
                .await?;
            }
            op => {
                let mut channel_pipes = self.channel_pipes.lock().await;
                if let Some(tx) = channel_pipes.get(&channel_id) {
                    if tx.send(op).is_err() {
                        channel_pipes.remove(&channel_id);
                    }
                } else {
                    debug!(channel=%channel_id, "operation for unknown channel");
                }
            }
        }
        Ok(())
    }

    pub fn start(mut self) -> io::Result<JoinHandle<anyhow::Result<()>>> {
        let name = format!("SSH {} client commands", self.id);
        tokio::task::Builder::new().name(&name).spawn(
            async move {
                async {
                    loop {
                        tokio::select! {
                            Some(event) = self.inner_event_rx.recv() => {
                                debug!(event=?event, "event");
                                if self.handle_event(event).await? {
                                    break
                                }
                            }
                            Some(()) = self.abort_rx.recv() => {
                                debug!("Abort requested");
                                self.disconnect().await;
                                break
                            }
                        };
                    }
                    Ok::<(), SshClientError>(())
                }
                .await
                .map_err(|error| {
                    error!(?error, "error in command loop");
                    let err = anyhow::anyhow!("Error in command loop: {error}");
                    let _ = self.tx.try_send(RCEvent::Error(error));
                    err
                })?;
                info!("Client session closed");
                Ok::<(), anyhow::Error>(())
            }
            .instrument(Span::current()),
        )
    }

    async fn handle_event(&mut self, event: InnerEvent) -> Result<bool, SshClientError> {
        match event {
            InnerEvent::RCCommand(cmd, mut reply) => {
                let result = self.handle_command(cmd, &mut reply).await;
                let brk = matches!(result, Ok(true));
                if let Some(reply) = reply {
                    let _ = reply.send(result.map(|_| ()));
                }
                return Ok(brk);
            }
            InnerEvent::Connected(result) => {
                self.connecting = None;
                match result {
                    Ok(Some(connection)) => self.on_connected(connection).await?,
                    // Nothing was authenticated, so there is nothing to take
                    // into service.
                    Ok(None) => {
                        self.set_disconnected().await;
                        return Ok(true);
                    }
                    Err(e) => {
                        // The one record of a failed connection: the SSH
                        // session, the web client and the admin host key check
                        // all show the user a sanitised reason and nothing more.
                        error!(error = ?e, "Target connection failed");
                        let _ = self.tx.send(RCEvent::ConnectionError(e)).await;
                        self.set_disconnected().await;
                        return Ok(true);
                    }
                }
            }
            InnerEvent::ForwardFailed(error) => return Err(error),
            InnerEvent::ClientHandlerEvent(client_event) => {
                debug!("Client handler event: {:?}", client_event);
                match client_event {
                    ClientHandlerEvent::Disconnect => {
                        self._on_disconnect().await;
                    }
                    ClientHandlerEvent::ForwardedTcpIp(channel, params) => {
                        info!("New forwarded connection: {params:?}");
                        let id = self.setup_server_initiated_channel(channel).await?;
                        let _ = self.tx.send(RCEvent::ForwardedTcpIp(id, params)).await;
                    }
                    ClientHandlerEvent::ForwardedStreamlocal(channel, params) => {
                        info!("New forwarded socket connection: {params:?}");
                        let id = self.setup_server_initiated_channel(channel).await?;
                        let _ = self
                            .tx
                            .send(RCEvent::ForwardedStreamlocal(id, params))
                            .await;
                    }
                    ClientHandlerEvent::ForwardedAgent(channel) => {
                        info!("New forwarded agent connection");
                        let id = self.setup_server_initiated_channel(channel).await?;
                        let _ = self.tx.send(RCEvent::ForwardedAgent(id)).await;
                    }
                    ClientHandlerEvent::X11(channel, originator_address, originator_port) => {
                        info!("New X11 connection from {originator_address}:{originator_port:?}");
                        let id = self.setup_server_initiated_channel(channel).await?;
                        let _ = self
                            .tx
                            .send(RCEvent::X11(id, originator_address, originator_port))
                            .await;
                    }
                    event => {
                        error!(?event, "Unhandled client handler event");
                    }
                }
            }
        }
        Ok(false)
    }

    async fn setup_server_initiated_channel(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
    ) -> Result<Uuid, SshClientError> {
        let id = Uuid::new_v4();

        let (tx, rx) = unbounded_channel();
        self.channel_pipes.lock().await.insert(id, tx);

        let session_channel = SessionChannel::new(channel, id, rx, self.tx.clone(), self.id);

        self.child_tasks.push(
            tokio::task::Builder::new()
                .name(&format!("SSH {} {:?} ops", self.id, id))
                .spawn(session_channel.run())
                .map_err(WarpgateError::from)?,
        );

        Ok(id)
    }

    async fn handle_command(
        &mut self,
        cmd: RCCommand,
        reply: &mut Option<RCCommandReply>,
    ) -> Result<bool, SshClientError> {
        match cmd {
            RCCommand::Connect(chain) => {
                let connector = self.connector(None);
                self.spawn_connection(async move { connector.connect_chain(chain, false).await });
            }
            RCCommand::CheckHostKey {
                chain,
                requested_by,
            } => {
                let connector = self.connector(Some(requested_by));
                // A check never hands over a connection, even one that came up
                // without the last hop reporting its key.
                self.spawn_connection(async move {
                    connector.connect_chain(chain, true).await.map(|_| None)
                });
            }
            RCCommand::Channel(ch, op) => {
                self.apply_channel_op(ch, op, reply).await?;
            }
            RCCommand::ForwardTCPIP(address, port) => {
                self.tcpip_forward(address, port, reply);
            }
            RCCommand::CancelTCPIPForward(address, port) => {
                self.cancel_tcpip_forward(address, port, reply);
            }
            RCCommand::StreamlocalForward(socket_path) => {
                self.streamlocal_forward(socket_path, reply);
            }
            RCCommand::CancelStreamlocalForward(socket_path) => {
                self.cancel_streamlocal_forward(socket_path, reply);
            }
            RCCommand::Disconnect => {
                self.disconnect().await;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn connector(&self, requested_by: Option<String>) -> Connector {
        Connector {
            id: self.id,
            tx: self.tx.clone(),
            services: self.services.clone(),
            requested_by,
        }
    }

    /// Runs a connection attempt off the command loop, replacing any attempt
    /// still in flight; the outcome arrives as `InnerEvent::Connected`.
    fn spawn_connection(
        &mut self,
        attempt: impl Future<Output = Result<Option<Connection>, ConnectionError>> + Send + 'static,
    ) {
        let inner_event_tx = self.inner_event_tx.clone();
        let attempt = tokio::spawn(
            async move {
                let _ = inner_event_tx.send(InnerEvent::Connected(attempt.await));
            }
            .instrument(Span::current()),
        );
        if let Some(previous) = self.connecting.replace(attempt) {
            previous.abort();
        }
    }

    /// Take an established connection into service and flush everything queued
    /// while it was being made.
    async fn on_connected(
        &mut self,
        Connection(session, mut event_rx): Connection,
    ) -> Result<(), SshClientError> {
        self.session = Some(Arc::new(session));

        info!("Connected");

        tokio::spawn(
            {
                let inner_event_tx = self.inner_event_tx.clone();
                async move {
                    while let Some(e) = event_rx.recv().await {
                        info!("{:?}", e);
                        inner_event_tx.send(InnerEvent::ClientHandlerEvent(e))?;
                    }
                    Ok::<(), anyhow::Error>(())
                }
            }
            .instrument(Span::current()),
        );

        self.set_state(RCState::Connected).await?;

        let ops = std::mem::take(&mut self.pending_ops);
        for (id, op) in ops {
            self.apply_channel_op(id, op, &mut None).await?;
        }

        let forwards = std::mem::take(&mut self.pending_forwards);
        for (address, port) in forwards {
            self.tcpip_forward(address, port, &mut None);
        }

        let forwards = std::mem::take(&mut self.pending_streamlocal_forwards);
        for socket_path in forwards {
            self.streamlocal_forward(socket_path, &mut None);
        }
        Ok(())
    }
}

fn preferred_algos(level: SshCryptoLevel) -> Preferred {
    if level == SshCryptoLevel::PostQuantumOnly {
        return post_quantum_only_algorithms();
    }

    // Each level adds to the previous one

    let mut kex = Preferred::POST_QUANTUM.kex.into_owned();
    let classical: Vec<_> = Preferred::DEFAULT
        .kex
        .iter()
        .filter(|name| !kex.contains(name))
        .copied()
        .collect();
    kex.extend(classical);

    // The only key exchange some FIPS-mode servers offer. Listed
    // last, so it is picked only when nothing else matches.
    kex.extend([
        kex::ECDH_SHA2_NISTP256,
        kex::ECDH_SHA2_NISTP384,
        kex::ECDH_SHA2_NISTP521,
    ]);
    let mut algos = Preferred {
        kex: kex.into(),
        ..Preferred::DEFAULT
    };

    if level == SshCryptoLevel::AllowLegacy {
        algos
            .kex
            .to_mut()
            .extend([kex::DH_GEX_SHA1, kex::DH_G14_SHA1, kex::DH_G1_SHA1]);
        algos.key.to_mut().push(russh::keys::Algorithm::Dsa);
        algos.cipher.to_mut().extend([
            russh::cipher::AES_256_CBC,
            russh::cipher::AES_192_CBC,
            russh::cipher::AES_128_CBC,
            russh::cipher::TRIPLE_DES_CBC,
        ]);
        // For legacy devices such as older network switches that only offer
        // hmac-sha1. https://github.com/warp-tech/warpgate/issues/2066
        algos
            .mac
            .to_mut()
            .extend([mac::HMAC_SHA1_ETM, mac::HMAC_SHA1]);
    }
    algos
}

impl Connector {
    async fn build_ssh_config(&self, ssh_options: &TargetSSHOptions) -> Arc<russh::client::Config> {
        let ssh_config = { self.services.config.lock().await.store.ssh.clone() };
        let mut config = russh::client::Config {
            preferred: preferred_algos(ssh_options.crypto_level),
            nodelay: true,
            // Extra time for the "closing due to inactivity" message to be sent
            inactivity_timeout: Some(ssh_config.inactivity_timeout + Duration::from_secs(10)),
            keepalive_interval: ssh_config.keepalive_interval,
            ..Default::default()
        };
        if ssh_options.crypto_level == SshCryptoLevel::AllowLegacy
            && let Ok(gex) = russh::client::GexParams::new(2048, 2048, 8192)
        {
            config.gex = gex;
        }
        Arc::new(config)
    }

    /// Connect through a pre-resolved chain of SSH hops, each tunnelled through the previous.
    /// `chain` must be non-empty; the first entry is connected directly, subsequent ones via
    /// `channel_open_direct_tcpip` through the previous session.
    ///
    /// With `stop_at_last_host_key`, the walk ends once the last hop has shown
    /// its host key, before anything is authenticated to it, and returns `None`.
    async fn connect_chain(
        &self,
        chain: Vec<TargetSSHOptions>,
        stop_at_last_host_key: bool,
    ) -> Result<Option<Connection>, ConnectionError> {
        let last = chain.len().saturating_sub(1);
        let mut hops = chain.into_iter().enumerate();
        let (_, first) = hops.next().ok_or(ConnectionError::Resolve)?;
        let handshake_timeout = self
            .services
            .config
            .lock()
            .await
            .store
            .ssh
            .target_handshake_timeout;

        let config = self.build_ssh_config(&first).await;
        let address = (first.host.as_str(), first.port);
        info!(?address, username = %first.username, "Connecting");
        let (event_tx, event_rx) = unbounded_channel();
        let handler = ClientHandler {
            ssh_options: first.clone(),
            event_tx,
            services: self.services.clone(),
            session_id: self.id,
        };
        let fut = russh::client::connect(config, address, handler);
        let Some((mut session, mut active_rx)) = self
            .wait_for_connection(
                &first,
                fut,
                event_rx,
                handshake_timeout,
                stop_at_last_host_key && last == 0,
            )
            .boxed()
            .await?
        else {
            return Ok(None);
        };

        for (index, ssh_options) in hops {
            let _ = self.tx.send(RCEvent::HopConnected).await;
            info!(
                host = %ssh_options.host,
                port = ssh_options.port,
                "Opening direct-tcpip channel through jump host"
            );
            let config = self.build_ssh_config(&ssh_options).await;
            let (event_tx, event_rx) = unbounded_channel();
            let handler = ClientHandler {
                ssh_options: ssh_options.clone(),
                event_tx,
                services: self.services.clone(),
                session_id: self.id,
            };
            // The jump host confirms the channel only once its own TCP connect to the
            // next hop succeeds, so the open belongs under the same handshake deadline.
            let fut = async {
                let channel = session
                    .channel_open_direct_tcpip(
                        ssh_options.host.clone(),
                        u32::from(ssh_options.port),
                        "localhost".to_string(),
                        0,
                    )
                    .await?;
                russh::client::connect_stream(config, channel.into_stream(), handler).await
            };
            let Some((new_session, new_rx)) = self
                .wait_for_connection(
                    &ssh_options,
                    fut,
                    event_rx,
                    handshake_timeout,
                    stop_at_last_host_key && index == last,
                )
                .boxed()
                .await?
            else {
                return Ok(None);
            };
            session = new_session;
            active_rx = new_rx;
        }

        Ok(Some(Connection(session, active_rx)))
    }

    async fn wait_for_connection<Fut>(
        &self,
        ssh_options: &TargetSSHOptions,
        fut_connect: Fut,
        mut event_rx: UnboundedReceiver<ClientHandlerEvent>,
        handshake_timeout: Duration,
        stop_after_host_key: bool,
    ) -> Result<
        Option<(Handle<ClientHandler>, UnboundedReceiver<ClientHandlerEvent>)>,
        ConnectionError,
    >
    where
        Fut: Future<Output = Result<Handle<ClientHandler>, ConnectionError>>,
    {
        pin_mut!(fut_connect);

        let deadline = tokio::time::sleep(handshake_timeout);
        pin_mut!(deadline);

        // A host key prompt means the target has answered and shown its key, so
        // the deadline has done its job. The rest of the wait is the user's.
        let mut host_key_prompted = false;

        loop {
            tokio::select! {
                // The handler queues the host key during key exchange, before the
                // connection can resolve, so taking events first means a host key
                // check always stops before authenticating.
                biased;
                () = &mut deadline, if !handshake_timeout.is_zero() && !host_key_prompted => {
                    let error = ConnectionError::HandshakeTimeout { timeout: handshake_timeout };
                    error!(?error, host=%ssh_options.host, port=ssh_options.port, "Connection error");
                    return Err(error);
                }
                Some(event) = event_rx.recv() => {
                    match event {
                        ClientHandlerEvent::HostKeyReceived(key) => {
                            self.tx.send(RCEvent::HostKeyReceived(key, ssh_options.host.clone(), ssh_options.port)).await.map_err(|_| ConnectionError::Internal)?;
                            if stop_after_host_key {
                                return Ok(None);
                            }
                        }
                        ClientHandlerEvent::HostKeyUnknown(key, reply) => {
                            host_key_prompted = true;
                            self.tx.send(RCEvent::HostKeyUnknown(key, ssh_options.host.clone(), ssh_options.port, reply)).await.map_err(|_| ConnectionError::Internal)?;
                        }
                        _ => {}
                    }
                }
                session = &mut fut_connect => {
                    let mut session = match session {
                        Ok(session) => session,
                        Err(error) => {
                            error!(?error, "Connection error");
                            return Err(error);
                        }
                    };

                    self.authenticate_session(
                        &mut session,
                        &ssh_options.host,
                        &ssh_options.username,
                        &ssh_options.auth,
                        ssh_options.crypto_level
                    ).await?;

                    return Ok(Some((session, event_rx)));
                }
            }
        }
    }

    /// Names the session's user, or whoever asked when there is no session.
    async fn certificate_key_id(&self) -> String {
        let session = self
            .services
            .state
            .lock()
            .await
            .user_sessions
            .get(&self.id)
            .cloned();
        let username = match session {
            Some(session) => session
                .lock()
                .await
                .user_info
                .as_ref()
                .map(|user| user.username.clone()),
            None => None,
        };
        certificate::key_id(
            username.as_deref().or(self.requested_by.as_deref()),
            self.id,
        )
    }

    async fn authenticate_session(
        &self,
        session: &mut Handle<ClientHandler>,
        host: &str,
        username: &str,
        auth: &SSHTargetAuth,
        crypto_level: SshCryptoLevel,
    ) -> Result<(), ConnectionError> {
        let allow_legacy = crypto_level == SshCryptoLevel::AllowLegacy;
        let mut auth_result = false;
        let mut auth_error_msg: Option<String> = None;
        match auth {
            SSHTargetAuth::Password(auth) => {
                let password = auth
                    .password
                    .resolve(&*self.services.secret_backends)
                    .await?;
                let response = session
                    .authenticate_password(username.to_string(), password.expose_secret())
                    .await?;
                auth_result = self
                    ._handle_auth_result(session, username.to_string(), response)
                    .await
                    .unwrap_or(false);
                if auth_result {
                    debug!(username = username, "Authenticated with password");
                } else {
                    auth_error_msg =
                        Some("Password authentication was rejected by the SSH target".to_string());
                }
            }
            SSHTargetAuth::PublicKey(auth) => {
                let best_hash = session.best_supported_rsa_hash().await?.flatten();
                let keys = load_client_keys(
                    &self.services.db,
                    auth.key_id,
                    &*self.services.secret_backends,
                )
                .await?;
                if keys.is_empty() {
                    auth_error_msg = Some("No SSH client keys are configured".into());
                }
                for key in keys {
                    let key = Arc::new(key);
                    if key.key_data().is_rsa() && best_hash.is_none() && !allow_legacy {
                        info!(
                            "Skipping ssh-rsa (SHA1) key authentication since legacy SSH algorithms are not allowed for this target"
                        );
                        continue;
                    }
                    let key_str = key.public_key().to_openssh().map_err(russh::Error::from)?;
                    let mut response = session
                        .authenticate_publickey(
                            username.to_string(),
                            PrivateKeyWithHashAlg::new(key.clone(), best_hash),
                        )
                        .await?;

                    auth_result = self
                        ._handle_auth_result(session, username.to_string(), response)
                        .await
                        .unwrap_or(false);

                    if !auth_result
                        && key.key_data().is_rsa()
                        && best_hash.is_some()
                        && allow_legacy
                    {
                        response = session
                            .authenticate_publickey(
                                username.to_string(),
                                PrivateKeyWithHashAlg::new(key.clone(), None),
                            )
                            .await?;

                        auth_result = self
                            ._handle_auth_result(session, username.to_string(), response)
                            .await
                            .unwrap_or(false);
                    }

                    if auth_result {
                        debug!(username=username, key=%key_str, "Authenticated with key");
                        break;
                    }
                    auth_error_msg =
                        Some("Public key authentication was rejected by the SSH target".into());
                }
            }
            SSHTargetAuth::Certificate(auth) => {
                let key_id = self.certificate_key_id().await;
                let (key, certificate) =
                    certificate::issue(&self.services.secret_backends, auth, username, &key_id)
                        .await?;

                let (valid_after, valid_before) =
                    (certificate.valid_after(), certificate.valid_before());
                let best_hash = session.best_supported_rsa_hash().await?.flatten();
                let response = session
                    .authenticate_openssh_cert(
                        username.to_string(),
                        PrivateKeyWithHashAlg::new(key, best_hash),
                        certificate,
                    )
                    .await?;
                // Not `_handle_auth_result`: its keyboard-interactive fallback
                // would let a permissive PAM stack accept empty answers after
                // sshd refused the certificate, leaving no key ID in the
                // target's log.
                auth_result = matches!(response, AuthResult::Success);
                if auth_result {
                    debug!(
                        username = username,
                        key_id, "Authenticated with certificate"
                    );
                } else {
                    // A target whose clock lags refuses a minutes-long
                    // certificate as not yet valid without saying so.
                    warn!(
                        valid_after,
                        valid_before, "Certificate rejected by the SSH target; check its clock"
                    );
                    auth_error_msg =
                        Some("Certificate authentication was rejected by the SSH target".into());
                }
            }
            SSHTargetAuth::IamRole(_) => {
                let aws_crypto_level = self
                    .services
                    .service_crypto_level(PostQuantumService::Aws)
                    .await?;
                let instance_info =
                    warpgate_aws::find_instance_by_ip(host, aws_crypto_level).await?;

                let key =
                    load_client_keys(&self.services.db, None, &*self.services.secret_backends)
                        .await?
                        .into_iter()
                        .next()
                        .ok_or_else(|| {
                            WarpgateError::InconsistentState(
                                "No SSH client keys are configured".into(),
                            )
                        })?;

                let pub_key_str = key.public_key().to_openssh().map_err(russh::Error::from)?;

                // Push the public key via EC2 Instance Connect
                warpgate_aws::send_ssh_public_key(
                    &instance_info.instance_id,
                    &instance_info.availability_zone,
                    &instance_info.region,
                    username,
                    &pub_key_str,
                    aws_crypto_level,
                )
                .await?;

                // Now authenticate with this key (key is valid for 60 seconds)
                let key = Arc::new(key.clone());
                let best_hash = session.best_supported_rsa_hash().await?.flatten();
                let response = session
                    .authenticate_publickey(
                        username.to_string(),
                        PrivateKeyWithHashAlg::new(key.clone(), best_hash),
                    )
                    .await?;

                auth_result = self
                    ._handle_auth_result(session, username.to_string(), response)
                    .await
                    .unwrap_or(false);

                if auth_result {
                    debug!(
                        username = username,
                        "Authenticated via EC2 Instance Connect"
                    );
                }

                if !auth_result {
                    auth_error_msg = Some(
                        "EC2 Instance Connect authentication was rejected by the SSH target".into(),
                    );
                }
            }
        }

        if !auth_result {
            let reason = auth_error_msg
                .unwrap_or_else(|| "Authentication was rejected by the SSH target".to_string());
            error!(%reason, "Warpgate could not authenticate with SSH target");
            let _ = session
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await;
            return Err(ConnectionError::Authentication);
        }

        Ok(())
    }
    /// If presented with an additional keyboard-interactive challenge it will respond with empty
    /// strings. This ensures optional 2fa is respected, where this extra challenge always happens.
    ///
    /// TODO: Optionally implement forwarding the challenges to the user
    ///
    /// # Arguments
    ///
    /// * `session`: the session for which the initial result is
    /// * `username`: username of the authenticating user
    /// * `result`: the initial result received via the configured auth method
    async fn _handle_auth_result(
        &self,
        session: &mut Handle<ClientHandler>,
        username: String,
        result: AuthResult,
    ) -> Result<bool> {
        debug!("Handling AuthResult");
        match result {
            AuthResult::Success => {
                debug!("AuthResult is already success, no further handling needed");
                return Ok(true);
            }
            AuthResult::Failure {
                remaining_methods: methods,
                ..
            } => {
                debug!("Initial auth failed, checking remaining methods");
                for method in methods.iter() {
                    if matches!(method, MethodKind::KeyboardInteractive) {
                        debug!("Found keyboard-interactive challenge");
                        let mut kb_result = session
                            .authenticate_keyboard_interactive_start(username.clone(), None)
                            .await?;

                        let mut rounds = 0_usize;
                        while let KeyboardInteractiveAuthResponse::InfoRequest {
                            name: _name,
                            instructions: _instructions,
                            prompts,
                        } = kb_result
                        {
                            rounds = rounds.saturating_add(1);
                            if rounds > MAX_KEYBOARD_INTERACTIVE_ROUNDS {
                                warn!("Target keeps sending keyboard-interactive prompts");
                                return Ok(false);
                            }
                            for prompt in prompts.iter().clone() {
                                debug!(
                                    prompt = prompt.prompt,
                                    echo = prompt.echo,
                                    "Prompt received for keyboard-interactive"
                                );
                            }
                            debug!("Responding with empty responses");
                            kb_result = session
                                .authenticate_keyboard_interactive_respond(vec![
                                    String::new();
                                    prompts.len()
                                ])
                                .await?;
                        }

                        match kb_result {
                            KeyboardInteractiveAuthResponse::Success => {
                                debug!("keyboard-interactive challenge successful");
                                return Ok(true);
                            }
                            KeyboardInteractiveAuthResponse::Failure {
                                remaining_methods: _remaining_methods,
                                ..
                            } => {
                                debug!("keyboard-interactive challenge failed");
                                return Ok(false);
                            }
                            KeyboardInteractiveAuthResponse::InfoRequest { .. } => {}
                        }
                    }
                }
            }
        }
        Ok(false)
    }
}

impl RemoteClient {
    /// open a channel and run it in a separate task
    async fn open_channel(
        &mut self,
        channel_id: Uuid,
        op: ChannelOpen,
        reply: Option<RCCommandReply>,
    ) -> Result<(), SshClientError> {
        let Some(session) = self.session.clone() else {
            if let Some(reply) = reply {
                let _ = reply.send(Ok(()));
            }
            return Ok(());
        };

        let (ops_tx, ops_rx) = unbounded_channel();
        // Registered before the open completes so that operations arriving for
        // this channel meanwhile are buffered instead of reported as unknown.
        self.channel_pipes.lock().await.insert(channel_id, ops_tx);

        let channel_pipes = self.channel_pipes.clone();
        let events_tx = self.tx.clone();
        let session_id = self.id;

        let task = async move {
            let is_session = matches!(op, ChannelOpen::Session);
            let opened = match op {
                ChannelOpen::Session => session.channel_open_session().await,
                ChannelOpen::DirectTcpIp(params) => {
                    session
                        .channel_open_direct_tcpip(
                            params.host_to_connect,
                            params.port_to_connect,
                            params.originator_address,
                            params.originator_port,
                        )
                        .await
                }
                ChannelOpen::DirectStreamlocal(path) => {
                    session.channel_open_direct_streamlocal(path).await
                }
            };

            let channel = match opened {
                Ok(channel) => channel,
                Err(error) => {
                    channel_pipes.lock().await.remove(&channel_id);
                    if let Some(reply) = reply {
                        let _ = reply.send(Err(error.into()));
                    } else {
                        error!(channel=%channel_id, ?error, "Failed to open channel");
                        let _ = events_tx.send(RCEvent::Close(channel_id)).await;
                    }
                    return Ok(());
                }
            };

            if let Some(reply) = reply {
                let _ = reply.send(Ok(()));
            }

            if is_session {
                SessionChannel::new(channel, channel_id, ops_rx, events_tx, session_id)
                    .run()
                    .await
            } else {
                DirectTCPIPChannel::new(channel, channel_id, ops_rx, events_tx, session_id)
                    .run()
                    .await
            }
        };

        self.child_tasks.push(
            tokio::task::Builder::new()
                .name(&format!("SSH {} {:?} ops", self.id, channel_id))
                .spawn(task)
                .map_err(WarpgateError::from)?,
        );

        Ok(())
    }

    /// Queue `request` for [`run_forward_requests`]. `reply` is taken, and
    /// the worker answers it with the target's result. A `reply` left in
    /// place is acknowledged as soon as the command returns
    fn queue_forward_request(
        &self,
        request: impl Future<Output = Result<(), russh::Error>> + Send + 'static,
        reply: &mut Option<RCCommandReply>,
    ) {
        let _ = self.forward_requests.send((request.boxed(), reply.take()));
    }

    fn tcpip_forward(&mut self, address: String, port: u32, reply: &mut Option<RCCommandReply>) {
        if let Some(session) = self.session.clone() {
            self.queue_forward_request(
                async move { session.tcpip_forward(address, port).await.map(drop) },
                reply,
            );
        } else {
            self.pending_forwards.push((address, port));
        }
    }

    fn cancel_tcpip_forward(
        &mut self,
        address: String,
        port: u32,
        reply: &mut Option<RCCommandReply>,
    ) {
        if let Some(session) = self.session.clone() {
            self.queue_forward_request(
                async move { session.cancel_tcpip_forward(address, port).await },
                reply,
            );
        } else {
            self.pending_forwards
                .retain(|x| x.0 != address || x.1 != port);
        }
    }

    fn streamlocal_forward(&mut self, socket_path: String, reply: &mut Option<RCCommandReply>) {
        if let Some(session) = self.session.clone() {
            self.queue_forward_request(
                async move { session.streamlocal_forward(socket_path).await },
                reply,
            );
        } else {
            self.pending_streamlocal_forwards.push(socket_path);
        }
    }

    fn cancel_streamlocal_forward(
        &mut self,
        socket_path: String,
        reply: &mut Option<RCCommandReply>,
    ) {
        if let Some(session) = self.session.clone() {
            self.queue_forward_request(
                async move { session.cancel_streamlocal_forward(socket_path).await },
                reply,
            );
        } else {
            self.pending_streamlocal_forwards
                .retain(|x| x != &socket_path);
        }
    }

    async fn disconnect(&mut self) {
        if let Some(attempt) = self.connecting.take() {
            info!("Abort requested");
            attempt.abort();
            let _ = self
                .tx
                .send(RCEvent::ConnectionError(ConnectionError::Aborted))
                .await;
            self.set_disconnected().await;
        } else if let Some(session) = &mut self.session {
            let _ = session
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await;
            self.set_disconnected().await;
        }
    }

    async fn _on_disconnect(&mut self) {
        self.set_disconnected().await;
    }
}

/// Send forwarding requests to the target one at a time, so a cancel cannot
/// overtake its forward. The target can take arbitrarily long to answer, and
/// the command loop cannot wait for it: the loop also passes channel data
async fn run_forward_requests(
    mut requests: UnboundedReceiver<ForwardRequest>,
    inner_event_tx: UnboundedSender<InnerEvent>,
) -> Result<(), SshClientError> {
    while let Some((request, reply)) = requests.recv().await {
        let result = request.await.map_err(SshClientError::from);
        match reply {
            Some(reply) => {
                let _ = reply.send(result);
            }
            None => {
                if let Err(error) = result {
                    let _ = inner_event_tx.send(InnerEvent::ForwardFailed(error));
                }
            }
        }
    }
    Ok(())
}

impl Drop for RemoteClient {
    fn drop(&mut self) {
        if let Some(attempt) = self.connecting.take() {
            attempt.abort();
        }
        for task in self.child_tasks.drain(..) {
            task.abort();
        }
        info!("Closed connection");
        debug!("Dropped");
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use uuid::Uuid;
    use warpgate_common::{SshCryptoLevel, TargetId, UserFacingReason};

    use super::{ConnectionError, preferred_algos, resolve_chain_ids};

    fn target_id() -> TargetId {
        TargetId(Uuid::new_v4())
    }

    #[test]
    fn each_level_only_adds_to_the_stricter_one() {
        let post_quantum = preferred_algos(SshCryptoLevel::PostQuantumOnly);
        let secure = preferred_algos(SshCryptoLevel::Modern);
        let insecure = preferred_algos(SshCryptoLevel::AllowLegacy);
        assert!(secure.kex.starts_with(&post_quantum.kex));
        assert_eq!(secure.key, post_quantum.key);
        assert!(secure.cipher.starts_with(&post_quantum.cipher));
        assert!(!post_quantum.cipher.contains(&russh::cipher::AES_128_CTR));
        assert_eq!(secure.mac, post_quantum.mac);
        assert!(secure.kex.contains(&russh::kex::CURVE25519));
        assert!(secure.kex.contains(&russh::kex::ECDH_SHA2_NISTP256));
        assert!(insecure.kex.starts_with(&secure.kex));
        assert!(insecure.key.starts_with(&secure.key));
        assert!(insecure.cipher.starts_with(&secure.cipher));
        assert!(insecure.mac.starts_with(&secure.mac));
        assert!(insecure.kex.contains(&russh::kex::DH_G1_SHA1));
        assert!(!secure.kex.contains(&russh::kex::DH_G1_SHA1));
        assert!(insecure.mac.contains(&russh::mac::HMAC_SHA1));
    }

    #[test]
    fn post_quantum_only_offers_only_hybrid_key_exchanges() {
        let kex = preferred_algos(SshCryptoLevel::PostQuantumOnly).kex;
        assert!(kex.contains(&russh::kex::MLKEM768X25519_SHA256));
        for name in kex.iter().map(AsRef::as_ref) {
            let hybrid = name.contains("mlkem") || name.contains("sntrup");
            let extension_marker = name.starts_with("ext-info-") || name.starts_with("kex-strict-");
            assert!(hybrid || extension_marker, "{name}");
        }
    }

    #[test]
    fn resolve_chain_ids_returns_ordered_chain() {
        let (a, b, c) = (target_id(), target_id(), target_id());
        let jumps: HashMap<TargetId, Option<TargetId>> =
            HashMap::from([(a, Some(b)), (b, Some(c)), (c, None)]);
        let ids = resolve_chain_ids(a, |id| jumps.get(&id).copied()).unwrap();
        assert_eq!(ids, vec![a, b, c]);
    }

    #[test]
    fn resolve_chain_ids_detects_cycle() {
        let (a, b) = (target_id(), target_id());
        let jumps: HashMap<TargetId, Option<TargetId>> =
            HashMap::from([(a, Some(b)), (b, Some(a))]);
        assert!(resolve_chain_ids(a, |id| jumps.get(&id).copied()).is_err());
    }

    #[test]
    fn resolve_chain_ids_rejects_unresolvable_jump_host() {
        let (a, b) = (target_id(), target_id());
        // `a` jumps through `b`, but `b` resolves to no SSH target.
        let jumps: HashMap<TargetId, Option<TargetId>> = HashMap::from([(a, Some(b))]);
        assert!(resolve_chain_ids(a, |id| jumps.get(&id).copied()).is_err());
    }

    #[test]
    fn locally_refused_certificate_keeps_the_reason_from_the_user() {
        let error = ConnectionError::CertificateRefusedLocally(
            "the certificate names [\"root\", \"admin\"]".into(),
        );
        assert!(!error.user_facing_reason().contains("admin"));
    }

    struct TestHandler;

    impl russh::client::Handler for TestHandler {
        type Error = russh::Error;
    }

    /// Guards russh upgrades against the issue #989 regression; runs no Warpgate code.
    #[tokio::test]
    async fn legacy_ssh_1_99_banner_with_bare_lf_is_accepted() {
        use std::sync::Arc;
        use std::time::Duration;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // https://github.com/warp-tech/warpgate/issues/989
        let (client_io, mut server_io) = tokio::io::duplex(65536);
        let task = tokio::spawn(russh::client::connect_stream(
            Arc::new(russh::client::Config::default()),
            client_io,
            TestHandler,
        ));

        server_io
            .write_all(b"SSH-1.99-OpenSSH_6.0\n")
            .await
            .expect("failed to write the legacy server banner");

        let mut received = Vec::new();
        let id_end = tokio::time::timeout(Duration::from_secs(5), async {
            let mut chunk = [0; 4096];
            loop {
                let count = server_io
                    .read(&mut chunk)
                    .await
                    .expect("failed to read the client identification and KEXINIT");
                assert!(
                    count > 0,
                    "client closed the connection before sending KEXINIT"
                );
                received.extend_from_slice(&chunk[..count]);
                if let Some(position) = received.windows(2).position(|bytes| bytes == b"\r\n") {
                    let id_end = position + 2;
                    if received.len() >= id_end + 6 {
                        break id_end;
                    }
                }
            }
        })
        .await
        .expect("client did not send KEXINIT after the bare-LF SSH-1.99 banner");

        assert!(received[..id_end].starts_with(b"SSH-2.0-"));
        assert_eq!(received[id_end + 5], 20, "expected SSH_MSG_KEXINIT");
        task.abort();
    }
}
