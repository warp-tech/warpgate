use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use anyhow::Result;
use bytes::Bytes;
use futures::{Future, FutureExt};
use russh::keys::{PublicKey, PublicKeyBase64};
use russh::server::ChannelOpenHandle;
use russh::{ChannelId, ChannelOpenFailure, MethodKind, MethodSet, Sig};
use termcolor::Color;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::{Mutex, broadcast, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::*;
use url::Url;
use uuid::Uuid;
use warpgate_common::auth::{
    AuthCredential, AuthResult, AuthSelector, AuthState, AuthStateUserInfo, CredentialKind,
    RememberApprovalBy,
};
use warpgate_common::eventhub::{EventHub, EventSender};
use warpgate_common::helpers::username::username_eq_ci;
use warpgate_common::{
    Secret, TargetOptions, TargetSSHOptions, TargetSessionId, UserFacingReason, UserSessionId,
    WarpgateError,
};
use warpgate_common_http::ext::construct_external_url;
use warpgate_core::approvals::{GateOutcome, GatedConnection};
use warpgate_core::auth::submit_credential;
use warpgate_core::login_protection::FailedAttemptInfo;
use warpgate_core::recordings::{
    ConnectionRecorder, SessionRecordings, TerminalRecorder, TrafficConnectionParams,
    TrafficRecorder,
};
use warpgate_core::{
    AdmittedTarget, ApprovedTarget, AuthorizedIdentity, ConfigProvider, Services,
    TargetAuthorization, TargetSessionStart, WarpgateServerHandle, authorize_and_spend_ticket,
    authorize_for_target, authorize_for_target_by_name,
};
use warpgate_db_entities::Parameters;
use warpgate_db_entities::Parameters::SshHostKeyVerificationMode;

use super::channel_registry::{Channel, ChannelRegistry, DeferredEvent};
use super::channel_writer::ChannelWriter;
use super::client_closer::ClientCloser;
use super::event_intake::EventIntake;
use super::exec_recording::is_scp_transfer;
use super::russh_handler::ServerHandlerEvent;
use super::service_output::ServiceOutput;
use super::session_handle::SessionHandleCommand;
use super::sftp_audit::SftpAuditSubject;
use crate::server::get_allowed_auth_methods;
use crate::server::service_output::{VisualConnectionChainItem, paint_fg};
use crate::server::target_menu::{MenuEvent, spawn_target_menu_loop};
use crate::{
    ChannelOperation, ConnectionError, DirectTCPIPParams, PtyRequest, RCCommand, RCCommandReply,
    RCEvent, RCState, RemoteClient, ResolvedSshChainHost, ServerChannelId, SshClientError,
    SshRecordingMetadata, X11Request, resolve_approved_ssh_chain,
};

const EVENT_QUEUE_CAPACITY: usize = 128;

/// How long a teardown waits for the channel writer's own queue to drain —
/// i.e. for `Handle::close` to have been *sent* — before giving up on it, and
/// how long a reading client then gets to receive what was sent.
const DISCONNECT_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the session's last message gets ahead of the connection-level
/// disconnect. A client that reads both in one batch acts on the disconnect
/// and exits without printing the message.
const DISCONNECT_NOTICE_GAP: Duration = Duration::from_secs(1);
/// How long the client has to answer a channel open requested by the target.
/// Output deferred on an unanswered open keeps outbound slots from the other
/// channels
const SERVER_CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(60);
/// Channel opens that may be unanswered at once, counted separately for each
/// direction. More are refused. Client opens held while the target session
/// does not exist count as pending: nothing else bounds them, since the menu
/// and the approval wait can last as long as the client keeps them busy
const MAX_PENDING_CHANNEL_OPENS: usize = 64;

#[allow(clippy::large_enum_variant)]
enum TargetSelection {
    None,
    Menu,
    NotFound(String),
    PendingApproval(TargetAuthorization<TargetSSHOptions>),
    /// Held at the administrator gate: the authorization is riding on the
    /// spawned wait, which reports back as [`Event::AdminApprovalResolved`].
    /// Being a selection state is what makes the claim exclusive — a re-entry
    /// finds this instead of [`Self::PendingApproval`] and cannot start a
    /// duplicate wait, the same way [`Self::Connected`] cannot re-dial.
    AwaitingApproval,
    /// Carries the capability minted for the target session, so being in this
    /// state means every pre-dial gate ran for exactly the host to be dialed.
    Found(AdmittedTarget<TargetSSHOptions>),
    Connected,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Event {
    Command(SessionHandleCommand),
    ServerHandler(ServerHandlerEvent),
    ConsoleInput(Bytes),
    ServiceOutput(Bytes),
    Client(RCEvent),
    MenuRedraw(u16, u16),
    Menu(MenuEvent),
    /// The target answered a channel open the client asked for
    ClientChannelOpenResult(Uuid, Result<(), SshClientError>),
    /// The client answered a channel open the target asked for
    ServerChannelOpenResult(Uuid, Result<ServerChannelId, russh::Error>),
    AdminApprovalPending,
    AdminApprovalResolved {
        approved: Option<ApprovedTarget<TargetSSHOptions>>,
    },
}

struct PendingKeyboardInteractiveAuth {
    otp_prompt_sent: bool,
    web_approval_retry_count: Option<u8>,
}

enum ProbeState {
    /// New session
    NoAttempt,
    /// Charged with suspicious probing
    Probe {
        username: String,
        method: &'static str,
    },
    /// Vindicated by a successful auth or guilty as charged with a failed login
    Settled,
}

struct CachedSuccessfulTicketAuth {
    ticket: Secret<String>,
    user_info: AuthStateUserInfo,
}

#[derive(Debug, Hash, PartialEq, Eq, Clone)]
pub enum TrafficRecorderKey {
    Tcp(String, u32),
    Socket(String),
}

pub struct ServerSession {
    pub id: UserSessionId,
    user_info: Option<AuthStateUserInfo>,
    /// The sealed account-wide proof from the completed [`AuthState`], for the
    /// menu's re-authorization on selection. Deliberately absent for ticket
    /// sessions: a ticket binds one target and grants no account-wide
    /// authorization, so a ticket session reaching the menu fails closed.
    authorized_identity: Option<AuthorizedIdentity>,
    session_handle: Option<russh::server::Handle>,
    channels: ChannelRegistry,
    /// Client-side events for channel ids no registered channel carries yet.
    /// They can only refer to a server-initiated open whose
    /// [`Event::ServerChannelOpenResult`] hasn't been processed — until it is,
    /// the client id (and thus the owning channel) is unknown, so unlike
    /// target-side events they can't be held on the channel itself.
    deferred_server_events: Vec<ServerHandlerEvent>,
    rc_tx: UnboundedSender<(RCCommand, Option<RCCommandReply>)>,
    rc_abort_tx: UnboundedSender<()>,
    rc_state: RCState,
    remote_address: SocketAddr,
    services: Services,
    server_handle: Arc<Mutex<WarpgateServerHandle>>,
    target: TargetSelection,
    target_session: TargetSessionState,
    hub: EventHub<Event>,
    event_sender: EventSender<Event>,
    intake: EventIntake<Event>,
    service_output: ServiceOutput,
    channel_writer: ChannelWriter,
    /// Cached auth state together with the target name it was created for. The
    /// state's `target_name` is fixed at construction and scopes web approvals,
    /// so it can only be reused for that same target.
    auth_state: Option<(Arc<Mutex<AuthState>>, String)>,
    /// A disconnect event used for the approval waiter
    disconnect_token: CancellationToken,
    keyboard_interactive_state: Option<PendingKeyboardInteractiveAuth>,
    cached_successful_ticket_auth: Option<CachedSuccessfulTicketAuth>,
    allowed_auth_methods: MethodSet,
    /// Track the state of a client snooping around pre-auth
    probe: ProbeState,
    /// Closes the client connection at teardown. Without it the connection
    /// would last until russh's inactivity timer. `None` once used
    client_closer: Option<ClientCloser>,
}

fn session_debug_tag(id: &UserSessionId, remote_address: &SocketAddr) -> String {
    format!("[{id} - {remote_address}]")
}

fn shell_recording_metadata(server_channel_id: ServerChannelId) -> SshRecordingMetadata {
    SshRecordingMetadata::Shell {
        // HACK russh ChannelId is opaque except via Display
        channel: server_channel_id.0.to_string().parse().unwrap_or_default(),
    }
}

fn format_web_auth_instructions(login_url: Option<Url>, identification_string: &str) -> String {
    let spaced_key = identification_string
        .chars()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    let url_line = login_url.map_or_default(|u| format!("{u}\n"));
    format!(
        "-----------------------------------------------------------------------\n\
         Please verify the SSH authentication request in your browser.\n\
         {url_line}\n\
         Make sure you're seeing this security key: {spaced_key}\n\
         -----------------------------------------------------------------------\n"
    )
}

const fn reject_with_allowed_auth_methods(allowed_auth_methods: MethodSet) -> russh::server::Auth {
    russh::server::Auth::Reject {
        proceed_with_methods: Some(allowed_auth_methods),
        partial_success: false,
    }
}

pub(super) type TrafficRecording = (
    TrafficRecorderKey,
    SshRecordingMetadata,
    TrafficConnectionParams,
);

struct PendingDirectOpen {
    channel: ServerChannelId,
    operation: ChannelOperation,
    recording: TrafficRecording,
    open_handle: ChannelOpenHandle,
}

/// Recordings are keyed on the target session id. It does not exist while the
/// target menu is open or an approval is pending. Requests that need it wait
/// in `Awaiting` until `stamp_approved_target`
enum TargetSessionState {
    Awaiting {
        /// Terminal recordings for the menu's shell and for shell/exec
        /// requests made while an approval is pending
        recordings: Vec<(Uuid, SshRecordingMetadata)>,
        /// Port-forward opens. They stay unanswered, so the client cannot
        /// send data that would go unrecorded. Dropping a handle rejects its
        /// open
        direct_opens: Vec<PendingDirectOpen>,
    },
    Stamped(StampedTargetSession),
}

struct StampedTargetSession {
    id: TargetSessionId,
    sftp_subject: SftpAuditSubject,
    /// Channels open at the same time to the same destination share a
    /// recording. Each channel's `ConnectionRecorder` holds it, so it ends
    /// when the last of them closes
    traffic_recorders: HashMap<TrafficRecorderKey, Weak<TrafficRecorder>>,
}

impl StampedTargetSession {
    fn new(
        id: TargetSessionId,
        user_info: &AuthStateUserInfo,
        target: &warpgate_common::Target,
    ) -> Self {
        Self {
            id,
            sftp_subject: SftpAuditSubject {
                session_id: id.0,
                user_id: user_info.id,
                username: user_info.username.clone(),
                target_id: target.id,
                target_name: target.name.clone(),
                channel: 0,
            },
            traffic_recorders: HashMap::new(),
        }
    }

    /// `None` when recording is disabled
    async fn record_connection(
        &mut self,
        recordings: &SessionRecordings,
        (key, metadata, params): TrafficRecording,
    ) -> Result<Option<ConnectionRecorder>> {
        let recorder =
            if let Some(recorder) = self.traffic_recorders.get(&key).and_then(Weak::upgrade) {
                recorder
            } else {
                let Some(recorder) = recordings.start(&self.id, metadata).await? else {
                    return Ok(None);
                };
                let recorder = Arc::new(recorder);
                self.traffic_recorders
                    .retain(|_, recorder| recorder.strong_count() > 0);
                self.traffic_recorders
                    .insert(key, Arc::downgrade(&recorder));
                recorder
            };
        let mut connection = recorder.connection(params);
        connection.write_connection_setup().await?;
        Ok(Some(connection))
    }
}

impl std::fmt::Debug for ServerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", session_debug_tag(&self.id, &self.remote_address))
    }
}

impl ServerSession {
    pub async fn start(
        remote_address: SocketAddr,
        services: &Services,
        server_handle: Arc<Mutex<WarpgateServerHandle>>,
        mut session_handle_rx: UnboundedReceiver<SessionHandleCommand>,
        mut handler_event_rx: UnboundedReceiver<ServerHandlerEvent>,
        client_closer: ClientCloser,
    ) -> Result<impl Future<Output = Result<()>> + use<>> {
        let id = server_handle.lock().await.user_session_id();

        let span_ = info_span!("SSH", session=%id);
        let _enter = span_.enter();

        let mut rc_handles = RemoteClient::create(id, services.clone())?;

        let (hub, event_sender) = EventHub::setup(EVENT_QUEUE_CAPACITY);
        let control_events = hub
            .subscribe(|e| !matches!(e, Event::ConsoleInput(_) | Event::Client(_)))
            .await;
        let target_events = hub.subscribe(|e| matches!(e, Event::Client(_))).await;
        let channel_writer = ChannelWriter::new();
        let intake = EventIntake::new(control_events, target_events, channel_writer.data_slots());

        let mut this = Self {
            id,
            user_info: None,
            authorized_identity: None,
            session_handle: None,
            channels: ChannelRegistry::new(),
            deferred_server_events: vec![],
            rc_tx: rc_handles.command_tx.clone(),
            rc_abort_tx: rc_handles.abort_tx,
            rc_state: RCState::NotInitialized,
            remote_address,
            services: services.clone(),
            server_handle,
            target: TargetSelection::None,
            target_session: TargetSessionState::Awaiting {
                recordings: vec![],
                direct_opens: vec![],
            },
            hub,
            event_sender: event_sender.clone(),
            intake,
            service_output: ServiceOutput::new(),
            channel_writer,
            auth_state: None,
            disconnect_token: CancellationToken::new(),
            keyboard_interactive_state: None,
            cached_successful_ticket_auth: None,
            allowed_auth_methods: get_allowed_auth_methods(services).await?,
            probe: ProbeState::NoAttempt,
            client_closer: Some(client_closer),
        };

        let mut so_rx = this.service_output.subscribe();
        let so_sender = event_sender.clone();
        tokio::spawn(async move {
            loop {
                match so_rx.recv().await {
                    Ok(data) => {
                        if so_sender
                            .send_once(Event::ServiceOutput(data))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                    Err(_) => (),
                }
            }
        });

        let name = format!("SSH {id} session control");
        tokio::task::Builder::new().name(&name).spawn({
            let sender = event_sender.clone();
            let disconnect_token = this.disconnect_token.clone();
            async move {
                while let Some(command) = session_handle_rx.recv().await {
                    if matches!(command, SessionHandleCommand::Close) {
                        disconnect_token.cancel();
                    }
                    if sender.send_once(Event::Command(command)).await.is_err() {
                        break;
                    }
                }
                disconnect_token.cancel();
            }
        })?;

        let name = format!("SSH {id} client events");
        tokio::task::Builder::new().name(&name).spawn({
            let sender = event_sender.clone();
            async move {
                while let Some(e) = rc_handles.event_rx.recv().await {
                    if sender.send_once(Event::Client(e)).await.is_err() {
                        break;
                    }
                }
            }
        })?;

        let name = format!("SSH {id} server handler events");
        tokio::task::Builder::new().name(&name).spawn({
            let sender: EventSender<Event> = event_sender.clone();
            let disconnect_token = this.disconnect_token.clone();
            async move {
                while let Some(e) = handler_event_rx.recv().await {
                    if matches!(e, ServerHandlerEvent::Disconnect) {
                        disconnect_token.cancel();
                    }
                    if sender.send_once(Event::ServerHandler(e)).await.is_err() {
                        break;
                    }
                }
                disconnect_token.cancel();
            }
        })?;

        let inactivity_timeout = services.config.lock().await.store.ssh.inactivity_timeout;

        Ok(async move {
            let result = loop {
                let inactivity_timeout = if matches!(this.target, TargetSelection::AwaitingApproval)
                {
                    // Session waiting for approval will produce no events either way
                    // and we don't want to kill it
                    None
                } else {
                    Some(inactivity_timeout)
                };
                let next_event_fut = this.intake.next();
                let next_event = match inactivity_timeout {
                    Some(timeout) => tokio::time::timeout(timeout, next_event_fut).await,
                    None => Ok(next_event_fut.await),
                };
                match next_event {
                    Ok(Some(event)) => {
                        if let Err(error) = this.handle_event(event).await {
                            break Err(error);
                        }
                    }
                    Ok(None) => break Ok(()),
                    Err(_) => {
                        info!("Closing the session due to inactivity");
                        let _ = this.emit_service_message("Closing the session due to inactivity");
                        this.request_disconnect();
                        this.disconnect_server().await;
                        break Ok(());
                    }
                }
            };
            debug!("No more events");
            this.settle_failed_probe().await;
            result?;
            Ok::<_, anyhow::Error>(())
        })
    }

    /// Based on the global params (#1957)
    fn supported_credential_kinds(&self) -> Vec<CredentialKind> {
        let mut kinds = vec![];
        if self.allowed_auth_methods.contains(&MethodKind::Password) {
            kinds.push(CredentialKind::Password);
        }
        if self.allowed_auth_methods.contains(&MethodKind::PublicKey) {
            kinds.push(CredentialKind::PublicKey);
        }
        if self
            .allowed_auth_methods
            .contains(&MethodKind::KeyboardInteractive)
        {
            kinds.push(CredentialKind::Totp);
            kinds.push(CredentialKind::WebUserApproval);
        }
        kinds
    }

    /// `rate_limit_credential_type` is forwarded to `Services::create_auth_state`
    /// so an unknown username is recorded as a failed attempt for IP blocking —
    /// `None` for benign contexts (public-key offers) that must not be counted.
    async fn get_auth_state(
        &mut self,
        username: &str,
        target_name: &str,
        rate_limit_credential_type: Option<&str>,
    ) -> Result<Arc<Mutex<AuthState>>, WarpgateError> {
        // The cached state may only be reused for the same username *and* the
        // same target: its `target_name` scopes web approvals, so switching
        // targets on one connection must not carry over the previous target's
        // approval.
        if let Some((state, cached_target)) = &self.auth_state
            && cached_target == target_name
            && username_eq_ci(&state.lock().await.user_info().username, username)
        {
            return Ok(state.clone());
        }

        let state = self
            .services
            .create_auth_state(
                &self.id,
                username,
                crate::PROTOCOL_NAME,
                target_name,
                &self.supported_credential_kinds(),
                Some(self.remote_address.ip()),
                rate_limit_credential_type,
            )
            .await?;
        self.auth_state = Some((state.clone(), target_name.to_string()));
        Ok(state)
    }

    /// SSH counts only password/OTP guesses toward rate-limiting — public-key
    /// offers legitimately fail as clients try each agent key in turn, so they
    /// aren't counted as brute-force attempts.
    const fn rate_limited_credential_type(credential: &AuthCredential) -> Option<&'static str> {
        match credential {
            AuthCredential::Password(_) => Some("password"),
            AuthCredential::Otp(_) => Some("otp"),
            _ => None,
        }
    }

    async fn record_failed_login_attempt(&mut self, username: &str, credential_type: &str) {
        self.probe = ProbeState::Settled;
        let _ = self
            .services
            .login_protection
            .record_failed_attempt(FailedAttemptInfo {
                username: username.to_string(),
                remote_ip: self.remote_address.ip(),
                protocol: crate::PROTOCOL_NAME,
                credential_type: credential_type.to_string(),
            })
            .await;
    }

    fn note_probe(&mut self, selector: &AuthSelector, method: &'static str) {
        if let AuthSelector::User { username, .. } = selector
            && !matches!(self.probe, ProbeState::Settled)
        {
            self.probe = ProbeState::Probe {
                username: username.clone(),
                method,
            };
        }
    }

    /// At session end, record a failure if session only did
    /// unsuccessful probes
    async fn settle_failed_probe(&mut self) {
        if self.user_info.is_some() {
            return;
        }
        if let ProbeState::Probe { username, method } = &self.probe {
            let (username, method) = (username.clone(), *method);
            self.record_failed_login_attempt(&username, method).await;
        }
    }

    pub fn make_logging_span(&self) -> tracing::Span {
        let client_ip = self.remote_address.ip().to_string();
        if let Some(user_info) = &self.user_info {
            info_span!("SSH", session=%self.id, session_username=%user_info.username, %client_ip)
        } else {
            info_span!("SSH", session=%self.id, %client_ip)
        }
    }

    fn map_channel(&self, ch: ServerChannelId) -> Result<Uuid, WarpgateError> {
        self.channels
            .uuid_for(ch)
            .ok_or(WarpgateError::InconsistentState(
                "Tried to map unknown channel ID".into(),
            ))
    }

    fn map_channel_reverse(&self, ch: &Uuid) -> Result<ServerChannelId> {
        self.channels
            .get(ch)
            .and_then(Channel::server_id)
            .ok_or_else(|| anyhow::anyhow!("Channel not known"))
    }

    /// The client-facing handle and channel id a target-side channel writes
    /// to. `None` once the client session is gone — everything queued for it
    /// is dropped, so callers just skip the write.
    fn client_channel(&self, channel: &Uuid) -> Result<Option<(russh::server::Handle, ChannelId)>> {
        let server_channel_id = self.map_channel_reverse(channel)?;
        Ok(self
            .session_handle
            .clone()
            .map(|handle| (handle, server_channel_id.0)))
    }

    fn release_held_eof(
        &mut self,
        channel: &Uuid,
        handle: &russh::server::Handle,
        id: ChannelId,
    ) -> Result<()> {
        if self
            .channels
            .get_mut(channel)
            .is_some_and(Channel::release_eof)
        {
            self.channel_writer.eof(handle.clone(), id)?;
        }
        Ok(())
    }

    /// Opens a server->client channel in the background and delivers the
    /// resulting channel id back into the event loop as an event. Awaiting
    /// the client's confirmation inline would deadlock: the russh session
    /// loop might itself be blocked on a handler event that this event loop
    /// hasn't gotten to yet (#1459). The registry entry created here is what
    /// holds the channel's target-side events back until the open resolves.
    fn open_server_channel_in_background(
        &mut self,
        id: Uuid,
        open: impl Future<Output = Result<russh::Channel<russh::server::Msg>, russh::Error>>
        + Send
        + 'static,
    ) {
        if self.channels.pending_server_opens() >= MAX_PENDING_CHANNEL_OPENS {
            warn!(channel=%id, "Too many channel opens awaiting the client, refusing");
            let _ = self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
            return;
        }
        self.channels.begin_server_open(id);
        let sender = self.event_sender.clone();
        tokio::spawn(async move {
            let result = match tokio::time::timeout(SERVER_CHANNEL_OPEN_TIMEOUT, open).await {
                Ok(result) => result.map(|channel| ServerChannelId(channel.id())),
                Err(elapsed) => Err(elapsed.into()),
            };
            let _ = sender
                .send_once(Event::ServerChannelOpenResult(id, result))
                .await;
        });
    }

    /// Opens a target-initiated port forward to the client. The forward is
    /// refused if its traffic cannot be recorded
    async fn open_forwarded_channel(
        &mut self,
        id: Uuid,
        recording: TrafficRecording,
        open: impl Future<Output = Result<russh::Channel<russh::server::Msg>, russh::Error>>
        + Send
        + 'static,
    ) {
        let recorder = match self.record_connection(recording).await {
            Ok(recorder) => recorder,
            Err(error) => {
                error!(channel=%id, ?error, "Refusing a port forward that cannot be recorded");
                let _ = self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
                return;
            }
        };
        self.open_server_channel_in_background(id, open);
        if let Some(channel_state) = self.channels.get_mut(&id) {
            channel_state.traffic_recorder = recorder;
        }
    }

    /// `None` when recording is disabled. On an error the connection must
    /// not be forwarded
    async fn record_connection(
        &mut self,
        recording: TrafficRecording,
    ) -> Result<Option<ConnectionRecorder>> {
        let TargetSessionState::Stamped(session) = &mut self.target_session else {
            anyhow::bail!("No target session to record a port forward under");
        };
        session
            .record_connection(&self.services.recordings, recording)
            .await
    }

    pub fn emit_pty_output(&self, data: &[u8]) -> Result<()> {
        let channels = self
            .channels
            .values()
            .filter(|c| c.has_pty())
            .filter_map(Channel::server_id)
            .collect::<Vec<_>>();
        for channel in channels {
            if let Some(session) = self.session_handle.clone() {
                self.channel_writer.write(session, channel.0, data, None)?;
            }
        }
        Ok(())
    }

    pub fn emit_service_message(&self, msg: &str) -> Result<()> {
        debug!("Service message: {}", msg);

        let _ = self.emit_pty_output(self.service_output.erase_display().as_bytes());
        let output = format!(
            "{} {}\r\n",
            paint_fg(Color::Blue, false, "● Warpgate:"),
            msg.replace('\n', "\r\n")
        );
        self.emit_pty_output(output.as_bytes())
    }

    pub fn emit_pty_error(&self, msg: &str) -> Result<()> {
        if self.service_output.progress_visible() {
            self.service_output.stop_progress();
            let _ = self.emit_pty_output(self.service_output.erase_display().as_bytes());
        }
        let output = format!("{} {msg}\r\n", paint_fg(Color::Red, false, "● Warpgate:"));
        self.emit_pty_output(output.as_bytes())
    }

    async fn fail_on_channel_writer_error(&mut self, error: anyhow::Error) -> Result<()> {
        warn!(?error, "Failed to send SSH channel data");
        self.request_disconnect();
        self.disconnect_server().await;
        Err(error)
    }

    /// A recorded session must not continue unrecorded
    async fn fail_on_recording_error(&mut self, error: anyhow::Error) -> Result<()> {
        error!(?error, "Session recording failed, closing the session");
        let _ = self.emit_pty_error("Session recording failed");
        self.request_disconnect();
        self.disconnect_server().await;
        Err(error)
    }

    /// Start connecting to the target if we aren't already.
    ///
    /// Timing of this call is important because if the client connection is
    /// an interactive session *in principle* (e.g a normal interactive OpenSSH
    /// session but maybe with some port forwards or agent)
    /// Ideally, it needs to be called by the time we already have the interactive
    /// channel open if we will ever have one to prevent bugs like
    /// https://github.com/warp-tech/warpgate/issues/1286
    /// where a PTY channel is required for the host key prompt, but we've connected
    /// faster than the client could open one.
    pub async fn maybe_connect_remote(&mut self) -> Result<()> {
        if self.rc_state != RCState::NotInitialized {
            return Ok(());
        }

        let admitted = match std::mem::replace(&mut self.target, TargetSelection::None) {
            TargetSelection::None => {
                anyhow::bail!("Invalid session state (target not set)")
            }
            TargetSelection::Menu => {
                self.target = TargetSelection::Menu;
                return Ok(());
            }
            TargetSelection::NotFound(name) => {
                self.emit_service_message(&format!("Selected target not found: {name}"))?;
                self.disconnect_server().await;
                anyhow::bail!("Target not found: {name}");
            }
            // Claim the attempt: the gate runs off to the side with the
            // authorization, and the selection state is the claim. Resumes in
            // the `Event::AdminApprovalResolved` handler.
            TargetSelection::PendingApproval(authorization) => {
                self.target = TargetSelection::AwaitingApproval;
                self.spawn_admin_approval_gate(authorization);
                return Ok(());
            }
            // Nothing to dial while the gate holds the session.
            TargetSelection::AwaitingApproval => {
                self.target = TargetSelection::AwaitingApproval;
                return Ok(());
            }
            TargetSelection::Found(admitted) => admitted,
            TargetSelection::Connected => {
                self.target = TargetSelection::Connected;
                return Ok(());
            }
        };

        self.connect_remote(admitted).await?;
        self.target = TargetSelection::Connected;
        Ok(())
    }

    /// Wait for approval in a background task, report back via Event::AdminApprovalResolved
    fn spawn_admin_approval_gate(&self, authorization: TargetAuthorization<TargetSSHOptions>) {
        let services = self.services.clone();
        let session_id = self.id;
        let remote_ip = self.remote_address.ip();
        let cancel = self.disconnect_token.clone();
        let event_sender = self.event_sender.clone();
        let notify_sender = self.event_sender.clone();
        let auth_state = self.auth_state.as_ref().map(|(state, _)| state.clone());

        tokio::spawn(async move {
            let credentials = match auth_state {
                Some(state) => state.lock().await.remembered_by(),
                None => RememberApprovalBy::Nothing,
            };
            let gate = services.require_admin_approval(
                authorization,
                session_id,
                GatedConnection {
                    remote_ip: Some(remote_ip),
                    credentials,
                },
                || async move {
                    let _ = notify_sender.send_once(Event::AdminApprovalPending).await;
                    Ok::<_, WarpgateError>(())
                },
            );

            let approved = tokio::select! {
                () = cancel.cancelled() => None,
                outcome = gate => outcome.map_or_else(
                    |error| {
                        error!(%error, "Failed to hold the session for administrator approval");
                        None
                    },
                    GateOutcome::approved,
                ),
            };
            let _ = event_sender
                .send_once(Event::AdminApprovalResolved { approved })
                .await;
        });
    }

    /// The dial consumes the capability minted when the target session started.
    async fn connect_remote(&mut self, admitted: AdmittedTarget<TargetSSHOptions>) -> Result<()> {
        let ssh_chain = resolve_approved_ssh_chain(&self.services, admitted).await?;

        let visual_chain = self.make_visual_connection_chain(&ssh_chain[..]).await?;
        self.rc_state = RCState::Connecting;
        self.send_command(RCCommand::Connect(
            ssh_chain.into_iter().map(|x| x.ssh_options).collect(),
        ))
        .map_err(|_| anyhow::anyhow!("cannot send command"))?;
        self.emit_pty_output(b"\r\n")?;
        self.service_output.start_progress(visual_chain).await;
        Ok(())
    }

    async fn make_visual_connection_chain(
        &self,
        ssh_chain: &[ResolvedSshChainHost],
    ) -> Result<Vec<VisualConnectionChainItem>, WarpgateError> {
        let maybe_ext_url =
            construct_external_url(None, &*self.services.config.lock().await, None).await;
        let warpgate_item = match maybe_ext_url {
            Ok(url) => VisualConnectionChainItem::Link {
                text: "Warpgate".into(),
                url: url.to_string(),
            },
            Err(_) => VisualConnectionChainItem::Text("Warpgate".into()),
        };

        let mut display = vec![VisualConnectionChainItem::Text("You".into()), warpgate_item];
        display.extend(
            ssh_chain
                .iter()
                .map(|host| VisualConnectionChainItem::Text(host.name.clone())),
        );

        Ok(display)
    }

    async fn handle_menu_event(&mut self, action: MenuEvent) -> Result<()> {
        if !matches!(self.target, TargetSelection::Menu) {
            return Ok(());
        }
        match action {
            MenuEvent::Render(data) => {
                self.emit_pty_output(&data)?;
            }
            MenuEvent::Abort => {
                self.emit_service_message("Session closed")?;
                self.request_disconnect();
                self.disconnect_server().await;
            }
            MenuEvent::Selected(target_id) => {
                // The proof stored when the login's auth state was accepted;
                // absent for ticket sessions, which never reach the menu.
                let identity =
                    self.authorized_identity
                        .clone()
                        .ok_or(WarpgateError::InconsistentState(
                            "No authorized identity".into(),
                        ))?;
                // The menu may have been open for a long time: role, approval
                // requirement, connection options or the target's very
                // existence may have changed since, so authorize the current row.
                let config_provider = self.services.config_provider.as_ref();
                let authorization = match config_provider.get_target_by_id(target_id).await? {
                    Some(target) => authorize_for_target(config_provider, &identity, target)
                        .await?
                        .and_then(|a| a.narrow::<TargetSSHOptions>().ok()),
                    None => None,
                };
                let Some(authorization) = authorization else {
                    warn!(
                        "Target {} not authorized for user {}",
                        target_id, identity.username
                    );
                    self.emit_service_message("Access denied")?;
                    self.request_disconnect();
                    self.disconnect_server().await;
                    return Ok(());
                };
                let started = self
                    .server_handle
                    .lock()
                    .await
                    .start_target_session(authorization)
                    .await?;
                match started {
                    TargetSessionStart::Started(admitted) => {
                        self.stamp_approved_target(admitted).await?;
                    }
                    TargetSessionStart::NeedsApproval(authorization) => {
                        self.target = TargetSelection::PendingApproval(authorization);
                    }
                }
                // clear screen ; cursor to 1;1
                self.emit_pty_output(b"\x1b[2J\x1b[H")?;
                self.maybe_connect_remote().await?;
            }
        }

        Ok(())
    }

    fn handle_event<'a>(
        &'a mut self,
        event: Event,
    ) -> Pin<Box<dyn Future<Output = Result<(), WarpgateError>> + Send + 'a>> {
        async move {
            match event {
                Event::Client(RCEvent::Done) => Err(WarpgateError::SessionEnd)?,
                Event::ServerHandler(ServerHandlerEvent::Disconnect) => {
                    Err(WarpgateError::SessionEnd)?;
                }
                Event::Client(e) => {
                    let e = if let Some(ch) = e.channel()
                        && let Some(channel) = self.channels.get_mut(&ch)
                    {
                        match channel.try_defer(e, || self.intake.take_slot()) {
                            Ok(()) => {
                                debug!(channel=%ch, "Deferring event until the channel open resolves");
                                return Ok(());
                            }
                            Err(e) => e,
                        }
                    } else {
                        e
                    };
                    debug!(event=?e, "Event");
                    let span = self.make_logging_span();
                    if let Err(err) = self.handle_remote_event(e).instrument(span).await {
                        error!("Client event handler error: {:?}", err);
                        // break;
                    }
                }
                Event::ServerHandler(e) => {
                    // An event for a channel id no registered channel carries can
                    // only refer to a pending server-initiated open: the client
                    // learns of such channels no earlier than from the confirmation
                    // that resolves the open. Without any open in flight an unknown
                    // id is simply bogus and is left to the handler to reject.
                    if let Some(ch) = e.existing_channel()
                        && self.channels.uuid_for(ch).is_none()
                        && self.channels.pending_server_opens() > 0
                    {
                        debug!(channel=%ch.0, event=?e, "Deferring event until the channel open resolves");
                        self.deferred_server_events.push(e);
                        return Ok(());
                    }
                    let span = self.make_logging_span();
                    if let Err(err) = self.handle_server_handler_event(e).instrument(span).await {
                        error!("Server event handler error: {:?}", err);
                        // break;
                    }
                }
                Event::Command(command) => {
                    debug!(?command, "Session control");
                    if let Err(err) = self.handle_session_control(command).await {
                        error!("Command handler error: {:?}", err);
                        // break;
                    }
                }
                Event::ServiceOutput(data) => {
                    if let Some(frame) = self.service_output.take_frame(&data) {
                        let _ = self.emit_pty_output(&frame);
                    }
                }
                Event::Menu(action) => {
                    if let Err(err) = self.handle_menu_event(action).await {
                        error!(?err, "Menu loop action handler error");
                    }
                }
                Event::AdminApprovalPending => {
                    self.emit_service_message(
                        "Waiting for an administrator to approve this session...",
                    )?;
                }
                Event::AdminApprovalResolved { approved } => {
                    if !matches!(self.target, TargetSelection::AwaitingApproval) {
                        // The user has aborted the wait by now
                        return Ok(());
                    }
                    self.target = TargetSelection::None;
                    let Some(approved) = approved else {
                        self.emit_service_message("Session was not approved by an administrator")?;
                        self.request_disconnect();
                        self.disconnect_server().await;
                        return Ok(());
                    };
                    let admitted = self
                        .server_handle
                        .lock()
                        .await
                        .register_approved_target_session(approved)
                        .await?;

                    self.stamp_approved_target(admitted).await?;
                    self.maybe_connect_remote().await?;
                }
                Event::ClientChannelOpenResult(id, result) => {
                    let span = self.make_logging_span();
                    self.finish_client_channel_open(id, result)
                        .instrument(span)
                        .await?;
                }
                Event::ServerChannelOpenResult(id, result) => {
                    match result {
                        Ok(server_channel_id) => {
                            if let Some(deferred) =
                                self.channels.confirm_server_open(id, server_channel_id)
                            {
                                self.replay_deferred(deferred).await?;
                            } else {
                                debug!(channel=%id, "Open resolved for an already-closed channel");
                                self.replay_deferred_server_events().await?;
                            }
                        }
                        Err(error) => {
                            warn!(channel=%id, ?error, "Failed to open a channel to the client");
                            // Tear the entry down now — its deferred events die
                            // with the open they were waiting on, and the
                            // target's eventual Close reply must find no
                            // Opening entry to be deferred onto.
                            self.channels.close(id);
                            let _ =
                                self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
                            self.replay_deferred_server_events().await?;
                        }
                    }
                }
                Event::MenuRedraw(_, _) | Event::ConsoleInput(_) => (),
            }
            Ok(())
        }
        .boxed()
    }

    async fn stamp_approved_target(
        &mut self,
        admitted: AdmittedTarget<TargetSSHOptions>,
    ) -> Result<()> {
        // Only an admitted capability supplies target identity, never the
        // pending selection or approval request. Keep it after connect_remote
        // consumes the capability and changes TargetSelection to Connected.
        let stamped =
            StampedTargetSession::new(admitted.id(), admitted.user_info(), admitted.target());
        for channel in self.channels.values_mut() {
            channel.bind_sftp_subject(stamped.sftp_subject.clone());
        }
        let awaiting = std::mem::replace(
            &mut self.target_session,
            TargetSessionState::Stamped(stamped),
        );
        self.target = TargetSelection::Found(admitted);
        let TargetSessionState::Awaiting {
            recordings,
            direct_opens,
        } = awaiting
        else {
            return Ok(());
        };
        for (channel_id, metadata) in recordings {
            self.start_terminal_recording(channel_id, metadata).await?;
        }
        for open in direct_opens {
            self._channel_open(
                open.channel,
                open.operation,
                Some(open.recording),
                open.open_handle,
            );
        }
        Ok(())
    }

    /// Re-dispatch everything held back while a channel's open was in flight.
    /// Events whose channel is still opening are deferred again by
    /// [`Self::handle_event`], so overlapping opens replay safely
    async fn replay_deferred(&mut self, deferred: Vec<DeferredEvent>) -> Result<(), WarpgateError> {
        for (event, slot) in deferred {
            if let Some(slot) = slot {
                self.intake.restore_slot(slot);
            }
            self.handle_event(Event::Client(event)).await?;
        }
        self.replay_deferred_server_events().await
    }

    async fn replay_deferred_server_events(&mut self) -> Result<(), WarpgateError> {
        for event in std::mem::take(&mut self.deferred_server_events) {
            self.handle_event(Event::ServerHandler(event)).await?;
        }
        Ok(())
    }

    async fn start_target_selection_menu(&self, channel_id: Uuid) -> Result<()> {
        let menu_event_subscription = self
            .hub
            .subscribe(|e| matches!(e, Event::MenuRedraw(_, _) | Event::ConsoleInput(_)))
            .await;

        let user_info = self
            .user_info
            .as_ref()
            .ok_or(WarpgateError::InconsistentState("No username".into()))?;
        let username = user_info.username.as_str();

        let authorized_ids = self
            .services
            .config_provider
            .authorized_target_ids(user_info.id)
            .await?;

        let mut authorized_targets = self
            .services
            .config_provider
            .list_targets()
            .await?
            .into_iter()
            .filter(|target| authorized_ids.contains(&target.id))
            .filter_map(|target| match target.options.clone() {
                TargetOptions::Ssh(mut options) => {
                    if options.username.is_empty() {
                        options.username = username.to_string();
                    }
                    Some((target, options))
                }
                _ => None,
            })
            .collect::<Vec<_>>();

        authorized_targets.sort_by(|(left, _), (right, _)| left.name.cmp(&right.name));

        let (terminal_width, terminal_height) = self
            .channels
            .get(&channel_id)
            .and_then(|c| c.pty_size.as_ref())
            .map_or((220, 24), PtyRequest::screen_size);

        spawn_target_menu_loop(
            self.id,
            username.to_string(),
            authorized_targets,
            menu_event_subscription,
            self.event_sender.clone(),
            terminal_width,
            terminal_height,
        )?;
        Ok(())
    }

    async fn maybe_start_target_selection_menu(&self, channel_id: Uuid) -> Result<()> {
        if matches!(self.target, TargetSelection::Menu)
            && self.channels.get(&channel_id).is_some_and(Channel::has_pty)
        {
            self.start_target_selection_menu(channel_id).await?;
        }

        Ok(())
    }

    async fn handle_server_handler_event(&mut self, event: ServerHandlerEvent) -> Result<()> {
        match event {
            ServerHandlerEvent::Authenticated(handle) => {
                self.session_handle = Some(handle.0);
            }

            ServerHandlerEvent::ChannelOpenSession(server_channel_id, reply) => {
                if !self.admit_client_open(server_channel_id) {
                    return Ok(());
                }
                info!(channel=%server_channel_id.0, "Opening session channel");
                self._channel_open(
                    server_channel_id,
                    ChannelOperation::OpenShell,
                    None,
                    reply.0,
                );
            }

            ServerHandlerEvent::SubsystemRequest(server_channel_id, name, reply) => {
                let accepted = self
                    ._channel_subsystem_request(server_channel_id, name)
                    .await?;
                let _ = reply.send(accepted);
            }

            ServerHandlerEvent::PtyRequest(server_channel_id, request, reply) => {
                let channel_id = self.map_channel(server_channel_id)?;
                let Some(channel_state) = self.channels.get_mut(&channel_id) else {
                    return Err(WarpgateError::InconsistentState(
                        "PTY requested for a channel that was never opened".into(),
                    )
                    .into());
                };
                channel_state.pty_size = Some(request.clone());
                if let Err(error) = channel_state.audit.on_resize(&request).await {
                    return self.fail_on_recording_error(error.into()).await;
                }

                self.send_command(RCCommand::Channel(
                    channel_id,
                    ChannelOperation::RequestPty(request),
                ))?;
                if let Some(channel_state) = self.channels.get_mut(&channel_id) {
                    channel_state.mark_pty();
                }
                let _ = reply.send(());
            }

            ServerHandlerEvent::ShellRequest(server_channel_id, reply) => {
                let channel_id = self.map_channel(server_channel_id)?;
                self.maybe_connect_remote().await?;
                self.maybe_start_target_selection_menu(channel_id).await?;

                self.start_terminal_recording(
                    channel_id,
                    shell_recording_metadata(server_channel_id),
                )
                .await?;
                let _ = self.send_command(RCCommand::Channel(
                    channel_id,
                    ChannelOperation::RequestShell,
                ));
                self.maybe_start_command_detector(channel_id);

                info!(%channel_id, "Opening shell");

                let _ = reply.send(true);
            }

            ServerHandlerEvent::AuthPublicKey(username, key, reply) => {
                let _ = reply.send(self._auth_publickey(username, key).await);
            }

            ServerHandlerEvent::AuthPublicKeyOffer(username, key, reply) => {
                let _ = reply.send(self._auth_publickey_offer(username, key).await);
            }

            ServerHandlerEvent::AuthPassword(username, password, reply) => {
                let _ = reply.send(self._auth_password(username, password).await);
            }

            ServerHandlerEvent::AuthKeyboardInteractive(username, responses, reply) => {
                let _ = reply.send(self._auth_keyboard_interactive(username, responses).await?);
            }

            ServerHandlerEvent::Data(channel, data, reply) => {
                self._data(channel, data).await?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::ExtendedData(channel, data, code, reply) => {
                self._extended_data(channel, code, data)?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::ChannelClose(channel, reply) => {
                self._channel_close(channel)?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::ChannelEof(channel, reply) => {
                self._channel_eof(channel)?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::WindowChangeRequest(channel, request, reply) => {
                self._window_change_request(channel, request).await?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::Signal(channel, signal, reply) => {
                self._channel_signal(channel, signal)?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::ExecRequest(channel, data, reply) => {
                self._channel_exec_request(channel, data).await?;
                let _ = reply.send(true);
            }

            ServerHandlerEvent::ChannelOpenDirectTcpIp(channel, params, reply) => {
                self._channel_open_direct_tcpip(channel, params, reply.0)
                    .await;
            }

            ServerHandlerEvent::ChannelOpenDirectStreamlocal(channel, path, reply) => {
                self._channel_open_direct_streamlocal(channel, path, reply.0)
                    .await;
            }

            ServerHandlerEvent::EnvRequest(channel, name, value, reply) => {
                self._channel_env_request(channel, name, value)?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::X11Request(channel, request, reply) => {
                self._channel_x11_request(channel, request).await?;
                let _ = reply.send(());
            }

            ServerHandlerEvent::TcpIpForward(address, port, reply) => {
                self._tcpip_forward(address, port, reply).await;
            }

            ServerHandlerEvent::CancelTcpIpForward(address, port, reply) => {
                self._cancel_tcpip_forward(address, port, reply);
            }

            ServerHandlerEvent::StreamlocalForward(socket_path, reply) => {
                self._streamlocal_forward(socket_path, reply).await;
            }

            ServerHandlerEvent::CancelStreamlocalForward(socket_path, reply) => {
                self._cancel_streamlocal_forward(socket_path, reply);
            }

            ServerHandlerEvent::AgentForward(channel, reply) => {
                self._agent_forward(channel)?;
                let _ = reply.send(true);
            }

            ServerHandlerEvent::Disconnect => (),
        }

        Ok(())
    }

    pub async fn handle_session_control(&mut self, command: SessionHandleCommand) -> Result<()> {
        match command {
            SessionHandleCommand::Close => {
                let _ = self.emit_service_message("Session closed by admin");
                info!("Session closed by admin");
                self.request_disconnect();
                self.disconnect_server().await;
            }
        }
        Ok(())
    }

    pub async fn handle_remote_event(&mut self, event: RCEvent) -> Result<()> {
        match event {
            RCEvent::HopConnected => {
                self.service_output.notify_hop_connected().await;
            }
            RCEvent::State(state) => {
                self.rc_state = state;
                match &self.rc_state {
                    RCState::Connected => {
                        let msg = self
                            .service_output
                            .render_final_success_static_frame()
                            .await;
                        let _ = self.emit_pty_output(msg.as_bytes());
                    }
                    RCState::Disconnected => {
                        self.service_output.stop_progress();
                        self.disconnect_server().await;
                    }
                    _ => {}
                }
            }
            RCEvent::ConnectionError(error) => {
                self.service_output.stop_progress();

                match error {
                    ConnectionError::HostKeyMismatch {
                        received_key_type,
                        received_key_base64,
                        known_key_type,
                        known_key_base64,
                    } => {
                        let _ = self.emit_pty_error("Host key doesn't match the stored one.");
                        let msg = format!(
                            concat!("Stored key   ({}): {}\n", "Received key ({}): {}",),
                            known_key_type,
                            known_key_base64,
                            received_key_type,
                            received_key_base64
                        );
                        self.emit_service_message(&msg)?;
                        self.emit_service_message(
                            "If you know that the key is correct (e.g. it has been changed),",
                        )?;
                        self.emit_service_message(
                            "you can remove the old key in the Warpgate management UI and try again",
                        )?;
                    }
                    ConnectionError::Authentication => {
                        let _ = self.emit_pty_error(
                            "SSH target rejected Warpgate's authentication request",
                        );
                    }
                    error => {
                        let _ = self.emit_pty_error(&format!(
                            "Target connection failed: {}",
                            error.user_facing_reason()
                        ));
                    }
                }
            }
            RCEvent::Error(e) => {
                self.service_output.stop_progress();
                let _ = self.emit_pty_error(&format!("Error: {}", e.user_facing_reason()));
                self.disconnect_server().await;
            }
            RCEvent::Output(channel, data) => {
                if let Some(channel_state) = self.channels.get_mut(&channel)
                    && let Err(error) = channel_state.record_output(&data).await
                {
                    return self.fail_on_recording_error(error).await;
                }

                let slot = self.intake.take_slot();
                if let Some((handle, id)) = self.client_channel(&channel)?
                    && let Err(error) = self.channel_writer.write(handle, id, data, slot)
                {
                    return self.fail_on_channel_writer_error(error).await;
                }
            }
            RCEvent::Close(channel) => {
                match self.client_channel(&channel) {
                    Ok(Some((handle, id))) => {
                        self.release_held_eof(&channel, &handle, id)?;
                        self.channel_writer.close(handle, id)?;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        // Not necessarily a bug: this is reached from both
                        // sides, so the client half may have closed first.
                        debug!(%channel, ?error, "Target closed a channel already gone from the registry");
                    }
                }
                self.channels.close(channel);
            }
            RCEvent::Eof(channel) => {
                let held = self
                    .channels
                    .get_mut(&channel)
                    .is_some_and(Channel::hold_eof);
                if !held && let Some((handle, id)) = self.client_channel(&channel)? {
                    self.channel_writer.eof(handle, id)?;
                }
            }
            RCEvent::ExitStatus(channel, code) => {
                if let Some((handle, id)) = self.client_channel(&channel)? {
                    self.channel_writer.exit_status(handle.clone(), id, code)?;
                    self.release_held_eof(&channel, &handle, id)?;
                }
            }
            RCEvent::ExitSignal {
                channel,
                signal_name,
                core_dumped,
                error_message,
                lang_tag,
            } => {
                if let Some((handle, id)) = self.client_channel(&channel)? {
                    self.channel_writer.exit_signal(
                        handle.clone(),
                        id,
                        signal_name,
                        core_dumped,
                        error_message,
                        lang_tag,
                    )?;
                    self.release_held_eof(&channel, &handle, id)?;
                }
            }
            RCEvent::ExtendedData { channel, data, ext } => {
                if let Some(channel_state) = self.channels.get_mut(&channel)
                    && let Err(error) = channel_state.audit.on_error_output(&data).await
                {
                    return self.fail_on_recording_error(error.into()).await;
                }
                let slot = self.intake.take_slot();
                if let Some((handle, id)) = self.client_channel(&channel)?
                    && let Err(error) = self
                        .channel_writer
                        .write_extended(handle, id, ext, data, slot)
                {
                    return self.fail_on_channel_writer_error(error).await;
                }
            }
            RCEvent::Done | RCEvent::HostKeyReceived(..) => {}
            RCEvent::HostKeyUnknown(key, _, _, reply) => {
                self.handle_unknown_host_key(key, reply).await?;
            }
            RCEvent::ForwardedTcpIp(id, params) => {
                if let Some(session) = self.session_handle.clone() {
                    #[allow(clippy::unwrap_used)]
                    let recording = (
                        TrafficRecorderKey::Tcp(
                            params.originator_address.clone(),
                            params.originator_port,
                        ),
                        SshRecordingMetadata::ForwardedTcpIp {
                            host: params.originator_address.clone(),
                            port: params.originator_port as u16,
                        },
                        TrafficConnectionParams::Tcp {
                            dst_addr: Ipv4Addr::from_str("2.2.2.2").unwrap(),
                            dst_port: params.connected_port as u16,
                            src_addr: Ipv4Addr::from_str("1.1.1.1").unwrap(),
                            src_port: params.originator_port as u16,
                        },
                    );
                    self.open_forwarded_channel(id, recording, async move {
                        session
                            .channel_open_forwarded_tcpip(
                                params.connected_address,
                                params.connected_port,
                                params.originator_address,
                                params.originator_port,
                            )
                            .await
                    })
                    .await;
                }
            }
            RCEvent::ForwardedStreamlocal(id, params) => {
                if let Some(session) = self.session_handle.clone() {
                    let recording = (
                        TrafficRecorderKey::Socket(params.socket_path.clone()),
                        SshRecordingMetadata::ForwardedSocket {
                            path: params.socket_path.clone(),
                        },
                        TrafficConnectionParams::Socket {
                            socket_path: params.socket_path.clone(),
                        },
                    );
                    self.open_forwarded_channel(id, recording, async move {
                        session
                            .channel_open_forwarded_streamlocal(params.socket_path)
                            .await
                    })
                    .await;
                }
            }
            RCEvent::ForwardedAgent(id) => {
                if let Some(session) = self.session_handle.clone() {
                    self.open_server_channel_in_background(id, async move {
                        session.channel_open_agent().await
                    });
                }
            }
            RCEvent::X11(id, originator_address, originator_port) => {
                if let Some(session) = self.session_handle.clone() {
                    self.open_server_channel_in_background(id, async move {
                        session
                            .channel_open_x11(originator_address, originator_port)
                            .await
                    });
                }
            }
        }
        Ok(())
    }

    async fn handle_unknown_host_key(
        &self,
        key: PublicKey,
        reply: oneshot::Sender<bool>,
    ) -> Result<()> {
        let mode = Parameters::Entity::get(&self.services.db)
            .await?
            .ssh_host_key_verification;

        // `Ignore` never gets here - the key is accepted without a lookup.
        if mode == SshHostKeyVerificationMode::AutoAccept {
            let _ = reply.send(true);
            info!("Accepted untrusted host key (auto-accept is enabled)");
            return Ok(());
        }

        if mode == SshHostKeyVerificationMode::AutoReject {
            let _ = reply.send(false);
            info!("Rejected untrusted host key (auto-reject is enabled)");
            return Ok(());
        }

        self.service_output.stop_progress();

        if !self.channels.values().any(Channel::has_pty) {
            warn!(
                "Target host key is not trusted, but there is no active PTY channel to show the trust prompt on."
            );
            warn!(
                "Connect to this target with an interactive session once to accept the host key."
            );
            self.request_disconnect();
            anyhow::bail!("No PTY channel to show an interactive prompt on")
        }

        self.emit_service_message(&format!(
            "Host key ({}): {}",
            key.algorithm(),
            key.public_key_base64()
        ))?;
        self.emit_service_message(&format!(
            "There is no trusted {} key for this host.",
            key.algorithm()
        ))?;
        self.emit_service_message("Trust this key? (y/n)")?;

        let mut sub = self
            .hub
            .subscribe(|e| matches!(e, Event::ConsoleInput(_)))
            .await;

        let service_output = self.service_output.clone();
        tokio::spawn(async move {
            loop {
                match sub.recv().await {
                    Some(Event::ConsoleInput(data)) => {
                        if &data[..] == b"y" {
                            let _ = reply.send(true);
                            break;
                        } else if &data[..] == b"n" {
                            let _ = reply.send(false);
                            break;
                        }
                    }
                    None => break,
                    _ => (),
                }
            }
            service_output.show_progress();
        });

        Ok(())
    }

    async fn _channel_open_direct_tcpip(
        &mut self,
        channel: ServerChannelId,
        params: DirectTCPIPParams,
        open_handle: ChannelOpenHandle,
    ) {
        info!(%channel, "Opening direct TCP/IP channel from {}:{} to {}:{}", params.originator_address, params.originator_port, params.host_to_connect, params.port_to_connect);
        let key = TrafficRecorderKey::Tcp(params.host_to_connect.clone(), params.port_to_connect);
        let metadata = SshRecordingMetadata::DirectTcpIp {
            host: params.host_to_connect.clone(),
            port: params.port_to_connect as u16,
        };
        #[allow(clippy::unwrap_used)]
        let connection_params = TrafficConnectionParams::Tcp {
            dst_addr: Ipv4Addr::from_str("2.2.2.2").unwrap(),
            dst_port: params.port_to_connect as u16,
            src_addr: Ipv4Addr::from_str("1.1.1.1").unwrap(),
            src_port: params.originator_port as u16,
        };
        self._channel_open_direct(
            channel,
            ChannelOperation::OpenDirectTCPIP(params),
            (key, metadata, connection_params),
            open_handle,
        )
        .await;
    }

    async fn _channel_open_direct_streamlocal(
        &mut self,
        channel: ServerChannelId,
        path: String,
        open_handle: ChannelOpenHandle,
    ) {
        info!(%channel, "Opening direct streamlocal channel to {}", path);
        let key = TrafficRecorderKey::Socket(path.clone());
        let metadata = SshRecordingMetadata::DirectSocket { path: path.clone() };
        let connection_params = TrafficConnectionParams::Socket {
            socket_path: path.clone(),
        };
        self._channel_open_direct(
            channel,
            ChannelOperation::OpenDirectStreamlocal(path),
            (key, metadata, connection_params),
            open_handle,
        )
        .await;
    }

    async fn _channel_open_direct(
        &mut self,
        channel: ServerChannelId,
        operation: ChannelOperation,
        recording: TrafficRecording,
        open_handle: ChannelOpenHandle,
    ) {
        if !self.admit_client_open(channel) {
            return;
        }
        // Unlike a session channel — whose later shell/exec/subsystem request
        // dials the target — a direct channel is the whole interaction, so the
        // connection must be initiated here.
        let _ = self.maybe_connect_remote().await;
        if let TargetSessionState::Awaiting { direct_opens, .. } = &mut self.target_session {
            debug!(%channel, "Holding port forward until the target session starts");
            direct_opens.push(PendingDirectOpen {
                channel,
                operation,
                recording,
                open_handle,
            });
            return;
        }
        self._channel_open(channel, operation, Some(recording), open_handle);
    }

    /// Whether another client channel open may be taken on. A refused open's
    /// handle is dropped by the caller, which rejects it
    fn admit_client_open(&self, channel: ServerChannelId) -> bool {
        let held = match &self.target_session {
            TargetSessionState::Awaiting { direct_opens, .. } => direct_opens.len(),
            TargetSessionState::Stamped(_) => 0,
        };
        if held + self.channels.pending_client_opens() >= MAX_PENDING_CHANNEL_OPENS {
            warn!(%channel, "Too many channel opens awaiting the target, refusing");
            return false;
        }
        true
    }

    /// Forward the client's channel open to the target without waiting for
    /// the answer, which arrives as [`Event::ClientChannelOpenResult`]. A
    /// target answers a port forward only after its own connect attempt, and
    /// the event loop must keep running until then
    fn _channel_open(
        &mut self,
        channel: ServerChannelId,
        operation: ChannelOperation,
        recording: Option<TrafficRecording>,
        open_handle: ChannelOpenHandle,
    ) {
        let session = matches!(operation, ChannelOperation::OpenShell);
        let id = self
            .channels
            .begin_client_open(channel, session, open_handle, recording);
        let sender = self.event_sender.clone();
        self.send_command_with_reply(
            RCCommand::Channel(id, operation),
            move |result| async move {
                let _ = sender
                    .send_once(Event::ClientChannelOpenResult(id, result))
                    .await;
            },
        );
    }

    /// Relay the target's answer to the client's channel open. The session
    /// task sends the confirmation and then replays the deferred target
    /// output, so server-speaks-first bytes never precede
    /// `CHANNEL_OPEN_CONFIRMATION` (#2328)
    async fn finish_client_channel_open(
        &mut self,
        id: Uuid,
        result: Result<(), SshClientError>,
    ) -> Result<(), WarpgateError> {
        match result {
            Ok(()) => {
                // The recorder is attached before the deferred output is
                // replayed, so the target's first bytes are recorded too.
                let recorder = match self.channels.take_pending_recording(id) {
                    Some(recording) => match self.record_connection(recording).await {
                        Ok(recorder) => recorder,
                        Err(error) => {
                            error!(channel=%id, ?error, "Refusing a port forward that cannot be recorded");
                            self.channels
                                .reject_client_open(
                                    id,
                                    ChannelOpenFailure::AdministrativelyProhibited,
                                )
                                .await;
                            let _ =
                                self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
                            return Ok(());
                        }
                    },
                    None => None,
                };
                if let Some(deferred) = self.channels.accept_client_open(id, recorder).await {
                    self.replay_deferred(deferred).await?;
                } else {
                    debug!(channel=%id, "Open resolved for an already-closed channel");
                    let _ = self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
                }
            }
            Err(SshClientError::Russh(russh::Error::ChannelOpenFailure(_))) => {
                self.channels
                    .reject_client_open(id, ChannelOpenFailure::ConnectFailed)
                    .await;
            }
            Err(error) => {
                error!(channel=%id, ?error, "Failed to open a channel to the target");
                self.channels.close(id);
            }
        }
        Ok(())
    }

    async fn _window_change_request(
        &mut self,
        server_channel_id: ServerChannelId,
        request: PtyRequest,
    ) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        let Some(channel_state) = self.channels.get_mut(&channel_id) else {
            return Err(WarpgateError::InconsistentState(
                "Window change for a channel that was never opened".into(),
            )
            .into());
        };
        channel_state.pty_size = Some(request.clone());
        if let Err(error) = channel_state.audit.on_resize(&request).await {
            return self.fail_on_recording_error(error.into()).await;
        }

        if matches!(self.target, TargetSelection::Menu) {
            let (cols, rows) = request.screen_size();
            let _ = self
                .event_sender
                .try_send_once(Event::MenuRedraw(cols, rows))
                .await;
        }

        // Forward the new size even before the target connection is
        // established: the remote client buffers channel operations and
        // replays them in order once connected. Dropping it here leaves the
        // target shell at the size from the original `pty-req`, and clients
        // such as Tabby open the PTY at 80x24 and send their real size right
        // after the shell request (#2777). The same applies while the target
        // selection menu or an approval gate holds the session: the size the
        // client has by then is the one the target must get.
        if self.rc_state == RCState::Disconnected {
            return Ok(());
        }

        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::ResizePty(request),
        ))?;
        Ok(())
    }

    async fn _channel_exec_request(
        &mut self,
        server_channel_id: ServerChannelId,
        data: Bytes,
    ) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        let command = std::str::from_utf8(&data).inspect_err(|_| {
            error!(channel=%channel_id, ?data, "Requested exec - invalid UTF-8");
        })?;
        info!(channel=%channel_id, command=%command, "Exec command");

        let _ = self.maybe_connect_remote().await;
        self.maybe_start_target_selection_menu(channel_id).await?;

        let should_record = !is_scp_transfer(command)
            || Parameters::Entity::get(&self.services.db)
                .await
                .map_or(true, |p| p.record_scp);
        if !should_record {
            info!(channel=%channel_id, "Not recording SCP exec session, command was '{command}'");
        }

        if should_record {
            self.start_terminal_recording(
                channel_id,
                SshRecordingMetadata::Exec {
                    // HACK russh ChannelId is opaque except via Display
                    channel: server_channel_id.0.to_string().parse().unwrap_or_default(),
                },
            )
            .await?;
            self.maybe_start_command_detector(channel_id);
        }
        let _ = self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::RequestExec(command.to_string()),
        ));
        Ok(())
    }

    async fn start_terminal_recording(
        &mut self,
        channel_id: Uuid,
        metadata: SshRecordingMetadata,
    ) -> Result<()> {
        // A recording row must reference a target session. Before one exists —
        // the target-selection menu is open, or an approval gate is holding the
        // session — the request is parked and replayed on stamp, so a command
        // run through an approved gate is recorded like any other.
        let target_session_id = match &mut self.target_session {
            TargetSessionState::Awaiting { recordings, .. } => {
                recordings.push((channel_id, metadata));
                if let Some(channel_state) = self.channels.get_mut(&channel_id) {
                    channel_state.audit.await_recorder();
                }
                return Ok(());
            }
            TargetSessionState::Stamped(session) => session.id,
        };
        let started = async {
            let recorder = self
                .services
                .recordings
                .start::<TerminalRecorder, _>(&target_session_id, metadata)
                .await?;
            if let Some(recorder) = &recorder
                && let Some(request) = self
                    .channels
                    .get(&channel_id)
                    .and_then(|c| c.pty_size.as_ref())
            {
                recorder
                    .write_pty_resize(request.col_width, request.row_height)
                    .await?;
            }
            // Starting the recording awaits, so the channel can be gone by
            // now — e.g. target selection failed and tore the session down.
            let Some(channel_state) = self.channels.get_mut(&channel_id) else {
                debug!(channel=%channel_id, "Recording started for a channel that is already gone");
                return Ok(());
            };
            channel_state.audit.set_recorder(recorder).await
        }
        .await;
        match started {
            Ok(()) => Ok(()),
            Err(error) => self.fail_on_recording_error(error.into()).await,
        }
    }

    fn maybe_start_command_detector(&mut self, channel_id: Uuid) {
        let Some(channel_state) = self.channels.get_mut(&channel_id) else {
            return;
        };
        if !channel_state.has_pty() {
            return;
        }
        let (cols, rows) = channel_state
            .pty_size
            .as_ref()
            .map_or((80, 24), PtyRequest::screen_size);
        channel_state.audit.start_command_detection(cols, rows);
    }

    async fn _channel_x11_request(
        &mut self,
        server_channel_id: ServerChannelId,
        request: X11Request,
    ) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%channel_id, "Requested X11");
        let _ = self.maybe_connect_remote().await;
        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::RequestX11(request),
        ))?;
        Ok(())
    }

    fn _channel_env_request(
        &self,
        server_channel_id: ServerChannelId,
        name: String,
        value: String,
    ) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%channel_id, %name, %value, "Environment");
        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::RequestEnv(name, value),
        ))?;
        Ok(())
    }

    pub async fn _channel_subsystem_request(
        &mut self,
        server_channel_id: ServerChannelId,
        name: String,
    ) -> Result<bool, SshClientError> {
        let channel_id = self.map_channel(server_channel_id)?;
        let enabled = name == "sftp" && {
            if let Ok(parameters) = Parameters::Entity::get(&self.services.db).await {
                parameters.sftp_audit
            } else {
                warn!("Could not read SFTP audit setting; audit disabled for channel");
                false
            }
        };
        let subject = match &self.target_session {
            TargetSessionState::Stamped(session) => {
                let mut subject = session.sftp_subject.clone();
                subject.channel = u32::from(server_channel_id.0);
                Some(subject)
            }
            TargetSessionState::Awaiting { .. } => None,
        };
        let Some(channel) = self.channels.get_mut(&channel_id) else {
            return Ok(false);
        };
        if !channel.request_subsystem(&name, enabled, subject) {
            return Ok(false);
        }
        info!(channel=%channel_id, "Requesting subsystem {}", &name);
        let _ = self.maybe_connect_remote().await;
        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::RequestSubsystem(name),
        ))?;
        Ok(true)
    }

    async fn _data(&mut self, server_channel_id: ServerChannelId, data: Bytes) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%server_channel_id.0, ?data, "Data");
        let has_pty = self.channels.get(&channel_id).is_some_and(Channel::has_pty);
        // Only a terminal turns Ctrl-C into a 0x03 byte. On a forwarded
        // connection it's payload — RDP's first packet starts with 0x03, and
        // with `ssh -N` it arrives while the target is still connecting (#2658).
        if has_pty
            && (
                // aborting connection
                self.rc_state == RCState::Connecting
                // aborting admin approval wait
                || matches!(self.target, TargetSelection::AwaitingApproval)
            )
            && data.first() == Some(&3)
        {
            info!(channel=%channel_id, "User requested connection abort (Ctrl-C)");
            let was_held = matches!(self.target, TargetSelection::AwaitingApproval);
            if was_held {
                self.target = TargetSelection::None;
            }
            self.disconnect_token.cancel();
            self.request_disconnect();
            if was_held {
                self.emit_service_message("Session closed")?;
                self.disconnect_server().await;
            }
            return Ok(());
        }

        if has_pty {
            let _ = self
                .event_sender
                .try_send_once(Event::ConsoleInput(data.clone()))
                .await;
        }

        // While the target selection menu is open, keystrokes drive the menu
        // (handled above) and there's no target to forward them to.
        // Otherwise forward the data even before the target connection is
        // established: the remote client buffers channel operations and
        // replays them in order once connected, so early stdin (e.g. rsync,
        // scp or Ansible pipelining payloads sent right after the exec
        // request) must not be dropped (#2065).
        if matches!(self.target, TargetSelection::Menu) {
            return Ok(());
        }

        if let Some(channel_state) = self.channels.get_mut(&channel_id)
            && let Err(error) = channel_state.record_input(&data).await
        {
            return self.fail_on_recording_error(error).await;
        }

        let _ = self.send_command(RCCommand::Channel(channel_id, ChannelOperation::Data(data)));
        Ok(())
    }

    fn _extended_data(
        &self,
        server_channel_id: ServerChannelId,
        code: u32,
        data: Bytes,
    ) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%server_channel_id.0, ?data, "Data");
        let _ = self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::ExtendedData { ext: code, data },
        ));
        Ok(())
    }

    async fn _tcpip_forward(&mut self, address: String, port: u32, reply: oneshot::Sender<bool>) {
        info!(%address, %port, "Remote port forwarding requested");
        let _ = self.maybe_connect_remote().await;
        self.forward_request(RCCommand::ForwardTCPIP(address, port), reply);
    }

    pub fn _cancel_tcpip_forward(&self, address: String, port: u32, reply: oneshot::Sender<bool>) {
        info!(%address, %port, "Remote port forwarding cancelled");
        self.forward_request(RCCommand::CancelTCPIPForward(address, port), reply);
    }

    async fn _streamlocal_forward(&mut self, socket_path: String, reply: oneshot::Sender<bool>) {
        info!(%socket_path, "Remote UNIX socket forwarding requested");
        let _ = self.maybe_connect_remote().await;
        self.forward_request(RCCommand::StreamlocalForward(socket_path), reply);
    }

    pub fn _cancel_streamlocal_forward(&self, socket_path: String, reply: oneshot::Sender<bool>) {
        info!(%socket_path, "Remote UNIX socket forwarding cancelled");
        self.forward_request(RCCommand::CancelStreamlocalForward(socket_path), reply);
    }

    /// `reply` receives whether the target accepted the request
    fn forward_request(&self, command: RCCommand, reply: oneshot::Sender<bool>) {
        self.send_command_with_reply(command, move |result| async move {
            if let Err(error) = &result {
                warn!(?error, "Target refused a forwarding request");
            }
            let _ = reply.send(result.is_ok());
        });
    }

    fn _agent_forward(&self, server_channel_id: ServerChannelId) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%channel_id, "Requested Agent Forwarding");
        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::AgentForward,
        ))?;
        Ok(())
    }

    async fn _auth_publickey_offer(
        &mut self,
        ssh_username: Secret<String>,
        key: PublicKey,
    ) -> russh::server::Auth {
        let selector: AuthSelector = ssh_username.expose_secret().into();

        info!(
            "Client offers public key auth as {selector:?} with key {}",
            key.public_key_base64()
        );
        self.note_probe(&selector, "public_key");

        if !self.allowed_auth_methods.contains(&MethodKind::PublicKey) {
            warn!("Client attempted public key auth even though it was not advertised");
            return russh::server::Auth::reject();
        }

        let username = match &selector {
            // The signature step spends the ticket. Any key passes the offer
            AuthSelector::Ticket { .. } => return russh::server::Auth::Accept,
            AuthSelector::User { username, .. } => username,
        };

        // Blocked IPs, locked users and IPs outside the user's ranges are
        // rejected here, before the key lookup can tell them anything
        let auth_result = match self.try_auth_lazy(&selector, None).await {
            Ok(AuthResult::Rejected) | Err(_) => return russh::server::Auth::reject(),
            Ok(auth_result) => auth_result,
        };

        if matches!(
            self.try_validate_public_key_offer(username, &key).await,
            Ok(true)
        ) {
            return russh::server::Auth::Accept;
        }

        match auth_result {
            AuthResult::Need(kinds) => russh::server::Auth::Reject {
                proceed_with_methods: Some(self.get_remaining_auth_methods(kinds)),
                partial_success: false,
            },
            _ => russh::server::Auth::reject(),
        }
    }

    async fn _auth_publickey(
        &mut self,
        ssh_username: Secret<String>,
        key: PublicKey,
    ) -> russh::server::Auth {
        let selector: AuthSelector = ssh_username.expose_secret().into();

        info!(
            "Public key auth as {selector:?} with key {}",
            key.public_key_base64()
        );
        self.note_probe(&selector, "public_key");

        if !self.allowed_auth_methods.contains(&MethodKind::PublicKey) {
            warn!("Client attempted public key auth even though it was not advertised");
            return russh::server::Auth::reject();
        }

        let key = Some(AuthCredential::PublicKey {
            kind: key.algorithm(),
            public_key_bytes: Bytes::from(key.public_key_bytes()),
        });

        let result = self.try_auth_lazy(&selector, key.clone()).await;

        match result {
            Ok(AuthResult::Accepted { .. }) => {
                // Update last_used timestamp
                if let Err(err) = self
                    .services
                    .config_provider
                    .update_public_key_last_used(key.clone())
                    .await
                {
                    warn!(?err, "Failed to update last_used for public key");
                }
                russh::server::Auth::Accept
            }
            Ok(AuthResult::Rejected) => {
                reject_with_allowed_auth_methods(self.allowed_auth_methods.clone())
            }
            // Need = required minus valid, so the publickey was accepted unless it is
            // still needed; say so (RFC 4252 §5.1), or clients that only continue
            // on partial success give up.
            Ok(AuthResult::Need(kinds)) => russh::server::Auth::Reject {
                partial_success: !kinds.contains(&CredentialKind::PublicKey),
                proceed_with_methods: Some(self.get_remaining_auth_methods(kinds)),
            },
            Err(error) => {
                error!(?error, "Failed to verify credentials");
                russh::server::Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                }
            }
        }
    }

    async fn _auth_password(
        &mut self,
        ssh_username: Secret<String>,
        password: Secret<String>,
    ) -> russh::server::Auth {
        let selector: AuthSelector = ssh_username.expose_secret().into();
        info!("Password auth as {selector:?}");
        self.note_probe(&selector, "password");

        if !self.allowed_auth_methods.contains(&MethodKind::Password) {
            warn!("Client attempted password auth even though it was not advertised");
            if let AuthSelector::User { username, .. } = &selector {
                self.record_failed_login_attempt(username, "password").await;
            }
            return russh::server::Auth::reject();
        }

        let result = self
            .try_auth_lazy(&selector, Some(AuthCredential::Password(password)))
            .await;

        match result {
            Ok(AuthResult::Accepted { .. }) => russh::server::Auth::Accept,
            Ok(AuthResult::Rejected) => russh::server::Auth::reject(),
            // Need = required minus valid, so the password was accepted unless it is
            // still needed; say so (RFC 4252 §5.1), or clients that only continue
            // on partial success give up.
            Ok(AuthResult::Need(kinds)) => russh::server::Auth::Reject {
                partial_success: !kinds.contains(&CredentialKind::Password),
                proceed_with_methods: Some(self.get_remaining_auth_methods(kinds)),
            },
            Err(error) => {
                error!(?error, "Failed to verify credentials");
                russh::server::Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                }
            }
        }
    }

    async fn _auth_keyboard_interactive(
        &mut self,
        ssh_username: Secret<String>,
        responses: Vec<Secret<String>>,
    ) -> Result<russh::server::Auth> {
        let selector: AuthSelector = ssh_username.expose_secret().into();
        info!("Keyboard-interactive auth as {:?}", selector);
        self.note_probe(&selector, "keyboard_interactive");

        if !self
            .allowed_auth_methods
            .contains(&MethodKind::KeyboardInteractive)
        {
            warn!("Client attempted keyboard-interactive auth even though it was not advertised");
            return Ok(russh::server::Auth::reject());
        }

        let keyboard_interactive_state = self.keyboard_interactive_state.take();
        let maybe_otp_cred = keyboard_interactive_state.as_ref().and_then(|s| {
            if s.otp_prompt_sent {
                responses.into_iter().next().map(AuthCredential::Otp)
            } else {
                None
            }
        });
        let pending_web_auth_retries =
            keyboard_interactive_state.and_then(|s| s.web_approval_retry_count);

        Ok(match self.try_auth_lazy(&selector, maybe_otp_cred).await {
            Ok(AuthResult::Accepted { .. }) => russh::server::Auth::Accept,
            Ok(AuthResult::Rejected) => russh::server::Auth::reject(),
            Ok(AuthResult::Need(kinds)) => {
                let mut auth_name = "Warpgate authentication".to_string();
                let mut auth_instructions = String::new();
                let mut auth_prompts = vec![];

                let Some((auth_state, _)) = self.auth_state.as_ref() else {
                    return Ok(russh::server::Auth::Reject {
                        proceed_with_methods: None,
                        partial_success: false,
                    });
                };

                let mut next_pending = PendingKeyboardInteractiveAuth {
                    otp_prompt_sent: false,
                    web_approval_retry_count: None,
                };

                if kinds.contains(&CredentialKind::Totp) {
                    next_pending.otp_prompt_sent = true;
                    auth_name = "Two-factor authentication".into();
                    auth_prompts.push(("One-time password: ".into(), true));
                }

                if kinds.contains(&CredentialKind::WebUserApproval) {
                    let identification_string =
                        auth_state.lock().await.identification_string().to_owned();

                    let ext_url =
                        construct_external_url(None, &*self.services.config.lock().await, None)
                            .await
                            .inspect_err(|error| {
                                warn!(?error, "Failed to construct external URL");
                            })
                            .ok();

                    let auth_state = auth_state.lock().await;
                    let login_url =
                        ext_url.map(|ext_url| auth_state.construct_web_approval_url(ext_url));

                    auth_instructions.push_str(&format_web_auth_instructions(
                        login_url,
                        &identification_string,
                    ));
                    auth_prompts.push(("Press Enter when done: ".into(), true));

                    #[allow(clippy::items_after_statements)]
                    const MAX_RETRIES: u8 = 3;
                    if let Some(retries) = pending_web_auth_retries {
                        if retries >= MAX_RETRIES {
                            drop(auth_state);
                            self.auth_state = None;
                            return Ok(russh::server::Auth::reject());
                        }

                        auth_instructions.push_str(
                            "\n[!] Browser authentication was not confirmed, please try again.\n",
                        );
                        next_pending.web_approval_retry_count = Some(retries + 1);
                    } else {
                        next_pending.web_approval_retry_count = Some(0);
                    }
                }

                if auth_prompts.is_empty() {
                    russh::server::Auth::Reject {
                        proceed_with_methods: None,
                        partial_success: false,
                    }
                } else {
                    self.keyboard_interactive_state = Some(next_pending);
                    russh::server::Auth::Partial {
                        name: auth_name.into(),
                        instructions: auth_instructions.into(),
                        prompts: auth_prompts.into(),
                    }
                }
            }
            Err(error) => {
                error!(?error, "Failed to verify credentials");
                russh::server::Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                }
            }
        })
    }

    fn get_remaining_auth_methods(&self, kinds: HashSet<CredentialKind>) -> MethodSet {
        let mut m = MethodSet::empty();

        for cred_kind in kinds {
            let method_kind = match cred_kind {
                CredentialKind::Password => MethodKind::Password,
                CredentialKind::Totp | CredentialKind::WebUserApproval | CredentialKind::Sso => {
                    MethodKind::KeyboardInteractive
                }
                CredentialKind::PublicKey => MethodKind::PublicKey,
                CredentialKind::Certificate => {
                    // Certificate authentication is not supported for SSH protocol
                    // This credential type is primarily for Kubernetes
                    continue;
                }
            };
            if self.allowed_auth_methods.contains(&method_kind) {
                m.push(method_kind);
            }
        }

        if m.contains(&MethodKind::KeyboardInteractive) {
            // Ensure keyboard-interactive is always the last method
            m.push(MethodKind::KeyboardInteractive);
        }

        m
    }

    /// Adds nothing to the auth state, and a miss is not a failed login.
    /// Does no login protection checks
    async fn try_validate_public_key_offer(&self, username: &str, key: &PublicKey) -> Result<bool> {
        Ok(self
            .services
            .config_provider
            .validate_public_key_offer(username, &key.algorithm(), &key.public_key_bytes())
            .await?)
    }

    /// As try_auth_lazy is called multiple times, this memoization prevents
    /// consuming the ticket multiple times, depleting its uses.
    async fn try_auth_lazy(
        &mut self,
        selector: &AuthSelector,
        credential: Option<AuthCredential>,
    ) -> Result<AuthResult> {
        if let AuthSelector::Ticket { secret } = selector {
            if let Some(ref csta) = self.cached_successful_ticket_auth {
                // Only if the client hasn't maliciously changed the username
                // between auth attempts
                if &csta.ticket == secret {
                    return Ok(AuthResult::Accepted {
                        user_info: csta.user_info.clone(),
                    });
                }
            }

            let result = self.try_auth_eager(selector, credential).await?;
            if let AuthResult::Accepted { ref user_info } = result {
                self.cached_successful_ticket_auth = Some(CachedSuccessfulTicketAuth {
                    ticket: secret.clone(),
                    user_info: user_info.clone(),
                });
            }

            return Ok(result);
        }
        self.try_auth_eager(selector, credential).await
    }

    async fn try_auth_eager(
        &mut self,
        selector: &AuthSelector,
        credential: Option<AuthCredential>,
    ) -> Result<AuthResult> {
        let remote_ip = self.remote_address.ip();

        // Login protection applies to every auth path, tickets included:
        // reject attempts from blocked IPs before evaluating anything.
        if self
            .services
            .login_protection
            .check_ip_blocked(&remote_ip)
            .await?
            .is_some()
        {
            warn!(ip = %remote_ip, "SSH auth from blocked IP");
            return Ok(AuthResult::Rejected);
        }

        match selector {
            AuthSelector::User {
                username,
                target_name,
            } => {
                if self
                    .services
                    .login_protection
                    .check_user_locked(username)
                    .await?
                    .is_some()
                {
                    warn!(username = %username, "SSH auth for locked user");
                    return Ok(AuthResult::Rejected);
                }

                let state_arc = self
                    .get_auth_state(
                        username,
                        target_name,
                        credential
                            .as_ref()
                            .and_then(Self::rate_limited_credential_type),
                    )
                    .await?;
                let mut state = state_arc.lock().await;

                if let Some(credential) = credential {
                    let credential_type = Self::rate_limited_credential_type(&credential);
                    let outcome = submit_credential(
                        &mut state,
                        credential,
                        self.services.config_provider.as_ref(),
                        &self.services.login_protection,
                    )
                    .await?;

                    if outcome.is_valid() {
                        self.probe = ProbeState::Settled;
                    } else if let Some(credential_type) = credential_type {
                        self.record_failed_login_attempt(username, credential_type)
                            .await;
                    }
                }

                if matches!(state.verify(), AuthResult::Need(ref kinds) if kinds.contains(&CredentialKind::WebUserApproval))
                {
                    drop(state);
                    // An explicit decision recorded for this session wins over
                    // a remembered grant, so it is pulled first.
                    self.services.apply_recorded_user_decision(&self.id).await?;
                    self.services.try_web_approval_bypass(&state_arc).await?;
                    state = state_arc.lock().await;
                }

                let user_auth_result = state.verify();

                match user_auth_result {
                    AuthResult::Accepted { user_info } => {
                        // Successful auth clears the failed-attempt counters.
                        let _ = self
                            .services
                            .login_protection
                            .clear_failed_attempts(&remote_ip, &user_info.username)
                            .await;
                        // The state is `Accepted` here, so this yields the sealed proof.
                        let Some(identity) = AuthorizedIdentity::from_auth_state(&state) else {
                            return Ok(AuthResult::Rejected);
                        };
                        let authorization = if target_name.is_empty() {
                            None
                        } else {
                            let Some(authorization) = authorize_for_target_by_name(
                                self.services.config_provider.as_ref(),
                                &identity,
                                target_name,
                            )
                            .await?
                            else {
                                warn!(
                                    "Target {} not authorized for user {}",
                                    target_name, username
                                );
                                return Ok(AuthResult::Rejected);
                            };
                            Some(authorization)
                        };
                        self.authorized_identity = Some(identity);
                        self._auth_accept(user_info.clone(), authorization).await?;
                        Ok(AuthResult::Accepted { user_info })
                    }
                    x => Ok(x),
                }
            }
            AuthSelector::Ticket { secret } => {
                match authorize_and_spend_ticket(
                    &self.services.db,
                    &self.services.login_protection,
                    secret,
                    Some(remote_ip),
                    crate::PROTOCOL_NAME,
                )
                .await?
                {
                    Some(authorization) => {
                        info!(
                            "Authorized for {} with a ticket",
                            authorization.target().name
                        );
                        let user_info = authorization.user_info().clone();
                        self._auth_accept(user_info.clone(), Some(authorization))
                            .await?;

                        Ok(AuthResult::Accepted { user_info })
                    }
                    None => Ok(AuthResult::Rejected),
                }
            }
        }
    }

    async fn _auth_accept(
        &mut self,
        user_info: AuthStateUserInfo,
        authorization: Option<TargetAuthorization>,
    ) -> Result<(), WarpgateError> {
        self.user_info = Some(user_info.clone());
        self.server_handle
            .lock()
            .await
            .set_user_info(user_info.clone())
            .await?;

        let Some(authorization) = authorization else {
            self.target = TargetSelection::Menu;
            return Ok(());
        };

        // The authorization already carries the resolved target; all that's left is
        // that it be reachable over SSH.
        let target_name = authorization.target().name.clone();
        let Ok(authorization) = authorization.narrow::<TargetSSHOptions>() else {
            self.target = TargetSelection::NotFound(target_name);
            warn!("Selected target is not an SSH target");
            return Ok(());
        };

        let started = self
            .server_handle
            .lock()
            .await
            .start_target_session(authorization)
            .await?;
        match started {
            TargetSessionStart::Started(admitted) => {
                self.stamp_approved_target(admitted).await?;
            }
            TargetSessionStart::NeedsApproval(authorization) => {
                self.target = TargetSelection::PendingApproval(authorization);
            }
        }
        Ok(())
    }

    fn _channel_close(&mut self, server_channel_id: ServerChannelId) -> Result<()> {
        if self.rc_state == RCState::Disconnected || self.session_handle.is_none() {
            debug!(channel=%server_channel_id.0, "Ignoring close after backend shutdown");
            return Ok(());
        }

        let Ok(channel_id) = self.map_channel(server_channel_id) else {
            debug!(channel=%server_channel_id.0, "Channel already closed");
            return Ok(());
        };
        debug!(channel=%channel_id, "Closing channel");
        self.send_command(RCCommand::Channel(channel_id, ChannelOperation::Close))?;
        self.channels.close(channel_id);
        Ok(())
    }

    fn _channel_eof(&self, server_channel_id: ServerChannelId) -> Result<()> {
        if self.rc_state == RCState::Disconnected || self.session_handle.is_none() {
            debug!(channel=%server_channel_id.0, "Ignoring eof after backend shutdown");
            return Ok(());
        }

        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%channel_id, "EOF");
        let _ = self.send_command(RCCommand::Channel(channel_id, ChannelOperation::Eof));
        Ok(())
    }

    pub fn _channel_signal(&self, server_channel_id: ServerChannelId, signal: Sig) -> Result<()> {
        if self.rc_state == RCState::Disconnected || self.session_handle.is_none() {
            debug!(channel=%server_channel_id.0, ?signal, "Ignoring signal after backend shutdown");
            return Ok(());
        }

        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%channel_id, ?signal, "Signal");
        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::Signal(signal),
        ))?;
        Ok(())
    }

    fn send_command(&self, command: RCCommand) -> Result<(), SshClientError> {
        self.rc_tx
            .send((command, None))
            .map_err(|_| SshClientError::MpscError)
    }

    /// Send a command and pass its result to `on_reply` in a separate task.
    /// The reply can take a round trip to the target, and the event loop
    /// must not wait for it: the client and the target's other channels
    /// would stall
    fn send_command_with_reply<F>(
        &self,
        command: RCCommand,
        on_reply: impl FnOnce(Result<(), SshClientError>) -> F + Send + 'static,
    ) where
        F: Future<Output = ()> + Send,
    {
        let (tx, rx) = oneshot::channel();
        // A failed send drops `tx`, so `on_reply` gets an error
        let _ = self.rc_tx.send((command, Some(tx)));
        tokio::spawn(
            async move {
                on_reply(rx.await.unwrap_or(Err(SshClientError::MpscError))).await;
            }
            .in_current_span(),
        );
    }

    pub fn _disconnect(&self) {
        debug!("Client disconnect requested");
        self.request_disconnect();
    }

    fn request_disconnect(&self) {
        debug!("Disconnecting");
        let _ = self.rc_abort_tx.send(());
        if self.rc_state != RCState::NotInitialized && self.rc_state != RCState::Disconnected {
            let _ = self.send_command(RCCommand::Disconnect);
        }
    }

    async fn disconnect_server(&mut self) {
        // Entries stay in place: several callers return into the running event
        // loop, which still needs the channels to record trailing output and to
        // map target events back to the client. Closing twice is harmless —
        // `session_handle` is cleared below, so the second pass sends nothing.
        let channels = self
            .channels
            .values()
            .filter(|channel| channel.is_open())
            .filter_map(Channel::server_id)
            .collect::<Vec<_>>();

        if let Some(handle) = self.session_handle.clone() {
            for ch in channels {
                let _ = self.channel_writer.close(handle.clone(), ch.0);
            }
        }

        // Bounded: a client whose window is full never lets the queue
        // drain, and this runs on the event loop.
        let flushed = tokio::time::timeout(DISCONNECT_FLUSH_TIMEOUT, self.channel_writer.flush())
            .await
            .is_ok();

        if let Some(closer) = self.client_closer.take() {
            // A flush only proves the messages reached russh's queue, so a
            // client that is reading gets a moment to receive them; one that
            // is not gets nothing more and is cut immediately. Spawned rather
            // than awaited: this can run inside a russh callback, and russh
            // cannot write anything until that callback returns.
            let delay = if flushed {
                DISCONNECT_FLUSH_TIMEOUT
            } else {
                warn!("Client is not reading; closing its connection");
                Duration::ZERO
            };
            // A channel close says nothing about the connection, so a dead
            // target never gives the client a reason to let go of the socket
            // (#2520). It goes only to a client that is still reading, and
            // only after `DISCONNECT_NOTICE_GAP`.
            let handle = flushed.then(|| self.session_handle.clone()).flatten();
            tokio::spawn(async move {
                if let Some(handle) = handle {
                    tokio::time::sleep(DISCONNECT_NOTICE_GAP).await;
                    let _ = tokio::time::timeout(
                        DISCONNECT_FLUSH_TIMEOUT,
                        handle.disconnect(
                            russh::Disconnect::ByApplication,
                            String::new(),
                            String::new(),
                        ),
                    )
                    .await;
                }
                tokio::time::sleep(delay.saturating_sub(DISCONNECT_NOTICE_GAP)).await;
                closer.close();
            });
        }

        self.session_handle = None;
    }
}

impl Drop for ServerSession {
    fn drop(&mut self) {
        let _ = self.rc_abort_tx.send(());
        info!("Closed session");
        debug!("Dropped");
    }
}

#[cfg(test)]
mod tests {
    use warpgate_common::{Target, TargetId, UserId};
    use warpgate_core::logging::AuditEvent;

    use super::super::channel_registry::tests::Capture;
    use super::super::sftp_audit::tests::{req, status};
    use super::super::sftp_audit::{Decoder, Limits};
    use super::*;

    #[test]
    fn stamped_sftp_events_use_target_session_identity() {
        let user_session_id = UserSessionId(Uuid::from_u128(1));
        let target_session_id = TargetSessionId(Uuid::from_u128(2));
        assert_ne!(user_session_id.0, target_session_id.0);
        let user_info = AuthStateUserInfo {
            id: UserId(Uuid::from_u128(3)),
            username: "alice".into(),
        };
        let target = Target {
            id: TargetId(Uuid::from_u128(4)),
            name: "files".into(),
            description: String::new(),
            allow_roles: vec![],
            options: TargetOptions::Ssh(TargetSSHOptions {
                host: "localhost".into(),
                port: 22,
                username: "alice".into(),
                allow_insecure_algos: false,
                auth: Default::default(),
                jump_host: None,
            }),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
            provider: None,
        };
        // The same constructor stamps both the session and its SFTP identity
        // after admission, including when approval was pending.
        let stamped = StampedTargetSession::new(target_session_id, &user_info, &target);
        assert_eq!(stamped.id, target_session_id);
        assert_eq!(stamped.sftp_subject.session_id, stamped.id.0);
        let capture = Capture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let span = info_span!("SSH session", session = %user_session_id);
        let _entered = span.enter();
        AuditEvent::TargetSessionStarted {
            session_id: target_session_id.0,
            target_name: target.name.clone(),
            target_id: target.id,
            user_id: user_info.id,
            username: user_info.username.clone(),
        }
        .emit();
        let mut decoder = Decoder::new(None, Limits::default());
        decoder.bind_subject(stamped.sftp_subject);
        decoder.feed_client(&req(1, 3, &[]));
        assert!(decoder.feed_server(&req(2, 3, &[])).is_empty());
        for code in [0, 3] {
            decoder.feed_client(&req(13, 9, &[vec![0, 0, 0, 1, b'/']]));
            let events = decoder.feed_server(&status(9, code));
            assert_eq!(events.len(), 1);
            for event in events {
                event.emit();
            }
        }
        AuditEvent::TargetSessionEnded {
            session_id: target_session_id.0,
            target_name: target.name,
            target_id: target.id,
            user_id: user_info.id,
            username: user_info.username,
        }
        .emit();
        let identity = format!("session_id={}", target_session_id.0);
        let sftp_identity = format!(
            "{identity} session={} user_id={} target_id={} username=alice target_name=files",
            target_session_id.0, user_info.id, target.id
        );
        capture.assert_fields(
            &[
                &format!("_type=TargetSessionStarted1 {identity}"),
                &format!("_type=SftpPathRemoved1 {sftp_identity} result_code=0"),
                &format!("_type=SftpPathRemoved1 {sftp_identity} result_code=3"),
                &format!("_type=TargetSessionEnded1 {identity}"),
            ],
            0,
        );
    }
}
