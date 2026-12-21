mod from_client;
mod from_target;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use bytes::Bytes;
use futures::{Future, FutureExt};
use termcolor::Color;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::{Mutex, broadcast, oneshot};
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use tracing::*;
use uuid::Uuid;
use warpgate_common::auth::{AuthStateUserInfo, RememberApprovalBy};
use warpgate_common::eventhub::{EventHub, EventSender};
use warpgate_common::helpers::net::PreAuth;
use warpgate_common::{TargetId, TargetSSHOptions, UserSessionId, WarpgateError};
use warpgate_common_http::ext::construct_external_url;
use warpgate_core::approvals::{
    CommandApprovalAsk, CommandGateOutcome, GateOutcome, GatedConnection,
};
use warpgate_core::recordings::TrafficConnectionParams;
use warpgate_core::{
    AdmittedTarget, ApprovedTarget, ConfigProvider, Services, TargetAuthorization,
    TargetSessionStart, WarpgateServerHandle, authorize_for_target,
};

use super::auth::Authenticator;
use super::channel_registry::{Channel, ChannelRegistry, DeferredEvent};
use super::client_link::ClientLink;
use super::event_intake::EventIntake;
use super::russh_handler::ServerHandlerEvent;
use super::service_output::ServiceOutput;
use super::session_handle::SessionHandleCommand;
use super::target_phase::{NextStep, TargetPhase};
use crate::server::service_output::{VisualConnectionChainItem, paint_fg};
use crate::server::target_menu::MenuEvent;
use crate::{
    ChannelOperation, RCCommand, RCCommandReply, RCEvent, RemoteClient, ResolvedSshChainHost,
    ServerChannelId, SshClientError, SshRecordingMetadata, resolve_approved_ssh_chain,
};

const EVENT_QUEUE_CAPACITY: usize = 128;

/// Channel opens that may be unanswered at once, counted separately for each
/// direction. More are refused. Client opens held while the target session
/// does not exist count as pending: nothing else bounds them, since the menu
/// and the approval wait can last as long as the client keeps them busy
const MAX_PENDING_CHANNEL_OPENS: usize = 64;

/// What the client is told when the session closes
enum CloseReason<'a> {
    /// Nothing: the client or the target ended the session
    Ended,
    Notice(&'a str),
    Error(&'a str),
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
    CommandApprovalPending,
    CommandApprovalResolved {
        approved: Option<(ApprovedTarget<TargetSSHOptions>, Uuid)>,
    },
}

/// State of a per-command approval session. Present for the whole session
/// once a command-approval target is chosen: it is what makes the session
/// single-command, before and after the decision.
#[derive(Default)]
pub(super) struct CommandApprovalSession {
    /// The one session channel the command runs on, once opened
    pub channel: Option<Uuid>,
    /// Environment pairs asked for before the exec, shown to the approver
    /// and forwarded only with an approved command
    pub environment: Vec<(String, String)>,
    /// The exec put to the administrator, once submitted
    pub command: Option<String>,
    /// Stdin/EOF/signal operations received while the decision is pending,
    /// replayed in order after the approved exec
    pub held_ops: Vec<ChannelOperation>,
    pub held_bytes: usize,
    /// Approved request to stamp executed once the target is connected
    pub executed_request: Option<Uuid>,
    /// The approved command has been forwarded; client operations on the
    /// command channel flow normally from here
    pub forwarded: bool,
}

/// Stdin held while a command approval is pending. A compliant client is
/// bounded by the channel window Warpgate advertised; this caps a client
/// that ignores it.
pub(super) const MAX_HELD_STDIN_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Hash, PartialEq, Eq, Clone)]
pub enum TrafficRecorderKey {
    Tcp(String, u32),
    Socket(String),
}

pub struct ServerSession {
    pub id: UserSessionId,
    user_info: Option<AuthStateUserInfo>,
    channels: ChannelRegistry,
    /// Client-side events for channel ids no registered channel carries yet.
    /// They can only refer to a server-initiated open whose
    /// [`Event::ServerChannelOpenResult`] hasn't been processed — until it is,
    /// the client id (and thus the owning channel) is unknown, so unlike
    /// target-side events they can't be held on the channel itself.
    deferred_server_events: Vec<ServerHandlerEvent>,
    rc_tx: UnboundedSender<(RCCommand, Option<RCCommandReply>)>,
    rc_abort_tx: UnboundedSender<()>,
    remote_address: SocketAddr,
    services: Services,
    server_handle: Arc<Mutex<WarpgateServerHandle>>,
    target: TargetPhase,
    hub: EventHub<Event>,
    event_sender: EventSender<Event>,
    intake: EventIntake<Event>,
    service_output: ServiceOutput,
    client: ClientLink,
    auth: Authenticator,
    remember_approval_by: RememberApprovalBy,
    command_approval: Option<CommandApprovalSession>,
    /// A disconnect event used for the approval waiter
    disconnect_token: CancellationToken,
}

fn session_debug_tag(id: &UserSessionId, remote_address: &SocketAddr) -> String {
    format!("[{id} - {remote_address}]")
}

pub(super) type TrafficRecording = (
    TrafficRecorderKey,
    SshRecordingMetadata,
    TrafficConnectionParams,
);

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
        protocol_task: AbortOnDropHandle<Result<()>>,
        pre_auth: PreAuth,
        global_inactivity_timeout: Duration,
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
        let client = ClientLink::new(protocol_task);
        let intake = EventIntake::new(control_events, target_events, client.data_slots());

        let mut this = Self {
            id,
            user_info: None,
            channels: ChannelRegistry::new(),
            deferred_server_events: vec![],
            rc_tx: rc_handles.command_tx.clone(),
            rc_abort_tx: rc_handles.abort_tx,
            remote_address,
            services: services.clone(),
            server_handle,
            target: TargetPhase::default(),
            hub,
            event_sender: event_sender.clone(),
            intake,
            service_output: ServiceOutput::new(),
            client,
            auth: Authenticator::new(id, remote_address.ip(), services, pre_auth).await?,
            remember_approval_by: RememberApprovalBy::Nothing,
            command_approval: None,
            disconnect_token: CancellationToken::new(),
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

        Ok(async move {
            let result = loop {
                let next_event_fut = this.intake.next();
                let next_event = match this.target.inactivity_timeout(global_inactivity_timeout) {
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
                        this.close(CloseReason::Notice("Closing the session due to inactivity"))
                            .await;
                        break Ok(());
                    }
                }
            };
            debug!("No more events");
            this.close(CloseReason::Ended).await;
            result?;
            Ok::<_, anyhow::Error>(())
        })
    }

    pub fn make_logging_span(&self) -> tracing::Span {
        let client_ip = self.remote_address.ip().to_string();
        if let Some(user_info) = &self.user_info {
            info_span!("SSH", session=%self.id, session_username=%user_info.username, %client_ip)
        } else {
            info_span!("SSH", session=%self.id, %client_ip)
        }
    }

    pub fn emit_pty_output(&self, data: &[u8]) -> Result<()> {
        let channels = self
            .channels
            .values()
            .filter(|c| c.has_pty())
            .filter_map(Channel::server_id)
            .collect::<Vec<_>>();
        for channel in channels {
            self.client.write(channel.0, data, None)?;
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

    /// A recorded session must not continue unrecorded
    async fn fail_on_recording_error(&mut self, error: anyhow::Error) -> Result<()> {
        error!(?error, "Session recording failed, closing the session");
        self.close(CloseReason::Error("Session recording failed"))
            .await;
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
        match self.target.next_step()? {
            NextStep::Wait => Ok(()),
            NextStep::ReportNotFound(name) => {
                self.close(CloseReason::Notice(&format!(
                    "Selected target not found: {name}"
                )))
                .await;
                anyhow::bail!("Target not found: {name}");
            }
            // Resumes in the `Event::AdminApprovalResolved` handler
            NextStep::AwaitApproval(authorization) => {
                self.spawn_admin_approval_gate(authorization);
                Ok(())
            }
            NextStep::Dial(admitted) => {
                let dialed = self.connect_remote(admitted).await;
                if let Err(error) = &dialed {
                    error!(?error, "Failed to connect to the target");
                    self.close(CloseReason::Notice("Target connection failed"))
                        .await;
                }
                dialed
            }
        }
    }

    /// Wait for approval in a background task, report back via Event::AdminApprovalResolved
    fn spawn_admin_approval_gate(&self, authorization: TargetAuthorization<TargetSSHOptions>) {
        let services = self.services.clone();
        let session_id = self.id;
        let remote_ip = self.remote_address.ip();
        let cancel = self.disconnect_token.clone();
        let event_sender = self.event_sender.clone();
        let notify_sender = self.event_sender.clone();
        let credentials = self.remember_approval_by.clone();

        tokio::spawn(async move {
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

    /// Wait for a command approval in a background task, report back via
    /// Event::CommandApprovalResolved. The target is not dialed unless the
    /// exact command is approved.
    pub(super) fn spawn_command_approval_gate(
        &self,
        authorization: TargetAuthorization<TargetSSHOptions>,
        ask: CommandApprovalAsk,
    ) {
        let services = self.services.clone();
        let session_id = self.id;
        let cancel = self.disconnect_token.clone();
        let event_sender = self.event_sender.clone();
        let notify_sender = self.event_sender.clone();

        tokio::spawn(async move {
            let gate =
                services.require_command_approval(authorization, session_id, ask, || async move {
                    let _ = notify_sender.send_once(Event::CommandApprovalPending).await;
                    Ok::<_, WarpgateError>(())
                });

            let approved = tokio::select! {
                () = cancel.cancelled() => None,
                outcome = gate => outcome.map_or_else(
                    |error| {
                        error!(%error, "Failed to hold the command for administrator approval");
                        None
                    },
                    |outcome| match outcome {
                        CommandGateOutcome::Approved { target, request_id } => {
                            Some((target, request_id))
                        }
                        CommandGateOutcome::Refused | CommandGateOutcome::Expired => None,
                    },
                ),
            };
            let _ = event_sender
                .send_once(Event::CommandApprovalResolved { approved })
                .await;
        });
    }

    /// Forward the approved command: open the target channel, then the
    /// approved environment and exec, then everything the client sent while
    /// waiting, in order. The remote client queues these until the dial
    /// completes.
    fn forward_approved_command(&mut self, request_id: Uuid) {
        let Some(state) = &mut self.command_approval else {
            return;
        };
        let (Some(channel_id), Some(command)) = (state.channel, state.command.clone()) else {
            return;
        };
        state.executed_request = Some(request_id);
        state.forwarded = true;
        let environment = std::mem::take(&mut state.environment);
        let held_ops = std::mem::take(&mut state.held_ops);
        state.held_bytes = 0;

        let sender = self.event_sender.clone();
        self.send_command_with_reply(
            RCCommand::Channel(channel_id, ChannelOperation::OpenShell),
            move |result| async move {
                let _ = sender
                    .send_once(Event::ClientChannelOpenResult(channel_id, result))
                    .await;
            },
        );
        for (name, value) in environment {
            let _ = self.send_command(RCCommand::Channel(
                channel_id,
                ChannelOperation::RequestEnv(name, value),
            ));
        }
        let _ = self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::RequestExec(command),
        ));
        for op in held_ops {
            let _ = self.send_command(RCCommand::Channel(channel_id, op));
        }
    }

    /// The dial consumes the capability minted when the target session started.
    async fn connect_remote(&self, admitted: AdmittedTarget<TargetSSHOptions>) -> Result<()> {
        let ssh_chain = resolve_approved_ssh_chain(&self.services, admitted).await?;

        let visual_chain = self.make_visual_connection_chain(&ssh_chain[..]).await?;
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
        // An event can still be queued when the menu is left
        if !self.target.is_menu() {
            return Ok(());
        }
        match action {
            MenuEvent::Render(data) => {
                self.emit_pty_output(&data)?;
            }
            MenuEvent::Abort => {
                self.close(CloseReason::Notice("Session closed")).await;
            }
            MenuEvent::Selected(target_id) => match self.enter_selected_target(target_id).await {
                Ok(false) => self.close(CloseReason::Notice("Access denied")).await,
                entered => self.connect_entered(entered.map(|_| ())).await,
            },
        }

        Ok(())
    }

    /// `false` if the user may not open the target
    async fn enter_selected_target(&mut self, target_id: TargetId) -> Result<bool> {
        let Some(identity) = self.target.menu_identity() else {
            return Ok(false);
        };
        // The menu may have been open for a long time: role, approval
        // requirement, connection options or the target's very
        // existence may have changed since, so authorize the current row.
        let config_provider = self.services.config_provider.as_ref();
        let authorization = match config_provider.get_target_by_id(target_id).await? {
            Some(target) => authorize_for_target(config_provider, identity, target)
                .await?
                .and_then(|a| a.narrow::<TargetSSHOptions>().ok()),
            None => None,
        };
        let Some(authorization) = authorization else {
            warn!(
                "Target {} not authorized for user {}",
                target_id, identity.username
            );
            return Ok(false);
        };
        let started = self
            .server_handle
            .lock()
            .await
            .start_target_session(authorization)
            .await?;
        self.enter_target_session(started).await?;
        // clear screen ; cursor to 1;1
        self.emit_pty_output(b"\x1b[2J\x1b[H")?;
        Ok(true)
    }

    /// Dial the target if `entered` is `Ok`. An error ends the session: the
    /// event loop only logs handler errors, and the client would wait forever
    async fn connect_entered(&mut self, entered: Result<()>) {
        match entered {
            Ok(()) => {
                let _ = self.maybe_connect_remote().await;
            }
            Err(error) => {
                error!(?error, "Failed to start the target session");
                self.close(CloseReason::Notice("Target connection failed"))
                    .await;
            }
        }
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
                Event::CommandApprovalPending => {
                    self.emit_service_message(
                        "Waiting for an administrator to approve this command...",
                    )?;
                }
                Event::CommandApprovalResolved { approved } => {
                    if !self.target.is_awaiting_command_approval() {
                        // The user has aborted the wait by now
                        return Ok(());
                    }
                    let Some((approved, request_id)) = approved else {
                        self.close(CloseReason::Notice(
                            "Command was not approved by an administrator",
                        ))
                        .await;
                        return Ok(());
                    };
                    match self.enter_approved_target(approved).await {
                        Ok(()) => {
                            self.forward_approved_command(request_id);
                            let _ = self.maybe_connect_remote().await;
                        }
                        Err(error) => {
                            error!(?error, "Failed to start the target session");
                            self.close(CloseReason::Notice("Target connection failed"))
                                .await;
                        }
                    }
                }
                Event::AdminApprovalResolved { approved } => {
                    if !self.target.is_awaiting_approval() {
                        // The user has aborted the wait by now
                        return Ok(());
                    }
                    let Some(approved) = approved else {
                        self.close(CloseReason::Notice("Session was not approved by an administrator"))
                            .await;
                        return Ok(());
                    };
                    let entered = self.enter_approved_target(approved).await;
                    self.connect_entered(entered).await;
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

    async fn enter_approved_target(
        &mut self,
        approved: ApprovedTarget<TargetSSHOptions>,
    ) -> Result<()> {
        let admitted = self
            .server_handle
            .lock()
            .await
            .register_approved_target_session(approved)
            .await?;
        self.stamp_approved_target(admitted).await
    }

    async fn enter_target_session(
        &mut self,
        started: TargetSessionStart<TargetSSHOptions>,
    ) -> Result<()> {
        match started {
            TargetSessionStart::Started(admitted) => self.stamp_approved_target(admitted).await,
            TargetSessionStart::NeedsApproval(authorization) => {
                Ok(self.target.require_approval(authorization)?)
            }
            TargetSessionStart::NeedsCommandApproval(authorization) => {
                self.command_approval = Some(CommandApprovalSession::default());
                Ok(self.target.require_command_approval(authorization)?)
            }
        }
    }

    async fn stamp_approved_target(
        &mut self,
        admitted: AdmittedTarget<TargetSSHOptions>,
    ) -> Result<()> {
        let parked = self.target.admit(admitted)?;
        for (channel_id, metadata) in parked.recordings {
            self.start_terminal_recording(channel_id, metadata).await?;
        }
        for open in parked.direct_opens {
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

    pub async fn handle_session_control(&mut self, command: SessionHandleCommand) -> Result<()> {
        match command {
            SessionHandleCommand::Close => {
                info!("Session closed by admin");
                self.close(CloseReason::Notice("Session closed by admin"))
                    .await;
            }
        }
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

    fn stop_target(&self) {
        debug!("Disconnecting");
        let _ = self.rc_abort_tx.send(());
        if self.target.has_connection() {
            let _ = self.send_command(RCCommand::Disconnect);
        }
    }

    /// End the session. Every exit calls this, and the client connection is
    /// closed by the first call only
    async fn close(&mut self, reason: CloseReason<'_>) {
        match reason {
            CloseReason::Ended => {}
            CloseReason::Notice(message) => {
                let _ = self.emit_service_message(message);
            }
            CloseReason::Error(message) => {
                let _ = self.emit_pty_error(message);
            }
        }
        // Must run before the phase closes: the target client is only told
        // to disconnect while the phase has a connection
        self.stop_target();
        self.target.close();
        // Entries stay in place: several callers return into the running event
        // loop, which still needs the channels to record trailing output and to
        // map target events back to the client.
        let open_channels = self
            .channels
            .values()
            .filter(|channel| channel.is_open())
            .filter_map(Channel::server_id)
            .map(|id| id.0)
            .collect::<Vec<_>>();
        self.client.close(open_channels).await;
    }
}

impl Drop for ServerSession {
    fn drop(&mut self) {
        let _ = self.rc_abort_tx.send(());
        info!("Closed session");
        debug!("Dropped");
    }
}
