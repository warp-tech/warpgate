//! Handlers for what the SSH client sends: authentication, channel opens,
//! channel requests and data

use std::net::Ipv4Addr;
use std::str::FromStr;

use anyhow::Result;
use bytes::Bytes;
use russh::Sig;
use russh::server::ChannelOpenHandle;
use tokio::sync::oneshot;
use tracing::*;
use uuid::Uuid;
use warpgate_common::{Secret, TargetOptions, TargetSSHOptions, WarpgateError};
use warpgate_core::ConfigProvider;
use warpgate_core::approvals::CommandApprovalAsk;
use warpgate_core::recordings::{TerminalRecorder, TrafficConnectionParams};
use warpgate_db_entities::Parameters;

use super::{
    CloseReason, Event, MAX_HELD_STDIN_BYTES, MAX_PENDING_CHANNEL_OPENS, ServerSession,
    TrafficRecorderKey, TrafficRecording,
};

/// Environment pairs a client may ask for before a command-approval exec.
/// They are shown to the approver, so they are bounded like the command.
const MAX_COMMAND_ENVIRONMENT_PAIRS: usize = 64;
const MAX_COMMAND_ENVIRONMENT_NAME_BYTES: usize = 1024;
const MAX_COMMAND_ENVIRONMENT_VALUE_BYTES: usize = 8192;
/// The exec string is stored and displayed for approval; bound it well
/// above any real command line.
const MAX_COMMAND_BYTES: usize = 256 * 1024;
use crate::server::auth::{AuthAttempt, AuthVerdict, Login, LoginDestination};
use crate::server::channel_registry::Channel;
use crate::server::exec_recording::is_scp_transfer;
use crate::server::russh_handler::ServerHandlerEvent;
use crate::server::target_menu::spawn_target_menu_loop;
use crate::server::target_phase::{DirectOpen, PendingDirectOpen};
use crate::{
    ChannelOperation, DirectTCPIPParams, PtyRequest, RCCommand, ServerChannelId, SshClientError,
    SshRecordingMetadata, X11Request,
};

fn shell_recording_metadata(server_channel_id: ServerChannelId) -> SshRecordingMetadata {
    SshRecordingMetadata::Shell {
        // HACK russh ChannelId is opaque except via Display
        channel: server_channel_id.0.to_string().parse().unwrap_or_default(),
    }
}

impl ServerSession {
    fn map_channel(&self, ch: ServerChannelId) -> Result<Uuid, WarpgateError> {
        self.channels
            .uuid_for(ch)
            .ok_or(WarpgateError::InconsistentState(
                "Tried to map unknown channel ID".into(),
            ))
    }

    async fn start_target_selection_menu(&mut self, channel_id: Uuid) -> Result<()> {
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
            // Command-approval targets need an exec from the client; the
            // menu's interactive shell cannot provide one.
            .filter(|target| !target.require_command_approval)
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

        let menu = spawn_target_menu_loop(
            self.id,
            username.to_string(),
            authorized_targets,
            menu_event_subscription,
            self.event_sender.clone(),
            terminal_width,
            terminal_height,
        )?;
        self.target.attach_menu(menu);
        Ok(())
    }

    async fn maybe_start_target_selection_menu(&mut self, channel_id: Uuid) -> Result<()> {
        if self.target.is_menu() && self.channels.get(&channel_id).is_some_and(Channel::has_pty) {
            self.start_target_selection_menu(channel_id).await?;
        }

        Ok(())
    }

    pub(super) async fn handle_server_handler_event(
        &mut self,
        event: ServerHandlerEvent,
    ) -> Result<()> {
        // The client is being disconnected and the target client was told to
        // stop. Dropping an event drops its reply, which refuses the request.
        // Authentication is answered: russh fails the connection on a dropped
        // keyboard-interactive reply
        if self.target.is_closed() {
            debug!(?event, "Refusing a client event after the session closed");
            if let ServerHandlerEvent::AuthPublicKey(_, _, reply)
            | ServerHandlerEvent::AuthPublicKeyOffer(_, _, reply)
            | ServerHandlerEvent::AuthPassword(_, _, reply)
            | ServerHandlerEvent::AuthKeyboardInteractive(_, _, reply) = event
            {
                let _ = reply.send(russh::server::Auth::reject());
            }
            return Ok(());
        }

        match event {
            ServerHandlerEvent::Authenticated(handle) => {
                self.client.authenticated(handle.0);
            }

            ServerHandlerEvent::ChannelOpenSession(server_channel_id, reply) => {
                if self.command_approval.is_some() {
                    // The one command channel. It is confirmed locally, not
                    // by the target: the client only sends its exec after
                    // confirmation, and the target is not dialed until an
                    // administrator approves that exact command.
                    if self
                        .command_approval
                        .as_ref()
                        .is_some_and(|state| state.channel.is_some())
                    {
                        warn!(channel=%server_channel_id.0, "Refusing extra channel on a command-approval target");
                        return Ok(());
                    }
                    let id =
                        self.channels
                            .begin_client_open(server_channel_id, true, reply.0, None);
                    if let Some(state) = self.command_approval.as_mut() {
                        state.channel = Some(id);
                    }
                    let _ = self.channels.accept_client_open(id, None).await;
                    info!(channel=%server_channel_id.0, "Opening command-approval channel");
                    return Ok(());
                }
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
                if self.command_approval.is_some() {
                    warn!(%name, "Refusing subsystem on a command-approval target");
                    let _ = reply.send(false);
                    return Ok(());
                }
                self._channel_subsystem_request(server_channel_id, name)
                    .await?;
                let _ = reply.send(true);
            }

            ServerHandlerEvent::PtyRequest(server_channel_id, request, reply) => {
                if self.command_approval.is_some() {
                    warn!("Refusing PTY on a command-approval target");
                    let _ = reply.send(false);
                    return Ok(());
                }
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
                let _ = reply.send(true);
            }

            ServerHandlerEvent::ShellRequest(server_channel_id, reply) => {
                if self.command_approval.is_some() {
                    warn!("Refusing shell on a command-approval target");
                    let _ = reply.send(false);
                    return Ok(());
                }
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
                let attempt = AuthAttempt::PublicKey(key);
                let _ = reply.send(self.authenticate(&username, attempt).await);
            }

            ServerHandlerEvent::AuthPublicKeyOffer(username, key, reply) => {
                let _ = reply.send(self.auth.offer_public_key(&username, &key).await);
            }

            ServerHandlerEvent::AuthPassword(username, password, reply) => {
                let attempt = AuthAttempt::Password(password);
                let _ = reply.send(self.authenticate(&username, attempt).await);
            }

            ServerHandlerEvent::AuthKeyboardInteractive(username, responses, reply) => {
                let attempt = AuthAttempt::KeyboardInteractive(responses);
                let _ = reply.send(self.authenticate(&username, attempt).await);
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
                let command_channel_gone = self.command_approval.as_ref().is_some_and(|state| {
                    !state.forwarded
                        && state.channel.is_some_and(|id| {
                            self.channels.get(&id).and_then(Channel::server_id) == Some(channel)
                        })
                });
                self._channel_close(channel)?;
                let _ = reply.send(());
                if command_channel_gone {
                    // Nothing left to approve or run; closing also cancels
                    // the pending request via the disconnect token.
                    self.disconnect_token.cancel();
                    self.close(CloseReason::Ended).await;
                }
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
                if self.command_approval.is_some() {
                    let accepted = self._command_exec_request(channel, data).await?;
                    let _ = reply.send(accepted);
                    return Ok(());
                }
                self._channel_exec_request(channel, data).await?;
                let _ = reply.send(true);
            }

            ServerHandlerEvent::ChannelOpenDirectTcpIp(channel, params, reply) => {
                if self.command_approval.is_some() {
                    warn!("Refusing direct-tcpip on a command-approval target");
                    return Ok(());
                }
                self._channel_open_direct_tcpip(channel, params, reply.0)
                    .await;
            }

            ServerHandlerEvent::ChannelOpenDirectStreamlocal(channel, path, reply) => {
                if self.command_approval.is_some() {
                    warn!("Refusing direct-streamlocal on a command-approval target");
                    return Ok(());
                }
                self._channel_open_direct_streamlocal(channel, path, reply.0)
                    .await;
            }

            ServerHandlerEvent::EnvRequest(channel, name, value, reply) => {
                if self.command_approval.is_some() {
                    let accepted = self._command_env_request(channel, name, value);
                    let _ = reply.send(accepted);
                    return Ok(());
                }
                self._channel_env_request(channel, name, value)?;
                let _ = reply.send(true);
            }

            ServerHandlerEvent::X11Request(channel, request, reply) => {
                if self.command_approval.is_some() {
                    warn!("Refusing X11 forwarding on a command-approval target");
                    let _ = reply.send(false);
                    return Ok(());
                }
                self._channel_x11_request(channel, request).await?;
                let _ = reply.send(true);
            }

            ServerHandlerEvent::TcpIpForward(address, port, reply) => {
                if self.command_approval.is_some() {
                    warn!("Refusing remote forwarding on a command-approval target");
                    let _ = reply.send(false);
                    return Ok(());
                }
                self._tcpip_forward(address, port, reply).await;
            }

            ServerHandlerEvent::CancelTcpIpForward(address, port, reply) => {
                if self.command_approval.is_some() {
                    // Forwarding was never granted in this mode, so there is
                    // nothing to cancel — and nothing to queue for the target.
                    let _ = reply.send(false);
                    return Ok(());
                }
                self._cancel_tcpip_forward(address, port, reply);
            }

            ServerHandlerEvent::StreamlocalForward(socket_path, reply) => {
                if self.command_approval.is_some() {
                    warn!("Refusing remote forwarding on a command-approval target");
                    let _ = reply.send(false);
                    return Ok(());
                }
                self._streamlocal_forward(socket_path, reply).await;
            }

            ServerHandlerEvent::CancelStreamlocalForward(socket_path, reply) => {
                if self.command_approval.is_some() {
                    let _ = reply.send(false);
                    return Ok(());
                }
                self._cancel_streamlocal_forward(socket_path, reply);
            }

            ServerHandlerEvent::AgentForward(channel, reply) => {
                if self.command_approval.is_some() {
                    warn!("Refusing agent forwarding on a command-approval target");
                    let _ = reply.send(false);
                    return Ok(());
                }
                self._agent_forward(channel)?;
                let _ = reply.send(true);
            }

            ServerHandlerEvent::Disconnect => (),
        }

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
        let open = PendingDirectOpen {
            channel,
            operation,
            recording,
            open_handle,
        };
        match self.target.direct_open(open) {
            DirectOpen::Proceed(open) => self._channel_open(
                open.channel,
                open.operation,
                Some(open.recording),
                open.open_handle,
            ),
            DirectOpen::Parked => {
                debug!(%channel, "Holding port forward until the target session starts");
            }
            DirectOpen::Refused => debug!(%channel, "No target, port forward refused"),
        }
    }

    /// Whether another client channel open may be taken on. A refused open's
    /// handle is dropped by the caller, which rejects it
    fn admit_client_open(&self, channel: ServerChannelId) -> bool {
        let pending = self.target.parked_direct_opens() + self.channels.pending_client_opens();
        if pending >= MAX_PENDING_CHANNEL_OPENS {
            warn!(%channel, "Too many channel opens awaiting the target, refusing");
            return false;
        }
        true
    }

    /// Forward the client's channel open to the target without waiting for
    /// the answer, which arrives as [`Event::ClientChannelOpenResult`]. A
    /// target answers a port forward only after its own connect attempt, and
    /// the event loop must keep running until then
    pub(super) fn _channel_open(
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

    async fn _window_change_request(
        &mut self,
        server_channel_id: ServerChannelId,
        request: PtyRequest,
    ) -> Result<()> {
        if self.command_approval.is_some() {
            // No PTY on a command-approval target, so no window to change
            return Ok(());
        }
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

        if self.target.is_menu() {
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
        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::ResizePty(request),
        ))?;
        Ok(())
    }

    /// Hold a client operation on the command channel while the decision is
    /// pending. `None` means the normal path applies (not command mode, or
    /// the approved command was already forwarded); `Some(false)` means the
    /// operation was refused.
    fn hold_command_op(
        &mut self,
        channel_id: Uuid,
        op: ChannelOperation,
        bytes: usize,
    ) -> Option<bool> {
        let state = self.command_approval.as_mut()?;
        if state.forwarded {
            return None;
        }
        if state.channel != Some(channel_id) {
            return Some(false);
        }
        if state.held_bytes + bytes > MAX_HELD_STDIN_BYTES {
            warn!("Too much stdin held for a command approval, refusing");
            return Some(false);
        }
        state.held_bytes += bytes;
        state.held_ops.push(op);
        Some(true)
    }

    /// Environment asked for before the exec. It becomes part of what the
    /// administrator approves and is forwarded only with the command.
    fn _command_env_request(
        &mut self,
        server_channel_id: ServerChannelId,
        name: String,
        value: String,
    ) -> bool {
        let Ok(channel_id) = self.map_channel(server_channel_id) else {
            return false;
        };
        let Some(state) = self.command_approval.as_mut() else {
            return false;
        };
        if state.channel != Some(channel_id)
            || state.command.is_some()
            || state.environment.len() >= MAX_COMMAND_ENVIRONMENT_PAIRS
            || name.len() > MAX_COMMAND_ENVIRONMENT_NAME_BYTES
            || value.len() > MAX_COMMAND_ENVIRONMENT_VALUE_BYTES
        {
            warn!(%name, "Refusing environment on a command-approval target");
            return false;
        }
        debug!(channel=%channel_id, %name, "Environment for command approval");
        state.environment.push((name, value));
        true
    }

    /// The one exec a command-approval session may submit. It is held —
    /// the target is not dialed — until an administrator approves this
    /// exact command. Anything else (a second exec, an exec on another
    /// channel) is refused and ends the session: the approval covers one
    /// command, so there is nothing legitimate left to do.
    async fn _command_exec_request(
        &mut self,
        server_channel_id: ServerChannelId,
        data: Bytes,
    ) -> Result<bool> {
        let channel_id = self.map_channel(server_channel_id)?;
        let command = std::str::from_utf8(&data).inspect_err(|_| {
            error!(channel=%channel_id, ?data, "Requested exec - invalid UTF-8");
        })?;
        if command.is_empty() || command.len() > MAX_COMMAND_BYTES {
            warn!(channel=%channel_id, "Refusing empty or oversized command for approval");
            return Ok(false);
        }
        let command = command.to_string();
        info!(channel=%channel_id, %command, "Exec command awaiting approval");

        let on_command_channel = self
            .command_approval
            .as_ref()
            .is_some_and(|state| state.channel == Some(channel_id) && state.command.is_none());
        let Some(authorization) = on_command_channel
            .then(|| self.target.take_command_authorization())
            .flatten()
        else {
            warn!(channel=%channel_id, "Refusing extra exec on a command-approval target");
            self.close(CloseReason::Notice(
                "Only a single approved command may run on this target",
            ))
            .await;
            return Ok(false);
        };

        let should_record = !is_scp_transfer(&command)
            || Parameters::Entity::get(&self.services.db)
                .await
                .map_or(true, |p| p.record_scp);
        if should_record {
            self.start_terminal_recording(
                channel_id,
                SshRecordingMetadata::Exec {
                    // HACK russh ChannelId is opaque except via Display
                    channel: server_channel_id.0.to_string().parse().unwrap_or_default(),
                },
            )
            .await?;
        }

        let environment = self
            .command_approval
            .as_mut()
            .map(|state| {
                state.command = Some(command.clone());
                state.environment.clone()
            })
            .unwrap_or_default();
        self.spawn_command_approval_gate(
            authorization,
            CommandApprovalAsk {
                command,
                environment,
                remote_ip: Some(self.remote_address.ip()),
            },
        );
        Ok(true)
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

    pub(super) async fn start_terminal_recording(
        &mut self,
        channel_id: Uuid,
        metadata: SshRecordingMetadata,
    ) -> Result<()> {
        // A recording row must reference a target session. Before one exists —
        // the target-selection menu is open, or an approval gate is holding the
        // session — the request is parked and replayed on stamp, so a command
        // run through an approved gate is recorded like any other.
        let Some(target_session_id) = self.target.session_id() else {
            if !self.target.park_recording(channel_id, metadata) {
                anyhow::bail!("The session is closed, nothing can be recorded");
            }
            if let Some(channel_state) = self.channels.get_mut(&channel_id) {
                channel_state.audit.await_recorder();
            }
            return Ok(());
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
    ) -> Result<(), SshClientError> {
        let channel_id = self.map_channel(server_channel_id)?;
        info!(channel=%channel_id, "Requesting subsystem {}", &name);
        let _ = self.maybe_connect_remote().await;
        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::RequestSubsystem(name),
        ))
    }

    async fn _data(&mut self, server_channel_id: ServerChannelId, data: Bytes) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%server_channel_id.0, ?data, "Data");
        let has_pty = self.channels.get(&channel_id).is_some_and(Channel::has_pty);
        // Only a terminal turns Ctrl-C into a 0x03 byte. On a forwarded
        // connection it's payload — RDP's first packet starts with 0x03, and
        // with `ssh -N` it arrives while the target is still connecting (#2658).
        if has_pty
            && (self.target.is_connecting() || self.target.is_awaiting_approval())
            && data.first() == Some(&3)
        {
            info!(channel=%channel_id, "User requested connection abort (Ctrl-C)");
            self.disconnect_token.cancel();
            if self.target.is_awaiting_approval() {
                self.close(CloseReason::Notice("Session closed")).await;
            } else {
                // The target client reports the aborted attempt, and its
                // `Disconnected` state closes the session
                self.stop_target();
            }
            return Ok(());
        }

        if has_pty {
            let _ = self
                .event_sender
                .try_send_once(Event::ConsoleInput(data.clone()))
                .await;
        }

        // While a command approval is pending, stdin is held and replayed
        // after the approved exec; the target is not dialed yet.
        if self.command_approval.is_some() {
            match self.hold_command_op(channel_id, ChannelOperation::Data(data.clone()), data.len())
            {
                Some(true) => return Ok(()),
                Some(false) => {
                    self.close(CloseReason::Notice(
                        "Only a single approved command may run on this target",
                    ))
                    .await;
                    return Ok(());
                }
                None => {}
            }
        }

        // While the target selection menu is open, keystrokes drive the menu
        // (handled above) and there's no target to forward them to.
        // Otherwise forward the data even before the target connection is
        // established: the remote client buffers channel operations and
        // replays them in order once connected, so early stdin (e.g. rsync,
        // scp or Ansible pipelining payloads sent right after the exec
        // request) must not be dropped (#2065).
        if self.target.is_menu() {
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
        &mut self,
        server_channel_id: ServerChannelId,
        code: u32,
        data: Bytes,
    ) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%server_channel_id.0, ?data, "Data");
        let bytes = data.len();
        if let Some(held) = self.hold_command_op(
            channel_id,
            ChannelOperation::ExtendedData {
                ext: code,
                data: data.clone(),
            },
            bytes,
        ) {
            if !held {
                warn!(channel=%channel_id, "Dropping extended data on a command-approval target");
            }
            return Ok(());
        }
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

    async fn authenticate(
        &mut self,
        username: &Secret<String>,
        attempt: AuthAttempt,
    ) -> russh::server::Auth {
        match self.auth.attempt(username, attempt).await {
            AuthVerdict::Accepted(login) => match self.commit_login(login).await {
                Ok(()) => russh::server::Auth::Accept,
                Err(error) => {
                    error!(?error, "Failed to start the session after authentication");
                    russh::server::Auth::reject()
                }
            },
            AuthVerdict::Refused(auth) => auth,
        }
    }

    /// russh is told to accept only if this succeeds
    async fn commit_login(&mut self, login: Login) -> Result<()> {
        self.server_handle
            .lock()
            .await
            .set_user_info(login.user_info.clone())
            .await?;

        match login.destination {
            LoginDestination::Menu(identity) => self.target.show_menu(identity)?,
            LoginDestination::Target(authorization) => {
                // The authorization already carries the resolved target; all that's left is
                // that it be reachable over SSH.
                let target_name = authorization.target().name.clone();
                if let Ok(authorization) = authorization.narrow::<TargetSSHOptions>() {
                    let started = self
                        .server_handle
                        .lock()
                        .await
                        .start_target_session(authorization)
                        .await?;
                    self.enter_target_session(started).await?;
                } else {
                    warn!("Selected target is not an SSH target");
                    self.target.target_not_found(target_name)?;
                }
            }
        }

        self.user_info = Some(login.user_info);
        self.remember_approval_by = login.remember_approval_by;
        Ok(())
    }

    fn _channel_close(&mut self, server_channel_id: ServerChannelId) -> Result<()> {
        let Ok(channel_id) = self.map_channel(server_channel_id) else {
            debug!(channel=%server_channel_id.0, "Channel already closed");
            return Ok(());
        };
        debug!(channel=%channel_id, "Closing channel");
        self.send_command(RCCommand::Channel(channel_id, ChannelOperation::Close))?;
        self.channels.close(channel_id);
        Ok(())
    }

    fn _channel_eof(&mut self, server_channel_id: ServerChannelId) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%channel_id, "EOF");
        if self
            .hold_command_op(channel_id, ChannelOperation::Eof, 0)
            .is_some()
        {
            return Ok(());
        }
        let _ = self.send_command(RCCommand::Channel(channel_id, ChannelOperation::Eof));
        Ok(())
    }

    pub fn _channel_signal(
        &mut self,
        server_channel_id: ServerChannelId,
        signal: Sig,
    ) -> Result<()> {
        let channel_id = self.map_channel(server_channel_id)?;
        debug!(channel=%channel_id, ?signal, "Signal");
        if self
            .hold_command_op(channel_id, ChannelOperation::Signal(signal.clone()), 0)
            .is_some()
        {
            return Ok(());
        }
        self.send_command(RCCommand::Channel(
            channel_id,
            ChannelOperation::Signal(signal),
        ))?;
        Ok(())
    }
}
