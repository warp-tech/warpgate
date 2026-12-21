//! Handlers for what the target sends: connection state, channel output and
//! channel opens, and its answers to the client's channel opens

use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::Duration;

use anyhow::Result;
use futures::Future;
use russh::keys::{PublicKey, PublicKeyBase64};
use russh::{ChannelId, ChannelOpenFailure};
use tokio::sync::oneshot;
use tracing::*;
use uuid::Uuid;
use warpgate_common::{UserFacingReason, WarpgateError};
use warpgate_core::recordings::{ConnectionRecorder, TrafficConnectionParams};
use warpgate_db_entities::Parameters;
use warpgate_db_entities::Parameters::SshHostKeyVerificationMode;

use super::{
    CloseReason, Event, MAX_PENDING_CHANNEL_OPENS, ServerSession, TrafficRecorderKey,
    TrafficRecording,
};
use crate::server::channel_registry::Channel;
use crate::{
    ChannelOperation, ConnectionError, RCCommand, RCEvent, RCState, ServerChannelId,
    SshClientError, SshRecordingMetadata,
};

/// How long the client has to answer a channel open requested by the target.
/// Output deferred on an unanswered open keeps outbound slots from the other
/// channels
const SERVER_CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(60);

impl ServerSession {
    /// The client's id for a target-side channel
    fn client_channel(&self, channel: &Uuid) -> Result<ChannelId> {
        self.channels
            .get(channel)
            .and_then(Channel::server_id)
            .map(|id| id.0)
            .ok_or_else(|| anyhow::anyhow!("Channel not known"))
    }

    fn release_held_eof(&mut self, channel: &Uuid, id: ChannelId) -> Result<()> {
        if self
            .channels
            .get_mut(channel)
            .is_some_and(Channel::release_eof)
        {
            self.client.eof(id)?;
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
        self.target
            .record_connection(&self.services.recordings, recording)
            .await
    }

    async fn fail_on_channel_writer_error(&mut self, error: anyhow::Error) -> Result<()> {
        warn!(?error, "Failed to send SSH channel data");
        self.close(CloseReason::Ended).await;
        Err(error)
    }

    pub async fn handle_remote_event(&mut self, event: RCEvent) -> Result<()> {
        match event {
            RCEvent::HopConnected => {
                self.service_output.notify_hop_connected().await;
            }
            RCEvent::State(state) => match state {
                RCState::Connected => {
                    self.target.connected();
                    // The approved command is now being forwarded to the
                    // connected target; stamp and audit it.
                    if let Some(request_id) = self
                        .command_approval
                        .as_mut()
                        .and_then(|state| state.executed_request.take())
                    {
                        let services = self.services.clone();
                        tokio::spawn(async move {
                            services.mark_command_executed(request_id).await;
                        });
                    }
                    let msg = self
                        .service_output
                        .render_final_success_static_frame()
                        .await;
                    let _ = self.emit_pty_output(msg.as_bytes());
                }
                RCState::Disconnected => {
                    self.service_output.stop_progress();
                    self.close(CloseReason::Ended).await;
                }
                _ => {}
            },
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
                self.close(CloseReason::Error(&format!(
                    "Error: {}",
                    e.user_facing_reason()
                )))
                .await;
            }
            RCEvent::Output(channel, data) => {
                if let Some(channel_state) = self.channels.get_mut(&channel)
                    && let Err(error) = channel_state.record_output(&data).await
                {
                    return self.fail_on_recording_error(error).await;
                }

                let slot = self.intake.take_slot();
                let id = self.client_channel(&channel)?;
                if let Err(error) = self.client.write(id, data, slot) {
                    return self.fail_on_channel_writer_error(error).await;
                }
            }
            RCEvent::Close(channel) => {
                match self.client_channel(&channel) {
                    Ok(id) => {
                        self.release_held_eof(&channel, id)?;
                        self.client.close_channel(id)?;
                    }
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
                if !held {
                    let id = self.client_channel(&channel)?;
                    self.client.eof(id)?;
                }
            }
            RCEvent::ExitStatus(channel, code) => {
                let id = self.client_channel(&channel)?;
                self.client.exit_status(id, code)?;
                self.release_held_eof(&channel, id)?;
            }
            RCEvent::ExitSignal {
                channel,
                signal_name,
                core_dumped,
                error_message,
                lang_tag,
            } => {
                let id = self.client_channel(&channel)?;
                self.client
                    .exit_signal(id, signal_name, core_dumped, error_message, lang_tag)?;
                self.release_held_eof(&channel, id)?;
            }
            RCEvent::ExtendedData { channel, data, ext } => {
                if let Some(channel_state) = self.channels.get_mut(&channel)
                    && let Err(error) = channel_state.audit.on_error_output(&data).await
                {
                    return self.fail_on_recording_error(error.into()).await;
                }
                let slot = self.intake.take_slot();
                let id = self.client_channel(&channel)?;
                if let Err(error) = self.client.write_extended(id, ext, data, slot) {
                    return self.fail_on_channel_writer_error(error).await;
                }
            }
            RCEvent::Done | RCEvent::HostKeyReceived(..) => {}
            RCEvent::HostKeyUnknown(key, _, _, reply) => {
                self.handle_unknown_host_key(key, reply).await?;
            }
            RCEvent::ForwardedTcpIp(id, params) => {
                if self.command_approval.is_some() {
                    // A command-approval session runs one approved command;
                    // the target gets no channels of its own.
                    warn!("Refusing target-initiated channel on a command-approval target");
                    let _ = self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
                } else if let Some(session) = self.client.handle() {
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
                if self.command_approval.is_some() {
                    // A command-approval session runs one approved command;
                    // the target gets no channels of its own.
                    warn!("Refusing target-initiated channel on a command-approval target");
                    let _ = self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
                } else if let Some(session) = self.client.handle() {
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
                if self.command_approval.is_some() {
                    // A command-approval session runs one approved command;
                    // the target gets no channels of its own.
                    warn!("Refusing target-initiated channel on a command-approval target");
                    let _ = self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
                } else if let Some(session) = self.client.handle() {
                    self.open_server_channel_in_background(id, async move {
                        session.channel_open_agent().await
                    });
                }
            }
            RCEvent::X11(id, originator_address, originator_port) => {
                if self.command_approval.is_some() {
                    // A command-approval session runs one approved command;
                    // the target gets no channels of its own.
                    warn!("Refusing target-initiated channel on a command-approval target");
                    let _ = self.send_command(RCCommand::Channel(id, ChannelOperation::Close));
                } else if let Some(session) = self.client.handle() {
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
            // The target client reports the aborted attempt, and its
            // `Disconnected` state closes the session
            self.stop_target();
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

    /// Relay the target's answer to the client's channel open. The session
    /// task sends the confirmation and then replays the deferred target
    /// output, so server-speaks-first bytes never precede
    /// `CHANNEL_OPEN_CONFIRMATION` (#2328)
    pub(super) async fn finish_client_channel_open(
        &mut self,
        id: Uuid,
        result: Result<(), SshClientError>,
    ) -> Result<(), WarpgateError> {
        // The client is being disconnected, and dropping the entry refuses
        // its open
        if self.target.is_closed() {
            debug!(channel=%id, "Channel open resolved after the session closed");
            self.channels.close(id);
            return Ok(());
        }

        match result {
            Ok(()) => {
                // A command-approval channel was already confirmed to the
                // client locally (so it would send its exec before the
                // target was dialed); this is the target answering the
                // open forwarded after approval. Nothing to confirm again.
                if self.channels.get(&id).is_some_and(Channel::is_open) {
                    return Ok(());
                }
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
}
