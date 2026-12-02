use anyhow::Result;
use bytes::Bytes;
use russh::Channel;
use russh::client::Msg;
use tokio::sync::mpsc::{Sender, UnboundedReceiver};
use tracing::*;
use uuid::Uuid;
use warpgate_common::UserSessionId;

use super::error::SshClientError;
use crate::{ChannelOperation, RCEvent};

pub struct SessionChannel {
    client_channel: Channel<Msg>,
    channel_id: Uuid,
    ops_rx: UnboundedReceiver<ChannelOperation>,
    events_tx: Sender<RCEvent>,
    session_id: UserSessionId,
    closed: bool,
}

impl SessionChannel {
    pub const fn new(
        client_channel: Channel<Msg>,
        channel_id: Uuid,
        ops_rx: UnboundedReceiver<ChannelOperation>,
        events_tx: Sender<RCEvent>,
        session_id: UserSessionId,
    ) -> Self {
        Self {
            client_channel,
            channel_id,
            ops_rx,
            events_tx,
            session_id,
            closed: false,
        }
    }

    pub async fn run(mut self) -> Result<(), SshClientError> {
        loop {
            tokio::select! {
                incoming_data = self.ops_rx.recv() => {
                    match incoming_data {
                        Some(ChannelOperation::Data(data)) => {
                            self.client_channel.data(&*data).await?;
                        }
                        Some(ChannelOperation::ExtendedData { ext, data }) => {
                            self.client_channel.extended_data(ext, &*data).await?;
                        }
                        Some(ChannelOperation::RequestPty(request)) => {
                            self.client_channel.request_pty(
                                false,
                                &request.term,
                                request.col_width,
                                request.row_height,
                                request.pix_width,
                                request.pix_height,
                                &request.modes,
                            ).await?;
                        }
                        Some(ChannelOperation::ResizePty(request)) => {
                            self.client_channel.window_change(
                                request.col_width,
                                request.row_height,
                                request.pix_width,
                                request.pix_height,
                            ).await?;
                        },
                        Some(ChannelOperation::RequestShell) => {
                            self.client_channel.request_shell(false).await?;
                        },
                        Some(ChannelOperation::RequestEnv(name, value)) => {
                            self.client_channel.set_env(false, name, value).await?;
                        },
                        Some(ChannelOperation::RequestExec(command)) => {
                            self.client_channel.exec(false, command).await?;
                        },
                        Some(ChannelOperation::RequestSubsystem(name)) => {
                            self.client_channel.request_subsystem(false, &name).await?;
                        },
                        Some(ChannelOperation::Eof) => {
                            self.client_channel.eof().await?;
                        },
                        Some(ChannelOperation::Signal(signal)) => {
                            self.client_channel.signal(signal).await?;
                        },
                        Some(ChannelOperation::OpenShell | ChannelOperation::OpenDirectTCPIP { .. } | ChannelOperation::OpenDirectStreamlocal { .. } | ChannelOperation::OpenX11 { .. }) => unreachable!(),
                        Some(ChannelOperation::RequestX11(request)) => {
                            self.client_channel.request_x11(
                                true,
                                request.single_conection,
                                request.x11_auth_protocol,
                                request.x11_auth_cookie,
                                request.x11_screen_number,
                            ).await?;
                        },
                        Some(ChannelOperation::AgentForward) => {
                            self.client_channel.agent_forward(
                                true,
                            ).await?;
                        }
                        Some(ChannelOperation::Close)
                        | None => break,
                    }
                }
                channel_event = self.client_channel.wait() => {
                    match channel_event {
                        Some(russh::ChannelMsg::Data { data }) => {
                            let bytes: &[u8] = &data;
                            debug!("channel data: {bytes:?}");
                            self.events_tx.send(RCEvent::Output(
                                self.channel_id,
                                Bytes::from(bytes.to_vec()),
                            )).await.map_err(|_| SshClientError::MpscError)?;
                        }
                        Some(russh::ChannelMsg::Close) => {
                            break;
                        },
                        Some(russh::ChannelMsg::Success) => {
                            self.events_tx.send(RCEvent::Success(self.channel_id)).await.map_err(|_| SshClientError::MpscError)?;
                        },
                        Some(russh::ChannelMsg::Failure) => {
                            self.events_tx.send(RCEvent::ChannelFailure(self.channel_id)).await.map_err(|_| SshClientError::MpscError)?;
                        },
                        Some(russh::ChannelMsg::Eof) => {
                            self.events_tx.send(RCEvent::Eof(self.channel_id)).await.map_err(|_| SshClientError::MpscError)?;
                        }
                        Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                            self.events_tx.send(RCEvent::ExitStatus(self.channel_id, exit_status)).await.map_err(|_| SshClientError::MpscError)?;
                        }
                        Some(russh::ChannelMsg::ExitSignal {
                            core_dumped, error_message, lang_tag, signal_name
                        }) => {
                            self.events_tx.send(RCEvent::ExitSignal {
                                channel: self.channel_id, core_dumped, error_message, lang_tag, signal_name
                            }).await.map_err(|_| SshClientError::MpscError)?;
                        },
                        Some(russh::ChannelMsg::WindowAdjusted { .. } | russh::ChannelMsg::XonXoff { .. }) => { }
                        Some(russh::ChannelMsg::ExtendedData { data, ext }) => {
                            let data: &[u8] = &data;
                            self.events_tx.send(RCEvent::ExtendedData {
                                channel: self.channel_id,
                                data: Bytes::from(data.to_vec()),
                                ext,
                            }).await.map_err(|_| SshClientError::MpscError)?;
                        }
                        Some(msg) => {
                            warn!("unhandled channel message: {:?}", msg);
                        }
                        None => {
                            break
                        },
                    }
                }
            }
        }
        self.close_and_wait().await;
        Ok(())
    }

    /// Delivers the close, rather than attempting it.
    ///
    /// `events_tx` holds 1024 events and every chunk of target output takes one
    /// of them, so a session that has just streamed a large amount leaves the
    /// queue full at exactly the moment the channel ends. `try_send` then fails,
    /// the close is discarded, and the client is never told its channel is over.
    async fn close_and_wait(&mut self) {
        if !self.closed {
            let _ = self.events_tx.send(RCEvent::Close(self.channel_id)).await;
            self.closed = true;
        }
    }

    /// The same, for `Drop`, where there is nothing to await with.
    fn close(&mut self) {
        if !self.closed {
            let _ = self.events_tx.try_send(RCEvent::Close(self.channel_id));
            self.closed = true;
        }
    }
}

impl Drop for SessionChannel {
    fn drop(&mut self) {
        let () = self.close();
        info!(channel=%self.channel_id, session=%self.session_id, "Closed");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use russh::server::{Auth, ChannelOpenHandle, Session};
    use russh::{ChannelId, Pty};
    use tokio::sync::mpsc;
    use tokio::task::JoinSet;
    use warpgate_common::helpers::rng::get_crypto_rng;

    use super::*;
    use crate::{PtyRequest, X11Request};

    struct Client;

    impl russh::client::Handler for Client {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    struct Target {
        accept_x11: bool,
        shell_started: bool,
    }

    impl russh::server::Handler for Target {
        type Error = russh::Error;

        async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _channel: Channel<russh::server::Msg>,
            reply: ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn pty_request(
            &mut self,
            channel: ChannelId,
            _term: &str,
            _col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(Pty, u32)],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            // russh gates this reply on the actual wire want_reply flag.
            session.channel_success(channel)?;
            session.data(channel, Bytes::from_static(b"pty processed"))?;
            Ok(())
        }

        async fn x11_request(
            &mut self,
            channel: ChannelId,
            _single_connection: bool,
            _protocol: &str,
            _cookie: &str,
            _screen: u32,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            if self.accept_x11 {
                session.channel_success(channel)?;
            } else {
                session.channel_failure(channel)?;
            }
            session.data(channel, Bytes::from_static(b"x11 processed"))?;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: ChannelId,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.shell_started = true;
            session.channel_success(channel)?;
            session.data(channel, Bytes::from_static(b"shell processed"))?;
            Ok(())
        }

        async fn data(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            assert!(self.shell_started, "echo must follow shell");
            session.data(channel, Bytes::copy_from_slice(data))?;
            session.close(channel)?;
            Ok(())
        }
    }

    async fn expect_output(events: &mut mpsc::Receiver<RCEvent>, id: Uuid, expected: &[u8]) {
        match events.recv().await.expect("event stream closed") {
            RCEvent::Output(channel, data) => {
                assert_eq!(channel, id);
                assert_eq!(data.as_ref(), expected);
            }
            event => panic!("expected output {expected:?}, got {event:?}"),
        }
    }

    // Covers the upstream half of #1375 using production SessionChannel::run.
    // russh 0.65.4 does not expose the received want_reply in handler callbacks
    // (and its ChannelMsg notifications hardcode true). Observe it behaviorally:
    // a gated reply followed by a data marker must produce no reply for PTY/shell,
    // and exactly the real reply for X11. Markers also synchronize each request.
    async fn check_x11_reply(accept_x11: bool) {
        let mut tasks = JoinSet::new(); // abort and drop tasks even on assertion failure
        tokio::time::timeout(Duration::from_secs(10), async {
            let (client_io, server_io) = tokio::io::duplex(65536);
            let server_config = russh::server::Config {
                keys: vec![
                    russh::keys::PrivateKey::random(
                        &mut get_crypto_rng(),
                        russh::keys::Algorithm::Ed25519,
                    )
                    .unwrap(),
                ],
                ..Default::default()
            };
            let server = russh::server::run_stream(
                Arc::new(server_config),
                server_io,
                Target {
                    accept_x11,
                    shell_started: false,
                },
            );
            tasks.spawn(async move { server.await.unwrap().await.unwrap() });
            let mut client = russh::client::connect_stream(
                Arc::new(russh::client::Config::default()),
                client_io,
                Client,
            )
            .await
            .unwrap();
            assert!(client.authenticate_none("test").await.unwrap().success());
            let channel = client.channel_open_session().await.unwrap();
            let id = Uuid::new_v4();
            let (ops, ops_rx) = mpsc::unbounded_channel();
            let (events_tx, mut events) = mpsc::channel(16);
            let session = SessionChannel::new(
                channel,
                id,
                ops_rx,
                events_tx,
                UserSessionId(Uuid::new_v4()),
            );
            tasks.spawn(async move { session.run().await.unwrap() });

            ops.send(ChannelOperation::RequestPty(PtyRequest {
                term: "xterm".into(),
                col_width: 80,
                row_height: 24,
                pix_width: 0,
                pix_height: 0,
                modes: vec![],
            }))
            .unwrap();
            expect_output(&mut events, id, b"pty processed").await;

            ops.send(ChannelOperation::RequestX11(X11Request {
                single_conection: true,
                x11_auth_protocol: "MIT-MAGIC-COOKIE-1".into(),
                x11_auth_cookie: String::new(),
                x11_screen_number: 0,
            }))
            .unwrap();
            match events.recv().await.unwrap() {
                RCEvent::Success(channel) if accept_x11 => assert_eq!(channel, id),
                RCEvent::ChannelFailure(channel) if !accept_x11 => assert_eq!(channel, id),
                event => panic!("incorrect X11 reply: {event:?}"),
            }
            expect_output(&mut events, id, b"x11 processed").await;

            ops.send(ChannelOperation::RequestShell).unwrap();
            expect_output(&mut events, id, b"shell processed").await;
            ops.send(ChannelOperation::Data(Bytes::from_static(b"echo-marker")))
                .unwrap();
            expect_output(&mut events, id, b"echo-marker").await;
            assert!(matches!(events.recv().await, Some(RCEvent::Close(channel)) if channel == id));
            assert!(events.recv().await.is_none(), "unexpected extra replies");
            drop(ops);
            client
                .disconnect(russh::Disconnect::ByApplication, "done", "")
                .await
                .unwrap();
            // russh reports the peer closing after our disconnect as Disconnect.
            assert!(matches!(
                client.await,
                Ok(()) | Err(russh::Error::Disconnect)
            ));
            while let Some(result) = tasks.join_next().await {
                result.unwrap();
            }
        })
        .await
        .expect("SSH request sequence timed out");
    }

    #[tokio::test]
    async fn x11_failure_is_the_only_reply_and_shell_still_echoes() {
        check_x11_reply(false).await;
    }

    #[tokio::test]
    async fn x11_success_is_the_only_reply_and_shell_still_echoes() {
        check_x11_reply(true).await;
    }
}
