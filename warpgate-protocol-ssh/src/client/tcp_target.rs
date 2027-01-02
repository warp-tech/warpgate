use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc::{Sender, UnboundedReceiver, UnboundedSender, channel, unbounded_channel};
use tokio::task::JoinSet;
use tracing::*;
use uuid::Uuid;
use warpgate_common::{TargetTcpOptions, UserSessionId};
use warpgate_core::connect_tcp_target;

use super::{ConnectionError, RCCommand, RCCommandReply, RemoteClientHandles};
use crate::{ChannelOperation, RCEvent};

const READ_BUFFER_SIZE: usize = 32 * 1024;

const NO_COMMANDS: &[u8] =
    b"Warpgate: a TCP target cannot run commands. Forward a port to reach it.\r\n";
const CTRL_C: u8 = 0x03;
const CTRL_D: u8 = 0x04;

type Commands = UnboundedReceiver<(RCCommand, Option<RCCommandReply>)>;

pub struct TcpTargetClient {
    options: TargetTcpOptions,
    events_tx: Sender<RCEvent>,
    pipes: HashMap<Uuid, UnboundedSender<ChannelOperation>>,
    /// Each task returns its channel when it ends
    channels: JoinSet<Uuid>,
}

impl TcpTargetClient {
    pub fn create(id: UserSessionId, options: TargetTcpOptions) -> io::Result<RemoteClientHandles> {
        let (events_tx, event_rx) = channel(1024);
        let (command_tx, command_rx) = unbounded_channel();
        let (abort_tx, abort_rx) = unbounded_channel();

        let this = Self {
            options,
            events_tx,
            pipes: HashMap::new(),
            channels: JoinSet::new(),
        };
        tokio::task::Builder::new()
            .name(&format!("SSH {id} TCP target"))
            .spawn(this.run(command_rx, abort_rx).instrument(Span::current()))?;

        Ok(RemoteClientHandles {
            event_rx,
            command_tx,
            abort_tx,
        })
    }

    async fn run(mut self, mut commands: Commands, mut abort: UnboundedReceiver<()>) {
        loop {
            tokio::select! {
                command = commands.recv() => match command {
                    None | Some((RCCommand::Disconnect, _)) => break,
                    Some((command, reply)) => self.handle_command(command, reply),
                },
                _ = abort.recv() => break,
                Some(ended) = self.channels.join_next() => {
                    if let Ok(channel_id) = ended {
                        self.pipes.remove(&channel_id);
                    }
                }
            }
        }
        self.channels.shutdown().await;
    }

    fn open_pipe(&mut self, channel_id: Uuid) -> UnboundedReceiver<ChannelOperation> {
        let (ops_tx, ops_rx) = unbounded_channel();
        self.pipes.insert(channel_id, ops_tx);
        ops_rx
    }

    fn handle_command(&mut self, command: RCCommand, reply: Option<RCCommandReply>) {
        let result = match command {
            RCCommand::Channel(channel_id, ChannelOperation::OpenShell) => {
                let ops_rx = self.open_pipe(channel_id);
                let events_tx = self.events_tx.clone();
                self.channels
                    .spawn(run_session(channel_id, ops_rx, events_tx).in_current_span());
                Ok(())
            }
            RCCommand::Channel(channel_id, ChannelOperation::OpenDirectTCPIP(_)) => {
                let ops_rx = self.open_pipe(channel_id);
                let forward = run_forward(
                    self.options.clone(),
                    channel_id,
                    ops_rx,
                    self.events_tx.clone(),
                    reply,
                );
                self.channels.spawn(forward.in_current_span());
                return;
            }
            // No input waits for a connection here. Dropping the ack answers it
            RCCommand::Channel(channel_id, operation)
            | RCCommand::ChannelInput(channel_id, operation, _) => {
                match (self.pipes.get(&channel_id), operation) {
                    (Some(pipe), operation) => {
                        let _ = pipe.send(operation);
                        Ok(())
                    }
                    (
                        None,
                        ChannelOperation::OpenDirectStreamlocal(_) | ChannelOperation::OpenX11(..),
                    ) => Err(ConnectionError::NotSupportedByTcpTarget.into()),
                    (None, operation) => {
                        debug!(channel=%channel_id, ?operation, "Operation for a closed channel");
                        Ok(())
                    }
                }
            }
            RCCommand::Connect(_)
            | RCCommand::CheckHostKey { .. }
            | RCCommand::ForwardTCPIP(..)
            | RCCommand::CancelTCPIPForward(..)
            | RCCommand::StreamlocalForward(_)
            | RCCommand::CancelStreamlocalForward(_)
            | RCCommand::Disconnect => Err(ConnectionError::NotSupportedByTcpTarget.into()),
        };
        if let Some(reply) = reply {
            let _ = reply.send(result);
        }
    }
}

/// Connects & answers reply & relay
async fn run_forward(
    options: TargetTcpOptions,
    channel_id: Uuid,
    ops_rx: UnboundedReceiver<ChannelOperation>,
    events_tx: Sender<RCEvent>,
    reply: Option<RCCommandReply>,
) -> Uuid {
    let stream = match connect_tcp_target(&options).await {
        Ok(stream) => stream,
        Err(error) => {
            warn!(channel=%channel_id, %error, "Failed to connect to the TCP target");
            match reply {
                Some(reply) => {
                    let _ = reply.send(Err(ConnectionError::from(error).into()));
                }
                None => {
                    let _ = events_tx.send(RCEvent::Close(channel_id)).await;
                }
            }
            return channel_id;
        }
    };
    if let Some(reply) = reply {
        let _ = reply.send(Ok(()));
    }

    if let Err(error) = relay(stream, channel_id, ops_rx, &events_tx).await {
        debug!(channel=%channel_id, %error, "Port forward failed");
    }
    let _ = events_tx.send(RCEvent::Close(channel_id)).await;
    channel_id
}

async fn relay(
    mut stream: TcpStream,
    channel_id: Uuid,
    mut ops_rx: UnboundedReceiver<ChannelOperation>,
    events_tx: &Sender<RCEvent>,
) -> io::Result<()> {
    let (mut reader, mut writer) = stream.split();
    let client_eof = AtomicBool::new(false);
    let target_eof = AtomicBool::new(false);

    let to_target = async {
        while let Some(operation) = ops_rx.recv().await {
            match operation {
                ChannelOperation::Data(data) => writer.write_all(&data).await?,
                ChannelOperation::Eof => {
                    writer.shutdown().await?;
                    client_eof.store(true, Ordering::Relaxed);
                    if target_eof.load(Ordering::Relaxed) {
                        break;
                    }
                }
                ChannelOperation::Close => break,
                operation => {
                    warn!(channel=%channel_id, ?operation, "Unexpected channel operation");
                }
            }
        }
        Ok::<_, io::Error>(())
    };
    let from_target = async {
        let mut buffer = BytesMut::new();
        loop {
            buffer.reserve(READ_BUFFER_SIZE);
            if reader.read_buf(&mut buffer).await? == 0 {
                break;
            }
            let output = RCEvent::Output(channel_id, buffer.split().freeze());
            if events_tx.send(output).await.is_err() {
                return Ok(());
            }
        }
        target_eof.store(true, Ordering::Relaxed);
        let _ = events_tx.send(RCEvent::Eof(channel_id)).await;
        Ok::<_, io::Error>(())
    };

    tokio::pin!(to_target);
    tokio::select! {
        result = &mut to_target => result,
        result = from_target => match result {
            Ok(()) if client_eof.load(Ordering::Relaxed) => Ok(()),
            Ok(()) => to_target.await,
            error => error,
        },
    }
}

async fn run_session(
    channel_id: Uuid,
    mut ops_rx: UnboundedReceiver<ChannelOperation>,
    events_tx: Sender<RCEvent>,
) -> Uuid {
    while let Some(operation) = ops_rx.recv().await {
        match operation {
            ChannelOperation::Data(data) if data.iter().any(|b| [CTRL_C, CTRL_D].contains(b)) => {
                let _ = events_tx.send(RCEvent::ExitStatus(channel_id, 0)).await;
                break;
            }
            ChannelOperation::Eof => {
                let _ = events_tx.send(RCEvent::ExitStatus(channel_id, 0)).await;
                break;
            }
            ChannelOperation::RequestExec(_) | ChannelOperation::RequestSubsystem(_) => {
                let _ = events_tx
                    .send(RCEvent::ExtendedData {
                        channel: channel_id,
                        data: Bytes::from_static(NO_COMMANDS),
                        ext: 1,
                    })
                    .await;
                let _ = events_tx.send(RCEvent::ExitStatus(channel_id, 1)).await;
                break;
            }
            ChannelOperation::Close => break,
            _ => {}
        }
    }
    let _ = events_tx.send(RCEvent::Close(channel_id)).await;
    channel_id
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    use super::*;
    use crate::DirectTCPIPParams;

    const WAIT: Duration = Duration::from_secs(5);

    async fn client_for(port: u16) -> RemoteClientHandles {
        let options = TargetTcpOptions {
            host: "127.0.0.1".into(),
            port,
            inactivity_timeout_seconds: None,
        };
        TcpTargetClient::create(UserSessionId(Uuid::new_v4()), options).unwrap()
    }

    async fn request(client: &RemoteClientHandles, command: RCCommand) -> bool {
        let (reply_tx, reply_rx) = oneshot::channel();
        client.command_tx.send((command, Some(reply_tx))).unwrap();
        timeout(WAIT, reply_rx).await.unwrap().unwrap().is_ok()
    }

    fn open_forward(channel: Uuid) -> RCCommand {
        let params = DirectTCPIPParams {
            host_to_connect: "ignored".into(),
            port_to_connect: 1,
            originator_address: "127.0.0.1".into(),
            originator_port: 1,
        };
        RCCommand::Channel(channel, ChannelOperation::OpenDirectTCPIP(params))
    }

    fn send(client: &RemoteClientHandles, channel: Uuid, operation: ChannelOperation) {
        let command = RCCommand::Channel(channel, operation);
        client.command_tx.send((command, None)).unwrap();
    }

    async fn next_event(client: &mut RemoteClientHandles) -> Option<RCEvent> {
        timeout(WAIT, client.event_rx.recv()).await.unwrap()
    }

    /// A session ends on `RCEvent::Done`. A login that is retried drops the
    /// client of the first attempt and must go on
    #[tokio::test]
    async fn a_dropped_client_does_not_end_the_session() {
        let RemoteClientHandles {
            mut event_rx,
            command_tx,
            abort_tx,
        } = client_for(1).await;
        abort_tx.send(()).unwrap();
        drop(command_tx);
        assert!(timeout(WAIT, event_rx.recv()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_shell_stays_open_until_the_client_leaves_it() {
        for leave in [
            ChannelOperation::Data(Bytes::from_static(b"\x03")),
            ChannelOperation::Data(Bytes::from_static(b"\x04")),
            ChannelOperation::Eof,
        ] {
            let mut client = client_for(1).await;
            let channel = Uuid::new_v4();
            send(&client, channel, ChannelOperation::OpenShell);
            send(&client, channel, ChannelOperation::RequestShell);
            send(
                &client,
                channel,
                ChannelOperation::Data(Bytes::from_static(b"ls\r")),
            );
            assert!(
                timeout(Duration::from_millis(100), client.event_rx.recv())
                    .await
                    .is_err(),
                "other input must not close the shell"
            );

            send(&client, channel, leave);
            assert!(matches!(
                next_event(&mut client).await,
                Some(RCEvent::ExitStatus(_, 0))
            ));
            assert!(matches!(
                next_event(&mut client).await,
                Some(RCEvent::Close(_))
            ));
        }
    }

    #[tokio::test]
    async fn only_tcp_forwards_are_served() {
        let client = client_for(1).await;
        let channel = Uuid::new_v4();
        for command in [
            RCCommand::ForwardTCPIP("127.0.0.1".into(), 8080),
            RCCommand::StreamlocalForward("/tmp/socket".into()),
            RCCommand::Channel(
                channel,
                ChannelOperation::OpenDirectStreamlocal("/tmp/socket".into()),
            ),
            RCCommand::Channel(channel, ChannelOperation::OpenX11("127.0.0.1".into(), 6000)),
        ] {
            let name = format!("{command:?}");
            assert!(!request(&client, command).await, "{name}");
        }
    }

    #[tokio::test]
    async fn an_unreachable_target_refuses_the_forward() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let client = client_for(port).await;
        assert!(!request(&client, open_forward(Uuid::new_v4())).await);
    }

    #[tokio::test]
    async fn the_target_can_answer_after_the_client_sent_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = client_for(listener.local_addr().unwrap().port()).await;
        let channel = Uuid::new_v4();
        assert!(request(&client, open_forward(channel)).await);
        let (mut target, _) = listener.accept().await.unwrap();

        send(
            &client,
            channel,
            ChannelOperation::Data(Bytes::from_static(b"ping")),
        );
        send(&client, channel, ChannelOperation::Eof);
        let mut received = vec![];
        timeout(WAIT, target.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, b"ping");

        target.write_all(b"pong").await.unwrap();
        drop(target);
        assert!(matches!(
            next_event(&mut client).await,
            Some(RCEvent::Output(id, data)) if id == channel && &data[..] == b"pong"
        ));
        assert!(matches!(next_event(&mut client).await, Some(RCEvent::Eof(id)) if id == channel));
        assert!(matches!(next_event(&mut client).await, Some(RCEvent::Close(id)) if id == channel));
    }

    #[tokio::test]
    async fn the_client_can_send_after_the_target_sent_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = client_for(listener.local_addr().unwrap().port()).await;
        let channel = Uuid::new_v4();
        assert!(request(&client, open_forward(channel)).await);
        let (mut target, _) = listener.accept().await.unwrap();

        target.shutdown().await.unwrap();
        assert!(matches!(next_event(&mut client).await, Some(RCEvent::Eof(id)) if id == channel));

        send(
            &client,
            channel,
            ChannelOperation::Data(Bytes::from_static(b"late")),
        );
        send(&client, channel, ChannelOperation::Eof);
        let mut received = vec![];
        timeout(WAIT, target.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, b"late");
        assert!(matches!(next_event(&mut client).await, Some(RCEvent::Close(id)) if id == channel));
    }
}
