use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::{Mutex, oneshot};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use uuid::Uuid;
use warpgate_common::{TargetSSHOptions, TargetSessionId, UserId, UserSessionId};
use warpgate_core::WarpgateServerHandle;
use warpgate_core::recordings::{self, SessionRecordings, TerminalRecorder};
use warpgate_db_entities::Target::TargetKind;
use warpgate_protocol_ssh::{
    ChannelAudit, ChannelOperation, PtyRequest, RCCommand, RCCommandReply, SshClientError,
    SshRecordingMetadata,
};
use warpgate_web_clients_common::{ManagedSession, Sheddable, WebSession};

use crate::protocol::ServerMessage;

/// Terminal output ring: the byte stream is droppable, so an idle/slow client's backlog is
/// capped at the most recent [`OUTPUT_BUFFER_CAPACITY`] output messages.
const OUTPUT_BUFFER_CAPACITY: usize = 2048;
const MAX_CHANNELS_PER_SESSION: usize = 256;

impl Sheddable for ServerMessage {
    fn is_droppable(&self) -> bool {
        matches!(self, Self::Output { .. })
    }
}

pub struct PendingHostKey {
    pub reply: oneshot::Sender<bool>,
}

pub struct WebSshSession {
    core: WebSession<ServerMessage>,

    command_tx: UnboundedSender<(RCCommand, Option<RCCommandReply>)>,

    channel_counter: Arc<AtomicUsize>,
    /// Bound once the target is admitted; recordings need it, so no channel is opened before.
    target_session_id: OnceLock<TargetSessionId>,
    recordings: Arc<SessionRecordings>,
    channel_audits: Arc<Mutex<HashMap<Uuid, ChannelAudit>>>,
    pending_host_key: Arc<Mutex<Option<PendingHostKey>>>,
}

impl WebSshSession {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: UserSessionId,
        user_id: UserId,
        target_name: String,
        target_kind: TargetKind,
        server_handle: Arc<Mutex<WarpgateServerHandle>>,
        cancel: CancellationToken,
        command_tx: UnboundedSender<(RCCommand, Option<RCCommandReply>)>,
        recordings: Arc<SessionRecordings>,
    ) -> Self {
        Self {
            core: WebSession::new(
                id,
                user_id,
                target_name,
                target_kind,
                server_handle,
                cancel,
                OUTPUT_BUFFER_CAPACITY,
                OUTPUT_BUFFER_CAPACITY,
            ),
            command_tx,
            channel_counter: Arc::new(AtomicUsize::new(0)),
            target_session_id: OnceLock::new(),
            recordings,
            channel_audits: Arc::new(Mutex::new(HashMap::new())),
            pending_host_key: Arc::new(Mutex::new(None)),
        }
    }

    pub fn bind_target_session(&self, id: TargetSessionId) {
        let _ = self.target_session_id.set(id);
    }

    pub async fn set_pending_host_key(&self, pending: PendingHostKey) {
        *self.pending_host_key.lock().await = Some(pending);
    }

    pub async fn take_pending_host_key(&self) -> Option<PendingHostKey> {
        self.pending_host_key.lock().await.take()
    }

    pub fn connect(&self, chain: Vec<TargetSSHOptions>) {
        let _ = self.command_tx.send((RCCommand::Connect(chain), None));
    }

    async fn start_recording(
        &self,
        target_session_id: &TargetSessionId,
    ) -> recordings::Result<Option<TerminalRecorder>> {
        let channel_number = self
            .channel_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.recordings
            .start::<TerminalRecorder, _>(
                target_session_id,
                SshRecordingMetadata::Shell {
                    channel: channel_number,
                },
            )
            .await
    }

    /// A recorded session must not continue unrecorded
    async fn fail_on_recording_error(&self, channel_id: Uuid, error: recordings::Error) {
        error!(session=%self.id(), channel=%channel_id, ?error, "Session recording failed, closing the session");
        self.push(ServerMessage::Error {
            message: "Session recording failed".into(),
        })
        .await;
        self.abort();
    }

    /// `false` if the recording failed and the session is ending
    async fn audit(
        &self,
        channel_id: Uuid,
        record: impl AsyncFnOnce(&mut ChannelAudit) -> recordings::Result<()>,
    ) -> bool {
        let result = match self.channel_audits.lock().await.get_mut(&channel_id) {
            Some(audit) => record(audit).await,
            None => Ok(()),
        };
        match result {
            Ok(()) => true,
            Err(error) => {
                self.fail_on_recording_error(channel_id, error).await;
                false
            }
        }
    }

    pub async fn end_channel(&self, channel_id: Uuid) {
        self.channel_audits.lock().await.remove(&channel_id);
    }

    fn command(&self, cmd: RCCommand) -> Option<oneshot::Receiver<Result<(), SshClientError>>> {
        let (tx, rx) = oneshot::channel();

        if self.command_tx.send((cmd, Some(tx))).is_err() {
            return None;
        }

        Some(rx)
    }

    pub async fn open_shell_channel(&self, cols: u32, rows: u32) -> Option<Uuid> {
        let target_session_id = self.target_session_id.get()?;
        if self.channel_audits.lock().await.len() >= MAX_CHANNELS_PER_SESSION {
            warn!(session=%self.id(), "Too many open channels");
            self.push(ServerMessage::Error {
                message: "Too many open channels".into(),
            })
            .await;
            return None;
        }
        let channel_id = Uuid::new_v4();

        info!(session=%self.id(), channel=%channel_id, "Opening session channel");

        let pty_request = make_pty_request(cols, rows);
        let mut audit = ChannelAudit::new(channel_id);
        let (cols, rows) = pty_request.screen_size();
        audit.start_command_detection(cols, rows);
        let started = async {
            let recorder = self.start_recording(target_session_id).await?;
            audit.set_recorder(recorder).await?;
            // seeds the recording with the initial screen size
            audit.on_resize(&pty_request).await
        }
        .await;
        if let Err(error) = started {
            self.fail_on_recording_error(channel_id, error).await;
            return None;
        }
        self.channel_audits.lock().await.insert(channel_id, audit);

        self.command(RCCommand::Channel(channel_id, ChannelOperation::OpenShell));
        self.command(RCCommand::Channel(
            channel_id,
            ChannelOperation::RequestPty(pty_request),
        ));
        self.command(RCCommand::Channel(
            channel_id,
            ChannelOperation::RequestShell,
        ));
        Some(channel_id)
    }

    pub async fn send_input(&self, channel_id: Uuid, data: Bytes) {
        if self
            .audit(channel_id, async |audit| audit.on_input(&data).await)
            .await
        {
            self.command(RCCommand::Channel(channel_id, ChannelOperation::Data(data)));
        }
    }

    /// `false` if the output could not be recorded. It must not be shown
    pub async fn on_output(&self, channel_id: Uuid, data: &[u8]) -> bool {
        self.audit(channel_id, async |audit| audit.on_output(data).await)
            .await
    }

    pub async fn resize_channel(&self, channel_id: Uuid, cols: u32, rows: u32) {
        let pty_request = make_pty_request(cols, rows);
        if self
            .audit(channel_id, async |audit| {
                audit.on_resize(&pty_request).await
            })
            .await
        {
            self.command(RCCommand::Channel(
                channel_id,
                ChannelOperation::ResizePty(pty_request),
            ));
        }
    }

    pub fn close_channel(&self, channel_id: Uuid) {
        self.command(RCCommand::Channel(channel_id, ChannelOperation::Close));
    }
}

impl std::ops::Deref for WebSshSession {
    type Target = WebSession<ServerMessage>;
    fn deref(&self) -> &Self::Target {
        &self.core
    }
}

impl ManagedSession for WebSshSession {
    fn id(&self) -> UserSessionId {
        self.core.id()
    }

    fn user_id(&self) -> UserId {
        self.core.user_id()
    }

    fn on_removed(&self) {
        self.core.abort();
    }
}

pub fn make_pty_request(cols: u32, rows: u32) -> PtyRequest {
    PtyRequest {
        term: "xterm-256color".to_owned(),
        col_width: cols,
        row_height: rows,
        pix_width: 0,
        pix_height: 0,
        modes: vec![],
    }
}
