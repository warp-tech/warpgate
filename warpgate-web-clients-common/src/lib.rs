//! Shared plumbing for Warpgate's browser client crates (`warpgate-web-ssh`,
//! `warpgate-web-desktop`). Both proxy a backend protocol to a WebSocket and need the
//! same machinery: a buffered outbound queue that survives brief reconnects, a session
//! phase the browser can render, a liveness flag, a disconnect grace timer, an in-memory
//! registry of live sessions, the admission gate and the WebSocket pump loop.
//!
//! Only the message type and the protocol-specific `create_session`/event loop differ,
//! so those live in each crate; everything here is generic over the message type `M`.

use std::collections::{HashMap, VecDeque};
use std::fmt::{Debug, Display};
use std::future::Future;
use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use poem::web::websocket::{Message, WebSocketStream};
use serde::Serialize;
use tokio::sync::futures::Notified;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use warpgate_common::auth::RememberApprovalBy;
use warpgate_common::{
    FromTargetOptions, Protocol, UserFacingReason, UserId, UserSessionId, WarpgateError,
};
use warpgate_common_http::auth::FullUserAuthorization;
use warpgate_core::approvals::{Admission, GatedConnection, admit_target_session};
use warpgate_core::{
    AdmittedTarget, Services, SessionHandle, State, TargetAuthorization, UserSessionStateInit,
    WarpgateServerHandle,
};
use warpgate_db_entities::Target::TargetKind;

/// Session grace period: how long a session lingers without a WebSocket attached before the
/// manager reaps it, so a page reload / brief network blip can reattach and replay the buffer.
const DISCONNECT_GRACE: Duration = Duration::from_secs(60);

const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveSessionPhase {
    AwaitingApproval,
    Connecting,
    Connected,
}

/// Session phase as reported to the frontend
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum SessionPhase {
    AwaitingApproval {
        /// Why approval is needed, for which account, and how long the request waits: set when
        /// an access policy asked for it.
        #[serde(skip_serializing_if = "Option::is_none")]
        notice: Option<String>,
    },
    Connecting,
    Connected,
    Closed {
        reason: CloseReason,
        message: Option<String>,
    },
}

impl From<LiveSessionPhase> for SessionPhase {
    fn from(phase: LiveSessionPhase) -> Self {
        match phase {
            LiveSessionPhase::AwaitingApproval => Self::AwaitingApproval { notice: None },
            LiveSessionPhase::Connecting => Self::Connecting,
            LiveSessionPhase::Connected => Self::Connected,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    ApprovalRejected,
    ApprovalTimedOut,
    Error,
    Disconnected,
}

pub struct WebSessionHandle(CancellationToken);

impl SessionHandle for WebSessionHandle {
    fn close(&mut self) {
        self.0.cancel();
    }
}

/// Whether a buffered outbound message may be dropped when the buffer is over budget.
///
/// Structural messages (session phase, resize, …) must return `false` — losing one desyncs
/// the client. A terminal's byte stream can shed the oldest output; a desktop can shed old
/// framebuffer deltas but never a resize. Each crate's `ServerMessage` implements this.
pub trait Sheddable {
    fn is_droppable(&self) -> bool;
}

/// outbound queue and latest phase
struct Outbox<M> {
    buffer: VecDeque<M>,
    /// Max retained *droppable* messages; non-droppable ones are never counted or shed.
    shed_cap: usize,
    phase: SessionPhase,
    /// The latest phase is still in `buffer`, not yet delivered
    phase_queued: bool,
}

impl<M: Sheddable + From<SessionPhase>> Outbox<M> {
    fn new(initial_capacity: usize, shed_cap: usize) -> Self {
        Self {
            buffer: VecDeque::with_capacity(initial_capacity),
            shed_cap,
            phase: SessionPhase::Connecting,
            phase_queued: false,
        }
    }

    /// Queue a message, shedding the oldest droppable messages beyond `shed_cap` (never a
    /// structural one). The buffer stays small, so the scan is over a handful of items.
    fn enqueue(&mut self, msg: M) {
        let droppable = msg.is_droppable();
        self.buffer.push_back(msg);
        if droppable {
            while self.buffer.iter().filter(|m| m.is_droppable()).count() > self.shed_cap {
                let Some(idx) = self.buffer.iter().position(Sheddable::is_droppable) else {
                    break;
                };
                self.buffer.remove(idx);
            }
        }
    }

    fn transition(&mut self, phase: SessionPhase) {
        self.phase = phase.clone();
        self.phase_queued = true;
        self.enqueue(M::from(phase));
    }

    /// Re-send the current phase to a newly attached client, unless it is already
    /// queued: a duplicate `connected` makes the web SSH client open a second channel.
    fn replay_phase(&mut self) {
        if !self.phase_queued {
            self.transition(self.phase.clone());
        }
    }

    fn drain(&mut self) -> Vec<M> {
        self.phase_queued = false;
        self.buffer.drain(..).collect()
    }
}

/// Protocol-agnostic session core: identity, a bounded replayable outbound buffer, the
/// session phase, a cancellation token, a liveness flag, and the disconnect grace timer.
/// Each crate wraps this with its protocol-specific backend handles and input methods
/// (and `Deref`s to it for the shared surface).
pub struct WebSession<M> {
    id: UserSessionId,
    user_id: UserId,
    target_name: String,
    target_kind: TargetKind,

    // Kept alive so the registered Warpgate session (and its DB row) isn't dropped early.
    server_handle: Arc<Mutex<WarpgateServerHandle>>,

    cancel: CancellationToken,

    outbox: Mutex<Outbox<M>>,
    output_notify: Notify,

    is_dead: AtomicBool,
    disconnect_timer: Mutex<Option<JoinHandle<()>>>,
}

impl<M: Sheddable + From<SessionPhase>> WebSession<M> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: UserSessionId,
        user_id: UserId,
        target_name: String,
        target_kind: TargetKind,
        server_handle: Arc<Mutex<WarpgateServerHandle>>,
        cancel: CancellationToken,
        initial_capacity: usize,
        shed_cap: usize,
    ) -> Self {
        Self {
            id,
            user_id,
            target_name,
            target_kind,
            server_handle,
            cancel,
            outbox: Mutex::new(Outbox::new(initial_capacity, shed_cap)),
            output_notify: Notify::new(),
            is_dead: AtomicBool::new(false),
            disconnect_timer: Mutex::new(None),
        }
    }

    /// Queue an outbound message and wake any waiting sender.
    pub async fn push(&self, msg: M) {
        self.outbox.lock().await.enqueue(msg);
        self.output_notify.notify_waiters();
    }

    pub async fn set_phase(&self, phase: LiveSessionPhase) {
        self.transition(phase.into()).await;
    }

    /// The session is waiting for an approval; `notice` says why, when there is more to say
    /// than "an administrator has to approve it".
    pub async fn set_awaiting_approval(&self, notice: Option<String>) {
        self.transition(SessionPhase::AwaitingApproval { notice })
            .await;
    }

    async fn transition(&self, phase: SessionPhase) {
        self.outbox.lock().await.transition(phase);
        self.output_notify.notify_waiters();
    }

    async fn end(&self, reason: CloseReason, message: Option<String>) {
        self.transition(SessionPhase::Closed { reason, message })
            .await;
        self.is_dead.store(true, Ordering::Relaxed);
        self.output_notify.notify_waiters();
    }

    pub async fn replay_phase(&self) {
        self.outbox.lock().await.replay_phase();
        self.output_notify.notify_waiters();
    }

    pub async fn drain_buffer(&self) -> Vec<M> {
        self.outbox.lock().await.drain()
    }

    pub fn wait_buffer(&self) -> Notified<'_> {
        self.output_notify.notified()
    }

    pub const fn id(&self) -> UserSessionId {
        self.id
    }

    pub const fn user_id(&self) -> UserId {
        self.user_id
    }

    pub fn target_name(&self) -> &str {
        &self.target_name
    }

    pub const fn target_kind(&self) -> &TargetKind {
        &self.target_kind
    }

    fn is_dead(&self) -> bool {
        self.is_dead.load(Ordering::Relaxed)
    }

    pub const fn cancellation(&self) -> &CancellationToken {
        &self.cancel
    }

    pub const fn server_handle(&self) -> &Arc<Mutex<WarpgateServerHandle>> {
        &self.server_handle
    }

    /// Ask the lifecycle task to tear this session down (admin disconnect, reaping).
    pub fn abort(&self) {
        self.cancel.cancel();
    }

    /// Forward cancellation event into mpsc channel
    pub fn forward_cancellation(&self, abort_tx: UnboundedSender<()>) {
        let cancel = self.cancel.clone();
        tokio::spawn(async move {
            cancel.cancelled().await;
            let _ = abort_tx.send(());
        });
    }

    /// Arm the grace timer that reaps this session if no client attaches in time.
    pub async fn start_disconnect_timer<S: ManagedSession>(&self, registry: ClientManager<S>) {
        let id = self.id;
        let timer = tokio::spawn(async move {
            tokio::time::sleep(DISCONNECT_GRACE).await;
            registry.remove_session(id).await;
        });
        *self.disconnect_timer.lock().await = Some(timer);
    }

    pub async fn cancel_disconnect_timer(&self) {
        if let Some(handle) = self.disconnect_timer.lock().await.take() {
            handle.abort();
        }
    }
}

/// A live session held by a [`ClientManager`].
pub trait ManagedSession: Send + Sync + 'static {
    fn id(&self) -> UserSessionId;
    fn user_id(&self) -> UserId;
    /// Invoked when the manager drops this session (abort the backend)
    fn on_removed(&self);
}

pub async fn register_provisional_web_client_session(
    services: &Services,
    protocol: Protocol,
    remote_address: Option<SocketAddr>,
    cancel: &CancellationToken,
) -> Result<Arc<Mutex<WarpgateServerHandle>>, WarpgateError> {
    let server_handle = State::register_node_local_user_session(
        &services.state,
        protocol,
        UserSessionStateInit {
            remote_address,
            handle: Box::new(WebSessionHandle(cancel.clone())),
        },
    )
    .await?;
    server_handle.lock().await.mark_provisional();
    Ok(server_handle)
}

/// `connect` connects to target and relays until the backend is done
pub async fn run_web_client_lifecycle<S, M, O, E, Fut>(
    session: &Arc<S>,
    registry: ClientManager<S>,
    services: &Services,
    authorization: TargetAuthorization<O>,
    remote_address: Option<SocketAddr>,
    connect: impl FnOnce(AdmittedTarget<O>) -> Fut,
) where
    S: ManagedSession + Deref<Target = WebSession<M>>,
    M: Sheddable + From<SessionPhase>,
    O: FromTargetOptions + Send + Sync,
    E: Display + UserFacingReason,
    Fut: Future<Output = Result<(), E>>,
{
    let _cancel_on_exit = session.cancellation().clone().drop_guard();
    let cancel = session.cancellation();
    // Cancellation drops the gate future, which withdraws the approval request.
    let admission = tokio::select! {
        () = cancel.cancelled() => None,
        admission = admit(session, services, authorization, remote_address) => Some(admission),
    };
    let (reason, message) = match admission {
        Some(Ok(Admission::Admitted(admitted))) if !cancel.is_cancelled() => {
            match connect(admitted).await {
                Err(error) if !cancel.is_cancelled() => {
                    (CloseReason::Error, Some(error.user_facing_reason()))
                }
                // The backend ended because we told it to.
                _ => (CloseReason::Disconnected, None),
            }
        }
        Some(Ok(Admission::Admitted(_))) | None => (CloseReason::Disconnected, None),
        Some(Ok(Admission::Refused)) => (CloseReason::ApprovalRejected, None),
        Some(Ok(Admission::Expired)) => (CloseReason::ApprovalTimedOut, None),
        Some(Err(error)) => {
            warn!(session=%session.id(), %error, "Failed to admit the web client session");
            (CloseReason::Error, Some(error.user_facing_reason()))
        }
    };
    session.end(reason, message).await;
    registry.remove_session(session.id()).await;
}

async fn admit<M, O>(
    session: &WebSession<M>,
    services: &Services,
    authorization: TargetAuthorization<O>,
    remote_address: Option<SocketAddr>,
) -> Result<Admission<O>, WarpgateError>
where
    M: Sheddable + From<SessionPhase>,
    O: FromTargetOptions + Send + Sync,
{
    let target_name = authorization.target().name.clone();
    admit_target_session(
        services,
        session.server_handle(),
        authorization,
        GatedConnection {
            remote_ip: remote_address.map(|address| address.ip()),
            credentials: RememberApprovalBy::Nothing,
        },
        || async {
            let session_id = session.server_handle().lock().await.user_session_id();
            let notice = services
                .pending_approval_notice(session_id, &target_name)
                .await;
            session.set_awaiting_approval(notice).await;
            Ok(())
        },
    )
    .await
}

/// In-memory registry of live sessions, keyed by id. Each crate wraps this and adds its own
/// protocol-specific `create_session`.
pub struct ClientManager<S> {
    sessions: Arc<Mutex<HashMap<UserSessionId, Arc<S>>>>,
}

impl<S> Default for ClientManager<S> {
    fn default() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

// avoid S: Clone
impl<S> Clone for ClientManager<S> {
    fn clone(&self) -> Self {
        Self {
            sessions: self.sessions.clone(),
        }
    }
}

impl<S: ManagedSession> ClientManager<S> {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn lookup_user_session(
        &self,
        id: UserSessionId,
        user: &FullUserAuthorization,
    ) -> Option<Arc<S>> {
        self.sessions
            .lock()
            .await
            .get(&id)
            .filter(|session| session.user_id() == user.user_id())
            .cloned()
    }

    pub async fn try_insert(
        &self,
        session: Arc<S>,
        max_per_user: usize,
    ) -> Result<(), WarpgateError> {
        let mut sessions = self.sessions.lock().await;
        let live = sessions
            .values()
            .filter(|s| s.user_id() == session.user_id())
            .count();
        if live >= max_per_user {
            return Err(WarpgateError::SessionLimitReached);
        }
        sessions.insert(session.id(), session);
        Ok(())
    }

    pub async fn remove_session(&self, id: UserSessionId) {
        if let Some(session) = self.sessions.lock().await.remove(&id) {
            session.on_removed();
        }
    }
}

pub async fn run_stream_loop<S, M, Fut>(
    session: &Arc<S>,
    registry: ClientManager<S>,
    socket: WebSocketStream,
    encode: impl Fn(&M) -> Message,
    mut decode_and_handle: impl FnMut(String) -> Fut,
) where
    S: ManagedSession + Deref<Target = WebSession<M>>,
    M: Sheddable + From<SessionPhase>,
    Fut: Future<Output = ()> + Send,
{
    let (mut sink, mut stream) = socket.split();

    let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await; // consume the immediate first tick

    loop {
        let notified = session.wait_buffer();
        tokio::pin!(notified);
        notified.as_mut().enable();

        // flush entire outbound buffer before reading inputs
        let mut closed = false;
        let batch = session.drain_buffer().await;
        let had_messages = !batch.is_empty();
        for msg in batch {
            if sink.feed(encode(&msg)).await.is_err() {
                closed = true;
                break;
            }
        }
        if !closed && had_messages && sink.flush().await.is_err() {
            closed = true;
        }
        if closed || session.is_dead() {
            break;
        }

        tokio::select! {
            () = notified.as_mut() => {}

            maybe_msg = stream.next() => {
                match maybe_msg {
                    Some(Ok(Message::Text(text))) => decode_and_handle(text).await,
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }

            _ = keepalive.tick() => {
                if sink.send(Message::Ping(vec![])).await.is_err() {
                    break;
                }
            }
        }
    }

    session.start_disconnect_timer(registry).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq)]
    struct TestMessage(SessionPhase);

    impl From<SessionPhase> for TestMessage {
        fn from(phase: SessionPhase) -> Self {
            Self(phase)
        }
    }

    impl Sheddable for TestMessage {
        fn is_droppable(&self) -> bool {
            false
        }
    }

    fn outbox() -> Outbox<TestMessage> {
        Outbox::new(0, 16)
    }

    #[test]
    fn replay_does_not_repeat_an_undelivered_phase() {
        let mut outbox = outbox();
        outbox.transition(SessionPhase::Connecting);
        outbox.transition(SessionPhase::Connected);

        // the first WebSocket attaches before anything was delivered
        outbox.replay_phase();

        assert_eq!(
            outbox.drain(),
            vec![
                TestMessage(SessionPhase::Connecting),
                TestMessage(SessionPhase::Connected),
            ]
        );
    }

    #[test]
    fn replay_resends_the_phase_after_delivery() {
        let mut outbox = outbox();
        outbox.transition(SessionPhase::Connected);
        outbox.drain();

        // a reconnecting WebSocket needs the current phase again
        outbox.replay_phase();
        outbox.replay_phase();

        assert_eq!(outbox.drain(), vec![TestMessage(SessionPhase::Connected)]);
    }
}
