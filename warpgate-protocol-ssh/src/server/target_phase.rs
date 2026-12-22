//! Tracks how far a session is on the way to its target: login, target menu,
//! administrator gate, target session, target connection. The state is
//! private, so session code can only change it through the methods below.
//! They enforce that only a login or the menu chooses a target, that the
//! approval wait and the dial each start once, that the target session does
//! not change after the dial, and that requests are parked only while no
//! target session exists

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use anyhow::Result;
use russh::server::ChannelOpenHandle;
use tokio::task::JoinHandle;
use tokio_util::task::AbortOnDropHandle;
use uuid::Uuid;
use warpgate_common::{TargetSSHOptions, TargetSessionId, WarpgateError};
use warpgate_core::recordings::{ConnectionRecorder, SessionRecordings, TrafficRecorder};
use warpgate_core::{AdmittedTarget, AuthorizedIdentity, TargetAuthorization};

use super::session::{TrafficRecorderKey, TrafficRecording};
use crate::{ChannelOperation, ServerChannelId, SshRecordingMetadata};

pub struct TargetPhase(State);

#[allow(clippy::large_enum_variant)]
enum State {
    /// No target session exists yet. Recordings are keyed on its id, so
    /// requests that need one wait in `parked`
    Selecting { stage: Stage, parked: Parked },
    Stamped {
        session: StampedTargetSession,
        link: Link,
    },
    /// The session has no target and will not get one
    Closed,
}

#[allow(clippy::large_enum_variant)]
enum Stage {
    /// No login has chosen a destination yet
    Undecided,
    Menu {
        /// The sealed account-wide proof from the login, for authorizing the
        /// selection. A ticket binds one target and grants no account-wide
        /// authorization, so a ticket login cannot enter the menu
        identity: AuthorizedIdentity,
        /// Every PTY shell opened at the menu runs a menu. Leaving the menu
        /// aborts them
        menus: Vec<AbortOnDropHandle<()>>,
    },
    /// The login named a target that is not reachable over SSH
    NotFound(String),
    PendingApproval(TargetAuthorization<TargetSSHOptions>),
    /// The session waits at the administrator gate.
    /// [`TargetPhase::next_step`] moved the authorization into that wait, so
    /// a second call cannot start another
    AwaitingApproval,
    /// A command-approval target was chosen; the session waits for the
    /// client's exec request before asking an administrator. The target is
    /// not dialed and no target session exists yet
    CommandApproval(TargetAuthorization<TargetSSHOptions>),
    /// The exec is held while an administrator decides on that exact
    /// command. [`TargetPhase::take_command_authorization`] moved the
    /// authorization into that wait, so a second exec cannot start another
    AwaitingCommandApproval,
}

impl Stage {
    const fn can_choose_target(&self) -> bool {
        matches!(self, Self::Undecided | Self::Menu { .. })
    }
}

#[allow(clippy::large_enum_variant)]
enum Link {
    /// The capability minted with the target session. Every pre-dial gate
    /// ran for exactly the host it dials
    Admitted(AdmittedTarget<TargetSSHOptions>),
    Connecting,
    Connected,
}

/// Requests that wait for the target session
#[derive(Default)]
pub struct Parked {
    /// Terminal recordings for the menu's shell and for shell/exec requests
    /// made while an approval is pending
    pub recordings: Vec<(Uuid, SshRecordingMetadata)>,
    /// Port-forward opens. They stay unanswered, so the client cannot send
    /// data that would go unrecorded. Dropping a handle rejects its open
    pub direct_opens: Vec<PendingDirectOpen>,
}

pub struct PendingDirectOpen {
    pub channel: ServerChannelId,
    pub operation: ChannelOperation,
    pub recording: TrafficRecording,
    pub open_handle: ChannelOpenHandle,
}

struct StampedTargetSession {
    id: TargetSessionId,
    /// Channels open at the same time to the same destination share a
    /// recording. Each channel's `ConnectionRecorder` holds it, so it ends
    /// when the last of them closes
    traffic_recorders: HashMap<TrafficRecorderKey, Weak<TrafficRecorder>>,
    inactivity_timeout: Option<Duration>,
}

impl StampedTargetSession {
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

/// What the session must do after [`TargetPhase::next_step`]. A variant with
/// a payload is returned once
pub enum NextStep {
    /// Nothing: the menu is open, the gate is pending, or the target was
    /// already dialed
    Wait,
    /// Tell the client and close its connection. The phase is closed
    ReportNotFound(String),
    AwaitApproval(TargetAuthorization<TargetSSHOptions>),
    Dial(AdmittedTarget<TargetSSHOptions>),
}

/// What [`TargetPhase::direct_open`] did with a port-forward open
pub enum DirectOpen {
    /// [`TargetPhase::admit`] returns it
    Parked,
    /// The target session exists. Forward the open now
    Proceed(PendingDirectOpen),
    /// The open was dropped, which refuses the client. The session will not
    /// get a target
    Refused,
}

fn invalid(transition: &str) -> WarpgateError {
    WarpgateError::InconsistentState(format!("Invalid session state for {transition}"))
}

impl Default for TargetPhase {
    fn default() -> Self {
        Self(State::Selecting {
            stage: Stage::Undecided,
            parked: Parked::default(),
        })
    }
}

impl TargetPhase {
    pub const fn is_menu(&self) -> bool {
        matches!(
            self.0,
            State::Selecting {
                stage: Stage::Menu { .. },
                ..
            }
        )
    }

    pub const fn menu_identity(&self) -> Option<&AuthorizedIdentity> {
        match &self.0 {
            State::Selecting {
                stage: Stage::Menu { identity, .. },
                ..
            } => Some(identity),
            _ => None,
        }
    }

    pub const fn is_awaiting_command_approval(&self) -> bool {
        matches!(
            self.0,
            State::Selecting {
                stage: Stage::AwaitingCommandApproval,
                ..
            }
        )
    }

    pub const fn is_awaiting_approval(&self) -> bool {
        matches!(
            self.0,
            State::Selecting {
                stage: Stage::AwaitingApproval,
                ..
            }
        )
    }

    pub const fn is_connecting(&self) -> bool {
        matches!(
            self.0,
            State::Stamped {
                link: Link::Connecting,
                ..
            }
        )
    }

    /// The target client was told to connect and has not disconnected
    pub const fn has_connection(&self) -> bool {
        matches!(
            self.0,
            State::Stamped {
                link: Link::Connecting | Link::Connected,
                ..
            }
        )
    }

    /// The target's timeout can only shorten `global`: the transport-level
    /// timeout is fixed from `global` before the target is known.
    /// `None` at the administrator gate, which produces no events
    pub fn inactivity_timeout(&self, global: Duration) -> Option<Duration> {
        match &self.0 {
            State::Selecting {
                stage: Stage::AwaitingApproval | Stage::AwaitingCommandApproval,
                ..
            } => None,
            State::Stamped { session, .. } => Some(
                session
                    .inactivity_timeout
                    .map_or(global, |timeout| timeout.min(global)),
            ),
            _ => Some(global),
        }
    }

    pub const fn is_closed(&self) -> bool {
        matches!(self.0, State::Closed)
    }

    pub fn show_menu(&mut self, identity: AuthorizedIdentity) -> Result<(), WarpgateError> {
        let menu = Stage::Menu {
            identity,
            menus: vec![],
        };
        self.login_chose(menu, "the target menu")
    }

    pub fn target_not_found(&mut self, name: String) -> Result<(), WarpgateError> {
        self.login_chose(Stage::NotFound(name), "a missing target")
    }

    fn login_chose(&mut self, stage: Stage, transition: &str) -> Result<(), WarpgateError> {
        match &mut self.0 {
            State::Selecting {
                stage: current @ Stage::Undecided,
                ..
            } => {
                *current = stage;
                Ok(())
            }
            _ => Err(invalid(transition)),
        }
    }

    pub fn require_approval(
        &mut self,
        authorization: TargetAuthorization<TargetSSHOptions>,
    ) -> Result<(), WarpgateError> {
        match &mut self.0 {
            State::Selecting { stage, .. } if stage.can_choose_target() => {
                *stage = Stage::PendingApproval(authorization);
                Ok(())
            }
            _ => Err(invalid("an approval")),
        }
    }

    pub fn require_command_approval(
        &mut self,
        authorization: TargetAuthorization<TargetSSHOptions>,
    ) -> Result<(), WarpgateError> {
        match &mut self.0 {
            State::Selecting { stage, .. } if stage.can_choose_target() => {
                *stage = Stage::CommandApproval(authorization);
                Ok(())
            }
            _ => Err(invalid("a command approval")),
        }
    }

    /// Move the authorization into the command-approval wait. `None` unless
    /// the session is waiting for an exec on a command-approval target, so
    /// exactly one exec can ever be put to an administrator
    pub fn take_command_authorization(&mut self) -> Option<TargetAuthorization<TargetSSHOptions>> {
        let State::Selecting { stage, .. } = &mut self.0 else {
            return None;
        };
        match std::mem::replace(stage, Stage::AwaitingCommandApproval) {
            Stage::CommandApproval(authorization) => Some(authorization),
            other => {
                *stage = other;
                None
            }
        }
    }

    /// Record the target session that `admitted` belongs to and return the
    /// requests that waited for it. Fails unless a target can still be
    /// chosen or the session is waiting at the gate
    pub fn admit(
        &mut self,
        admitted: AdmittedTarget<TargetSSHOptions>,
    ) -> Result<Parked, WarpgateError> {
        match std::mem::replace(&mut self.0, State::Closed) {
            State::Selecting { stage, parked }
                if stage.can_choose_target()
                    || matches!(
                        stage,
                        Stage::AwaitingApproval | Stage::AwaitingCommandApproval
                    ) =>
            {
                self.0 = State::Stamped {
                    session: StampedTargetSession {
                        id: admitted.id(),
                        traffic_recorders: HashMap::new(),
                        inactivity_timeout: admitted
                            .options()
                            .inactivity_timeout_seconds
                            .map(Duration::from_secs),
                    },
                    link: Link::Admitted(admitted),
                };
                Ok(parked)
            }
            state => {
                self.0 = state;
                Err(invalid("a target session"))
            }
        }
    }

    /// Fails before a login and after the phase is closed
    pub fn next_step(&mut self) -> Result<NextStep, WarpgateError> {
        let (state, step) = match std::mem::replace(&mut self.0, State::Closed) {
            State::Selecting {
                stage: Stage::NotFound(name),
                ..
            } => (State::Closed, NextStep::ReportNotFound(name)),
            State::Selecting {
                stage: Stage::PendingApproval(authorization),
                parked,
            } => (
                State::Selecting {
                    stage: Stage::AwaitingApproval,
                    parked,
                },
                NextStep::AwaitApproval(authorization),
            ),
            State::Stamped {
                session,
                link: Link::Admitted(admitted),
            } => (
                State::Stamped {
                    session,
                    link: Link::Connecting,
                },
                NextStep::Dial(admitted),
            ),
            state @ (State::Closed
            | State::Selecting {
                stage: Stage::Undecided,
                ..
            }) => {
                self.0 = state;
                return Err(invalid("connecting to a target"));
            }
            state => (state, NextStep::Wait),
        };
        self.0 = state;
        Ok(step)
    }

    pub fn connected(&mut self) {
        if let State::Stamped { link, .. } = &mut self.0
            && matches!(link, Link::Connecting)
        {
            *link = Link::Connected;
        }
    }

    /// Dropping the parked port-forward opens refuses them, and dropping the
    /// menus aborts them
    pub fn close(&mut self) {
        self.0 = State::Closed;
    }

    /// The task is aborted when the menu is left, or at once if the menu is
    /// not open
    pub fn attach_menu(&mut self, menu: JoinHandle<()>) {
        let menu = AbortOnDropHandle::new(menu);
        if let State::Selecting {
            stage: Stage::Menu { menus, .. },
            ..
        } = &mut self.0
        {
            menus.push(menu);
        }
    }

    pub const fn session_id(&self) -> Option<TargetSessionId> {
        match &self.0 {
            State::Stamped { session, .. } => Some(session.id),
            _ => None,
        }
    }

    /// Hold a terminal recording until [`Self::admit`]. `false` if the target
    /// session already exists or the phase is closed
    pub fn park_recording(&mut self, channel: Uuid, metadata: SshRecordingMetadata) -> bool {
        let State::Selecting { parked, .. } = &mut self.0 else {
            return false;
        };
        parked.recordings.push((channel, metadata));
        true
    }

    /// Hold a port-forward open until [`Self::admit`] unless the target
    /// session already exists
    pub fn direct_open(&mut self, open: PendingDirectOpen) -> DirectOpen {
        match &mut self.0 {
            State::Selecting { parked, .. } => {
                parked.direct_opens.push(open);
                DirectOpen::Parked
            }
            State::Stamped { .. } => DirectOpen::Proceed(open),
            State::Closed => DirectOpen::Refused,
        }
    }

    /// Number of port-forward opens held until [`Self::admit`]
    pub const fn parked_direct_opens(&self) -> usize {
        match &self.0 {
            State::Selecting { parked, .. } => parked.direct_opens.len(),
            _ => 0,
        }
    }

    /// `None` when recording is disabled. On an error the connection must
    /// not be forwarded
    pub async fn record_connection(
        &mut self,
        recordings: &SessionRecordings,
        recording: TrafficRecording,
    ) -> Result<Option<ConnectionRecorder>> {
        let State::Stamped { session, .. } = &mut self.0 else {
            anyhow::bail!("No target session to record a port forward under");
        };
        session.record_connection(recordings, recording).await
    }
}

#[cfg(test)]
mod tests {
    use warpgate_common::auth::AuthStateUserInfo;
    use warpgate_common::{Protocol, UserId};

    use super::*;

    fn identity() -> AuthorizedIdentity {
        AuthorizedIdentity::for_authenticated_session(
            AuthStateUserInfo {
                id: UserId(Uuid::new_v4()),
                username: "user".into(),
            },
            Protocol::Ssh,
        )
    }

    fn shell() -> SshRecordingMetadata {
        SshRecordingMetadata::Shell { channel: 0 }
    }

    #[test]
    fn a_login_is_needed_before_anything_else() {
        let mut phase = TargetPhase::default();
        assert!(phase.next_step().is_err());
        assert!(phase.session_id().is_none());
    }

    #[test]
    fn the_menu_waits_and_a_login_chooses_once() {
        let mut phase = TargetPhase::default();
        phase.show_menu(identity()).unwrap();
        assert!(phase.is_menu());
        assert!(phase.menu_identity().is_some());
        assert!(matches!(phase.next_step(), Ok(NextStep::Wait)));
        assert!(phase.park_recording(Uuid::new_v4(), shell()));

        assert!(phase.show_menu(identity()).is_err());
        assert!(phase.target_not_found("x".into()).is_err());
        assert!(phase.is_menu());
    }

    #[test]
    fn a_missing_target_is_reported_once_and_closes_the_phase() {
        let mut phase = TargetPhase::default();
        phase.target_not_found("x".into()).unwrap();
        assert!(matches!(phase.next_step(), Ok(NextStep::ReportNotFound(name)) if name == "x"));
        assert!(phase.is_closed());
        assert!(phase.next_step().is_err());
        assert!(phase.show_menu(identity()).is_err());
        assert!(!phase.park_recording(Uuid::new_v4(), shell()));
    }

    #[tokio::test]
    async fn leaving_the_menu_aborts_its_tasks() {
        let mut phase = TargetPhase::default();
        phase.show_menu(identity()).unwrap();
        let (held, mut dropped) = tokio::sync::mpsc::channel::<()>(1);
        phase.attach_menu(tokio::spawn(async move {
            let _held = held;
            std::future::pending::<()>().await;
        }));
        phase.close();
        assert!(dropped.recv().await.is_none());
    }
}
