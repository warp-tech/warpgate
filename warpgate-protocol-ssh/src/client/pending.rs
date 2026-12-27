//! TODO replace with russh Channel that has its own read backpressure

use std::mem::{size_of, size_of_val};

use russh::Sig;
use tokio::sync::oneshot;
use uuid::Uuid;

use super::SshClientError;
use crate::ChannelOperation;

/// Channel data that may wait for the target connection. The SSH window is
/// no limit: the server refills it as data arrives. An approval wait lasts as
/// long as the administrator takes
const MAX_PENDING_DATA_BYTES: usize = 16 * 1024 * 1024;

/// Everything else that may wait. It is counted apart from data. Otherwise a
/// request would end a session whose data is at the limit
const MAX_PENDING_REQUEST_BYTES: usize = 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RemoteForward {
    Tcpip(String, u32),
    Streamlocal(String),
}

#[derive(Debug)]
pub(super) enum PendingRequest {
    Channel(Uuid, ChannelOperation),
    Forward(RemoteForward),
}

impl PendingRequest {
    const fn is_data(&self) -> bool {
        matches!(
            self,
            Self::Channel(
                _,
                ChannelOperation::Data(_) | ChannelOperation::ExtendedData { .. }
            )
        )
    }

    const fn size(&self) -> usize {
        let payload = match self {
            Self::Channel(_, operation) => payload_len(operation),
            Self::Forward(RemoteForward::Tcpip(address, _)) => address.len(),
            Self::Forward(RemoteForward::Streamlocal(path)) => path.len(),
        };
        size_of::<Self>().saturating_add(payload)
    }
}

/// The match has no wildcard arm. A new operation does not compile until it
/// is counted
const fn payload_len(operation: &ChannelOperation) -> usize {
    match operation {
        ChannelOperation::Data(data) | ChannelOperation::ExtendedData { data, .. } => data.len(),
        ChannelOperation::OpenDirectTCPIP(params) => {
            params.host_to_connect.len() + params.originator_address.len()
        }
        ChannelOperation::OpenDirectStreamlocal(text)
        | ChannelOperation::OpenX11(text, _)
        | ChannelOperation::RequestExec(text)
        | ChannelOperation::RequestSubsystem(text) => text.len(),
        ChannelOperation::RequestPty(pty) | ChannelOperation::ResizePty(pty) => {
            pty.term.len() + size_of_val(pty.modes.as_slice())
        }
        ChannelOperation::RequestEnv(name, value) => name.len() + value.len(),
        ChannelOperation::RequestX11(request) => {
            request.x11_auth_protocol.len() + request.x11_auth_cookie.len()
        }
        ChannelOperation::Signal(Sig::Custom(name)) => name.len(),
        ChannelOperation::Signal(_)
        | ChannelOperation::OpenShell
        | ChannelOperation::RequestShell
        | ChannelOperation::AgentForward
        | ChannelOperation::Close
        | ChannelOperation::Eof => 0,
    }
}

/// Requests that the client made before the target connected, in the order
/// it made them
#[derive(Default)]
pub(super) struct PendingRequests {
    requests: Vec<PendingRequest>,
    data_bytes: usize,
    request_bytes: usize,
    /// Their senders send nothing more until these are dropped
    held_acks: Vec<oneshot::Sender<()>>,
}

impl PendingRequests {
    /// Data past its limit is queued with `ack`, which stays unanswered until
    /// [`Self::take`]. Otherwise `ack` is dropped. A request past its limit
    /// is an error. Data past its limit is an error too when there is no
    /// `ack`: nothing would stop its sender
    pub fn push(
        &mut self,
        request: PendingRequest,
        ack: Option<oneshot::Sender<()>>,
    ) -> Result<(), SshClientError> {
        let size = request.size();
        if request.is_data() {
            let bytes = self.data_bytes.saturating_add(size);
            if bytes > MAX_PENDING_DATA_BYTES {
                self.held_acks
                    .push(ack.ok_or(SshClientError::PendingLimitExceeded)?);
            }
            self.data_bytes = bytes;
        } else {
            let bytes = self.request_bytes.saturating_add(size);
            if bytes > MAX_PENDING_REQUEST_BYTES {
                return Err(SshClientError::PendingLimitExceeded);
            }
            self.request_bytes = bytes;
        }
        self.requests.push(request);
        Ok(())
    }

    pub fn cancel_forward(&mut self, forward: &RemoteForward) {
        self.requests.retain(
            |request| !matches!(request, PendingRequest::Forward(pending) if pending == forward),
        );
        self.request_bytes = self
            .requests
            .iter()
            .filter(|request| !request.is_data())
            .map(PendingRequest::size)
            .sum();
    }

    pub fn take(&mut self) -> Vec<PendingRequest> {
        self.data_bytes = 0;
        self.request_bytes = 0;
        self.held_acks.clear();
        std::mem::take(&mut self.requests)
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use tokio::sync::oneshot;
    use uuid::Uuid;

    use super::{
        MAX_PENDING_DATA_BYTES, MAX_PENDING_REQUEST_BYTES, PendingRequest, PendingRequests,
        RemoteForward,
    };
    use crate::ChannelOperation;

    fn data(len: usize) -> PendingRequest {
        PendingRequest::Channel(
            Uuid::nil(),
            ChannelOperation::Data(Bytes::from(vec![0; len])),
        )
    }

    fn forward(port: u32) -> PendingRequest {
        PendingRequest::Forward(RemoteForward::Tcpip("localhost".into(), port))
    }

    #[test]
    fn data_past_the_limit_is_held_until_taken() {
        let mut pending = PendingRequests::default();

        let (ack, mut acknowledged) = oneshot::channel();
        pending
            .push(data(MAX_PENDING_DATA_BYTES / 2), Some(ack))
            .unwrap();
        assert!(
            acknowledged
                .try_recv()
                .is_err_and(|e| e == oneshot::error::TryRecvError::Closed),
            "data within the limit is acknowledged"
        );

        let (ack, mut answered) = oneshot::channel();
        pending
            .push(data(MAX_PENDING_DATA_BYTES / 2), Some(ack))
            .unwrap();
        assert!(
            answered
                .try_recv()
                .is_err_and(|e| e == oneshot::error::TryRecvError::Empty)
        );

        // Requests have a limit of their own
        pending.push(forward(1), None).unwrap();

        assert_eq!(pending.take().len(), 3);
        assert!(
            answered
                .try_recv()
                .is_err_and(|e| e == oneshot::error::TryRecvError::Closed)
        );
    }

    #[test]
    fn data_without_an_acknowledgement_cannot_pass_the_limit() {
        let mut pending = PendingRequests::default();
        pending
            .push(data(MAX_PENDING_DATA_BYTES / 2), None)
            .unwrap();
        assert!(
            pending
                .push(data(MAX_PENDING_DATA_BYTES / 2), None)
                .is_err()
        );
        assert_eq!(pending.take().len(), 1);
    }

    #[test]
    fn requests_are_limited() {
        let mut pending = PendingRequests::default();
        let mut held = 0;
        while pending
            .push(
                PendingRequest::Channel(Uuid::nil(), ChannelOperation::RequestShell),
                None,
            )
            .is_ok()
        {
            held += 1;
        }
        assert!(held > 1000);
        assert!(held <= MAX_PENDING_REQUEST_BYTES);
    }

    #[test]
    fn a_cancelled_forward_returns_its_share() {
        let mut pending = PendingRequests::default();
        pending.push(data(1000), None).unwrap();
        pending.push(forward(1), None).unwrap();
        pending.push(forward(2), None).unwrap();
        let both = pending.request_bytes;

        pending.cancel_forward(&RemoteForward::Tcpip("localhost".into(), 1));
        assert_eq!(pending.request_bytes, both / 2);
        assert!(matches!(
            pending.take().as_slice(),
            [_, PendingRequest::Forward(RemoteForward::Tcpip(_, 2))]
        ));
    }
}
