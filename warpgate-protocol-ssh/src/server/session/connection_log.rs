//! Port forward connections reported on the shell of a TCP target

use std::fmt::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;
use warpgate_common::UserFacingReason;

use super::{ServerSession, service_message_line};
use crate::{DirectTCPIPParams, SshClientError};

/// How many lines may wait for the client to read them
const QUEUED_LINES: usize = 16;

// Drops lines if client isn't reading them
pub(super) struct ConnectionLog {
    slots: Arc<Semaphore>,
    /// Lines dropped since the last one that was sent
    skipped: usize,
}

impl ConnectionLog {
    pub fn new() -> Self {
        Self {
            slots: Arc::new(Semaphore::new(QUEUED_LINES)),
            skipped: 0,
        }
    }

    fn claim(&mut self, copies: usize) -> Option<(Vec<OwnedSemaphorePermit>, usize)> {
        let slots: Option<Vec<_>> = (0..copies)
            .map(|_| self.slots.clone().try_acquire_owned().ok())
            .collect();
        if slots.is_none() {
            self.skipped += 1;
        }
        Some((slots?, std::mem::take(&mut self.skipped)))
    }
}

pub struct LoggedConnection {
    origin: String,
    connected_at: Option<Instant>,
}

impl LoggedConnection {
    pub fn new(params: &DirectTCPIPParams) -> Self {
        // The client supplies the address and the line goes to a terminal
        let origin = match params.originator_address.parse::<IpAddr>() {
            Ok(address) => SocketAddr::new(address, params.originator_port as u16).to_string(),
            Err(_) => "unknown address".to_owned(),
        };
        Self {
            origin,
            connected_at: None,
        }
    }
}

impl ServerSession {
    fn log_connection(&mut self, mut message: String) {
        let channels = self.pty_channels();
        if channels.is_empty() {
            return;
        }
        let Some((slots, skipped)) = self.connection_log.claim(channels.len()) else {
            return;
        };
        if skipped > 0 {
            let _ = write!(message, " ({skipped} lines skipped)");
        }
        let line = service_message_line(&message);
        for (channel, slot) in channels.into_iter().zip(slots) {
            let _ = self.client.write(channel.0, line.clone(), Some(slot));
        }
    }

    pub(super) fn log_connection_opened(&mut self, id: Uuid) {
        let Some(connection) = self
            .channels
            .get_mut(&id)
            .and_then(|channel| channel.connection.as_mut())
        else {
            return;
        };
        connection.connected_at = Some(Instant::now());
        let message = format!("{} forwarded", connection.origin);
        self.log_connection(message);
    }

    /// The channel must still be registered
    pub(super) fn log_connection_failed(&mut self, id: Uuid, error: &SshClientError) {
        let Some(connection) = self
            .channels
            .get(&id)
            .and_then(|channel| channel.connection.as_ref())
        else {
            return;
        };
        let reason = error.user_facing_reason();
        self.log_connection(format!("{} failed: {reason}", connection.origin));
    }

    /// A connection that the target never accepted has no closing line
    pub(super) fn log_connection_closed(&mut self, connection: &LoggedConnection) {
        if let Some(connected_at) = connection.connected_at {
            let lasted = Duration::from_secs(connected_at.elapsed().as_secs());
            let lasted = humantime::format_duration(lasted);
            self.log_connection(format!("{} closed after {lasted}", connection.origin));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_past_the_bound_are_counted_until_one_is_sent() {
        let mut log = ConnectionLog::new();
        let queued: Vec<_> = (0..QUEUED_LINES).map(|_| log.claim(1).unwrap()).collect();
        assert!(queued.iter().all(|(_, skipped)| *skipped == 0));

        assert!(log.claim(1).is_none());
        assert!(log.claim(1).is_none());

        drop(queued);
        let (slots, skipped) = log.claim(2).unwrap();
        assert_eq!((slots.len(), skipped), (2, 2));
        assert_eq!(log.claim(1).unwrap().1, 0);
    }

    #[test]
    fn a_line_for_more_shells_than_slots_is_dropped_whole() {
        let mut log = ConnectionLog::new();
        assert!(log.claim(QUEUED_LINES + 1).is_none());
        assert_eq!(log.claim(QUEUED_LINES).unwrap().0.len(), QUEUED_LINES);
    }

    #[test]
    fn an_origin_that_is_not_an_address_is_not_printed() {
        let connection = LoggedConnection::new(&DirectTCPIPParams {
            host_to_connect: String::new(),
            port_to_connect: 0,
            originator_address: "\x1b[2J".into(),
            originator_port: 1,
        });
        assert_eq!(connection.origin, "unknown address");
    }
}
