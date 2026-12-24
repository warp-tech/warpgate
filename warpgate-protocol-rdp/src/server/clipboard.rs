use std::sync::{Arc, Mutex, PoisonError};

use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend, CliprdrBackendFactory};
use ironrdp_server::{CliprdrServerFactory, ServerEvent, ServerEventSender};
use tokio::sync::mpsc::UnboundedSender;

use super::protocol::Event;
use crate::clipboard::relay::{RelayClipboard, RelayMessage, RelaySide, RelaySink};

type ServerSender = Arc<Mutex<Option<UnboundedSender<ServerEvent>>>>;

#[derive(Clone, Debug)]
struct ViewerSink {
    server: ServerSender,
    to_warpgate: UnboundedSender<Event>,
}

impl RelaySink for ViewerSink {
    fn send(&self, message: ClipboardMessage) -> bool {
        self.server
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|server| server.send(ServerEvent::Clipboard(message)).is_ok())
    }

    fn relay(&self, message: RelayMessage) -> bool {
        self.to_warpgate
            .send(Event::ClipboardRelay(message))
            .is_ok()
    }

    fn audit_text(&self, text: String) {
        let _ = self.to_warpgate.send(Event::ClipboardText(text));
    }
}

#[derive(Clone, Debug)]
pub(super) struct ViewerClipboard(RelayClipboard<ViewerSink>);

impl ViewerClipboard {
    pub(super) fn new(to_warpgate: UnboundedSender<Event>) -> Self {
        Self(RelayClipboard::new(
            ViewerSink {
                server: ServerSender::default(),
                to_warpgate,
            },
            RelaySide::Viewer,
        ))
    }

    pub(super) fn offer(&self, text: String) {
        self.0.offer_text(text);
    }

    pub(super) fn handle(&self, message: RelayMessage) {
        self.0.handle(message);
    }

    pub(super) fn replay_remote_offer(&self) {
        self.0.replay_remote_offer();
    }
}

impl CliprdrBackendFactory for ViewerClipboard {
    fn build_cliprdr_backend(&self) -> Box<dyn CliprdrBackend> {
        Box::new(self.0.backend())
    }
}

impl ServerEventSender for ViewerClipboard {
    fn set_sender(&mut self, sender: UnboundedSender<ServerEvent>) {
        // Access the same sink captured by the relay backend. ViewerClipboard is cloned into
        // the input router, so replacing a sink here would not update the server's callbacks.
        *self
            .0
            .sink()
            .server
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(sender);
    }
}

impl CliprdrServerFactory for ViewerClipboard {}
