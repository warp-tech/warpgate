//! Text input ([MS-RDPETXT]) channels for the server.
//!
//! The server sends on `TextInput_ServerToClientDVC` and receives on
//! `TextInput_ClientToServerDVC`, so [`TextInputServerHandle`] registers a processor for each
//! around one [`TextInputServer`] and sends what the embedder queues on it.
//!
//! [MS-RDPETXT]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpetxt/

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ironrdp_dvc as dvc;
use ironrdp_error::ResultExt as _;
use ironrdp_rdpetxt::QueueFull;
use ironrdp_rdpetxt::pdu::ServerPdu;
use ironrdp_rdpetxt::server::{SharedTextInputServer, TextInputServer, TextInputServerHandler};
use tokio::sync::{Semaphore, mpsc, oneshot};

use crate::error::{ServerError, ServerErrorExt as _, ServerErrorKind, ServerResult};
use crate::server::{DynamicChannelFactory, ServerEvent};

/// Shared handle to the text input channels of the current connection.
///
/// Register it as a [`DynamicChannelFactory`] with the `with_dynamic_channel_factory` step of
/// [`RdpServer::builder`](crate::RdpServer::builder), keep a clone, queue PDUs with [`Self::send`]
/// and send them with [`Self::flush`].
/// Replies the [`TextInputServerHandler`] returns for client PDUs are queued the same way and leave
/// with the next flush.
///
/// The handle tracks one connection at a time, as `RdpServer` serves them: each connection starts
/// with no PDU queued, and a batch encoded for one connection is never written on the next.
#[derive(Clone)]
pub struct TextInputServerHandle {
    server: SharedTextInputServer,
    /// One batch in flight at a time, so batches reach the client in the order they were queued.
    writes: Arc<Semaphore>,
}

impl TextInputServerHandle {
    pub fn new(handler: Box<dyn TextInputServerHandler>) -> Self {
        Self::with_server(TextInputServer::new(handler))
    }

    /// Wraps a server configured by the embedder, such as with another version.
    pub fn with_server(server: TextInputServer) -> Self {
        Self {
            server: server.into_shared(),
            writes: Arc::new(Semaphore::new(1)),
        }
    }

    /// The protocol state both channels share.
    pub fn server(&self) -> &SharedTextInputServer {
        &self.server
    }

    /// True while the client has the server-to-client channel open.
    pub fn is_channel_open(&self) -> bool {
        lock(&self.server).channel_id().is_some()
    }

    /// Queues `pdu` for the client.
    ///
    /// PDUs queued while the channel is closed leave when it opens, after the version
    /// announcement, unless another connection starts first.
    pub fn send(&self, pdu: impl Into<ServerPdu>) -> Result<(), QueueFull> {
        lock(&self.server).send(pdu)
    }

    /// Sends the queued PDUs through `events`, the sender of
    /// [`RdpServer::event_sender`](crate::RdpServer::event_sender), and waits until they are
    /// written.
    ///
    /// Does nothing while the channel is closed; the PDUs then stay queued until it opens.
    /// A batch the server discards, as when the connection ends first, is not reported as an error.
    pub async fn flush(&self, events: &mpsc::UnboundedSender<ServerEvent>) -> ServerResult<()> {
        let permit = Arc::clone(&self.writes)
            .acquire_owned()
            .await
            .map_err(|_closed| ServerError::channel("acquire text input write permit"))?;
        let (channel, messages) = {
            let mut server = lock(&self.server);
            let Some(channel) = server.open_channel() else {
                return Ok(());
            };
            let messages = server
                .pending_messages()
                .map_err_kind("encode text input PDUs", ServerErrorKind::Pdu)?;
            (channel, messages)
        };
        if messages.is_empty() {
            return Ok(());
        }
        let batch = dvc::DvcMessageBatch::try_new(channel.channel_id(), messages)
            .map_err(|error| ServerError::reason("batch text input PDUs", error.to_string()))?;
        let (completion, done) = oneshot::channel();
        events
            .send(ServerEvent::DynamicChannelWithCompletion {
                batch,
                completion,
                permit,
                // A reopened channel answers another version exchange, and the next connection
                // reuses channel IDs, so the batch belongs to the opening it was encoded for. The
                // check reads an atomic counter: the predicate must not block the connection loop.
                is_current: Box::new(move || channel.is_current()),
            })
            .map_err(|_closed| ServerError::channel("send text input PDUs"))?;
        // A closed receiver means the batch was discarded; the server's queue for the next
        // opening is empty either way.
        let _ = done.await;
        Ok(())
    }
}

impl core::fmt::Debug for TextInputServerHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TextInputServerHandle")
            .field("server", &*lock(&self.server))
            .finish_non_exhaustive()
    }
}

impl DynamicChannelFactory for TextInputServerHandle {
    fn attach(&self, channels: dvc::DrdynvcServer) -> dvc::DrdynvcServer {
        // Each attachment serves a new connection.
        let (server_to_client, client_to_server) = ironrdp_rdpetxt::server::channels(&self.server);
        channels
            .with_dynamic_channel(server_to_client)
            .with_dynamic_channel(client_to_server)
    }
}

/// Locks the state both channel processors share; a panic while holding it leaves the state as
/// consistent as between two PDUs.
fn lock(server: &Mutex<TextInputServer>) -> MutexGuard<'_, TextInputServer> {
    server.lock().unwrap_or_else(PoisonError::into_inner)
}
