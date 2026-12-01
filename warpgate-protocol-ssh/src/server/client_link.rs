use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use russh::ChannelId;
use russh::server::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tracing::warn;

use super::client_closer::ClientCloser;

/// How much target output may be outstanding towards the client at once.
///
/// A slot must be claimed by the session event loop *before* it takes a
/// target-side event off its queue, never by parking inside the write. The
/// loop is what completes the russh handler callbacks, and the russh reader —
/// blocked for as long as a callback is outstanding — is the only thing that
/// can process the client's `CHANNEL_WINDOW_ADJUST`. A loop parked on a write
/// that only the client's window can release deadlocks the session (#2494).
const OUTBOUND_DATA_SLOTS: usize = 64;

/// How long a teardown waits for the write queue to drain — i.e. for
/// `Handle::close` to have been *sent* — before giving up on it, and how long
/// a reading client then gets to receive what was sent.
const DISCONNECT_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the session's last message gets ahead of the connection-level
/// disconnect. A client that reads both in one batch acts on the disconnect
/// and exits without printing the message.
const DISCONNECT_NOTICE_GAP: Duration = Duration::from_secs(1);

#[derive(Debug)]
enum ChannelWriteOperation {
    /// The permit rides along so it is released once the write has actually
    /// reached russh, not when it was queued.
    Data(Handle, ChannelId, Vec<u8>, Option<OwnedSemaphorePermit>),
    ExtendedData(
        Handle,
        ChannelId,
        u32,
        Vec<u8>,
        Option<OwnedSemaphorePermit>,
    ),
    Eof(Handle, ChannelId),
    Close(Handle, ChannelId),
    Success(Handle, ChannelId),
    Failure(Handle, ChannelId),
    ExitStatus(Handle, ChannelId, u32),
    ExitSignal(Handle, ChannelId, russh::Sig, bool, String, String),
    Flush(oneshot::Sender<()>),
}

/// The session's side of the client connection.
///
/// Sequences everything the session sends to the client through one queue, so
/// per-channel ordering (data before EOF before close) holds without callers
/// flushing by hand, and runs the writes in the background so a stalled client
/// window never parks the session event loop.
///
/// The queue is unbounded because enqueueing must not block; what bounds it is
/// [`OUTBOUND_DATA_SLOTS`] on the one operation with unbounded rate. The rest
/// are one per client request or per channel.
///
/// A write is dropped while there is no client to send it to: before the
/// client has authenticated and after [`ClientLink::close`]
pub struct ClientLink {
    tx: mpsc::UnboundedSender<ChannelWriteOperation>,
    data_slots: Arc<Semaphore>,
    handle: Option<Handle>,
    /// Closes the client connection at teardown. Without it the connection
    /// would last until russh's inactivity timer. `None` once used
    closer: Option<ClientCloser>,
}

impl ClientLink {
    pub fn new(closer: ClientCloser) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<ChannelWriteOperation>();
        tokio::spawn(async move {
            while let Some(operation) = rx.recv().await {
                match operation {
                    ChannelWriteOperation::Data(handle, channel, data, _slot) => {
                        let _ = handle.data(channel, data).await;
                    }
                    ChannelWriteOperation::ExtendedData(handle, channel, ext, data, _slot) => {
                        let _ = handle.extended_data(channel, ext, data).await;
                    }
                    ChannelWriteOperation::Eof(handle, channel) => {
                        let _ = handle.eof(channel).await;
                    }
                    ChannelWriteOperation::Close(handle, channel) => {
                        let _ = handle.close(channel).await;
                    }
                    ChannelWriteOperation::Success(handle, channel) => {
                        let _ = handle.channel_success(channel).await;
                    }
                    ChannelWriteOperation::Failure(handle, channel) => {
                        let _ = handle.channel_failure(channel).await;
                    }
                    ChannelWriteOperation::ExitStatus(handle, channel, status) => {
                        let _ = handle.exit_status_request(channel, status).await;
                    }
                    ChannelWriteOperation::ExitSignal(
                        handle,
                        channel,
                        signal,
                        core_dumped,
                        message,
                        lang_tag,
                    ) => {
                        let _ = handle
                            .exit_signal_request(channel, signal, core_dumped, message, lang_tag)
                            .await;
                    }
                    ChannelWriteOperation::Flush(reply) => {
                        let _ = reply.send(());
                    }
                }
            }
        });
        Self {
            tx,
            data_slots: Arc::new(Semaphore::new(OUTBOUND_DATA_SLOTS)),
            handle: None,
            closer: Some(closer),
        }
    }

    /// The outbound data budget, to be claimed before accepting target-side
    /// work. See [`OUTBOUND_DATA_SLOTS`].
    pub fn data_slots(&self) -> Arc<Semaphore> {
        self.data_slots.clone()
    }

    pub fn authenticated(&mut self, handle: Handle) {
        self.handle = Some(handle);
    }

    /// For opening channels toward the client. Writes go through the queue
    pub fn handle(&self) -> Option<Handle> {
        self.handle.clone()
    }

    fn enqueue(&self, operation: impl FnOnce(Handle) -> ChannelWriteOperation) -> Result<()> {
        let Some(handle) = self.handle.clone() else {
            return Ok(());
        };
        self.tx
            .send(operation(handle))
            .map_err(|_| anyhow!("Client write queue has stopped"))
    }

    /// `slot` is the budget claimed for target output. Warpgate's own output
    /// (service messages, the target menu) passes `None`: it is emitted per
    /// user interaction, not per target byte, so it needs no budget and must
    /// never wait for one.
    pub fn write<D: Into<Vec<u8>>>(
        &self,
        channel: ChannelId,
        data: D,
        slot: Option<OwnedSemaphorePermit>,
    ) -> Result<()> {
        self.enqueue(|handle| ChannelWriteOperation::Data(handle, channel, data.into(), slot))
    }

    pub fn write_extended<D: Into<Vec<u8>>>(
        &self,
        channel: ChannelId,
        ext: u32,
        data: D,
        slot: Option<OwnedSemaphorePermit>,
    ) -> Result<()> {
        self.enqueue(|handle| {
            ChannelWriteOperation::ExtendedData(handle, channel, ext, data.into(), slot)
        })
    }

    pub fn eof(&self, channel: ChannelId) -> Result<()> {
        self.enqueue(|handle| ChannelWriteOperation::Eof(handle, channel))
    }

    pub fn close_channel(&self, channel: ChannelId) -> Result<()> {
        self.enqueue(|handle| ChannelWriteOperation::Close(handle, channel))
    }

    pub fn channel_success(&self, channel: ChannelId) -> Result<()> {
        self.enqueue(|handle| ChannelWriteOperation::Success(handle, channel))
    }

    pub fn channel_failure(&self, channel: ChannelId) -> Result<()> {
        self.enqueue(|handle| ChannelWriteOperation::Failure(handle, channel))
    }

    pub fn exit_status(&self, channel: ChannelId, status: u32) -> Result<()> {
        self.enqueue(|handle| ChannelWriteOperation::ExitStatus(handle, channel, status))
    }

    pub fn exit_signal(
        &self,
        channel: ChannelId,
        signal: russh::Sig,
        core_dumped: bool,
        message: String,
        lang_tag: String,
    ) -> Result<()> {
        self.enqueue(|handle| {
            ChannelWriteOperation::ExitSignal(
                handle,
                channel,
                signal,
                core_dumped,
                message,
                lang_tag,
            )
        })
    }

    /// Returns once all previously queued operations have completed. Only safe
    /// under a timeout: a stalled client window holds the queue up
    /// indefinitely.
    async fn flush(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(ChannelWriteOperation::Flush(tx))
            .map_err(|_| anyhow!("Client write queue has stopped"))?;
        rx.await
            .map_err(|_| anyhow!("Client write queue flush failed"))?;
        Ok(())
    }

    /// Close `channels` and then the connection, once the queued output was
    /// sent or timed out. Only the first call does anything
    pub async fn close(&mut self, channels: impl IntoIterator<Item = ChannelId>) {
        let Some(closer) = self.closer.take() else {
            return;
        };
        for channel in channels {
            let _ = self.close_channel(channel);
        }

        // Bounded: a client whose window is full never lets the queue
        // drain, and this runs on the event loop.
        let flushed = tokio::time::timeout(DISCONNECT_FLUSH_TIMEOUT, self.flush())
            .await
            .is_ok();

        // A flush only proves the messages reached russh's queue, so a
        // client that is reading gets a moment to receive them; one that
        // is not gets nothing more and is cut immediately. Spawned rather
        // than awaited: this can run inside a russh callback, and russh
        // cannot write anything until that callback returns.
        let delay = if flushed {
            DISCONNECT_FLUSH_TIMEOUT
        } else {
            warn!("Client is not reading; closing its connection");
            Duration::ZERO
        };
        // A channel close says nothing about the connection, so a dead
        // target never gives the client a reason to let go of the socket
        // (#2520). It goes only to a client that is still reading, and
        // only after `DISCONNECT_NOTICE_GAP`.
        let handle = self.handle.take().filter(|_| flushed);
        tokio::spawn(async move {
            if let Some(handle) = handle {
                tokio::time::sleep(DISCONNECT_NOTICE_GAP).await;
                let _ = tokio::time::timeout(
                    DISCONNECT_FLUSH_TIMEOUT,
                    handle.disconnect(
                        russh::Disconnect::ByApplication,
                        String::new(),
                        String::new(),
                    ),
                )
                .await;
            }
            tokio::time::sleep(delay.saturating_sub(DISCONNECT_NOTICE_GAP)).await;
            closer.close();
        });
    }
}

#[cfg(test)]
mod tests {
    use russh::keys::ssh_encoding::Decode;
    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn close_ends_the_connection_and_later_writes_are_dropped() {
        let closer = ClientCloser::default();
        let (_peer, stream) = tokio::io::duplex(64);
        let mut stream = closer.guard(stream);
        let mut link = ClientLink::new(closer);

        link.close([]).await;
        assert_eq!(stream.read(&mut [0u8; 1]).await.unwrap(), 0);

        link.close([]).await;
        let channel = ChannelId::decode(&mut &[0, 0, 0, 1][..]).unwrap();
        assert!(link.eof(channel).is_ok());
    }
}
