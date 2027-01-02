use bytes::{Bytes, BytesMut};
use mysql_common::constants::DEFAULT_MAX_ALLOWED_PACKET;
use mysql_common::proto::codec::PacketCodec;
use mysql_common::proto::codec::error::PacketCodecError;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::trace;
use warpgate_common::helpers::net::recv_waiting_for_connection_close;
use warpgate_database_protocols::io::Encode;
use warpgate_tls::{MaybeTlsStream, MaybeTlsStreamError, UpgradableStream};

#[derive(thiserror::Error, Debug)]
pub enum MySqlStreamError {
    #[error("packet codec error: {0}")]
    Codec(#[from] PacketCodecError),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
}

pub struct MySqlStream<S, TS>
where
    S: UpgradableStream<TS> + AsyncRead + AsyncWrite + Unpin,
    TS: AsyncRead + AsyncWrite + Unpin,
{
    stream: MaybeTlsStream<S, TS>,
    codec: PacketCodec,
    inbound_buffer: BytesMut,
    outbound_buffer: BytesMut,
}

impl<S, TS> MySqlStream<S, TS>
where
    S: UpgradableStream<TS> + AsyncRead + AsyncWrite + Unpin,
    TS: AsyncRead + AsyncWrite + Unpin,
{
    pub fn new(stream: S) -> Self {
        Self {
            stream: MaybeTlsStream::new(stream),
            codec: PacketCodec::default(),
            inbound_buffer: BytesMut::new(),
            outbound_buffer: BytesMut::new(),
        }
    }

    pub fn push<'a, C, P: Encode<'a, C>>(
        &mut self,
        packet: &'a P,
        context: C,
    ) -> Result<(), MySqlStreamError> {
        let mut buf = vec![];
        packet.encode_with(&mut buf, context);
        self.codec.encode(&mut &*buf, &mut self.outbound_buffer)?;
        Ok(())
    }

    pub async fn closed(&mut self) -> std::io::Error {
        recv_waiting_for_connection_close(&mut self.stream, &mut self.inbound_buffer).await
    }

    pub async fn flush(&mut self) -> std::io::Result<()> {
        trace!(outbound_buffer=?self.outbound_buffer, "sending");
        self.stream.write_all(&self.outbound_buffer[..]).await?;
        self.outbound_buffer = BytesMut::new();
        self.stream.flush().await?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<Option<Bytes>, MySqlStreamError> {
        let mut payload = BytesMut::new();
        loop {
            {
                let got_full_packet = self.codec.decode(&mut self.inbound_buffer, &mut payload)?;
                if got_full_packet {
                    trace!(?payload, "received");
                    return Ok(Some(payload.freeze()));
                }
            }
            let read_bytes = self.stream.read_buf(&mut self.inbound_buffer).await?;
            if read_bytes == 0 {
                return Ok(None);
            }
            trace!(inbound_buffer=?self.inbound_buffer, "received chunk");
        }
    }

    /// Waits for the peer's first bytes and keeps them for [`Self::recv`].
    /// Returns false if the connection ends before any arrive.
    pub async fn wait_for_peer(&mut self) -> bool {
        matches!(
            self.stream.read_buf(&mut self.inbound_buffer).await,
            Ok(read_bytes) if read_bytes > 0
        )
    }

    pub fn reset_sequence_id(&mut self) {
        self.codec.reset_seq_id();
    }

    /// Raises the codec's packet-size ceiling to the value negotiated in the
    /// handshake, kept between MySQL's default and its hard maximum. Without this the proxy keeps the
    /// 4 MiB `PacketCodec` default and aborts mid-stream on any larger packet
    /// (a wide row, a large BLOB) even though both peers agreed on more.
    pub fn set_max_packet_size(&mut self, negotiated: u32) {
        self.codec.max_allowed_packet = effective_max_packet(negotiated);
    }

    pub async fn upgrade(
        mut self,
        config: <S as UpgradableStream<TS>>::UpgradeConfig,
    ) -> Result<Self, MaybeTlsStreamError> {
        // Any data already read off the socket past the last decoded packet
        // is the beginning of the TLS handshake (e.g. clients are allowed
        // to send their ClientHello right behind the SSLRequest packet) and
        // has to be replayed into the TLS layer (#1421).
        let leftover = std::mem::take(&mut self.inbound_buffer).freeze();
        self.stream = self.stream.upgrade(config, leftover).await?;
        Ok(self)
    }

    pub const fn is_tls(&self) -> bool {
        self.stream.is_tls()
    }
}

const MAX_ALLOWED_PACKET: usize = 1024 * 1024 * 1024;

fn effective_max_packet(negotiated: u32) -> usize {
    (negotiated as usize).clamp(DEFAULT_MAX_ALLOWED_PACKET, MAX_ALLOWED_PACKET)
}

#[cfg(test)]
mod tests {
    use tokio::io::{DuplexStream, duplex};
    use warpgate_tls::ServerTlsStream;

    use super::*;

    fn stream(io: DuplexStream) -> MySqlStream<DuplexStream, ServerTlsStream<DuplexStream>> {
        MySqlStream::new(io)
    }

    #[tokio::test]
    async fn a_peer_that_hangs_up_in_silence_is_not_waited_for() {
        let (server, client) = duplex(64);
        drop(client);
        assert!(!stream(server).wait_for_peer().await);
    }

    #[tokio::test]
    async fn the_first_bytes_of_a_peer_are_kept_for_recv() {
        let (server, mut client) = duplex(64);
        // One packet: 2 bytes of payload, sequence id 0
        client.write_all(&[2, 0, 0, 0, b'h', b'i']).await.unwrap();
        drop(client);

        let mut stream = stream(server);
        assert!(stream.wait_for_peer().await);
        assert_eq!(stream.recv().await.unwrap().unwrap().as_ref(), b"hi");
    }

    #[test]
    fn max_packet_is_clamped() {
        assert_eq!(effective_max_packet(0), DEFAULT_MAX_ALLOWED_PACKET);
        assert_eq!(effective_max_packet(64 << 20), 64 << 20);
        assert_eq!(effective_max_packet(u32::MAX), MAX_ALLOWED_PACKET);
    }
}
