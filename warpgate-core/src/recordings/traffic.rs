use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use etherparse::{PacketBuilder, PacketBuilderStep, TcpHeader};
use rand::RngExt;
use warpgate_db_entities::Recording::RecordingKind;

use super::writer::RawRecordingWriter;
use super::{Recorder, Result};
use crate::recordings::RecordingWriterOpener;

/// The pcap file header: little-endian, microsecond timestamps, version 2.4,
/// raw IP packets (link type 101)
const FILE_HEADER: [u8; 24] = [
    0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 101, 0, 0,
    0,
];
const RECORD_HEADER_SIZE: usize = 16;
const IP_AND_TCP_HEADER_SIZE: usize = 40;
/// The IPv4 length field covers the headers too and is 16 bits wide
const MAX_SEGMENT_SIZE: usize = u16::MAX as usize - IP_AND_TCP_HEADER_SIZE;
const TTL: u8 = 64;
const WINDOW_SIZE: u16 = u16::MAX;
/// The capture gets placeholder addresses: a real one can be IPv6, a host
/// name or a socket path. Each connection of a capture has its own client
/// address. The source port cannot tell them apart: a client may report the
/// same one for every connection
const FIRST_CLIENT_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
/// Through 10.255.255.254, then the addresses repeat
const CLIENT_ADDRESSES: u32 = (1 << 24) - 2;
const TARGET_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 1);

pub struct TrafficRecorder {
    writer: RawRecordingWriter,
    connections: AtomicU32,
}

#[derive(Debug)]
pub enum TrafficConnectionParams {
    Tcp { src_port: u16, dst_port: u16 },
    Socket { socket_path: String },
}

impl TrafficConnectionParams {
    pub const fn tcp(src_port: u16, dst_port: u16) -> Self {
        Self::Tcp { src_port, dst_port }
    }
}

impl TrafficRecorder {
    pub fn connection(self: &Arc<Self>, params: TrafficConnectionParams) -> ConnectionRecorder {
        let index = self.connections.fetch_add(1, Ordering::Relaxed);
        ConnectionRecorder::new(params, client_address(index), Arc::clone(self))
    }
}

fn client_address(index: u32) -> Ipv4Addr {
    (u32::from(FIRST_CLIENT_ADDRESS) + index % CLIENT_ADDRESSES).into()
}

impl Recorder for TrafficRecorder {
    fn kind() -> RecordingKind {
        RecordingKind::Traffic
    }

    async fn new(opener: &RecordingWriterOpener) -> Result<Self> {
        let writer = opener.open_tcpdump_data().await?;
        writer.write(Bytes::from_static(&FILE_HEADER)).await?;
        Ok(Self {
            writer,
            connections: AtomicU32::new(0),
        })
    }
}

#[derive(Clone, Copy)]
enum Sender {
    Client,
    Target,
}

pub struct ConnectionRecorder {
    params: TrafficConnectionParams,
    client_address: Ipv4Addr,
    /// The next sequence number of the client
    seq_tx: u32,
    /// The next sequence number of the target
    seq_rx: u32,
    /// The recording file stays open until the last of its connections is
    /// dropped
    recording: Arc<TrafficRecorder>,
}

impl ConnectionRecorder {
    fn new(
        params: TrafficConnectionParams,
        client_address: Ipv4Addr,
        recording: Arc<TrafficRecorder>,
    ) -> Self {
        Self {
            params,
            client_address,
            recording,
            seq_rx: rand::rng().random(),
            seq_tx: rand::rng().random(),
        }
    }

    pub async fn write_connection_setup(&mut self) -> anyhow::Result<()> {
        let (seq_tx, seq_rx) = (self.seq_tx, self.seq_rx);
        self.seq_tx = seq_tx.wrapping_add(1);
        self.seq_rx = seq_rx.wrapping_add(1);

        let mut records = Vec::new();
        append_record(&mut records, self.tcp(Sender::Client, seq_tx).syn(), &[])?;
        append_record(
            &mut records,
            self.tcp(Sender::Target, seq_rx).syn().ack(self.seq_tx),
            &[],
        )?;
        append_record(
            &mut records,
            self.tcp(Sender::Client, self.seq_tx).ack(self.seq_rx),
            &[],
        )?;
        self.recording.writer.write(records.into()).await?;
        Ok(())
    }

    pub async fn write_rx(&mut self, data: &[u8]) -> anyhow::Result<()> {
        self.write_data(Sender::Target, data).await
    }

    pub async fn write_tx(&mut self, data: &[u8]) -> anyhow::Result<()> {
        self.write_data(Sender::Client, data).await
    }

    /// Each segment and its acknowledgement are one write. Records of
    /// connections that share the file cannot interleave
    async fn write_data(&mut self, sender: Sender, data: &[u8]) -> anyhow::Result<()> {
        for segment in data.chunks(MAX_SEGMENT_SIZE) {
            let (seq, peer_seq, peer) = match sender {
                Sender::Client => (self.seq_tx, self.seq_rx, Sender::Target),
                Sender::Target => (self.seq_rx, self.seq_tx, Sender::Client),
            };
            let next_seq = seq.wrapping_add(segment.len() as u32);

            let mut records = Vec::with_capacity(
                2 * (RECORD_HEADER_SIZE + IP_AND_TCP_HEADER_SIZE) + segment.len(),
            );
            append_record(
                &mut records,
                self.tcp(sender, seq).psh().ack(peer_seq),
                segment,
            )?;
            append_record(&mut records, self.tcp(peer, peer_seq).ack(next_seq), &[])?;

            match sender {
                Sender::Client => self.seq_tx = next_seq,
                Sender::Target => self.seq_rx = next_seq,
            }
            self.recording.writer.write(records.into()).await?;
        }
        Ok(())
    }

    fn tcp(&self, sender: Sender, seq: u32) -> PacketBuilderStep<TcpHeader> {
        let (client_port, target) = match self.params {
            TrafficConnectionParams::Socket { .. } => (0, (Ipv4Addr::BROADCAST, 0)),
            TrafficConnectionParams::Tcp { src_port, dst_port } => {
                (src_port, (TARGET_ADDRESS, dst_port))
            }
        };
        let client = (self.client_address, client_port);
        let (from, to) = match sender {
            Sender::Client => (client, target),
            Sender::Target => (target, client),
        };
        PacketBuilder::ipv4(from.0.octets(), to.0.octets(), TTL).tcp(from.1, to.1, seq, WINDOW_SIZE)
    }
}

/// Appends a pcap record: its header, then the packet
fn append_record(
    records: &mut Vec<u8>,
    packet: PacketBuilderStep<TcpHeader>,
    payload: &[u8],
) -> anyhow::Result<()> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let size = u32::try_from(packet.size(payload.len()))?;
    records.extend_from_slice(&(timestamp.as_secs() as u32).to_le_bytes());
    records.extend_from_slice(&timestamp.subsec_micros().to_le_bytes());
    records.extend_from_slice(&size.to_le_bytes());
    records.extend_from_slice(&size.to_le_bytes());
    packet.write(records, payload)?;
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use std::net::SocketAddrV4;

    use etherparse::{Ipv4Header, NetSlice, SlicedPacket, TransportSlice};

    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    pub struct Packet {
        pub from: SocketAddrV4,
        pub to: SocketAddrV4,
        pub seq: u32,
        pub ack: u32,
        pub payload: Vec<u8>,
    }

    /// Panics on anything that is not a whole TCP record
    pub fn packets(mut records: &[u8]) -> Vec<Packet> {
        let mut packets = vec![];
        while !records.is_empty() {
            let size = u32::from_le_bytes(records[8..12].try_into().unwrap()) as usize;
            let packet = SlicedPacket::from_ip(&records[RECORD_HEADER_SIZE..][..size]).unwrap();
            let Some(TransportSlice::Tcp(tcp)) = packet.transport else {
                panic!("not TCP");
            };
            let Some(NetSlice::Ipv4(ip)) = packet.net else {
                panic!("not IPv4");
            };
            let ip = ip.header();
            packets.push(Packet {
                from: SocketAddrV4::new(ip.source_addr(), tcp.source_port()),
                to: SocketAddrV4::new(ip.destination_addr(), tcp.destination_port()),
                seq: tcp.sequence_number(),
                ack: tcp.acknowledgment_number(),
                payload: tcp.payload().to_vec(),
            });
            records = &records[RECORD_HEADER_SIZE + size..];
        }
        packets
    }

    #[test]
    fn client_addresses_stay_in_their_range() {
        assert_eq!(client_address(0), Ipv4Addr::new(10, 0, 0, 1));
        let last = Ipv4Addr::new(10, 255, 255, 254);
        assert_eq!(client_address(CLIENT_ADDRESSES - 1), last);
        assert_eq!(client_address(CLIENT_ADDRESSES), Ipv4Addr::new(10, 0, 0, 1));
        assert!(client_address(u32::MAX) <= last);
    }

    #[test]
    fn a_record_parses_back_with_valid_checksums() {
        let mut records = vec![];
        let packet = PacketBuilder::ipv4([1, 1, 1, 1], [2, 2, 2, 2], TTL)
            .tcp(1000, 2000, 7, WINDOW_SIZE)
            .psh()
            .ack(9);
        append_record(&mut records, packet, b"payload").unwrap();

        assert_eq!(
            packets(&records),
            [Packet {
                from: "1.1.1.1:1000".parse().unwrap(),
                to: "2.2.2.2:2000".parse().unwrap(),
                seq: 7,
                ack: 9,
                payload: b"payload".to_vec()
            }]
        );
        let (ip, rest) = Ipv4Header::from_slice(&records[RECORD_HEADER_SIZE..]).unwrap();
        assert_eq!(ip.header_checksum, ip.calc_header_checksum());
        let (tcp, payload) = TcpHeader::from_slice(rest).unwrap();
        assert_eq!(tcp.checksum, tcp.calc_checksum_ipv4(&ip, payload).unwrap());
    }
}
