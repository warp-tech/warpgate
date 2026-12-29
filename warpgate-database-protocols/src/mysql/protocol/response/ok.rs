use bytes::BufMut;

use crate::io::Encode;
use crate::mysql::io::MySqlBufMutExt;
use crate::mysql::protocol::response::Status;

/// Indicates successful completion of a previous command sent by the client.
#[derive(Debug)]
pub struct OkPacket {
    pub affected_rows: u64,
    pub last_insert_id: u64,
    pub status: Status,
    pub warnings: u16,
}

impl Encode<'_, ()> for OkPacket {
    fn encode_with(&self, buf: &mut Vec<u8>, _: ()) {
        buf.put_u8(0);
        buf.put_uint_lenenc(self.affected_rows);
        buf.put_uint_lenenc(self.last_insert_id);
        buf.put_u16_le(self.status.bits());
        buf.put_u16_le(self.warnings);
    }
}
