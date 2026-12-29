use std::borrow::Cow;
use std::str;

use bitflags::bitflags;
use ironrdp_core::{
    Decode, DecodeResult, Encode, EncodeResult, ReadCursor, WriteCursor, cast_length, ensure_fixed_part_size,
    ensure_size, invalid_field_err, read_padding, write_padding,
};
use num_integer::Integer as _;

const CHANNELS_MAX: usize = 31;

const CLIENT_CHANNEL_OPTIONS_SIZE: usize = 4;
const CLIENT_CHANNEL_SIZE: usize = ChannelName::SIZE + CLIENT_CHANNEL_OPTIONS_SIZE;

const SERVER_IO_CHANNEL_SIZE: usize = 2;
const SERVER_CHANNEL_COUNT_SIZE: usize = 2;
const SERVER_CHANNEL_SIZE: usize = 2;

/// An 8-byte array containing a null-terminated collection of seven ANSI characters
/// with the purpose of uniquely identifying a channel.
///
/// In RDP, an ANSI character is a 8-bit Windows-1252 character set unit. ANSI character set
/// is using all the code values from 0 to 255, as such any u8 value is a valid ANSI character.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChannelName {
    /// INVARIANT: A null-terminated 8-byte array.
    /// INVARIANT: Contains at most seven ANSI characters.
    /// INVARIANT: Every byte after the first null terminator is null, so that names compare by
    /// their characters only.
    inner: Cow<'static, [u8; Self::SIZE]>,
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for ChannelName {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        // Generate up to seven ANSI characters; `new` enforces the INVARIANTs on the inner array.
        let len = u.int_in_range::<usize>(0..=Self::SIZE - 1)?;
        let mut bytes = [0u8; Self::SIZE];
        let payload = u.bytes(len)?;
        bytes[..len].copy_from_slice(payload);
        Ok(Self::new(bytes))
    }
}

impl ChannelName {
    pub const SIZE: usize = 8;

    /// Creates a channel name using the provided array, ensuring the last byte is always the null terminator.
    ///
    /// Bytes after the first null terminator are not part of the name and are cleared: msrdc sends
    /// whatever its buffer held there, such as `rail\0\02\0`.
    pub const fn new(mut value: [u8; Self::SIZE]) -> Self {
        value[Self::SIZE - 1] = 0; // ensure the last byte is always the null terminator
        let mut terminated = false;
        let mut i = 0;
        while i < Self::SIZE {
            if terminated {
                value[i] = 0;
            } else if value[i] == 0 {
                terminated = true;
            }
            i += 1;
        }

        Self {
            inner: Cow::Owned(value),
        }
    }

    /// Converts an UTF-8 string into a channel name by copying up to 7 bytes.
    ///
    /// The name ends at the first null character, if `value` has one.
    pub fn from_utf8(value: &str) -> Option<Self> {
        let mut inner = [0; Self::SIZE];

        value
            .chars()
            .take(Self::SIZE - 1)
            .zip(inner.iter_mut())
            .try_for_each(|(src, dst)| {
                let c = u8::try_from(src).ok()?;
                c.is_ascii().then(|| *dst = c)
            })?;

        Some(Self::new(inner))
    }

    /// Converts a static u8 array into a channel name without copy.
    ///
    /// # Panics
    ///
    /// Panics if input is not null-terminated, or has a non-null byte after its first null terminator.
    pub const fn from_static(value: &'static [u8; 8]) -> Self {
        assert!(value[Self::SIZE - 1] == 0, "channel name must be null-terminated");
        let mut terminated = false;
        let mut i = 0;
        while i < Self::SIZE {
            assert!(
                !terminated || value[i] == 0,
                "channel name must have only null bytes after its terminator"
            );
            if value[i] == 0 {
                terminated = true;
            }
            i += 1;
        }

        Self {
            inner: Cow::Borrowed(value),
        }
    }

    /// Returns the underlying raw representation of the channel name (an 8-byte array).
    pub fn as_bytes(&self) -> &[u8; Self::SIZE] {
        self.inner.as_ref()
    }

    pub fn as_str(&self) -> Option<&str> {
        if self.inner.iter().all(u8::is_ascii) {
            #[expect(clippy::missing_panics_doc, reason = "never panics per invariant on self.inner")]
            let terminator_idx = self
                .inner
                .iter()
                .position(|c| *c == 0)
                .expect("null-terminated ASCII string");

            #[expect(clippy::missing_panics_doc, reason = "never panics per invariant on self.inner")]
            Some(str::from_utf8(&self.inner[..terminator_idx]).expect("ASCII characters"))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ClientNetworkData {
    pub channels: Vec<ChannelDef>,
}

impl ClientNetworkData {
    const NAME: &'static str = "ClientNetworkData";

    const FIXED_PART_SIZE: usize = 4 /* channelCount */;
}

impl Encode for ClientNetworkData {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_fixed_part_size!(in: dst);

        dst.write_u32(cast_length!("channelCount", self.channels.len(), in: dst)?);

        for channel in self.channels.iter().take(CHANNELS_MAX) {
            channel.encode(dst)?;
        }

        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE + self.channels.len() * CLIENT_CHANNEL_SIZE
    }
}

impl<'de> Decode<'de> for ClientNetworkData {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);

        let channel_count = cast_length!("channelCount", src.read_u32(), in: src)?;

        if channel_count > CHANNELS_MAX {
            return Err(invalid_field_err!("channelCount", "invalid channel count", in: src));
        }

        let mut channels = Vec::with_capacity(channel_count);
        for _ in 0..channel_count {
            channels.push(ChannelDef::decode(src)?);
        }

        Ok(Self { channels })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ServerNetworkData {
    pub channel_ids: Vec<u16>,
    pub io_channel: u16,
}

impl ServerNetworkData {
    const NAME: &'static str = "ServerNetworkData";

    const FIXED_PART_SIZE: usize = SERVER_IO_CHANNEL_SIZE + SERVER_CHANNEL_COUNT_SIZE;

    fn padding_needed(&self) -> bool {
        self.channel_ids.len().is_odd()
    }
}

impl Encode for ServerNetworkData {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_size!(in: dst, size: self.size());

        dst.write_u16(self.io_channel);
        dst.write_u16(cast_length!("channelIdLen", self.channel_ids.len(), in: dst)?);

        for channel_id in self.channel_ids.iter() {
            dst.write_u16(*channel_id);
        }

        // The size in bytes of the Server Network Data structure MUST be a multiple of 4.
        // If the channelCount field contains an odd value, then the size of the channelIdArray
        // (and by implication the entire Server Network Data structure) will not be a multiple of 4.
        // In this scenario, the Pad field MUST be present and it is used to add an additional
        // 2 bytes to the size of the Server Network Data structure.
        if self.padding_needed() {
            write_padding!(dst, 2);
        }

        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        let padding_size = if self.padding_needed() { 2 } else { 0 };

        Self::FIXED_PART_SIZE + self.channel_ids.len() * SERVER_CHANNEL_SIZE + padding_size
    }
}

impl<'de> Decode<'de> for ServerNetworkData {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);

        let io_channel = src.read_u16();
        let channel_count = cast_length!("channelCount", src.read_u16(), in: src)?;

        ensure_size!(in: src, size: channel_count * 2);
        let mut channel_ids = Vec::with_capacity(channel_count);
        for _ in 0..channel_count {
            channel_ids.push(src.read_u16());
        }

        let result = Self {
            io_channel,
            channel_ids,
        };

        if src.len() >= 2 {
            read_padding!(src, 2);
        }

        Ok(result)
    }
}

/// Channel Definition Structure (CHANNEL_DEF)
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ChannelDef {
    pub name: ChannelName,
    pub options: ChannelOptions,
}

impl ChannelDef {
    const NAME: &'static str = "ChannelDef";

    const FIXED_PART_SIZE: usize = CLIENT_CHANNEL_SIZE;
}

impl Encode for ChannelDef {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_fixed_part_size!(in: dst);

        dst.write_slice(self.name.as_bytes());
        dst.write_u32(self.options.bits());

        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
    }
}

impl<'de> Decode<'de> for ChannelDef {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);

        let name = src.read_array();
        let name = ChannelName::new(name);

        // Undefined bits are kept rather than rejected. [MS-RDPBCGR]
        // 2.2.1.3.4.1 never asks a server to validate this field, and for five
        // of the eleven flags it asks the opposite: CHANNEL_OPTION_INITIALIZED,
        // ENCRYPT_RDP, ENCRYPT_SC and ENCRYPT_CS are each "unused and its value
        // MUST be ignored by the server", and SHOW_PROTOCOL likewise.
        //
        // Rejecting is not only stricter than the protocol, it costs real
        // sessions. rdesktop 1.9.0 writes this one field big-endian while the
        // rest of the block is little-endian (secure.c:516 uses
        // `out_uint32_be`), so every channel it registers arrives byte-swapped
        // and every bit lands outside the mask -- and a server that rejects
        // drops the connection at GCC, before any channel is joined.
        //
        // This is the "peer advertisements" case in STYLE.md's "Decoding
        // unknown values": `from_bits_retain` keeps the unknown bits so that a
        // decode -> encode round-trip reproduces the wire bytes.
        let options = ChannelOptions::from_bits_retain(src.read_u32());

        Ok(Self { name, options })
    }
}

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
    pub struct ChannelOptions: u32 {
        const INITIALIZED = 0x8000_0000;
        const ENCRYPT_RDP = 0x4000_0000;
        const ENCRYPT_SC = 0x2000_0000;
        const ENCRYPT_CS = 0x1000_0000;
        const PRI_HIGH = 0x0800_0000;
        const PRI_MED = 0x0400_0000;
        const PRI_LOW = 0x0200_0000;
        const COMPRESS_RDP = 0x0080_0000;
        const COMPRESS = 0x0040_0000;
        const SHOW_PROTOCOL = 0x0020_0000;
        const REMOTE_CONTROL_PERSISTENT = 0x0010_0000;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel_def(name: &[u8; 8], options: u32) -> Vec<u8> {
        let mut bytes = name.to_vec();
        bytes.extend_from_slice(&options.to_le_bytes());
        bytes
    }

    /// [MS-RDPBCGR] 2.2.1.3.4.1 asks the server to ignore several of these
    /// flags and never asks it to validate the field, so a bit the server does
    /// not know is not a reason to refuse the connection. The known bits are
    /// still readable, and the unknown ones are kept rather than dropped.
    #[test]
    fn undefined_option_bits_are_kept_rather_than_refused() {
        let known = ChannelOptions::INITIALIZED | ChannelOptions::COMPRESS_RDP;
        let bytes = channel_def(b"rdpdr\0\0\0", known.bits() | 0x0000_0044);

        let decoded = ChannelDef::decode(&mut ReadCursor::new(&bytes)).expect("undefined bits are not fatal");

        assert!(decoded.options.contains(known));
        assert_eq!(decoded.options.bits(), known.bits() | 0x0000_0044);
    }

    /// The value rdesktop 1.9.0 actually puts on the wire for its clipboard
    /// channel: its flags written big-endian in a little-endian field, so every
    /// set bit is undefined. Refusing it drops the connection at GCC, before a
    /// single channel is joined; keeping the bits lets the channel through.
    #[test]
    fn a_wholly_undefined_value_still_yields_a_channel() {
        let raw = u32::from_le_bytes([0xc0, 0xa0, 0x00, 0x00]);
        let bytes = channel_def(b"cliprdr\0", raw);

        let decoded = ChannelDef::decode(&mut ReadCursor::new(&bytes)).expect("still a channel");

        assert_eq!(decoded.name.as_str(), Some("cliprdr"));
        assert_eq!(decoded.options.bits(), raw);
    }

    /// Retaining unknown bits keeps decode -> encode byte-for-byte, which is
    /// the reason STYLE.md prefers `from_bits_retain` over `from_bits_truncate`
    /// for advertisement fields: replay tooling and the round-trip fuzz oracle
    /// depend on it.
    #[test]
    fn undefined_option_bits_survive_a_round_trip() {
        let bytes = channel_def(b"rdpdr\0\0\0", 0xdead_beef);

        let decoded = ChannelDef::decode(&mut ReadCursor::new(&bytes)).expect("undefined bits are not fatal");

        let mut out = vec![0u8; bytes.len()];
        decoded.encode(&mut WriteCursor::new(&mut out)).expect("re-encode");
        assert_eq!(out, bytes);
    }
}
