//! This module contains the RDP_PRECONNECTION_PDU_V1 and RDP_PRECONNECTION_PDU_V2 structures.

use ironrdp_core::{
    Decode, DecodeOwned as _, DecodeResult, Encode, EncodeResult, ReadCursor, WriteCursor, cast_length,
    ensure_fixed_part_size, ensure_size, invalid_field_err, read_padding, write_padding,
};
use ironrdp_str::prefixed::CchString;

use crate::Pdu;

/// Preconnection PDU version
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct PcbVersion(pub u32);

impl PcbVersion {
    pub const V1: Self = Self(0x1);
    pub const V2: Self = Self(0x2);
}

/// RDP preconnection PDU
///
/// The RDP_PRECONNECTION_PDU_V1 is used by the client to let the listening process
/// know which RDP source the connection is intended for.
///
/// The RDP_PRECONNECTION_PDU_V2 extends the RDP_PRECONNECTION_PDU_V1 packet by
/// adding a variable-size Unicode character string. The receiver of this PDU can
/// use this string and the Id field of the RDP_PRECONNECTION_PDU_V1 packet to
/// determine the RDP source. This string is opaque to the protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct PreconnectionBlob {
    /// Preconnection PDU version
    pub version: PcbVersion,
    /// This field is used to uniquely identify the RDP source. Although the Id can be
    /// as simple as a process ID, it is often client-specific or server-specific and
    /// can be obfuscated.
    pub id: u32,
    /// Opaque V2 payload, including any unpaired UTF-16 surrogates.
    /// A zero character count denotes an absent payload ([MS-RDPEPS 3.1.5.2 Sending the RDP_PRECONNECTION_PDU_V2]).
    /// Unterminated input is accepted, but sending a present payload always adds a counted terminator.
    /// A full 65535-unit unterminated array therefore cannot be re-encoded.
    ///
    /// [MS-RDPEPS 3.1.5.2 Sending the RDP_PRECONNECTION_PDU_V2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpeps/
    pub v2_payload: Option<CchString>,
}

impl PreconnectionBlob {
    pub const FIXED_PART_SIZE: usize = 16;
}

impl Pdu for PreconnectionBlob {
    const NAME: &'static str = "PreconnectionBlob";
}

impl<'de> Decode<'de> for PreconnectionBlob {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);

        let cb_size_pos = src.pos();
        let pcb_size: usize = cast_length!("cbSize", src.read_u32())?;

        if pcb_size < Self::FIXED_PART_SIZE {
            return Err(invalid_field_err(
                Self::NAME,
                "cbSize",
                "advertised size too small for Preconnection PDU V1",
                Some(cb_size_pos),
            ));
        }

        read_padding!(src, 4); // flags

        // The version field SHOULD be initialized by the client and SHOULD be ignored by the server,
        // as specified in sections 3.1.5.1 and 3.2.5.1.
        // That’s why, following code doesn’t depend on the value of this field.
        let version = PcbVersion(src.read_u32());

        let id = src.read_u32();

        let remaining_size = pcb_size - Self::FIXED_PART_SIZE;

        ensure_size!(in: src, size: remaining_size);

        let v2_payload = if 2 <= remaining_size {
            let count = usize::from(src.peek_u16());
            if remaining_size - 2 < count * 2 {
                return Err(invalid_field_err(
                    Self::NAME,
                    "cchPCB",
                    "PCB string bigger than advertised size",
                    Some(src.pos()),
                ));
            }

            let field = src.read_slice(remaining_size);
            if count == 0 {
                None
            } else {
                // MS-RDPEPS 2.2.1.2 defines a counted array, so accept peers that omit the
                // final null while retaining every unit inside the declared count.
                let content = &field[2..2 + count * 2];
                if content.ends_with(&[0, 0]) {
                    Some(CchString::decode_owned(&mut ReadCursor::new(field))?)
                } else {
                    Some(CchString::from_utf16le_bytes(content).ok_or_else(|| {
                        invalid_field_err(Self::NAME, "wszPCB", "incomplete UTF-16 unit", Some(src.pos()))
                    })?)
                }
            }
        } else {
            src.advance(remaining_size);
            None
        };

        Ok(Self {
            version,
            id,
            v2_payload,
        })
    }
}

impl Encode for PreconnectionBlob {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        if self.v2_payload.is_some() && self.version == PcbVersion::V1 {
            return Err(invalid_field_err(
                Self::NAME,
                "version",
                "there is no string payload in Preconnection PDU V1",
                Some(dst.pos()),
            ));
        }

        let pcb_size = self.size();

        ensure_size!(in: dst, size: pcb_size);

        dst.write_u32(cast_length!("cbSize", pcb_size, in: dst)?); // cbSize
        write_padding!(dst, 4); // flags
        dst.write_u32(self.version.0); // version
        dst.write_u32(self.id); // id

        if let Some(v2_payload) = &self.v2_payload {
            v2_payload.encode(dst)?;
        } else if self.version == PcbVersion::V2 {
            dst.write_u16(0); // cchPCB
        }

        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
            + match &self.v2_payload {
                Some(payload) => payload.size(),             // cchPCB and wszPCB
                None if self.version == PcbVersion::V2 => 2, // cchPCB
                None => 0,
            }
    }
}
