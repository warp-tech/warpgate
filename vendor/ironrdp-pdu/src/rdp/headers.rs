use bitflags::bitflags;
use ironrdp_core::{
    Decode, DecodeResult, Encode, EncodeResult, ReadCursor, WriteBuf, WriteCursor, cast_length, decode,
    ensure_fixed_part_size, ensure_size, invalid_field_err, not_enough_bytes_err, other_err, read_padding,
    unsupported_value_err, write_padding,
};
use num_derive::FromPrimitive;
use num_traits::FromPrimitive as _;

use crate::codecs::rfx::FrameAcknowledgePdu;
use crate::input::InputEventPdu;
use crate::mcs::SendDataIndicationCtx;
use crate::pointer::PointerUpdateData;
use crate::rdp::capability_sets::{ClientConfirmActive, ServerDemandActive};
use crate::rdp::client_info;
use crate::rdp::finalization_messages::{ControlPdu, FontPdu, MonitorLayoutPdu, SynchronizePdu};
use crate::rdp::multitransport::MultitransportRequestPdu;
use crate::rdp::refresh_rectangle::RefreshRectanglePdu;
use crate::rdp::server_error_info::ServerSetErrorInfoPdu;
use crate::rdp::server_redirection::{
    EnhancedSecurityServerRedirectionBody, ServerRedirectionPdu, decode_server_redirection,
};
use crate::rdp::session_info::SaveSessionInfoPdu;
use crate::rdp::suppress_output::SuppressOutputPdu;
use crate::slow_path;

pub const BASIC_SECURITY_HEADER_SIZE: usize = 4;
pub const SHARE_DATA_HEADER_COMPRESSION_MASK: u8 = 0xF;
/// Under-declared `totalLength` sent by VirtualBox's VRDP server on slow-path pointer shape updates.
///
/// Counts the "Share Control Header (TS_SHARECONTROLHEADER)" ([MS-RDPBCGR] 2.2.8.1.1.1.1) plus
/// `shareId`, the "Share Data Header (TS_SHAREDATAHEADER)" ([MS-RDPBCGR] 2.2.8.1.1.1.2), the
/// 4-byte "Slow-Path Pointer Update (TS_POINTER_PDU)" ([MS-RDPBCGR] 2.2.9.1.1.4) prefix, and the
/// leading 2-byte `xorBpp` field of "New Pointer Update (TS_POINTERATTRIBUTE)" ([MS-RDPBCGR]
/// 2.2.9.1.1.4.5), omitting the encapsulated "Color Pointer Update (TS_COLORPOINTERATTRIBUTE)"
/// ([MS-RDPBCGR] 2.2.9.1.1.4.4).
///
/// [MS-RDPBCGR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/
pub const VRDP_POINTER_DECLARED_LENGTH: usize = ShareControlHeader::FIXED_PART_SIZE
    + ShareDataHeader::FIXED_PART_SIZE
    + 2 /* messageType */
    + 2 /* pad2Octets */
    + 2 /* xorBpp */;
const SHARE_CONTROL_HEADER_MASK: u16 = 0xF;
const SHARE_CONTROL_HEADER_SIZE: usize = 2 * 3 + 4;
/// On-the-wire Share Control Header per MS-RDPBCGR 2.2.8.1.1.1.1: totalLength,
/// pduType and pduSource. shareId is part of the individual PDU bodies.
const SHARE_CONTROL_HEADER_WIRE_SIZE: usize = 2 * 3;

const PROTOCOL_VERSION: u16 = 0x10;

// ShareDataHeader
const PADDING_FIELD_SIZE: usize = 1;
const STREAM_ID_FIELD_SIZE: usize = 1;
const UNCOMPRESSED_LENGTH_FIELD_SIZE: usize = 2;
const PDU_TYPE_FIELD_SIZE: usize = 1;
const COMPRESSION_TYPE_FIELD_SIZE: usize = 1;
const COMPRESSED_LENGTH_FIELD_SIZE: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct BasicSecurityHeader {
    pub flags: BasicSecurityHeaderFlags,
}

impl BasicSecurityHeader {
    const NAME: &'static str = "BasicSecurityHeader";

    pub const FIXED_PART_SIZE: usize = BASIC_SECURITY_HEADER_SIZE;
}

impl Encode for BasicSecurityHeader {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_fixed_part_size!(in: dst);

        dst.write_u16(self.flags.bits());
        dst.write_u16(0); // flags_hi
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
    }
}

impl<'de> Decode<'de> for BasicSecurityHeader {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);

        // Use from_bits_truncate to tolerate unknown flag bits that some servers
        // (e.g., Windows Server 2019 with RDS licensing) may set.
        // This matches FreeRDP behavior which masks for known flags without rejecting the PDU.
        let flags = BasicSecurityHeaderFlags::from_bits_truncate(src.read_u16());
        let _flags_hi = src.read_u16(); // unused

        Ok(Self { flags })
    }
}

/// Encodes a [`ShareControlPdu`] wrapped in an MCS Send Data Request.
pub fn encode_share_control(
    initiator_id: u16,
    channel_id: u16,
    share_id: u32,
    pdu: ShareControlPdu,
    buf: &mut WriteBuf,
) -> EncodeResult<usize> {
    let share_control_header = ShareControlHeader {
        share_control_pdu: pdu,
        pdu_source: initiator_id,
        share_id,
    };

    crate::mcs::encode_send_data_request(initiator_id, channel_id, &share_control_header, buf)
}

/// Encodes a [`ShareDataPdu`] wrapped in a Share Control header and an MCS Send Data Request.
pub fn encode_share_data(
    initiator_id: u16,
    channel_id: u16,
    share_id: u32,
    pdu: ShareDataPdu,
    buf: &mut WriteBuf,
) -> EncodeResult<usize> {
    let share_data_header = ShareDataHeader {
        share_data_pdu: pdu,
        stream_priority: StreamPriority::Medium,
        compression_flags: CompressionFlags::empty(),
        compression_type: client_info::CompressionType::K8, // ignored if CompressionFlags::empty()
    };

    encode_share_control(
        initiator_id,
        channel_id,
        share_id,
        ShareControlPdu::Data(share_data_header),
        buf,
    )
}

/// A decoded Share Control PDU together with its channel routing information.
#[derive(Debug, Clone)]
pub struct ShareControlCtx {
    pub initiator_id: u16,
    pub channel_id: u16,
    pub share_id: u32,
    pub pdu_source: u16,
    pub pdu: ShareControlPdu,
}

/// Decodes a [`ShareControlHeader`] from the user data of a Send Data Indication.
pub fn decode_share_control(ctx: SendDataIndicationCtx<'_>) -> DecodeResult<ShareControlCtx> {
    let user_msg = ctx.decode_user_data::<ShareControlHeader>()?;

    Ok(ShareControlCtx {
        initiator_id: ctx.initiator_id,
        channel_id: ctx.channel_id,
        share_id: user_msg.share_id,
        pdu_source: user_msg.pdu_source,
        pdu: user_msg.share_control_pdu,
    })
}

/// A decoded Share Data PDU together with its channel routing information.
#[derive(Debug, Clone)]
pub struct ShareDataCtx {
    pub initiator_id: u16,
    pub channel_id: u16,
    pub share_id: u32,
    pub pdu_source: u16,
    pub compression_flags: CompressionFlags,
    pub compression_type: client_info::CompressionType,
    pub pdu: ShareDataPdu,
}

/// Format an unexpected `ShareControlPdu` for error context.
///
/// Drills into the `Data` wrapper to surface the inner `ShareDataPdu` variant
/// name; for `ServerSetErrorInfo` the `ErrorInfo` description is appended so
/// callers can see *why* the server rejected the session without resorting to
/// substring matching on the `Reason` string.
pub fn describe_unexpected_share_control_pdu(pdu: &ShareControlPdu) -> String {
    let ShareControlPdu::Data(header) = pdu else {
        return pdu.as_short_name().to_owned();
    };

    let inner = &header.share_data_pdu;
    if let ShareDataPdu::ServerSetErrorInfo(payload) = inner {
        format!(
            "Data PDU wrapping {} ({})",
            inner.as_short_name(),
            payload.0.description(),
        )
    } else {
        format!("Data PDU wrapping {}", inner.as_short_name())
    }
}

/// Decodes a [`ShareDataHeader`] from the user data of a Send Data Indication.
pub fn decode_share_data(ctx: SendDataIndicationCtx<'_>) -> DecodeResult<ShareDataCtx> {
    let ctx = decode_share_control(ctx)?;

    let ShareControlPdu::Data(share_data_header) = ctx.pdu else {
        return Err(unsupported_value_err!(
            "decode_share_data",
            "Share Control PDU (expected Data PDU)",
            describe_unexpected_share_control_pdu(&ctx.pdu)
        ));
    };

    Ok(ShareDataCtx {
        initiator_id: ctx.initiator_id,
        channel_id: ctx.channel_id,
        share_id: ctx.share_id,
        pdu_source: ctx.pdu_source,
        compression_flags: share_data_header.compression_flags,
        compression_type: share_data_header.compression_type,
        pdu: share_data_header.share_data_pdu,
    })
}

/// A PDU received on the RDP IO channel.
pub enum IoChannelPdu {
    Data(ShareDataCtx),
    DeactivateAll(ServerDeactivateAll),
    /// Server Initiate Multitransport Request PDU.
    ///
    /// Received when the server wants the client to establish a sideband UDP transport.
    MultitransportRequest(MultitransportRequestPdu),
    /// Server Redirection PDU, in either its Enhanced Security or Standard Security variant (MS-RDPBCGR 2.2.13).
    ServerRedirection(Box<ServerRedirectionPdu>),
}

/// Decodes a PDU received on the RDP IO channel from the user data of a Send Data Indication.
///
/// INVARIANT: [`ShareDataPdu::Pointer`] captures all remaining bytes of `ctx.user_data`, so
/// returning `Ok(IoChannelPdu::Data(_))` for a [`ShareDataPdu::Pointer`] whose Share Control
/// `totalLength` is smaller than `ctx.user_data.len()` guarantees that the entire `ctx.user_data`
/// slice is a single validated slow-path pointer shape update rather than concatenated PDUs.
pub fn decode_io_channel(ctx: SendDataIndicationCtx<'_>) -> DecodeResult<IoChannelPdu> {
    // Multitransport PDUs use BasicSecurityHeader (flags:u16, flagsHi:u16) instead
    // of the ShareControlHeader (totalLength:u16, pduType:u16, ...) used by all
    // other IO channel PDUs. We discriminate by checking flagsHi == 0 (ShareControl
    // has pduType there, which is always non-zero) and requiring flags to be a valid
    // BasicSecurityHeaderFlags combination.
    if ctx.user_data.len() >= BASIC_SECURITY_HEADER_SIZE {
        let flags_raw = u16::from_le_bytes([ctx.user_data[0], ctx.user_data[1]]);
        let flags_hi = u16::from_le_bytes([ctx.user_data[2], ctx.user_data[3]]);

        if flags_hi == 0 {
            if let Some(flags) = BasicSecurityHeaderFlags::from_bits(flags_raw) {
                if flags.contains(BasicSecurityHeaderFlags::TRANSPORT_REQ) {
                    if let Ok(pdu) = decode::<MultitransportRequestPdu>(ctx.user_data) {
                        return Ok(IoChannelPdu::MultitransportRequest(pdu));
                    }
                }
            }
        }
    }

    if let Some(redirection) = decode_server_redirection(ctx.user_data)? {
        return Ok(IoChannelPdu::ServerRedirection(redirection));
    }

    let ctx = decode_share_control(ctx)?;
    match ctx.pdu {
        ShareControlPdu::ServerDeactivateAll(deactivate_all) => Ok(IoChannelPdu::DeactivateAll(deactivate_all)),
        ShareControlPdu::ServerRedirect(redirection) => Ok(IoChannelPdu::ServerRedirection(redirection)),
        ShareControlPdu::Data(share_data_header) => {
            let share_data_ctx = ShareDataCtx {
                initiator_id: ctx.initiator_id,
                channel_id: ctx.channel_id,
                share_id: ctx.share_id,
                pdu_source: ctx.pdu_source,
                compression_flags: share_data_header.compression_flags,
                compression_type: share_data_header.compression_type,
                pdu: share_data_header.share_data_pdu,
            };

            Ok(IoChannelPdu::Data(share_data_ctx))
        }
        other => Err(unsupported_value_err!(
            "decode_io_channel",
            "Share Control PDU (expected Data PDU or Server Deactivate All PDU)",
            describe_unexpected_share_control_pdu(&other)
        )),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ShareControlHeader {
    pub share_control_pdu: ShareControlPdu,
    pub pdu_source: u16,
    pub share_id: u32,
}

impl ShareControlHeader {
    const NAME: &'static str = "ShareControlHeader";

    const FIXED_PART_SIZE: usize = SHARE_CONTROL_HEADER_SIZE;

    /// Whether a `shareId` field follows the header.
    ///
    /// The Enhanced Security Server Redirection PDU (MS-RDPBCGR 2.2.13.3.1) has none.
    fn has_share_id(&self) -> bool {
        !matches!(self.share_control_pdu, ShareControlPdu::ServerRedirect(_))
    }
}

impl Encode for ShareControlHeader {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_size!(in: dst, size: self.size());

        if self.pdu_source != 0 && self.share_control_pdu.requires_zero_pdu_source() {
            return Err(invalid_field_err!(
                "pduSource",
                "must be zero for Auto-Reconnect Status and Status Info PDUs"
            ));
        }

        let pdu_version = if self.has_share_id() { PROTOCOL_VERSION } else { 0 };
        let pdu_type_with_version = pdu_version | self.share_control_pdu.share_header_type().as_u16();

        dst.write_u16(cast_length!("len", self.size(), in: dst)?);
        dst.write_u16(pdu_type_with_version);
        dst.write_u16(self.pdu_source);
        if self.has_share_id() {
            dst.write_u32(self.share_id);
        }

        self.share_control_pdu.encode(dst)
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        let share_id_size = if self.has_share_id() {
            4 /* shareId */
        } else {
            0
        };
        SHARE_CONTROL_HEADER_WIRE_SIZE + share_id_size + self.share_control_pdu.size()
    }
}

impl<'de> Decode<'de> for ShareControlHeader {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        // The wire header is only 6 bytes (MS-RDPBCGR 2.2.8.1.1.1.1); shareId belongs
        // to the PDU body. xrdp sends header-only Deactivate All PDUs without it.
        ensure_size!(in: src, size: SHARE_CONTROL_HEADER_WIRE_SIZE);

        let total_length = usize::from(src.read_u16());
        let pdu_type_with_version = src.read_u16();
        let pdu_source = src.read_u16();

        let pdu_type = ShareControlPduType::from_u16(pdu_type_with_version & SHARE_CONTROL_HEADER_MASK)
            .ok_or_else(|| invalid_field_err!("pdu_type", "invalid pdu type", in: src))?;
        let pdu_version = pdu_type_with_version & !SHARE_CONTROL_HEADER_MASK;
        // The Enhanced Security Server Redirection PDU sets PDUVersion to zero and carries no shareId
        // (MS-RDPBCGR 2.2.13.3.1).
        // FreeRDP-based servers such as gnome-remote-desktop set it to the usual version instead.
        let is_redirection = pdu_type == ShareControlPduType::ServerRedirect;
        let is_valid_version = pdu_version == PROTOCOL_VERSION || (is_redirection && pdu_version == 0);
        if !is_valid_version {
            return Err(invalid_field_err!("pdu_version", "invalid PDU version", in: src));
        }

        let share_id = if !is_redirection && src.len() >= 4 {
            src.read_u32()
        } else {
            0
        };

        let share_pdu = ShareControlPdu::from_type(src, pdu_type)?;
        let header = Self {
            share_control_pdu: share_pdu,
            pdu_source,
            share_id,
        };

        if pdu_type == ShareControlPduType::DataPdu {
            // This is the re-encoded size, which differs from the received size for a supported
            // header-only Server Font Map because decoding substitutes `FontPdu::default()`.
            let header_length = header.size();

            // An empty Update/Pointer PDU is a legitimate no-op carrying a zero length.
            let is_zero_length_empty_output_pdu = total_length == 0
                && matches!(
                    &header.share_control_pdu,
                    ShareControlPdu::Data(ShareDataHeader {
                        share_data_pdu: ShareDataPdu::Update(data) | ShareDataPdu::Pointer(data),
                        ..
                    }) if data.is_empty()
                );

            // VirtualBox's VRDP declares only the two headers of a Server Font Map (18) and
            // omits the 8-byte body from the declared length. Keep this exception to that exact
            // declaration; this decoder is also used for untrusted client-to-server PDUs.
            let is_header_length_font_map = total_length
                == ShareControlHeader::FIXED_PART_SIZE + ShareDataHeader::FIXED_PART_SIZE
                && matches!(
                    &header.share_control_pdu,
                    ShareControlPdu::Data(ShareDataHeader {
                        share_data_pdu: ShareDataPdu::FontMap(_),
                        ..
                    })
                );

            // VirtualBox's VRDP declares only the 24-byte pointer header on a complete slow-path
            // pointer shape update and omits the attribute body from `totalLength`.
            // Accept that exact declaration only when the complete pointer shape decodes cleanly.
            let is_vrdp_pointer_pdu = total_length == VRDP_POINTER_DECLARED_LENGTH
                && matches!(
                    &header.share_control_pdu,
                    ShareControlPdu::Data(ShareDataHeader {
                        share_data_pdu: ShareDataPdu::Pointer(data),
                        ..
                    }) if decodes_as_complete_pointer_shape(data)
                );

            if header_length < total_length {
                // Over-declared: some Windows versions append padding past the inner unit.
                // Unchanged, and still bounded by `ensure_size!`.
                let padding = total_length - header_length;
                ensure_size!(in: src, size: padding);
                read_padding!(src, padding);
            } else if total_length < header_length
                && !is_header_length_font_map
                && !is_vrdp_pointer_pdu
                && !is_zero_length_empty_output_pdu
            {
                return Err(not_enough_bytes_err!(total_length, header_length));
            }
        }

        Ok(header)
    }
}

fn decodes_as_complete_pointer_shape(data: &[u8]) -> bool {
    let mut pointer_src = ReadCursor::new(data);
    // "Color Pointer Update (TS_COLORPOINTERATTRIBUTE)" ([MS-RDPBCGR] 2.2.9.1.1.4.4,
    // encapsulated by `colorPtrAttr` in 2.2.9.1.1.4.5) ends with an optional 1-byte `pad` field
    // ("An optional 8-bit, unsigned integer. Padding. Values in this field MUST be ignored.").
    matches!(
        slow_path::decode_slow_path_pointer(&mut pointer_src),
        Ok(PointerUpdateData::Color(_) | PointerUpdateData::New(_))
    ) && pointer_src.len() <= 1
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub enum ShareControlPdu {
    ServerDemandActive(ServerDemandActive),
    ClientConfirmActive(ClientConfirmActive),
    Data(ShareDataHeader),
    ServerDeactivateAll(ServerDeactivateAll),
    /// Enhanced Security Server Redirection PDU (MS-RDPBCGR 2.2.13.3.1).
    ServerRedirect(Box<ServerRedirectionPdu>),
}

impl ShareControlPdu {
    const NAME: &'static str = "ShareControlPdu";

    /// Whether the Share Control Header carrying this PDU MUST have a zero `pduSource`.
    fn requires_zero_pdu_source(&self) -> bool {
        matches!(
            self,
            ShareControlPdu::Data(ShareDataHeader {
                share_data_pdu: ShareDataPdu::ArcStatusPdu(_) | ShareDataPdu::StatusInfoPdu(_),
                ..
            })
        )
    }

    pub fn as_short_name(&self) -> &str {
        match self {
            ShareControlPdu::ServerDemandActive(_) => "Server Demand Active PDU",
            ShareControlPdu::ClientConfirmActive(_) => "Client Confirm Active PDU",
            ShareControlPdu::Data(_) => "Data PDU",
            ShareControlPdu::ServerDeactivateAll(_) => "Server Deactivate All PDU",
            ShareControlPdu::ServerRedirect(_) => "Enhanced Security Server Redirection PDU",
        }
    }

    pub fn share_header_type(&self) -> ShareControlPduType {
        match self {
            ShareControlPdu::ServerDemandActive(_) => ShareControlPduType::DemandActivePdu,
            ShareControlPdu::ClientConfirmActive(_) => ShareControlPduType::ConfirmActivePdu,
            ShareControlPdu::Data(_) => ShareControlPduType::DataPdu,
            ShareControlPdu::ServerDeactivateAll(_) => ShareControlPduType::DeactivateAllPdu,
            ShareControlPdu::ServerRedirect(_) => ShareControlPduType::ServerRedirect,
        }
    }

    pub fn from_type(src: &mut ReadCursor<'_>, share_type: ShareControlPduType) -> DecodeResult<Self> {
        match share_type {
            ShareControlPduType::DemandActivePdu => {
                Ok(ShareControlPdu::ServerDemandActive(ServerDemandActive::decode(src)?))
            }
            ShareControlPduType::ConfirmActivePdu => {
                Ok(ShareControlPdu::ClientConfirmActive(ClientConfirmActive::decode(src)?))
            }
            ShareControlPduType::DataPdu => Ok(ShareControlPdu::Data(ShareDataHeader::decode(src)?)),
            ShareControlPduType::DeactivateAllPdu => {
                Ok(ShareControlPdu::ServerDeactivateAll(ServerDeactivateAll::decode(src)?))
            }
            ShareControlPduType::ServerRedirect => Ok(ShareControlPdu::ServerRedirect(Box::new(
                EnhancedSecurityServerRedirectionBody::decode(src)?,
            ))),
        }
    }
}

impl Encode for ShareControlPdu {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        match self {
            ShareControlPdu::ServerDemandActive(pdu) => pdu.encode(dst),
            ShareControlPdu::ClientConfirmActive(pdu) => pdu.encode(dst),
            ShareControlPdu::Data(share_data_header) => share_data_header.encode(dst),
            ShareControlPdu::ServerDeactivateAll(deactivate_all) => deactivate_all.encode(dst),
            ShareControlPdu::ServerRedirect(redirection) => {
                EnhancedSecurityServerRedirectionBody::encode(redirection, dst)
            }
        }
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        match self {
            ShareControlPdu::ServerDemandActive(pdu) => pdu.size(),
            ShareControlPdu::ClientConfirmActive(pdu) => pdu.size(),
            ShareControlPdu::Data(share_data_header) => share_data_header.size(),
            ShareControlPdu::ServerDeactivateAll(deactivate_all) => deactivate_all.size(),
            ShareControlPdu::ServerRedirect(redirection) => EnhancedSecurityServerRedirectionBody::size(redirection),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ShareDataHeader {
    pub share_data_pdu: ShareDataPdu,
    pub stream_priority: StreamPriority,
    pub compression_flags: CompressionFlags,
    pub compression_type: client_info::CompressionType,
}

impl ShareDataHeader {
    const NAME: &'static str = "ShareDataHeader";

    const FIXED_PART_SIZE: usize = PADDING_FIELD_SIZE
        + STREAM_ID_FIELD_SIZE
        + UNCOMPRESSED_LENGTH_FIELD_SIZE
        + PDU_TYPE_FIELD_SIZE
        + COMPRESSION_TYPE_FIELD_SIZE
        + COMPRESSED_LENGTH_FIELD_SIZE;
}

impl Encode for ShareDataHeader {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_size!(in: dst, size: self.size());

        if self.compression_flags.is_empty() {
            let compression_flags_with_type = self.compression_flags.bits() | self.compression_type.as_u8();

            write_padding!(dst, 1);
            dst.write_u8(self.stream_priority.as_u8());
            dst.write_u16(cast_length!("uncompressedLength", self.share_data_pdu.size(), in: dst)?);
            dst.write_u8(self.share_data_pdu.share_header_type().as_u8());
            dst.write_u8(compression_flags_with_type);
            dst.write_u16(0); // compressed length

            self.share_data_pdu.encode(dst)
        } else {
            Err(other_err!("Compression is not implemented"))
        }
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE + self.share_data_pdu.size()
    }
}

impl<'de> Decode<'de> for ShareDataHeader {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);

        read_padding!(src, 1);
        let stream_priority = StreamPriority::from_u8(src.read_u8())
            .ok_or_else(|| invalid_field_err!("streamPriority", "Invalid stream priority", in: src))?;
        let _uncompressed_length = src.read_u16();
        let pdu_type = ShareDataPduType::from_u8(src.read_u8())
            .ok_or_else(|| invalid_field_err!("pduType", "Invalid pdu type", in: src))?;
        let compression_flags_with_type = src.read_u8();

        let compression_flags =
            CompressionFlags::from_bits_retain(compression_flags_with_type & !SHARE_DATA_HEADER_COMPRESSION_MASK);
        let compression_type =
            client_info::CompressionType::from_u8(compression_flags_with_type & SHARE_DATA_HEADER_COMPRESSION_MASK)
                .ok_or_else(|| invalid_field_err!("compressionType", "Invalid compression type", in: src))?;
        let _compressed_length = src.read_u16();

        let share_data_pdu = if compression_flags.is_empty() {
            ShareDataPdu::from_type(src, pdu_type)?
        } else {
            ShareDataPdu::Compressed {
                pdu_type,
                data: src.read_remaining().to_vec(),
            }
        };

        Ok(Self {
            share_data_pdu,
            stream_priority,
            compression_flags,
            compression_type,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub enum ShareDataPdu {
    Synchronize(SynchronizePdu),
    Control(ControlPdu),
    FontList(FontPdu),
    FontMap(FontPdu),
    MonitorLayout(MonitorLayoutPdu),
    SaveSessionInfo(SaveSessionInfoPdu),
    FrameAcknowledge(FrameAcknowledgePdu),
    ServerSetErrorInfo(ServerSetErrorInfoPdu),
    Input(InputEventPdu),
    ShutdownRequest,
    ShutdownDenied,
    SuppressOutput(SuppressOutputPdu),
    RefreshRectangle(RefreshRectanglePdu),
    Update(Vec<u8>),
    Pointer(Vec<u8>),
    PlaySound(Vec<u8>),
    SetKeyboardIndicators(Vec<u8>),
    BitmapCachePersistentList(Vec<u8>),
    BitmapCacheErrorPdu(Vec<u8>),
    SetKeyboardImeStatus(Vec<u8>),
    OffscreenCacheErrorPdu(Vec<u8>),
    DrawNineGridErrorPdu(Vec<u8>),
    DrawGdiPusErrorPdu(Vec<u8>),
    /// [2.2.4.1.1] Auto-Reconnect Status PDU Data (TS_AUTORECONNECT_STATUS_PDU)
    ///
    /// The Share Control Header carrying it MUST have a zero `pduSource`, so `ShareControlHeader`
    /// refuses to encode it with any other.
    ///
    /// [2.2.4.1.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/f96bf29c-bdcc-4ff1-9a37-b1d225a32c7a
    ArcStatusPdu(Vec<u8>),
    /// [2.2.5.2] Server Status Info PDU
    ///
    /// The Share Control Header carrying it MUST have a zero `pduSource`, so `ShareControlHeader`
    /// refuses to encode it with any other.
    ///
    /// [2.2.5.2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/21cda270-0923-4302-898a-1b89f4c4904d
    StatusInfoPdu(Vec<u8>),
    /// A compressed Share Data PDU body that must be decompressed before decoding.
    Compressed {
        pdu_type: ShareDataPduType,
        data: Vec<u8>,
    },
}

impl ShareDataPdu {
    const NAME: &'static str = "ShareDataPdu";

    pub fn as_short_name(&self) -> &str {
        match self {
            ShareDataPdu::Synchronize(_) => "Synchronize PDU",
            ShareDataPdu::Control(_) => "Control PDU",
            ShareDataPdu::FontList(_) => "FontList PDU",
            ShareDataPdu::FontMap(_) => "Font Map PDU",
            ShareDataPdu::MonitorLayout(_) => "Monitor Layout PDU",
            ShareDataPdu::SaveSessionInfo(_) => "Save session info PDU",
            ShareDataPdu::FrameAcknowledge(_) => "Frame Acknowledge PDU",
            ShareDataPdu::ServerSetErrorInfo(_) => "Server Set Error Info PDU",
            ShareDataPdu::Input(_) => "Server Input PDU",
            ShareDataPdu::ShutdownRequest => "Shutdown Request PDU",
            ShareDataPdu::ShutdownDenied => "Shutdown Denied PDU",
            ShareDataPdu::SuppressOutput(_) => "Suppress Output PDU",
            ShareDataPdu::RefreshRectangle(_) => "Refresh Rectangle PDU",
            ShareDataPdu::Update(_) => "Update PDU",
            ShareDataPdu::Pointer(_) => "Pointer PDU",
            ShareDataPdu::PlaySound(_) => "Play Sound PDU",
            ShareDataPdu::SetKeyboardIndicators(_) => "Set Keyboard Indicators PDU",
            ShareDataPdu::BitmapCachePersistentList(_) => "Bitmap Cache Persistent List PDU",
            ShareDataPdu::BitmapCacheErrorPdu(_) => "Bitmap Cache Error PDU",
            ShareDataPdu::SetKeyboardImeStatus(_) => "Set Keyboard IME Status PDU",
            ShareDataPdu::OffscreenCacheErrorPdu(_) => "Offscreen Cache Error PDU",
            ShareDataPdu::DrawNineGridErrorPdu(_) => "Draw Nine Grid Error PDU",
            ShareDataPdu::DrawGdiPusErrorPdu(_) => "Draw GDI PUS Error PDU",
            ShareDataPdu::ArcStatusPdu(_) => "Arc Status PDU",
            ShareDataPdu::StatusInfoPdu(_) => "Status Info PDU",
            ShareDataPdu::Compressed { .. } => "Compressed Share Data PDU",
        }
    }

    pub fn share_header_type(&self) -> ShareDataPduType {
        match self {
            ShareDataPdu::Synchronize(_) => ShareDataPduType::Synchronize,
            ShareDataPdu::Control(_) => ShareDataPduType::Control,
            ShareDataPdu::FontList(_) => ShareDataPduType::FontList,
            ShareDataPdu::FontMap(_) => ShareDataPduType::FontMap,
            ShareDataPdu::MonitorLayout(_) => ShareDataPduType::MonitorLayoutPdu,
            ShareDataPdu::SaveSessionInfo(_) => ShareDataPduType::SaveSessionInfo,
            ShareDataPdu::FrameAcknowledge(_) => ShareDataPduType::FrameAcknowledgePdu,
            ShareDataPdu::ServerSetErrorInfo(_) => ShareDataPduType::SetErrorInfoPdu,
            ShareDataPdu::Input(_) => ShareDataPduType::Input,
            ShareDataPdu::ShutdownRequest => ShareDataPduType::ShutdownRequest,
            ShareDataPdu::ShutdownDenied => ShareDataPduType::ShutdownDenied,
            ShareDataPdu::SuppressOutput(_) => ShareDataPduType::SuppressOutput,
            ShareDataPdu::RefreshRectangle(_) => ShareDataPduType::RefreshRectangle,
            ShareDataPdu::Update(_) => ShareDataPduType::Update,
            ShareDataPdu::Pointer(_) => ShareDataPduType::Pointer,
            ShareDataPdu::PlaySound(_) => ShareDataPduType::PlaySound,
            ShareDataPdu::SetKeyboardIndicators(_) => ShareDataPduType::SetKeyboardIndicators,
            ShareDataPdu::BitmapCachePersistentList(_) => ShareDataPduType::BitmapCachePersistentList,
            ShareDataPdu::BitmapCacheErrorPdu(_) => ShareDataPduType::BitmapCacheErrorPdu,
            ShareDataPdu::SetKeyboardImeStatus(_) => ShareDataPduType::SetKeyboardImeStatus,
            ShareDataPdu::OffscreenCacheErrorPdu(_) => ShareDataPduType::OffscreenCacheErrorPdu,
            ShareDataPdu::DrawNineGridErrorPdu(_) => ShareDataPduType::DrawNineGridErrorPdu,
            ShareDataPdu::DrawGdiPusErrorPdu(_) => ShareDataPduType::DrawGdiPusErrorPdu,
            ShareDataPdu::ArcStatusPdu(_) => ShareDataPduType::ArcStatusPdu,
            ShareDataPdu::StatusInfoPdu(_) => ShareDataPduType::StatusInfoPdu,
            ShareDataPdu::Compressed { pdu_type, .. } => *pdu_type,
        }
    }

    /// Decodes the body of a Share Data PDU after its `pduType2` has been read.
    pub fn decode_with_type(data: &[u8], pdu_type: ShareDataPduType) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(data);
        Self::from_type(&mut src, pdu_type)
    }

    fn from_type(src: &mut ReadCursor<'_>, share_type: ShareDataPduType) -> DecodeResult<Self> {
        match share_type {
            ShareDataPduType::Synchronize => Ok(ShareDataPdu::Synchronize(SynchronizePdu::decode(src)?)),
            ShareDataPduType::Control => Ok(ShareDataPdu::Control(ControlPdu::decode(src)?)),
            ShareDataPduType::FontList => Ok(ShareDataPdu::FontList(FontPdu::decode(src)?)),
            ShareDataPduType::FontMap => {
                let font_pdu = if src.is_empty() {
                    FontPdu::default()
                } else {
                    FontPdu::decode(src)?
                };

                Ok(ShareDataPdu::FontMap(font_pdu))
            }
            ShareDataPduType::MonitorLayoutPdu => Ok(ShareDataPdu::MonitorLayout(MonitorLayoutPdu::decode(src)?)),
            ShareDataPduType::SaveSessionInfo => Ok(ShareDataPdu::SaveSessionInfo(SaveSessionInfoPdu::decode(src)?)),
            ShareDataPduType::FrameAcknowledgePdu => {
                Ok(ShareDataPdu::FrameAcknowledge(FrameAcknowledgePdu::decode(src)?))
            }
            ShareDataPduType::SetErrorInfoPdu => {
                Ok(ShareDataPdu::ServerSetErrorInfo(ServerSetErrorInfoPdu::decode(src)?))
            }
            ShareDataPduType::Input => Ok(ShareDataPdu::Input(InputEventPdu::decode(src)?)),
            ShareDataPduType::ShutdownRequest => Ok(ShareDataPdu::ShutdownRequest),
            ShareDataPduType::ShutdownDenied => Ok(ShareDataPdu::ShutdownDenied),
            ShareDataPduType::SuppressOutput => Ok(ShareDataPdu::SuppressOutput(SuppressOutputPdu::decode(src)?)),
            ShareDataPduType::RefreshRectangle => Ok(ShareDataPdu::RefreshRectangle(RefreshRectanglePdu::decode(src)?)),
            ShareDataPduType::Update => Ok(ShareDataPdu::Update(src.remaining().to_vec())),
            ShareDataPduType::Pointer => Ok(ShareDataPdu::Pointer(src.remaining().to_vec())),
            ShareDataPduType::PlaySound => Ok(ShareDataPdu::PlaySound(src.remaining().to_vec())),
            ShareDataPduType::SetKeyboardIndicators => {
                Ok(ShareDataPdu::SetKeyboardIndicators(src.remaining().to_vec()))
            }
            ShareDataPduType::BitmapCachePersistentList => {
                Ok(ShareDataPdu::BitmapCachePersistentList(src.remaining().to_vec()))
            }
            ShareDataPduType::BitmapCacheErrorPdu => Ok(ShareDataPdu::BitmapCacheErrorPdu(src.remaining().to_vec())),
            ShareDataPduType::SetKeyboardImeStatus => Ok(ShareDataPdu::SetKeyboardImeStatus(src.remaining().to_vec())),
            ShareDataPduType::OffscreenCacheErrorPdu => {
                Ok(ShareDataPdu::OffscreenCacheErrorPdu(src.remaining().to_vec()))
            }
            ShareDataPduType::DrawNineGridErrorPdu => Ok(ShareDataPdu::DrawNineGridErrorPdu(src.remaining().to_vec())),
            ShareDataPduType::DrawGdiPusErrorPdu => Ok(ShareDataPdu::DrawGdiPusErrorPdu(src.remaining().to_vec())),
            ShareDataPduType::ArcStatusPdu => Ok(ShareDataPdu::ArcStatusPdu(src.remaining().to_vec())),
            ShareDataPduType::StatusInfoPdu => Ok(ShareDataPdu::StatusInfoPdu(src.remaining().to_vec())),
        }
    }
}

impl Encode for ShareDataPdu {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        match self {
            ShareDataPdu::Synchronize(pdu) => pdu.encode(dst),
            ShareDataPdu::Control(pdu) => pdu.encode(dst),
            ShareDataPdu::FontList(pdu) | ShareDataPdu::FontMap(pdu) => pdu.encode(dst),
            ShareDataPdu::MonitorLayout(pdu) => pdu.encode(dst),
            ShareDataPdu::SaveSessionInfo(pdu) => pdu.encode(dst),
            ShareDataPdu::FrameAcknowledge(pdu) => pdu.encode(dst),
            ShareDataPdu::ServerSetErrorInfo(pdu) => pdu.encode(dst),
            ShareDataPdu::Input(pdu) => pdu.encode(dst),
            ShareDataPdu::ShutdownRequest | ShareDataPdu::ShutdownDenied => Ok(()),
            ShareDataPdu::SuppressOutput(pdu) => pdu.encode(dst),
            ShareDataPdu::RefreshRectangle(pdu) => pdu.encode(dst),
            ShareDataPdu::Update(buffer)
            | ShareDataPdu::Pointer(buffer)
            | ShareDataPdu::PlaySound(buffer)
            | ShareDataPdu::SetKeyboardIndicators(buffer)
            | ShareDataPdu::BitmapCachePersistentList(buffer)
            | ShareDataPdu::BitmapCacheErrorPdu(buffer)
            | ShareDataPdu::SetKeyboardImeStatus(buffer)
            | ShareDataPdu::OffscreenCacheErrorPdu(buffer)
            | ShareDataPdu::DrawNineGridErrorPdu(buffer)
            | ShareDataPdu::DrawGdiPusErrorPdu(buffer)
            | ShareDataPdu::ArcStatusPdu(buffer)
            | ShareDataPdu::StatusInfoPdu(buffer) => {
                ensure_size!(in: dst, size: buffer.len());
                dst.write_slice(buffer);
                Ok(())
            }
            ShareDataPdu::Compressed { .. } => Err(other_err!("Encoding compressed Share Data PDU is not implemented")),
        }
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        match self {
            ShareDataPdu::Synchronize(pdu) => pdu.size(),
            ShareDataPdu::Control(pdu) => pdu.size(),
            ShareDataPdu::FontList(pdu) | ShareDataPdu::FontMap(pdu) => pdu.size(),
            ShareDataPdu::MonitorLayout(pdu) => pdu.size(),
            ShareDataPdu::SaveSessionInfo(pdu) => pdu.size(),
            ShareDataPdu::FrameAcknowledge(pdu) => pdu.size(),
            ShareDataPdu::ServerSetErrorInfo(pdu) => pdu.size(),
            ShareDataPdu::Input(pdu) => pdu.size(),
            ShareDataPdu::ShutdownRequest | ShareDataPdu::ShutdownDenied => 0,
            ShareDataPdu::SuppressOutput(pdu) => pdu.size(),
            ShareDataPdu::RefreshRectangle(pdu) => pdu.size(),
            ShareDataPdu::Update(buffer)
            | ShareDataPdu::Pointer(buffer)
            | ShareDataPdu::PlaySound(buffer)
            | ShareDataPdu::SetKeyboardIndicators(buffer)
            | ShareDataPdu::BitmapCachePersistentList(buffer)
            | ShareDataPdu::BitmapCacheErrorPdu(buffer)
            | ShareDataPdu::SetKeyboardImeStatus(buffer)
            | ShareDataPdu::OffscreenCacheErrorPdu(buffer)
            | ShareDataPdu::DrawNineGridErrorPdu(buffer)
            | ShareDataPdu::DrawGdiPusErrorPdu(buffer)
            | ShareDataPdu::ArcStatusPdu(buffer)
            | ShareDataPdu::StatusInfoPdu(buffer)
            | ShareDataPdu::Compressed { data: buffer, .. } => buffer.len(),
        }
    }
}

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
    pub struct BasicSecurityHeaderFlags: u16 {
        const EXCHANGE_PKT = 0x0001;
        const TRANSPORT_REQ = 0x0002;
        const TRANSPORT_RSP = 0x0004;
        const ENCRYPT = 0x0008;
        const RESET_SEQNO = 0x0010;
        const IGNORE_SEQNO = 0x0020;
        const INFO_PKT = 0x0040;
        const LICENSE_PKT = 0x0080;
        // MS-RDPBCGR 2.2.8.1.1.2.1 assigns both directions 0x0200, not 0x0100.
        // The server advertises CS in licensing PDUs and the client advertises SC in Security Exchange.
        const LICENSE_ENCRYPT_CS = 0x0200;
        const LICENSE_ENCRYPT_SC = 0x0200;
        const REDIRECTION_PKT = 0x0400;
        const SECURE_CHECKSUM = 0x0800;
        const AUTODETECT_REQ = 0x1000;
        const AUTODETECT_RSP = 0x2000;
        const HEARTBEAT = 0x4000;
        const FLAGSHI_VALID = 0x8000;
    }
}

#[repr(u8)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, FromPrimitive)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub enum StreamPriority {
    Undefined = 0,
    Low = 1,
    Medium = 2,
    High = 4,
}

impl StreamPriority {
    #[expect(
        clippy::as_conversions,
        reason = "guarantees discriminant layout, and as is the only way to cast enum -> primitive"
    )]
    fn as_u8(self) -> u8 {
        self as u8
    }
}

#[repr(u16)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, FromPrimitive)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub enum ShareControlPduType {
    DemandActivePdu = 0x1,
    ConfirmActivePdu = 0x3,
    DeactivateAllPdu = 0x6,
    DataPdu = 0x7,
    ServerRedirect = 0xa,
}

impl ShareControlPduType {
    #[expect(
        clippy::as_conversions,
        reason = "guarantees discriminant layout, and as is the only way to cast enum -> primitive"
    )]
    fn as_u16(self) -> u16 {
        self as u16
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, FromPrimitive)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[repr(u8)]
pub enum ShareDataPduType {
    Update = 0x02,
    Control = 0x14,
    Pointer = 0x1b,
    Input = 0x1c,
    Synchronize = 0x1f,
    RefreshRectangle = 0x21,
    PlaySound = 0x22,
    SuppressOutput = 0x23,
    ShutdownRequest = 0x24,
    ShutdownDenied = 0x25,
    SaveSessionInfo = 0x26,
    FontList = 0x27,
    FontMap = 0x28,
    SetKeyboardIndicators = 0x29,
    BitmapCachePersistentList = 0x2b,
    BitmapCacheErrorPdu = 0x2c,
    SetKeyboardImeStatus = 0x2d,
    OffscreenCacheErrorPdu = 0x2e,
    SetErrorInfoPdu = 0x2f,
    DrawNineGridErrorPdu = 0x30,
    DrawGdiPusErrorPdu = 0x31,
    ArcStatusPdu = 0x32,
    StatusInfoPdu = 0x36,
    MonitorLayoutPdu = 0x37,
    FrameAcknowledgePdu = 0x38,
}

impl ShareDataPduType {
    #[expect(
        clippy::as_conversions,
        reason = "guarantees discriminant layout, and as is the only way to cast enum -> primitive"
    )]
    fn as_u8(self) -> u8 {
        self as u8
    }
}

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
    pub struct CompressionFlags: u8 {
        const COMPRESSED = 0x20;
        const AT_FRONT = 0x40;
        const FLUSHED = 0x80;

        const _ = !0;
    }
}

/// 2.2.3.1 Server Deactivate All PDU
///
/// [2.2.3.1]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/8a29971a-df3c-48da-add2-8ed9a05edc89
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ServerDeactivateAll;

impl ServerDeactivateAll {
    const FIXED_PART_SIZE: usize = 2 /* length_source_descriptor */ + 1 /* source_descriptor */;
}

impl Decode<'_> for ServerDeactivateAll {
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        // Some servers (notably XRDP and older Windows versions) send a short
        // Deactivate All PDU without the sourceDescriptor field. FreeRDP
        // handles this by treating any remaining data as optional.
        if src.len() >= Self::FIXED_PART_SIZE {
            let length_source_descriptor = src.read_u16();
            ensure_size!(in: src, size: length_source_descriptor.into());
            let _ = src.read_slice(length_source_descriptor.into());
        }
        Ok(Self)
    }
}

impl Encode for ServerDeactivateAll {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_fixed_part_size!(in: dst);
        // A 16-bit, unsigned integer. The size in bytes of the sourceDescriptor field.
        dst.write_u16(1);
        // Variable number of bytes. The source descriptor. This field SHOULD be set to 0x00.
        dst.write_u8(0);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "Server Deactivate All"
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use ironrdp_core::encode_vec;

    use crate::mcs::{McsMessage, SendDataIndication};
    use crate::rdp::client_info::CompressionType;
    use crate::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode};
    use crate::x224::X224;

    use super::*;

    fn zero_length_empty_data_pdu(pdu_type: u8) -> [u8; 18] {
        [
            0x00, 0x00, // totalLength
            0x17, 0x00, // pduType (Data PDU) + protocolVersion
            0xE9, 0x03, // pduSource
            0xDD, 0xCC, 0xBB, 0xAA, // shareId
            0x00, // pad1
            0x04, // streamId (Medium)
            0x00, 0x00,     // uncompressedLength
            pdu_type, // pduType2
            0x00,     // compressedType
            0x00, 0x00, // compressedLength
        ]
    }

    #[test]
    fn decode_zero_length_empty_output_update() {
        let encoded = zero_length_empty_data_pdu(0x02);

        let decoded: ShareControlHeader = decode(&encoded).expect("empty output PDU is a no-op");

        assert!(matches!(
            decoded.share_control_pdu,
            ShareControlPdu::Data(ShareDataHeader {
                share_data_pdu: ShareDataPdu::Update(data),
                ..
            }) if data.is_empty()
        ));
    }

    #[test]
    fn decode_zero_length_empty_output_pointer() {
        let encoded = zero_length_empty_data_pdu(0x1B);

        let decoded: ShareControlHeader = decode(&encoded).expect("empty output PDU is a no-op");

        assert!(matches!(
            decoded.share_control_pdu,
            ShareControlPdu::Data(ShareDataHeader {
                share_data_pdu: ShareDataPdu::Pointer(data),
                ..
            }) if data.is_empty()
        ));
    }

    #[test]
    fn reject_nonzero_under_declared_empty_output_data_pdu() {
        for pdu_type in [0x02, 0x1B] {
            for total_length in 1u16..18 {
                let mut encoded = zero_length_empty_data_pdu(pdu_type);
                encoded[..2].copy_from_slice(&total_length.to_le_bytes());

                assert!(
                    decode::<ShareControlHeader>(&encoded).is_err(),
                    "accepted PDU type {pdu_type:#04x} with totalLength {total_length}"
                );
            }
        }
    }

    #[test]
    fn reject_zero_length_non_output_data_pdu() {
        let encoded = zero_length_empty_data_pdu(0x25);

        let error =
            decode::<ShareControlHeader>(&encoded).expect_err("zero total length is only accepted for no-op output");

        assert!(matches!(
            error.kind(),
            ironrdp_core::DecodeErrorKind::NotEnoughBytes {
                received: 0,
                expected: 18,
                ..
            }
        ));
    }

    // A `ShutdownDenied` PDU is header-only, so 18 bytes were read.
    // Declaring 17 is neither self-consistent with the wire nor a tolerated VRDP PDU.
    // oracle: spec MS-RDPBCGR §3.2.5.2
    #[test]
    fn reject_under_declared_non_output_data_pdu() {
        let mut encoded = zero_length_empty_data_pdu(0x25);
        encoded[0] = 17;

        let error = decode::<ShareControlHeader>(&encoded).expect_err("under-declared ShutdownDenied is invalid");

        assert!(matches!(
            error.kind(),
            ironrdp_core::DecodeErrorKind::NotEnoughBytes {
                received: 17,
                expected: 18,
                ..
            }
        ));
    }

    #[test]
    fn decode_short_deactivate_all_pdu() {
        let encoded = [
            0x06, 0x00, // totalLength (6 - header only, no shareId)
            0x16, 0x00, // pduType (Deactivate All) + protocolVersion
            0xE9, 0x03, // pduSource
        ];

        let decoded: ShareControlHeader = decode(&encoded).expect("header-only Deactivate All PDU");

        assert!(matches!(
            decoded.share_control_pdu,
            ShareControlPdu::ServerDeactivateAll(_)
        ));
        assert_eq!(decoded.share_id, 0);
    }

    #[test]
    fn decode_deactivate_all_pdu_with_share_id() {
        let encoded = [
            0x0A, 0x00, // totalLength (10 - header with shareId)
            0x16, 0x00, // pduType (Deactivate All) + protocolVersion
            0xE9, 0x03, // pduSource
            0xDD, 0xCC, 0xBB, 0xAA, // shareId
        ];

        let decoded: ShareControlHeader = decode(&encoded).expect("full-length Deactivate All PDU");

        assert!(matches!(
            decoded.share_control_pdu,
            ShareControlPdu::ServerDeactivateAll(_)
        ));
        assert_eq!(decoded.share_id, 0xAABB_CCDD);
    }

    #[test]
    fn share_data_context_retains_compression_metadata() {
        let mut user_data = encode_vec(&ShareControlHeader {
            share_control_pdu: ShareControlPdu::Data(ShareDataHeader {
                share_data_pdu: ShareDataPdu::ShutdownRequest,
                stream_priority: StreamPriority::Medium,
                compression_flags: CompressionFlags::empty(),
                compression_type: CompressionType::K64,
            }),
            pdu_source: 1002,
            share_id: 1,
        })
        .expect("encode Share Control PDU");
        // ShareDataHeader does not encode compressed payloads. The decoder only
        // needs the compression-control byte to verify metadata propagation.
        const COMPRESSION_CONTROL_OFFSET: usize = SHARE_CONTROL_HEADER_SIZE
            + PADDING_FIELD_SIZE
            + STREAM_ID_FIELD_SIZE
            + UNCOMPRESSED_LENGTH_FIELD_SIZE
            + PDU_TYPE_FIELD_SIZE;
        user_data[COMPRESSION_CONTROL_OFFSET] =
            (CompressionFlags::COMPRESSED | CompressionFlags::FLUSHED).bits() | CompressionType::K64.as_u8();
        let frame = encode_vec(&X224(McsMessage::SendDataIndication(SendDataIndication {
            initiator_id: 1002,
            channel_id: 1003,
            user_data: Cow::Owned(user_data),
        })))
        .expect("encode SendDataIndication");

        let data_ctx = crate::mcs::decode_send_data_indication(&frame).expect("decode SendDataIndication");
        let share_data_ctx = decode_share_data(data_ctx).expect("decode Share Data PDU");

        assert_eq!(
            share_data_ctx.compression_flags,
            CompressionFlags::COMPRESSED | CompressionFlags::FLUSHED
        );
        assert_eq!(share_data_ctx.compression_type, CompressionType::K64);
        assert!(matches!(
            share_data_ctx.pdu,
            ShareDataPdu::Compressed {
                pdu_type: ShareDataPduType::ShutdownRequest,
                ..
            }
        ));
    }

    fn wrap_in_data(inner: ShareDataPdu) -> ShareControlPdu {
        ShareControlPdu::Data(ShareDataHeader {
            share_data_pdu: inner,
            stream_priority: StreamPriority::Medium,
            compression_flags: CompressionFlags::empty(),
            compression_type: CompressionType::K8,
        })
    }

    #[test]
    fn non_data_variant_uses_outer_short_name() {
        let pdu = ShareControlPdu::ServerDeactivateAll(ServerDeactivateAll);
        assert_eq!(describe_unexpected_share_control_pdu(&pdu), "Server Deactivate All PDU");
    }

    #[test]
    fn data_wrapping_non_set_error_info_surfaces_inner_short_name() {
        let pdu = wrap_in_data(ShareDataPdu::Update(Vec::new()));
        assert_eq!(
            describe_unexpected_share_control_pdu(&pdu),
            "Data PDU wrapping Update PDU"
        );
    }

    #[test]
    fn data_wrapping_set_error_info_surfaces_description() {
        let error = ErrorInfo::ProtocolIndependentCode(ProtocolIndependentCode::ServerDeniedConnection);
        let pdu = wrap_in_data(ShareDataPdu::ServerSetErrorInfo(ServerSetErrorInfoPdu(error)));
        let described = describe_unexpected_share_control_pdu(&pdu);

        assert!(
            described.starts_with("Data PDU wrapping Server Set Error Info PDU ("),
            "unexpected prefix: {described}",
        );
        assert!(
            described.contains("Protocol independent error"),
            "missing error category in description: {described}",
        );
    }
}
