#![cfg_attr(doc, doc = include_str!("../README.md"))]
#![doc(html_logo_url = "https://cdnweb.devolutions.net/images/projects/devolutions/logos/devolutions-icon-shadow.svg")]

// TODO: #![warn(missing_docs)]

extern crate alloc;

use alloc::collections::BTreeMap;
use core::any::TypeId;
use core::fmt;
use core::marker::PhantomData;
use std::borrow::Cow;

use bitflags::bitflags;
use ironrdp_core::{
    AsAny, DecodeResult, Encode, EncodeResult, ReadCursor, WriteBuf, WriteCursor, assert_obj_safe, decode_cursor,
    encode_buf,
};
use ironrdp_pdu::gcc::{ChannelDef, ChannelName, ChannelOptions};
use ironrdp_pdu::rdp::vc::ChannelControlFlags;
use ironrdp_pdu::x224::X224;
use ironrdp_pdu::{PduResult, decode_err, mcs};

// Re-export ironrdp_pdu crate for convenience
#[rustfmt::skip] // Do not re-order this pub use.
pub use ironrdp_pdu as pdu;

// TODO(#583): Remove once Teleport migrated to the newer item paths.
#[doc(hidden)]
#[deprecated(since = "0.1.0", note = "use ironrdp-core")]
#[rustfmt::skip] // Do not re-order this pub use.
pub use ironrdp_core::impl_as_any;

// NOTE: We may re-consider moving some types dedicated to SVC out of ironrdp_pdu in some future major version bump.
// The idea is to reduce the amount of code required when building a static/dynamic channel to a minimum.

/// The integer type representing a static virtual channel ID.
pub type StaticChannelId = u16;

/// The maximum number of optional static virtual channels negotiated in one RDP session.
pub const MAX_STATIC_CHANNELS: usize = 31;

/// SVC data to be sent to the server. See [`SvcMessage`] for more information.
/// Usually returned by the channel-specific methods.
pub struct SvcProcessorMessages<P: SvcProcessor> {
    messages: Vec<SvcMessage>,
    _channel: PhantomData<P>,
}

impl<P: SvcProcessor> SvcProcessorMessages<P> {
    pub fn new(messages: Vec<SvcMessage>) -> Self {
        Self {
            messages,
            _channel: PhantomData,
        }
    }
}

impl<P: SvcProcessor> From<Vec<SvcMessage>> for SvcProcessorMessages<P> {
    fn from(messages: Vec<SvcMessage>) -> Self {
        Self::new(messages)
    }
}

impl<P: SvcProcessor> From<SvcProcessorMessages<P>> for Vec<SvcMessage> {
    fn from(request: SvcProcessorMessages<P>) -> Self {
        request.messages
    }
}

/// Represents a message that, when encoded, forms a complete PDU for a given static virtual channel, sans any Channel PDU Header.
/// In other words, this marker should be applied to a message that is ready to be chunkified (have channel PDU headers added,
/// splitting it into chunks if necessary) and wrapped in MCS, x224, and tpkt headers for sending over the wire.
pub trait SvcEncode: Encode + Send {}

/// For legacy reasons, we implement [`SvcEncode`] for [`Vec<u8>`].
// FIXME: legacy code
impl SvcEncode for Vec<u8> {}

/// Encodable PDU to be sent over a static virtual channel.
///
/// Additional SVC header flags can be added via [`SvcMessage::with_flags`] method.
pub struct SvcMessage {
    pdu: Box<dyn SvcEncode>,
    flags: ChannelFlags,
}

impl fmt::Debug for SvcMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SvcMessage")
            .field("pdu", &self.pdu.name())
            .field("flags", &self.flags)
            .finish()
    }
}

impl SvcMessage {
    /// Adds additional SVC header flags to the message.
    #[must_use]
    pub fn with_flags(mut self, flags: ChannelFlags) -> Self {
        self.flags |= flags;
        self
    }

    /// Encodes the inner PDU without SVC channel framing headers.
    ///
    /// Returns the raw PDU bytes for transports that handle their own framing
    /// (e.g. RDPEMT tunnel data for UDP transport).
    pub fn encode_unframed_pdu(&self) -> EncodeResult<Vec<u8>> {
        ironrdp_core::encode_vec(self.pdu.as_ref())
    }
}

impl<T> From<T> for SvcMessage
where
    T: SvcEncode + 'static,
{
    fn from(pdu: T) -> Self {
        Self {
            pdu: Box::new(pdu),
            flags: ChannelFlags::empty(),
        }
    }
}

/// Defines which compression flag should be sent along the [`ChannelDef`] structure (CHANNEL_DEF)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionCondition {
    /// Virtual channel data will not be compressed
    Never,
    /// Virtual channel data MUST be compressed if RDP data is being compressed (CHANNEL_OPTION_COMPRESS_RDP)
    WhenRdpDataIsCompressed,
    /// Virtual channel data MUST be compressed, regardless of RDP compression settings (CHANNEL_OPTION_COMPRESS)
    Always,
}

/// A static virtual channel.
#[derive(Debug)]
pub struct StaticVirtualChannel {
    channel_processor: Box<dyn SvcProcessor>,
    chunk_processor: ChunkProcessor,
}

impl StaticVirtualChannel {
    pub fn new<T: SvcProcessor + 'static>(channel_processor: T) -> Self {
        Self {
            channel_processor: Box::new(channel_processor),
            chunk_processor: ChunkProcessor::new(),
        }
    }

    pub fn channel_name(&self) -> ChannelName {
        self.channel_processor.channel_name()
    }

    pub fn compression_condition(&self) -> CompressionCondition {
        self.channel_processor.compression_condition()
    }

    /// Returns the channel options sent in the GCC Client Network Data block.
    pub fn channel_options(&self) -> ChannelOptions {
        self.channel_processor.channel_options()
    }

    pub fn start(&mut self) -> PduResult<Vec<SvcMessage>> {
        self.channel_processor.start()
    }

    /// Processes a payload received on the virtual channel. Returns a vector of PDUs to be sent back
    /// to the server. If no PDUs are to be sent, an empty vector is returned.
    pub fn process(&mut self, payload: &[u8]) -> PduResult<Vec<SvcMessage>> {
        if let Some(payload) = self.dechunkify(payload).map_err(|e| decode_err!(e))? {
            return self.channel_processor.process(&payload);
        }

        Ok(Vec::new())
    }

    pub fn chunkify(messages: Vec<SvcMessage>) -> EncodeResult<Vec<WriteBuf>> {
        ChunkProcessor::chunkify(messages, CHANNEL_CHUNK_LENGTH)
    }

    fn chunkify_with_max_chunk_len(messages: Vec<SvcMessage>, max_chunk_len: usize) -> EncodeResult<Vec<WriteBuf>> {
        ChunkProcessor::chunkify(messages, max_chunk_len)
    }

    pub fn channel_processor_downcast_ref<T: SvcProcessor + 'static>(&self) -> Option<&T> {
        self.channel_processor.as_any().downcast_ref()
    }

    pub fn channel_processor_downcast_mut<T: SvcProcessor + 'static>(&mut self) -> Option<&mut T> {
        self.channel_processor.as_any_mut().downcast_mut()
    }

    fn dechunkify(&mut self, payload: &[u8]) -> DecodeResult<Option<Vec<u8>>> {
        self.chunk_processor.dechunkify(payload)
    }
}

fn encode_svc_messages(
    messages: Vec<SvcMessage>,
    channel_id: u16,
    initiator_id: u16,
    client: bool,
    max_chunk_len: usize,
) -> EncodeResult<Vec<u8>> {
    let mut fully_encoded_responses = WriteBuf::new(); // TODO(perf): reuse this buffer using `clear` and `filled` as appropriate

    // For each response PDU, chunkify it and add appropriate static channel headers.
    let chunks = StaticVirtualChannel::chunkify_with_max_chunk_len(messages, max_chunk_len)?;

    // SendData is [`McsPdu`], which is [`x224Pdu`], which is [`Encode`]. [`Encode`] for [`x224Pdu`]
    // also takes care of adding the Tpkt header, so therefore we can just call `encode_buf` on each of these and
    // we will create a buffer of fully encoded PDUs ready to send to the server.
    //
    // For example, if we had 2 chunks, our fully_encoded_responses buffer would look like:
    //
    // [ | tpkt | x224 | mcs::SendDataRequest | chunk 1 | tpkt | x224 | mcs::SendDataRequest | chunk 2 | ]
    //   |<------------------- PDU 1 ------------------>|<------------------- PDU 2 ------------------>|
    if client {
        for chunk in chunks {
            let pdu = mcs::SendDataRequest {
                initiator_id,
                channel_id,
                user_data: Cow::Borrowed(chunk.filled()),
            };
            encode_buf(&X224(pdu), &mut fully_encoded_responses)?;
        }
    } else {
        for chunk in chunks {
            let pdu = mcs::SendDataIndication {
                initiator_id,
                channel_id,
                user_data: Cow::Borrowed(chunk.filled()),
            };
            encode_buf(&X224(pdu), &mut fully_encoded_responses)?;
        }
    }

    Ok(fully_encoded_responses.into_inner())
}

/// Encode a vector of [`SvcMessage`] in preparation for sending them on the `channel_id` channel.
///
/// This includes chunkifying the messages, adding MCS, x224, and tpkt headers, and encoding them into a buffer.
/// The messages returned here are ready to be sent to the server.
///
/// The caller is responsible for ensuring that the `channel_id` corresponds to the correct channel.
pub fn client_encode_svc_messages(
    messages: Vec<SvcMessage>,
    channel_id: u16,
    initiator_id: u16,
) -> EncodeResult<Vec<u8>> {
    client_encode_svc_messages_with_max_chunk_len(messages, channel_id, initiator_id, CHANNEL_CHUNK_LENGTH)
}

/// Encodes static virtual channel messages with the negotiated maximum chunk payload length.
pub fn client_encode_svc_messages_with_max_chunk_len(
    messages: Vec<SvcMessage>,
    channel_id: u16,
    initiator_id: u16,
    max_chunk_len: usize,
) -> EncodeResult<Vec<u8>> {
    encode_svc_messages(messages, channel_id, initiator_id, true, max_chunk_len)
}

/// Encode a vector of [`SvcMessage`] in preparation for sending them on the `channel_id` channel.
///
/// This includes chunkifying the messages, adding MCS, x224, and tpkt headers, and encoding them into a buffer.
/// The messages returned here are ready to be sent to the client.
///
/// The caller is responsible for ensuring that the `channel_id` corresponds to the correct channel.
pub fn server_encode_svc_messages(
    messages: Vec<SvcMessage>,
    channel_id: u16,
    initiator_id: u16,
) -> EncodeResult<Vec<u8>> {
    encode_svc_messages(messages, channel_id, initiator_id, false, CHANNEL_CHUNK_LENGTH)
}

/// A type that is a Static Virtual Channel
///
/// Static virtual channels are created once at the beginning of the RDP session and allow lossless
/// communication between client and server components over the main data connection.
/// There are at most 31 (optional) static virtual channels that can be created for a single connection, for a
/// total of 32 static channels when accounting for the non-optional I/O channel.
pub trait SvcProcessor: AsAny + fmt::Debug + Send {
    /// Returns the name of the static virtual channel corresponding to this processor.
    fn channel_name(&self) -> ChannelName;

    /// Defines which compression flag should be sent along the [`ChannelDef`] Definition Structure (`CHANNEL_DEF`)
    fn compression_condition(&self) -> CompressionCondition {
        CompressionCondition::Never
    }

    /// Defines the channel options sent in the GCC Client Network Data block.
    ///
    /// The default preserves the legacy compression-only configuration. Processors that need
    /// additional static-channel options can override this method.
    fn channel_options(&self) -> ChannelOptions {
        match self.compression_condition() {
            CompressionCondition::Never => ChannelOptions::empty(),
            CompressionCondition::WhenRdpDataIsCompressed => ChannelOptions::COMPRESS_RDP,
            CompressionCondition::Always => ChannelOptions::COMPRESS,
        }
    }

    /// Start a channel, after the connection is established and the channel is joined.
    ///
    /// Returns a list of PDUs to be sent back.
    fn start(&mut self) -> PduResult<Vec<SvcMessage>> {
        Ok(Vec::new())
    }

    /// Processes a payload received on the virtual channel. The `payload` is expected
    /// to be a fully de-chunkified PDU.
    ///
    /// Returns a list of PDUs to be sent back.
    fn process(&mut self, payload: &[u8]) -> PduResult<Vec<SvcMessage>>;
}

assert_obj_safe!(SvcProcessor);

pub trait SvcClientProcessor: SvcProcessor {}

assert_obj_safe!(SvcClientProcessor);

pub trait SvcServerProcessor: SvcProcessor {}

assert_obj_safe!(SvcServerProcessor);

/// ChunkProcessor is used to chunkify/de-chunkify static virtual channel PDUs.
#[derive(Debug)]
struct ChunkProcessor {
    /// Buffer for de-chunkification of clipboard PDUs. Everything bigger than ~1600 bytes is
    /// usually chunked when transferred over svc.
    chunked_pdu: Vec<u8>,
    /// Declared total length of the current chunk sequence.
    expected_length: Option<usize>,
    /// Bounds both the declared length and the bytes kept for one message, compressed or not.
    max_message_size: Option<usize>,
}

impl ChunkProcessor {
    fn new() -> Self {
        Self {
            chunked_pdu: Vec::new(),
            expected_length: None,
            max_message_size: None,
        }
    }

    /// Takes a vector of PDUs and breaks them into chunks prefixed with a Channel PDU Header (`CHANNEL_PDU_HEADER`).
    ///
    /// Each chunk is at most `max_chunk_len` bytes long (not including the Channel PDU Header).
    fn chunkify(messages: Vec<SvcMessage>, max_chunk_len: usize) -> EncodeResult<Vec<WriteBuf>> {
        if !(CHANNEL_CHUNK_LENGTH..=MAX_CHANNEL_CHUNK_LENGTH).contains(&max_chunk_len) {
            return Err(ironrdp_core::invalid_field_err!(
                "max_chunk_len",
                "static channel chunk length is outside the permitted range"
            ));
        }

        let mut results = Vec::new();
        for message in messages {
            results.extend(Self::chunkify_one(message, max_chunk_len)?);
        }
        Ok(results)
    }

    /// Dechunkify a payload received on the virtual channel.
    ///
    /// If the payload is not chunked, returns the payload as-is.
    /// For chunked payloads, returns `Ok(None)` until the last chunk is received, at which point
    /// it returns `Ok(Some(payload))`.
    fn dechunkify(&mut self, payload: &[u8]) -> DecodeResult<Option<Vec<u8>>> {
        let mut cursor = ReadCursor::new(payload);
        let header: ironrdp_pdu::rdp::vc::ChannelPduHeader = decode_cursor(&mut cursor)?;
        let chunk = cursor.remaining();
        let expected_length = usize::try_from(header.length)
            .map_err(|_| ironrdp_core::invalid_field_err!("length", "channel data length is too large", in: cursor))?;
        let first = header.flags.contains(ChannelControlFlags::FLAG_FIRST);
        let last = header.flags.contains(ChannelControlFlags::FLAG_LAST);

        // The declared length is the client's word, and PACKET_COMPRESSED skips the
        // declared-length comparisons below, so the kept bytes are bounded on their own.
        if let Some(max_message_size) = self.max_message_size {
            let kept = self.chunked_pdu.len().saturating_add(chunk.len());
            if expected_length > max_message_size || kept > max_message_size {
                self.clear_sequence();
                return Err(ironrdp_core::invalid_field_err!(
                    "length",
                    "channel message exceeds the maximum message size",
                    in: cursor
                ));
            }
        }

        if !first && !last && self.expected_length.is_none() {
            if !header.flags.contains(ChannelControlFlags::PACKET_COMPRESSED) && chunk.len() != expected_length {
                return Err(ironrdp_core::invalid_field_err!(
                    "length",
                    "unfragmented channel data does not match its declared length",
                    in: cursor
                ));
            }

            return Ok(Some(chunk.to_vec()));
        }

        if first {
            if self.expected_length.is_some() {
                self.clear_sequence();
                return Err(ironrdp_core::invalid_field_err!(
                    "flags",
                    "received an initial channel fragment before completing the previous sequence",
                    in: cursor
                ));
            }

            self.expected_length = Some(expected_length);
        } else if self.expected_length != Some(expected_length) {
            self.clear_sequence();
            return Err(ironrdp_core::invalid_field_err!(
                "length",
                "received a channel fragment without a matching initial fragment",
                in: cursor
            ));
        }

        self.chunked_pdu.extend_from_slice(chunk);

        if !header.flags.contains(ChannelControlFlags::PACKET_COMPRESSED) && self.chunked_pdu.len() > expected_length {
            self.clear_sequence();
            return Err(ironrdp_core::invalid_field_err!(
                "length",
                "channel fragment sequence exceeds its declared length",
                in: cursor
            ));
        }

        if !last {
            return Ok(None);
        }

        let Some(sequence_length) = self.expected_length else {
            return Err(ironrdp_core::invalid_field_err!(
                "flags",
                "received a terminal channel fragment without an initial fragment",
                in: cursor
            ));
        };

        if !header.flags.contains(ChannelControlFlags::PACKET_COMPRESSED) && self.chunked_pdu.len() != sequence_length {
            self.clear_sequence();
            return Err(ironrdp_core::invalid_field_err!(
                "length",
                "terminal channel fragment does not match its declared length",
                in: cursor
            ));
        }

        self.expected_length = None;
        Ok(Some(core::mem::take(&mut self.chunked_pdu)))
    }

    fn clear_sequence(&mut self) {
        self.chunked_pdu.clear();
        self.expected_length = None;
    }

    /// Takes a single PDU and breaks it into chunks prefixed with a [`ChannelPduHeader`].
    ///
    /// Each chunk is at most `max_chunk_len` bytes long (not including the Channel PDU Header).
    ///
    /// For example, if the PDU is 4000 bytes long and `max_chunk_len` is 1600, this function will
    /// return 3 chunks, each 1600 bytes long, and the last chunk will be 800 bytes long.
    ///
    /// [[ Channel PDU Header | 1600 bytes of PDU data ] [ Channel PDU Header | 1600 bytes of PDU data ] [ Channel PDU Header | 800 bytes of PDU data ]]
    fn chunkify_one(message: SvcMessage, max_chunk_len: usize) -> EncodeResult<Vec<WriteBuf>> {
        let mut encoded_pdu = WriteBuf::new(); // TODO(perf): reuse this buffer using `clear` and `filled` as appropriate
        encode_buf(message.pdu.as_ref(), &mut encoded_pdu)?;

        let mut chunks = Vec::new();

        let total_len = encoded_pdu.filled_len();
        let mut chunk_start_index: usize = 0;
        let mut chunk_end_index = core::cmp::min(total_len, max_chunk_len);
        loop {
            // Create a buffer to hold this next chunk.
            // TODO(perf): Reuse this buffer using `clear` and `filled` as appropriate.
            //             This one will be a bit trickier because we'll need to grow
            //             the number of chunk buffers if we run out.
            let mut chunk = WriteBuf::new();

            // Set the first and last flags if this is the first and/or last chunk for this PDU.
            let first = chunk_start_index == 0;
            let last = chunk_end_index == total_len;

            // Create the header for this chunk.
            let header = {
                let mut flags = ChannelFlags::empty();
                if first {
                    flags |= ChannelFlags::FIRST;
                }
                if last {
                    flags |= ChannelFlags::LAST;
                }

                // CHANNEL_FLAG_SHOW_PROTOCOL only comes from the message, which carries it when the
                // channel was defined with CHANNEL_OPTION_SHOW_PROTOCOL, as FreeRDP does. MS-RDPBCGR
                // 3.1.5.2.1 asks for it on every chunked PDU, but the flag also makes the server pass
                // the Channel PDU Header to the endpoint, and Windows then drops multi-chunk RDPDR
                // PDUs such as printer announcements with cached configuration.
                flags |= message.flags;

                ChannelPduHeader {
                    length: ironrdp_core::cast_int!(ChannelPduHeader::NAME, "length", total_len)?,
                    flags,
                }
            };

            // Encode the header for this chunk.
            encode_buf(&header, &mut chunk)?;
            // Append the piece of the encoded_pdu that belongs in this chunk.
            chunk.write_slice(&encoded_pdu[chunk_start_index..chunk_end_index]);
            // Push the chunk onto the results.
            chunks.push(chunk);

            // If this was the last chunk, we're done, return the results.
            if last {
                break;
            }

            // Otherwise, update the chunk start and end indices for the next iteration.
            chunk_start_index = chunk_end_index;
            chunk_end_index = core::cmp::min(total_len, chunk_end_index.saturating_add(max_chunk_len));
        }

        Ok(chunks)
    }
}

impl Default for ChunkProcessor {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds the [`ChannelOptions`] bitfield to be used in the [`ChannelDef`] structure.
pub fn make_channel_options(channel: &StaticVirtualChannel) -> ChannelOptions {
    channel.channel_processor.channel_options()
}

/// Builds the [`ChannelDef`] structure containing information for this channel.
pub fn make_channel_definition(channel: &StaticVirtualChannel) -> ChannelDef {
    let name = channel.channel_name();
    let options = make_channel_options(channel);
    ChannelDef { name, options }
}

/// A key identifying a static virtual channel in a [`StaticChannelSet`].
///
/// Typed channels retain their historical [`TypeId`]-based identity. Runtime-defined channel
/// instances receive a unique dynamic key, allowing multiple instances of one processor type.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum StaticChannelKey {
    Typed(TypeId),
    Dynamic(u64),
}

/// A set holding static virtual channels.
///
/// Typed processors are associated with their [`TypeId`], preserving the existing typed lookup
/// API. Runtime-defined processor instances receive unique keys through [`Self::insert_dynamic`].
/// Once joined, channels may have their ID attached using [`Self::attach_channel_id()`] or
/// [`Self::attach_channel_id_by_key`], effectively associating them together.
///
/// At this point, it’s possible to retrieve the trait object using either
/// the type ID ([`Self::get_by_type_id()`]), the original type ([`Self::get_by_type()`]) or
/// the channel ID ([`Self::get_by_channel_id()`]).
///
/// It’s possible to downcast the trait object and to retrieve the concrete value
/// since all [`SvcProcessor`]s are also implementing the [`AsAny`] trait.
#[derive(Debug)]
pub struct StaticChannelSet {
    channels: BTreeMap<StaticChannelKey, StaticVirtualChannel>,
    to_channel_id: BTreeMap<StaticChannelKey, StaticChannelId>,
    to_channel_key: BTreeMap<StaticChannelId, StaticChannelKey>,
    next_dynamic_key: u64,
    maximum_chunk_size: usize,
    max_message_size: Option<usize>,
}

impl StaticChannelSet {
    #[inline]
    pub fn new() -> Self {
        Self {
            channels: BTreeMap::new(),
            to_channel_id: BTreeMap::new(),
            to_channel_key: BTreeMap::new(),
            next_dynamic_key: 0,
            maximum_chunk_size: CHANNEL_CHUNK_LENGTH,
            max_message_size: None,
        }
    }

    /// Bounds the messages of each static channel, in the channels already in this set and
    /// those inserted later. A message over the limit, declared or received, makes
    /// [`StaticVirtualChannel::process`] fail.
    pub fn set_max_message_size(&mut self, max_message_size: usize) {
        self.max_message_size = Some(max_message_size);
        for channel in self.channels.values_mut() {
            channel.chunk_processor.max_message_size = self.max_message_size;
        }
    }

    fn new_channel<T: SvcProcessor + 'static>(&self, val: T) -> StaticVirtualChannel {
        let mut channel = StaticVirtualChannel::new(val);
        channel.chunk_processor.max_message_size = self.max_message_size;
        channel
    }

    /// Inserts a [`StaticVirtualChannel`] into this [`StaticChannelSet`].
    ///
    /// If a static virtual channel of this type already exists, it is returned. A new channel is
    /// not inserted after reaching [`MAX_STATIC_CHANNELS`].
    pub fn insert<T: SvcProcessor + 'static>(&mut self, val: T) -> Option<StaticVirtualChannel> {
        let key = StaticChannelKey::Typed(TypeId::of::<T>());
        if !self.channels.contains_key(&key) && self.len() >= MAX_STATIC_CHANNELS {
            return None;
        }

        self.channels.insert(key, self.new_channel(val))
    }

    /// Inserts a runtime-defined static virtual channel.
    ///
    /// Unlike [`Self::insert`], this never replaces an existing processor of the same Rust type.
    /// `None` indicates that the static-channel limit or dynamic key space was exhausted.
    pub fn insert_dynamic<T: SvcProcessor + 'static>(&mut self, val: T) -> Option<StaticChannelKey> {
        if self.len() >= MAX_STATIC_CHANNELS {
            return None;
        }

        let next_dynamic_key = self.next_dynamic_key.checked_add(1)?;
        let key = StaticChannelKey::Dynamic(self.next_dynamic_key);
        self.next_dynamic_key = next_dynamic_key;
        let replaced = self.channels.insert(key, self.new_channel(val));
        debug_assert!(replaced.is_none());
        Some(key)
    }

    /// Gets a reference to a [`StaticVirtualChannel`] by looking up its internal [`SvcProcessor`]'s [`TypeId`].
    pub fn get_by_type_id(&self, type_id: TypeId) -> Option<&StaticVirtualChannel> {
        self.channels.get(&StaticChannelKey::Typed(type_id))
    }

    /// Gets a mutable reference to a [`StaticVirtualChannel`] by looking up its internal [`SvcProcessor`]'s [`TypeId`].
    pub fn get_by_type_id_mut(&mut self, type_id: TypeId) -> Option<&mut StaticVirtualChannel> {
        self.channels.get_mut(&StaticChannelKey::Typed(type_id))
    }

    /// Gets a reference to a static virtual channel by its key.
    pub fn get_by_key(&self, key: StaticChannelKey) -> Option<&StaticVirtualChannel> {
        self.channels.get(&key)
    }

    /// Gets a mutable reference to a static virtual channel by its key.
    pub fn get_by_key_mut(&mut self, key: StaticChannelKey) -> Option<&mut StaticVirtualChannel> {
        self.channels.get_mut(&key)
    }

    /// Gets a reference to a [`StaticVirtualChannel`] by looking up its internal [`SvcProcessor`]'s [`TypeId`].
    pub fn get_by_type<T: SvcProcessor + 'static>(&self) -> Option<&StaticVirtualChannel> {
        self.get_by_type_id(TypeId::of::<T>())
    }

    /// Gets a mutable reference to a [`StaticVirtualChannel`] by looking up its internal [`SvcProcessor`]'s [`TypeId`].
    pub fn get_by_type_mut<T: SvcProcessor + 'static>(&mut self) -> Option<&mut StaticVirtualChannel> {
        self.get_by_type_id_mut(TypeId::of::<T>())
    }

    /// Gets a reference to a [`StaticVirtualChannel`] by looking up its channel name.
    pub fn get_by_channel_name(&self, name: &ChannelName) -> Option<(TypeId, &StaticVirtualChannel)> {
        self.iter().find(|(_, x)| x.channel_processor.channel_name() == *name)
    }

    /// Gets a reference to a static virtual channel by name, including runtime-defined channels.
    pub fn get_by_channel_name_key(&self, name: &ChannelName) -> Option<(StaticChannelKey, &StaticVirtualChannel)> {
        self.iter_by_key()
            .find(|(_, x)| x.channel_processor.channel_name() == *name)
    }

    /// Gets a reference to a [`StaticVirtualChannel`] by looking up its channel ID.
    pub fn get_by_channel_id(&self, channel_id: StaticChannelId) -> Option<&StaticVirtualChannel> {
        self.get_key_by_channel_id(channel_id)
            .and_then(|key| self.get_by_key(key))
    }

    /// Gets a mutable reference to a [`StaticVirtualChannel`] by looking up its channel ID.
    pub fn get_by_channel_id_mut(&mut self, channel_id: StaticChannelId) -> Option<&mut StaticVirtualChannel> {
        self.get_key_by_channel_id(channel_id)
            .and_then(|key| self.get_by_key_mut(key))
    }

    /// Removes a [`StaticVirtualChannel`] from this [`StaticChannelSet`].
    ///
    /// If a static virtual channel of this type existed, it will be returned.
    pub fn remove_by_type_id(&mut self, type_id: TypeId) -> Option<StaticVirtualChannel> {
        let key = StaticChannelKey::Typed(type_id);
        let svc = self.channels.remove(&key);
        if let Some(channel_id) = self.to_channel_id.remove(&key) {
            self.to_channel_key.remove(&channel_id);
        }
        svc
    }

    /// Removes a [`StaticVirtualChannel`] from this [`StaticChannelSet`].
    ///
    /// If a static virtual channel of this type existed, it will be returned.
    pub fn remove_by_type<T: SvcProcessor + 'static>(&mut self) -> Option<StaticVirtualChannel> {
        let type_id = TypeId::of::<T>();
        self.remove_by_type_id(type_id)
    }

    /// Attaches a channel ID to a static virtual channel.
    ///
    /// If a channel ID was already attached, it will be returned.
    pub fn attach_channel_id(&mut self, type_id: TypeId, channel_id: StaticChannelId) -> Option<StaticChannelId> {
        self.attach_channel_id_by_key(StaticChannelKey::Typed(type_id), channel_id)
    }

    /// Attaches a channel ID to a static virtual channel identified by its key.
    ///
    /// If a channel ID was already attached, it will be returned.
    pub fn attach_channel_id_by_key(
        &mut self,
        key: StaticChannelKey,
        channel_id: StaticChannelId,
    ) -> Option<StaticChannelId> {
        if !self.channels.contains_key(&key) {
            return None;
        }

        let previous_channel_id = self.to_channel_id.insert(key, channel_id);
        if let Some(previous_channel_id) = previous_channel_id.filter(|previous| *previous != channel_id) {
            self.to_channel_key.remove(&previous_channel_id);
        }
        if let Some(previous_key) = self
            .to_channel_key
            .insert(channel_id, key)
            .filter(|previous| *previous != key)
        {
            self.to_channel_id.remove(&previous_key);
        }
        previous_channel_id
    }

    /// Gets the attached channel ID for a given static virtual channel.
    pub fn get_channel_id_by_type_id(&self, type_id: TypeId) -> Option<StaticChannelId> {
        self.to_channel_id.get(&StaticChannelKey::Typed(type_id)).copied()
    }

    /// Gets the attached channel ID for a given static virtual channel.
    pub fn get_channel_id_by_type<T: SvcProcessor + 'static>(&self) -> Option<StaticChannelId> {
        self.get_channel_id_by_type_id(TypeId::of::<T>())
    }

    /// Gets the [`TypeId`] of the static virtual channel associated to this channel ID.
    pub fn get_type_id_by_channel_id(&self, channel_id: StaticChannelId) -> Option<TypeId> {
        match self.get_key_by_channel_id(channel_id)? {
            StaticChannelKey::Typed(type_id) => Some(type_id),
            StaticChannelKey::Dynamic(_) => None,
        }
    }

    /// Gets the key of the static virtual channel associated to this channel ID.
    pub fn get_key_by_channel_id(&self, channel_id: StaticChannelId) -> Option<StaticChannelKey> {
        self.to_channel_key.get(&channel_id).copied()
    }

    /// Gets the attached channel ID for a channel name.
    pub fn get_channel_id_by_channel_name(&self, name: &ChannelName) -> Option<StaticChannelId> {
        self.get_by_channel_name_key(name)
            .and_then(|(key, _)| self.to_channel_id.get(&key).copied())
    }

    /// Detaches the channel ID associated to a given static virtual channel.
    pub fn detach_channel_id(&mut self, type_id: TypeId) -> Option<StaticChannelId> {
        let key = StaticChannelKey::Typed(type_id);
        if let Some(channel_id) = self.to_channel_id.remove(&key) {
            self.to_channel_key.remove(&channel_id);
            Some(channel_id)
        } else {
            None
        }
    }

    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (TypeId, &StaticVirtualChannel)> {
        self.channels.iter().filter_map(|(key, svc)| match key {
            StaticChannelKey::Typed(type_id) => Some((*type_id, svc)),
            StaticChannelKey::Dynamic(_) => None,
        })
    }

    /// Iterates over all static virtual channels, including runtime-defined channels.
    #[inline]
    pub fn iter_by_key(&self) -> impl Iterator<Item = (StaticChannelKey, &StaticVirtualChannel)> {
        self.channels.iter().map(|(key, svc)| (*key, svc))
    }

    #[inline]
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (TypeId, &mut StaticVirtualChannel, Option<StaticChannelId>)> {
        let to_channel_id = self.to_channel_id.clone();
        self.channels.iter_mut().filter_map(move |(key, svc)| match key {
            StaticChannelKey::Typed(type_id) => Some((*type_id, svc, to_channel_id.get(key).copied())),
            StaticChannelKey::Dynamic(_) => None,
        })
    }

    /// Mutably iterates over all static virtual channels, including runtime-defined channels.
    #[inline]
    pub fn iter_by_key_mut(
        &mut self,
    ) -> impl Iterator<Item = (StaticChannelKey, &mut StaticVirtualChannel, Option<StaticChannelId>)> {
        let to_channel_id = self.to_channel_id.clone();
        self.channels
            .iter_mut()
            .map(move |(key, svc)| (*key, svc, to_channel_id.get(key).copied()))
    }

    #[inline]
    pub fn values(&self) -> impl Iterator<Item = &StaticVirtualChannel> {
        self.channels.values()
    }

    /// Returns the number of registered static virtual channels.
    #[inline]
    pub fn len(&self) -> usize {
        self.channels.len()
    }

    /// Returns true if no static virtual channels are registered.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.channels.is_empty()
    }

    /// Returns the maximum payload length of an outgoing static virtual channel chunk.
    pub fn maximum_chunk_size(&self) -> usize {
        self.maximum_chunk_size
    }

    /// Sets the negotiated maximum payload length of an outgoing static virtual channel chunk.
    ///
    /// Returns `false` when the value is outside the MS-RDPBCGR permitted range.
    pub fn set_maximum_chunk_size(&mut self, maximum_chunk_size: usize) -> bool {
        if !(CHANNEL_CHUNK_LENGTH..=MAX_CHANNEL_CHUNK_LENGTH).contains(&maximum_chunk_size) {
            return false;
        }

        self.maximum_chunk_size = maximum_chunk_size;
        true
    }

    #[inline]
    pub fn type_ids(&self) -> impl Iterator<Item = TypeId> + '_ {
        self.channels.keys().filter_map(|key| match key {
            StaticChannelKey::Typed(type_id) => Some(*type_id),
            StaticChannelKey::Dynamic(_) => None,
        })
    }

    /// Iterates over all static channel keys in channel-negotiation order.
    #[inline]
    pub fn keys(&self) -> impl Iterator<Item = StaticChannelKey> + '_ {
        self.channels.keys().copied()
    }

    #[inline]
    pub fn channel_ids(&self) -> impl Iterator<Item = StaticChannelId> + '_ {
        self.to_channel_id.values().copied()
    }

    #[inline]
    pub fn clear(&mut self) {
        self.channels.clear();
        self.to_channel_id.clear();
        self.to_channel_key.clear();
    }
}

impl Default for StaticChannelSet {
    fn default() -> Self {
        Self::new()
    }
}

/// The default maximum chunk size for virtual channel data.
///
/// If an RDP server supports larger chunks, it will advertise
/// the larger chunk size in the `VCChunkSize` field of the
/// virtual channel capability set.
///
/// See also:
/// - <https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/6c074267-1b32-4ceb-9496-2eb941a23e6b>
/// - <https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/a8593178-80c0-4b80-876c-cb77e62cecfc>
pub const CHANNEL_CHUNK_LENGTH: usize = 1600;
/// The largest value permitted by the server Virtual Channel Capability Set `VCChunkSize` field.
///
/// [MS-RDPBCGR 2.2.7.1.10]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/67f33e1c-450b-4b28-8092-7b33b2d0fa2c
pub const MAX_CHANNEL_CHUNK_LENGTH: usize = 16_256;

bitflags! {
    /// Channel control flags, as specified in [section 2.2.6.1.1 of MS-RDPBCGR].
    ///
    /// [section 2.2.6.1.1 of MS-RDPBCGR]: https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/f125c65e-6901-43c3-8071-d7d5aaee7ae4
    #[derive(Debug, PartialEq, Copy, Clone)]
    pub struct ChannelFlags: u32 {
        /// CHANNEL_FLAG_FIRST
        const FIRST = 0x0000_0001;
        /// CHANNEL_FLAG_LAST
        const LAST = 0x0000_0002;
        /// CHANNEL_FLAG_SHOW_PROTOCOL
        const SHOW_PROTOCOL = 0x0000_0010;
        /// CHANNEL_FLAG_SUSPEND
        const SUSPEND = 0x0000_0020;
        /// CHANNEL_FLAG_RESUME
        const RESUME = 0x0000_0040;
        /// CHANNEL_FLAG_SHADOW_PERSISTENT
        const SHADOW_PERSISTENT = 0x0000_0080;
        /// CHANNEL_PACKET_COMPRESSED
        const COMPRESSED = 0x0020_0000;
        /// CHANNEL_PACKET_AT_FRONT
        const AT_FRONT = 0x0040_0000;
        /// CHANNEL_PACKET_FLUSHED
        const FLUSHED = 0x0080_0000;
    }
}

/// Channel PDU Header (CHANNEL_PDU_HEADER)
///
/// Channel PDU header precedes all static virtual channel traffic
/// transmitted between an RDP client and server.
///
/// It is specified in [section 2.2.6.1.1 of MS-RDPBCGR].
///
/// [section 2.2.6.1.1 of MS-RDPBCGR]: https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/f125c65e-6901-43c3-8071-d7d5aaee7ae4
#[derive(Debug)]
struct ChannelPduHeader {
    /// The total length of the uncompressed PDU data,
    /// excluding the length of this header.
    /// Note: the data can span multiple PDUs, in which
    /// case each PDU in the series contains the same
    /// length field.
    length: u32,
    flags: ChannelFlags,
}

impl ChannelPduHeader {
    const NAME: &'static str = "CHANNEL_PDU_HEADER";

    const FIXED_PART_SIZE: usize = 4 /* len */ + 4 /* flags */;
}

impl Encode for ChannelPduHeader {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        dst.write_u32(self.length);
        dst.write_u32(self.flags.bits());
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
    }
}

#[cfg(test)]
mod max_message_size_tests {
    use super::*;

    #[derive(Debug)]
    struct TestSvc;

    impl_as_any!(TestSvc);

    impl SvcProcessor for TestSvc {
        fn channel_name(&self) -> ChannelName {
            ChannelName::from_static(b"test\0\0\0\0")
        }

        fn process(&mut self, _payload: &[u8]) -> PduResult<Vec<SvcMessage>> {
            Ok(Vec::new())
        }
    }

    fn chunk(declared: u32, flags: ChannelControlFlags, len: usize) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&declared.to_le_bytes());
        v.extend_from_slice(&flags.bits().to_le_bytes());
        v.resize(8 + len, 0);
        v
    }

    fn bounded_channel(max: usize) -> StaticChannelSet {
        let mut set = StaticChannelSet::new();
        set.insert(TestSvc);
        set.set_max_message_size(max);
        set
    }

    fn process(set: &mut StaticChannelSet, payload: &[u8]) -> PduResult<Vec<SvcMessage>> {
        set.get_by_type_mut::<TestSvc>().unwrap().process(payload)
    }

    #[test]
    fn message_within_limit_is_reassembled() {
        let mut set = bounded_channel(1024);
        assert!(process(&mut set, &chunk(1024, ChannelControlFlags::FLAG_FIRST, 512)).is_ok());
        assert!(process(&mut set, &chunk(1024, ChannelControlFlags::FLAG_LAST, 512)).is_ok());
    }

    #[test]
    fn oversized_declared_length_is_rejected() {
        let mut set = bounded_channel(1024);
        assert!(process(&mut set, &chunk(u32::MAX, ChannelControlFlags::FLAG_FIRST, 16)).is_err());
    }

    #[test]
    fn compressed_chunks_cannot_grow_past_the_limit() {
        let mut set = bounded_channel(1024);
        let flags = ChannelControlFlags::PACKET_COMPRESSED;
        assert!(process(&mut set, &chunk(16, flags | ChannelControlFlags::FLAG_FIRST, 512)).is_ok());
        assert!(process(&mut set, &chunk(16, flags, 512)).is_ok());
        assert!(process(&mut set, &chunk(16, flags, 512)).is_err());
    }
}
