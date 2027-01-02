//! Binary clipboard relay used only between Warpgate's native RDP endpoints.
//!
//! Unlike the browser/VNC clipboard, binary payloads are never converted to text or recorded.
//! Viewer-originated plain text keeps a separate audit-only event. Format data is
//! SIZE/RANGE exchanges. Every callback only sends on channels; none waits on the other
//! endpoint or re-enters IronRDP.

use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend};
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardFormatName, ClipboardGeneralCapabilityFlags,
    FileContentsFlags, FileContentsRequest, FileContentsResponse, FileDescriptor,
    FormatDataRequest, FormatDataResponse, LockDataId, OwnedFileContentsResponse,
    OwnedFormatDataResponse,
};
use ironrdp_core::{AsAny, IntoOwned as _};
use warpgate_core::MAX_CLIPBOARD_BYTES;

use super::{OfferAcks, truncate_for_wire};

pub(crate) const MAX_STATIC_CHANNEL_MESSAGE_SIZE: usize = 64 * 1024 * 1024;
const MAX_FORMAT_DATA_BYTES: usize = 48 * 1024 * 1024;
const MAX_FILE_RANGE_BYTES: u32 = 48 * 1024 * 1024;
// Match IronRDP's own pending-request bound. A smaller pipeline fails as soon as Explorer
// issues parallel range reads for a large file; stream IDs and response maps already keep
// those requests independent. Per-response caps still bound each allocation.
const MAX_PENDING_FORMAT_REQUESTS: usize = 1;
const MAX_PENDING_FILE_REQUESTS: usize = 1000;

/// Messages are private to a native viewer/target pair. Offer IDs make late, ID-less
/// FormatData responses harmless; stream and lock IDs are endpoint-local and rewritten.
pub(crate) enum RelayMessage {
    Offer {
        offer_id: u64,
        formats: Vec<ClipboardFormat>,
    },
    FileOffer {
        offer_id: u64,
        files: Vec<FileDescriptor>,
        clip_data_id: Option<u32>,
    },
    FormatDataRequest {
        offer_id: u64,
        request: FormatDataRequest,
    },
    FormatDataResponse {
        offer_id: u64,
        response: OwnedFormatDataResponse,
    },
    FileContentsRequest {
        offer_id: u64,
        request: FileContentsRequest,
    },
    FileContentsResponse {
        offer_id: u64,
        response: OwnedFileContentsResponse,
    },
    LocksCleared {
        locks: Vec<(u64, u32)>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelaySide {
    Viewer,
    Target,
}

/// The synchronous endpoint of a [`RelayClipboard`]. Both methods must be non-blocking.
pub(crate) trait RelaySink: core::fmt::Debug + Send + 'static {
    /// Send a command to this endpoint's IronRDP channel. False means it is unavailable.
    fn send(&self, message: ClipboardMessage) -> bool;
    /// Send a private message to the other native endpoint.
    fn relay(&self, message: RelayMessage) -> bool;
    /// Record viewer-originated plain text without forwarding it a second time.
    fn audit_text(&self, _text: String) {}
}

#[derive(Clone, Debug)]
pub(crate) struct RelayClipboard<S> {
    core: Arc<Mutex<RelayCore>>,
    sink: S,
}

impl<S: RelaySink + Clone> RelayClipboard<S> {
    pub(crate) fn new(sink: S, side: RelaySide) -> Self {
        Self::with_readiness(sink, side, true)
    }

    pub(crate) fn deferred(sink: S, side: RelaySide) -> Self {
        Self::with_readiness(sink, side, false)
    }

    fn with_readiness(sink: S, side: RelaySide, ready: bool) -> Self {
        Self {
            core: Arc::new(Mutex::new(RelayCore::new(side, ready))),
            sink,
        }
    }

    pub(crate) fn backend(&self) -> RelayClipboardBackend<S> {
        RelayClipboardBackend {
            core: Arc::clone(&self.core),
            sink: self.sink.clone(),
        }
    }

    pub(crate) fn acks(&self) -> OfferAcks {
        self.lock().acks.clone()
    }

    pub(crate) const fn sink(&self) -> &S {
        &self.sink
    }

    pub(crate) fn handle(&self, message: RelayMessage) {
        self.lock().handle(message, &self.sink);
    }

    /// Compatibility with a text DesktopEvent. Native binary relay traffic never uses it.
    pub(crate) fn offer_text(&self, mut text: String) {
        truncate_for_wire(&mut text, MAX_CLIPBOARD_BYTES);
        let mut core = self.lock();
        core.replace_local_offer(&self.sink);
        core.local_offer = Some(LocalOffer {
            id: 0,
            kind: LocalOfferKind::Text(text),
        });
        if core.ready() {
            core.announce_local(&self.sink);
        }
    }

    /// Authentication and approval can consume relay events before a target exists. The
    /// viewer backend retains the latest offer, which is replayed after the target is ready.
    pub(crate) fn replay_remote_offer(&self) {
        self.lock().replay_remote_offer(&self.sink);
    }

    fn lock(&self) -> MutexGuard<'_, RelayCore> {
        self.core.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug)]
pub(crate) struct RelayClipboardBackend<S> {
    core: Arc<Mutex<RelayCore>>,
    sink: S,
}

impl<S> RelayClipboardBackend<S> {
    fn lock(&self) -> MutexGuard<'_, RelayCore> {
        self.core.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<S: RelaySink> AsAny for RelayClipboardBackend<S> {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

impl<S: RelaySink> CliprdrBackend for RelayClipboardBackend<S> {
    fn temporary_directory(&self) -> &str {
        // File bytes are relayed, never materialized by this backend.
        "."
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
            | ClipboardGeneralCapabilityFlags::CAN_LOCK_CLIPDATA
    }

    fn on_ready(&mut self) {
        let mut core = self.lock();
        if !core.ready.swap(true, Ordering::SeqCst) {
            core.announce_local(&self.sink);
        }
    }

    fn on_request_format_list(&mut self) {
        let mut core = self.lock();
        if !core.ready()
            && matches!(
                core.local_offer.as_ref(),
                Some(LocalOffer {
                    kind: LocalOfferKind::Files { .. },
                    ..
                })
            )
        {
            // Unlike initiate_copy, initiate_file_copy rejects the Initialization state.
            // Complete negotiation with an empty list; on_ready replays the retained files.
            core.announce(&self.sink, ClipboardMessage::SendInitiateCopy(Vec::new()));
        } else {
            core.announce_local(&self.sink);
        }
    }

    fn on_format_list_response(&mut self, _ok: bool) {
        self.lock().acks.acknowledged();
    }

    fn on_process_negotiated_capabilities(
        &mut self,
        _capabilities: ClipboardGeneralCapabilityFlags,
    ) {
    }

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        self.lock().on_remote_copy(available_formats, &self.sink);
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        self.lock().on_format_data_request(request, &self.sink);
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        self.lock().on_format_data_response(response, &self.sink);
    }

    fn on_file_contents_request(&mut self, request: FileContentsRequest) {
        self.lock().on_file_contents_request(request, &self.sink);
    }

    fn on_file_contents_response(&mut self, response: FileContentsResponse<'_>) {
        self.lock().on_file_contents_response(response, &self.sink);
    }

    fn on_lock(&mut self, data_id: LockDataId) {
        self.lock().on_lock(data_id);
    }

    fn on_unlock(&mut self, data_id: LockDataId) {
        self.lock().on_unlock(data_id);
    }

    fn on_remote_file_list(&mut self, files: &[FileDescriptor], clip_data_id: Option<u32>) {
        self.lock()
            .on_remote_file_list(files, clip_data_id, &self.sink);
    }

    fn on_outgoing_locks_expired(&mut self, _clip_data_ids: &[LockDataId]) {
        // Expired locks still protect in-flight downloads. Cleanup happens on cleared.
    }

    fn on_outgoing_locks_cleared(&mut self, clip_data_ids: &[LockDataId]) {
        self.lock()
            .on_outgoing_locks_cleared(clip_data_ids, &self.sink);
    }
}

#[derive(Debug)]
struct RelayCore {
    side: RelaySide,
    ready: Arc<AtomicBool>,
    acks: OfferAcks,
    next_offer_id: u64,
    next_stream_id: u32,
    local_offer: Option<LocalOffer>,
    remote_offer: Option<RemoteOffer>,
    local_format_requests: VecDeque<u64>,
    remote_pastes: VecDeque<RemotePaste>,
    local_file_requests: HashMap<u32, PendingLocalFile>,
    remote_file_requests: HashMap<u32, PendingRemoteFile>,
    local_locks: HashMap<u32, LocalLock>,
    remote_lock_offers: HashMap<u32, u64>,
}

impl RelayCore {
    fn new(side: RelaySide, ready: bool) -> Self {
        Self {
            side,
            ready: Arc::new(AtomicBool::new(ready)),
            acks: OfferAcks::default(),
            next_offer_id: 1,
            next_stream_id: match side {
                RelaySide::Viewer => 1,
                RelaySide::Target => 0x8000_0001,
            },
            local_offer: None,
            remote_offer: None,
            local_format_requests: VecDeque::new(),
            remote_pastes: VecDeque::new(),
            local_file_requests: HashMap::new(),
            remote_file_requests: HashMap::new(),
            local_locks: HashMap::new(),
            remote_lock_offers: HashMap::new(),
        }
    }

    fn ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    fn announce(&mut self, sink: &impl RelaySink, message: ClipboardMessage) {
        self.acks.announced();
        if !sink.send(message) {
            self.acks.acknowledged();
        }
    }

    fn announce_local(&mut self, sink: &impl RelaySink) {
        let message = match &self.local_offer {
            Some(LocalOffer { kind, .. }) => match kind {
                LocalOfferKind::Formats(formats) => {
                    ClipboardMessage::SendInitiateCopy(formats.clone())
                }
                LocalOfferKind::Files { files, .. } => {
                    ClipboardMessage::SendInitiateFileCopy(files.clone())
                }
                LocalOfferKind::Text(_) => {
                    ClipboardMessage::SendInitiateCopy(vec![ClipboardFormat::new(
                        ClipboardFormatId::CF_UNICODETEXT,
                    )])
                }
            },
            None => ClipboardMessage::SendInitiateCopy(Vec::new()),
        };
        self.announce(sink, message);
    }

    fn next_offer(&mut self) -> u64 {
        let id = self.next_offer_id;
        self.next_offer_id = self.next_offer_id.wrapping_add(1).max(1);
        id
    }

    fn replace_local_offer(&mut self, sink: &impl RelaySink) {
        for _ in self.local_format_requests.drain(..) {
            sink.send(ClipboardMessage::SendFormatData(
                OwnedFormatDataResponse::new_error(),
            ));
        }
        for (_, pending) in self.local_file_requests.drain() {
            sink.send(ClipboardMessage::SendFileContentsResponse(
                OwnedFileContentsResponse::new_error(pending.original_stream_id),
            ));
        }
        self.local_locks.clear();
        self.local_offer = None;
    }

    fn on_remote_copy(&mut self, formats: &[ClipboardFormat], sink: &impl RelaySink) {
        // Keep canceled paste entries: IronRDP still delivers their responses in FIFO order.
        // Errors released here let the requester finish before the replacement offer arrives.
        for paste in &mut self.remote_pastes {
            if paste.cancelled {
                continue;
            }
            paste.cancelled = true;
            if let PasteKind::Format = paste.kind {
                sink.relay(RelayMessage::FormatDataResponse {
                    offer_id: paste.offer_id,
                    response: OwnedFormatDataResponse::new_error(),
                });
            }
        }
        for (_, pending) in self.remote_file_requests.drain() {
            sink.relay(RelayMessage::FileContentsResponse {
                offer_id: pending.offer_id,
                response: OwnedFileContentsResponse::new_error(pending.relay_stream_id),
            });
        }

        let offer_id = self.next_offer();
        let file_list_format = formats.iter().find(|format| {
            format
                .name()
                .is_some_and(|name| name.value() == ClipboardFormatName::FILE_LIST.value())
        });
        self.remote_offer = Some(RemoteOffer {
            id: offer_id,
            formats: formats.to_vec(),
            file_list: None,
        });

        if let Some(format) = file_list_format {
            if self.remote_pastes.len() >= MAX_PENDING_FORMAT_REQUESTS {
                return;
            }
            self.remote_pastes.push_back(RemotePaste {
                offer_id,
                kind: PasteKind::FileList,
                format: None,
                cancelled: false,
            });
            if !sink.send(ClipboardMessage::SendInitiatePaste(format.id())) {
                self.remote_pastes.pop_back();
            }
        } else {
            sink.relay(RelayMessage::Offer {
                offer_id,
                formats: formats.to_vec(),
            });
        }
    }

    fn replay_remote_offer(&self, sink: &impl RelaySink) {
        let Some(remote) = &self.remote_offer else {
            return;
        };
        if is_file_offer(&remote.formats) {
            if let Some(file_list) = &remote.file_list {
                sink.relay(RelayMessage::FileOffer {
                    offer_id: remote.id,
                    files: file_list.files.clone(),
                    clip_data_id: file_list.clip_data_id,
                });
            }
        } else {
            sink.relay(RelayMessage::Offer {
                offer_id: remote.id,
                formats: remote.formats.clone(),
            });
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest, sink: &impl RelaySink) {
        let Some(local) = &self.local_offer else {
            sink.send(ClipboardMessage::SendFormatData(
                OwnedFormatDataResponse::new_error(),
            ));
            return;
        };
        let offer_id = local.id;
        match &local.kind {
            LocalOfferKind::Text(text) => {
                let response = if request.format == ClipboardFormatId::CF_UNICODETEXT {
                    OwnedFormatDataResponse::new_unicode_string(text)
                } else {
                    OwnedFormatDataResponse::new_error()
                };
                sink.send(ClipboardMessage::SendFormatData(response));
            }
            LocalOfferKind::Formats(formats) => {
                if !formats.iter().any(|format| format.id() == request.format)
                    || self.local_format_requests.len() >= MAX_PENDING_FORMAT_REQUESTS
                {
                    sink.send(ClipboardMessage::SendFormatData(
                        OwnedFormatDataResponse::new_error(),
                    ));
                    return;
                }
                self.local_format_requests.push_back(offer_id);
                if !sink.relay(RelayMessage::FormatDataRequest { offer_id, request }) {
                    self.local_format_requests.pop_back();
                    sink.send(ClipboardMessage::SendFormatData(
                        OwnedFormatDataResponse::new_error(),
                    ));
                }
            }
            LocalOfferKind::Files { .. } => {
                // Cliprdr answers FileGroupDescriptorW and Preferred DropEffect inline.
                sink.send(ClipboardMessage::SendFormatData(
                    OwnedFormatDataResponse::new_error(),
                ));
            }
        }
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>, sink: &impl RelaySink) {
        let Some(paste) = self.remote_pastes.pop_front() else {
            return;
        };
        if paste.cancelled || matches!(paste.kind, PasteKind::FileList) {
            return;
        }
        if self.side == RelaySide::Viewer && !response.is_error() {
            let decoded = match paste.format {
                Some(ClipboardFormatId::CF_UNICODETEXT) => Some(response.to_unicode_string()),
                Some(ClipboardFormatId::CF_TEXT | ClipboardFormatId::CF_OEMTEXT) => {
                    Some(response.to_string())
                }
                _ => None,
            };
            if let Some(Ok(mut text)) = decoded {
                truncate_for_wire(&mut text, MAX_CLIPBOARD_BYTES);
                sink.audit_text(text);
            }
        }
        let response = bounded_format_response(response);
        sink.relay(RelayMessage::FormatDataResponse {
            offer_id: paste.offer_id,
            response,
        });
    }

    fn on_remote_file_list(
        &mut self,
        files: &[FileDescriptor],
        clip_data_id: Option<u32>,
        sink: &impl RelaySink,
    ) {
        let Some(paste) = self.remote_pastes.pop_front() else {
            return;
        };
        if paste.cancelled || !matches!(paste.kind, PasteKind::FileList) {
            return;
        }
        let files = files.to_vec();
        if let Some(data_id) = clip_data_id {
            self.remote_lock_offers.insert(data_id, paste.offer_id);
        }
        if let Some(remote) = &mut self.remote_offer
            && remote.id == paste.offer_id
        {
            remote.file_list = Some(RemoteFileList {
                files: files.clone(),
                clip_data_id,
            });
        }
        sink.relay(RelayMessage::FileOffer {
            offer_id: paste.offer_id,
            files,
            clip_data_id,
        });
    }

    fn on_file_contents_request(
        &mut self,
        mut request: FileContentsRequest,
        sink: &impl RelaySink,
    ) {
        let original_stream_id = request.stream_id;
        let Some(_) = FileRequestKind::new(&request) else {
            sink.send(ClipboardMessage::SendFileContentsResponse(
                OwnedFileContentsResponse::new_error(original_stream_id),
            ));
            return;
        };
        let Some(LocalOffer {
            id: offer_id,
            kind:
                LocalOfferKind::Files {
                    files,
                    clip_data_id: current_source_lock,
                },
        }) = &self.local_offer
        else {
            sink.send(ClipboardMessage::SendFileContentsResponse(
                OwnedFileContentsResponse::new_error(original_stream_id),
            ));
            return;
        };
        if usize::try_from(request.index)
            .ok()
            .is_none_or(|index| index >= files.len())
        {
            sink.send(ClipboardMessage::SendFileContentsResponse(
                OwnedFileContentsResponse::new_error(original_stream_id),
            ));
            return;
        }
        let offer_id = *offer_id;
        let current_source_lock = *current_source_lock;
        let local_data_id = request.data_id;
        let source_data_id = match local_data_id {
            Some(id) => match self.local_locks.get(&id) {
                Some(lock) if lock.offer_id == offer_id => lock.source_data_id,
                _ => {
                    sink.send(ClipboardMessage::SendFileContentsResponse(
                        OwnedFileContentsResponse::new_error(original_stream_id),
                    ));
                    return;
                }
            },
            None => current_source_lock,
        };
        if self.local_file_requests.len() >= MAX_PENDING_FILE_REQUESTS {
            sink.send(ClipboardMessage::SendFileContentsResponse(
                OwnedFileContentsResponse::new_error(original_stream_id),
            ));
            return;
        }
        let Some(relay_stream_id) = self.allocate_stream_id() else {
            sink.send(ClipboardMessage::SendFileContentsResponse(
                OwnedFileContentsResponse::new_error(original_stream_id),
            ));
            return;
        };
        self.local_file_requests.insert(
            relay_stream_id,
            PendingLocalFile {
                offer_id,
                original_stream_id,
                origin: self.side,
                source_data_id,
            },
        );
        request.stream_id = relay_stream_id;
        request.data_id = source_data_id;
        if !sink.relay(RelayMessage::FileContentsRequest { offer_id, request }) {
            self.local_file_requests.remove(&relay_stream_id);
            sink.send(ClipboardMessage::SendFileContentsResponse(
                OwnedFileContentsResponse::new_error(original_stream_id),
            ));
        }
    }

    fn on_file_contents_response(
        &mut self,
        response: FileContentsResponse<'_>,
        sink: &impl RelaySink,
    ) {
        let relay_stream_id = response.stream_id();
        let Some(pending) = self.remote_file_requests.remove(&relay_stream_id) else {
            return;
        };
        let response = checked_file_response(pending.kind, response, relay_stream_id);
        sink.relay(RelayMessage::FileContentsResponse {
            offer_id: pending.offer_id,
            response,
        });
    }

    fn on_lock(&mut self, data_id: LockDataId) {
        if let Some(LocalOffer {
            id,
            kind: LocalOfferKind::Files { clip_data_id, .. },
        }) = &self.local_offer
        {
            self.local_locks.insert(
                data_id.0,
                LocalLock {
                    offer_id: *id,
                    source_data_id: *clip_data_id,
                },
            );
        }
    }

    fn on_unlock(&mut self, data_id: LockDataId) {
        self.local_locks.remove(&data_id.0);
    }

    fn on_outgoing_locks_cleared(&mut self, data_ids: &[LockDataId], sink: &impl RelaySink) {
        let mut cleared = Vec::new();
        for data_id in data_ids {
            if let Some(offer_id) = self.remote_lock_offers.remove(&data_id.0) {
                cleared.push((offer_id, data_id.0));
            }
        }
        if cleared.is_empty() {
            return;
        }
        let stale: Vec<u32> = self
            .remote_file_requests
            .iter()
            .filter(|(_, request)| {
                cleared.iter().any(|(offer_id, data_id)| {
                    request.offer_id == *offer_id && request.source_data_id == Some(*data_id)
                })
            })
            .map(|(stream_id, _)| *stream_id)
            .collect();
        for stream_id in stale {
            if let Some(pending) = self.remote_file_requests.remove(&stream_id) {
                sink.relay(RelayMessage::FileContentsResponse {
                    offer_id: pending.offer_id,
                    response: OwnedFileContentsResponse::new_error(stream_id),
                });
            }
        }
        sink.relay(RelayMessage::LocksCleared { locks: cleared });
    }

    fn allocate_stream_id(&mut self) -> Option<u32> {
        for _ in 0..MAX_PENDING_FILE_REQUESTS {
            let id = self.next_stream_id;
            self.next_stream_id = match self.side {
                RelaySide::Viewer if id >= 0x7fff_ffff => 1,
                RelaySide::Viewer => id + 1,
                RelaySide::Target if id == u32::MAX => 0x8000_0001,
                RelaySide::Target => id + 1,
            };
            if id != 0 && !self.local_file_requests.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }

    fn handle(&mut self, message: RelayMessage, sink: &impl RelaySink) {
        match message {
            RelayMessage::Offer { offer_id, formats } => {
                self.replace_local_offer(sink);
                self.local_offer = Some(LocalOffer {
                    id: offer_id,
                    kind: LocalOfferKind::Formats(formats),
                });
                if self.ready() {
                    self.announce_local(sink);
                }
            }
            RelayMessage::FileOffer {
                offer_id,
                files,
                clip_data_id,
            } => {
                self.replace_local_offer(sink);
                self.local_offer = Some(LocalOffer {
                    id: offer_id,
                    kind: LocalOfferKind::Files {
                        files,
                        clip_data_id,
                    },
                });
                if self.ready() {
                    self.announce_local(sink);
                }
            }
            RelayMessage::FormatDataRequest { offer_id, request } => {
                let valid = self.remote_offer.as_ref().is_some_and(|remote| {
                    remote.id == offer_id
                        && !is_file_offer(&remote.formats)
                        && remote
                            .formats
                            .iter()
                            .any(|format| format.id() == request.format)
                });
                if !valid || self.remote_pastes.len() >= MAX_PENDING_FORMAT_REQUESTS {
                    sink.relay(RelayMessage::FormatDataResponse {
                        offer_id,
                        response: OwnedFormatDataResponse::new_error(),
                    });
                    return;
                }
                self.remote_pastes.push_back(RemotePaste {
                    offer_id,
                    kind: PasteKind::Format,
                    format: Some(request.format),
                    cancelled: false,
                });
                if !sink.send(ClipboardMessage::SendInitiatePaste(request.format)) {
                    self.remote_pastes.pop_back();
                    sink.relay(RelayMessage::FormatDataResponse {
                        offer_id,
                        response: OwnedFormatDataResponse::new_error(),
                    });
                }
            }
            RelayMessage::FormatDataResponse { offer_id, response } => {
                if self
                    .local_offer
                    .as_ref()
                    .is_none_or(|offer| offer.id != offer_id)
                    || self.local_format_requests.front() != Some(&offer_id)
                {
                    return;
                }
                self.local_format_requests.pop_front();
                sink.send(ClipboardMessage::SendFormatData(response));
            }
            RelayMessage::FileContentsRequest {
                offer_id,
                mut request,
            } => {
                let relay_stream_id = request.stream_id;
                let Some(kind) = FileRequestKind::new(&request) else {
                    sink.relay(RelayMessage::FileContentsResponse {
                        offer_id,
                        response: OwnedFileContentsResponse::new_error(relay_stream_id),
                    });
                    return;
                };
                let valid = self
                    .remote_offer
                    .as_ref()
                    .is_some_and(|remote| remote.id == offer_id && remote.file_list.is_some())
                    && request.data_id.is_none_or(|data_id| {
                        self.remote_lock_offers.get(&data_id) == Some(&offer_id)
                    });
                if !valid
                    || relay_stream_id == 0
                    || self.remote_file_requests.contains_key(&relay_stream_id)
                    || self.remote_file_requests.len() >= MAX_PENDING_FILE_REQUESTS
                {
                    sink.relay(RelayMessage::FileContentsResponse {
                        offer_id,
                        response: OwnedFileContentsResponse::new_error(relay_stream_id),
                    });
                    return;
                }
                let clamp = self
                    .remote_offer
                    .as_ref()
                    .and_then(|remote| remote.file_list.as_ref())
                    .map(|files| clamp_range_request(&mut request, files))
                    .unwrap_or(RangeClamp::Invalid);
                match clamp {
                    RangeClamp::Ready => {}
                    RangeClamp::Eof => {
                        sink.relay(RelayMessage::FileContentsResponse {
                            offer_id,
                            response: OwnedFileContentsResponse::new_data_response(
                                relay_stream_id,
                                Vec::new(),
                            ),
                        });
                        return;
                    }
                    RangeClamp::Invalid => {
                        sink.relay(RelayMessage::FileContentsResponse {
                            offer_id,
                            response: OwnedFileContentsResponse::new_error(relay_stream_id),
                        });
                        return;
                    }
                }
                let source_data_id = request.data_id;
                self.remote_file_requests.insert(
                    relay_stream_id,
                    PendingRemoteFile {
                        offer_id,
                        relay_stream_id,
                        source_data_id,
                        kind,
                    },
                );
                if !sink.send(ClipboardMessage::SendFileContentsRequest(request)) {
                    self.remote_file_requests.remove(&relay_stream_id);
                    sink.relay(RelayMessage::FileContentsResponse {
                        offer_id,
                        response: OwnedFileContentsResponse::new_error(relay_stream_id),
                    });
                }
            }
            RelayMessage::FileContentsResponse { offer_id, response } => {
                let relay_stream_id = response.stream_id();
                let Some(pending) = self.local_file_requests.remove(&relay_stream_id) else {
                    return;
                };
                if pending.origin != self.side || pending.offer_id != offer_id {
                    sink.send(ClipboardMessage::SendFileContentsResponse(
                        OwnedFileContentsResponse::new_error(pending.original_stream_id),
                    ));
                    return;
                }
                sink.send(ClipboardMessage::SendFileContentsResponse(
                    rewrite_file_response(response, pending.original_stream_id),
                ));
            }
            RelayMessage::LocksCleared { locks } => {
                self.local_locks.retain(|_, lock| {
                    !locks.iter().any(|(offer_id, source_id)| {
                        lock.offer_id == *offer_id && lock.source_data_id == Some(*source_id)
                    })
                });
                let stale: Vec<u32> = self
                    .local_file_requests
                    .iter()
                    .filter(|(_, request)| {
                        locks.iter().any(|(offer_id, source_id)| {
                            request.offer_id == *offer_id
                                && request.source_data_id == Some(*source_id)
                        })
                    })
                    .map(|(stream_id, _)| *stream_id)
                    .collect();
                for stream_id in stale {
                    if let Some(pending) = self.local_file_requests.remove(&stream_id) {
                        sink.send(ClipboardMessage::SendFileContentsResponse(
                            OwnedFileContentsResponse::new_error(pending.original_stream_id),
                        ));
                    }
                }
            }
        }
    }
}

#[derive(Debug)]
struct LocalOffer {
    id: u64,
    kind: LocalOfferKind,
}

#[derive(Debug)]
enum LocalOfferKind {
    Formats(Vec<ClipboardFormat>),
    Files {
        files: Vec<FileDescriptor>,
        clip_data_id: Option<u32>,
    },
    Text(String),
}

#[derive(Debug)]
struct RemoteOffer {
    id: u64,
    formats: Vec<ClipboardFormat>,
    file_list: Option<RemoteFileList>,
}

#[derive(Debug)]
struct RemoteFileList {
    files: Vec<FileDescriptor>,
    clip_data_id: Option<u32>,
}

#[derive(Debug)]
struct RemotePaste {
    offer_id: u64,
    kind: PasteKind,
    format: Option<ClipboardFormatId>,
    cancelled: bool,
}

#[derive(Debug)]
enum PasteKind {
    Format,
    FileList,
}

#[derive(Clone, Copy, Debug)]
enum FileRequestKind {
    Size,
    Range(u32),
}

impl FileRequestKind {
    fn new(request: &FileContentsRequest) -> Option<Self> {
        request.flags.validate().ok()?;
        if request.flags.contains(FileContentsFlags::SIZE) {
            return (request.position == 0 && request.requested_size == 8).then_some(Self::Size);
        }
        (request.requested_size > 0 && request.requested_size <= MAX_FILE_RANGE_BYTES)
            .then_some(Self::Range(request.requested_size))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RangeClamp {
    Ready,
    Eof,
    Invalid,
}

/// IronRDP validates a forwarded RANGE against the advertised file size and rejects a
/// request whose end passes EOF. Clipboard readers legitimately ask for a full chunk and
/// expect a short final read instead, so bound only the forwarded request. `PendingRemoteFile`
/// retains the original (larger) limit when validating the response.
fn clamp_range_request(request: &mut FileContentsRequest, files: &RemoteFileList) -> RangeClamp {
    if !request.flags.contains(FileContentsFlags::RANGE) {
        return RangeClamp::Ready;
    }
    let Ok(index) = usize::try_from(request.index) else {
        return RangeClamp::Invalid;
    };
    let Some(file) = files.files.get(index) else {
        return RangeClamp::Invalid;
    };
    let Some(file_size) = file.file_size else {
        return RangeClamp::Ready;
    };
    if request.position > file_size {
        return RangeClamp::Invalid;
    }
    if request.position == file_size {
        return RangeClamp::Eof;
    }
    let remaining = u32::try_from(file_size - request.position).unwrap_or(u32::MAX);
    request.requested_size = request.requested_size.min(remaining);
    RangeClamp::Ready
}

#[derive(Debug)]
struct PendingLocalFile {
    offer_id: u64,
    original_stream_id: u32,
    origin: RelaySide,
    source_data_id: Option<u32>,
}

#[derive(Debug)]
struct PendingRemoteFile {
    offer_id: u64,
    relay_stream_id: u32,
    source_data_id: Option<u32>,
    kind: FileRequestKind,
}

#[derive(Debug)]
struct LocalLock {
    offer_id: u64,
    source_data_id: Option<u32>,
}

fn is_file_offer(formats: &[ClipboardFormat]) -> bool {
    formats.iter().any(|format| {
        format
            .name()
            .is_some_and(|name| name.value() == ClipboardFormatName::FILE_LIST.value())
    })
}

fn bounded_format_response(response: FormatDataResponse<'_>) -> OwnedFormatDataResponse {
    bounded_format_response_with_limit(response, MAX_FORMAT_DATA_BYTES)
}

fn bounded_format_response_with_limit(
    response: FormatDataResponse<'_>,
    limit: usize,
) -> OwnedFormatDataResponse {
    if !response.is_error() && response.data().len() > limit {
        OwnedFormatDataResponse::new_error()
    } else {
        response.into_owned()
    }
}

fn checked_file_response(
    kind: FileRequestKind,
    response: FileContentsResponse<'_>,
    stream_id: u32,
) -> OwnedFileContentsResponse {
    if response.is_error() {
        return OwnedFileContentsResponse::new_error(stream_id);
    }
    let valid = match kind {
        FileRequestKind::Size => response.data().len() == 8,
        FileRequestKind::Range(limit) => response.data().len() <= limit as usize,
    };
    if valid {
        rewrite_file_response(response.into_owned(), stream_id)
    } else {
        OwnedFileContentsResponse::new_error(stream_id)
    }
}

fn rewrite_file_response(
    response: FileContentsResponse<'_>,
    stream_id: u32,
) -> OwnedFileContentsResponse {
    if response.is_error() {
        OwnedFileContentsResponse::new_error(stream_id)
    } else {
        OwnedFileContentsResponse::new_data_response(stream_id, response.data().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Receiver, Sender, channel};

    use super::*;

    #[derive(Clone, Debug)]
    struct TestSink {
        requests: Sender<ClipboardMessage>,
        relay: Sender<RelayMessage>,
        audit: Sender<String>,
    }

    impl RelaySink for TestSink {
        fn send(&self, message: ClipboardMessage) -> bool {
            self.requests.send(message).is_ok()
        }

        fn relay(&self, message: RelayMessage) -> bool {
            self.relay.send(message).is_ok()
        }

        fn audit_text(&self, text: String) {
            let _ = self.audit.send(text);
        }
    }

    struct Endpoint {
        clipboard: RelayClipboard<TestSink>,
        backend: RelayClipboardBackend<TestSink>,
        requests: Receiver<ClipboardMessage>,
        relay: Receiver<RelayMessage>,
        audit: Receiver<String>,
    }

    impl Endpoint {
        fn new(side: RelaySide) -> Self {
            let (request_tx, requests) = channel();
            let (relay_tx, relay) = channel();
            let (audit_tx, audit) = channel();
            let clipboard = RelayClipboard::new(
                TestSink {
                    requests: request_tx,
                    relay: relay_tx,
                    audit: audit_tx,
                },
                side,
            );
            let backend = clipboard.backend();
            Self {
                clipboard,
                backend,
                requests,
                relay,
                audit,
            }
        }

        fn deferred(side: RelaySide) -> Self {
            let (request_tx, requests) = channel();
            let (relay_tx, relay) = channel();
            let (audit_tx, audit) = channel();
            let clipboard = RelayClipboard::deferred(
                TestSink {
                    requests: request_tx,
                    relay: relay_tx,
                    audit: audit_tx,
                },
                side,
            );
            let backend = clipboard.backend();
            Self {
                clipboard,
                backend,
                requests,
                relay,
                audit,
            }
        }

        fn next_relay(&self) -> RelayMessage {
            self.relay.try_recv().expect("expected relay message")
        }

        fn no_relay(&self) {
            assert!(self.relay.try_recv().is_err(), "unexpected relay message");
        }

        fn no_request(&self) {
            assert!(self.requests.try_recv().is_err(), "unexpected RDP message");
        }
    }

    fn image_formats() -> Vec<ClipboardFormat> {
        vec![ClipboardFormat::new(ClipboardFormatId::CF_DIB)]
    }

    fn file_formats() -> Vec<ClipboardFormat> {
        vec![
            ClipboardFormat::new(ClipboardFormatId::new(0xc123))
                .with_name(ClipboardFormatName::FILE_LIST),
        ]
    }

    fn expect_offer(message: RelayMessage) -> u64 {
        match message {
            RelayMessage::Offer { offer_id, .. } => offer_id,
            _ => panic!("expected ordinary offer"),
        }
    }

    fn expect_format_request(message: RelayMessage) -> u64 {
        match message {
            RelayMessage::FormatDataRequest { offer_id, .. } => offer_id,
            _ => panic!("expected format data request"),
        }
    }

    fn expect_format_response(message: RelayMessage) -> OwnedFormatDataResponse {
        match message {
            RelayMessage::FormatDataResponse { response, .. } => response,
            _ => panic!("expected format data response"),
        }
    }

    fn copy_image(source: &mut Endpoint, destination: &mut Endpoint, bytes: &[u8]) {
        source.backend.on_remote_copy(&image_formats());
        let offer_id = expect_offer(source.next_relay());
        destination.clipboard.handle(RelayMessage::Offer {
            offer_id,
            formats: image_formats(),
        });
        assert!(matches!(
            destination.requests.try_recv(),
            Ok(ClipboardMessage::SendInitiateCopy(_))
        ));

        destination
            .backend
            .on_format_data_request(FormatDataRequest {
                format: ClipboardFormatId::CF_DIB,
            });
        assert_eq!(expect_format_request(destination.next_relay()), offer_id);
        source.clipboard.handle(RelayMessage::FormatDataRequest {
            offer_id,
            request: FormatDataRequest {
                format: ClipboardFormatId::CF_DIB,
            },
        });
        assert!(matches!(
            source.requests.try_recv(),
            Ok(ClipboardMessage::SendInitiatePaste(
                ClipboardFormatId::CF_DIB
            ))
        ));

        source
            .backend
            .on_format_data_response(FormatDataResponse::new_data(bytes));
        let response = expect_format_response(source.next_relay());
        destination
            .clipboard
            .handle(RelayMessage::FormatDataResponse { offer_id, response });
        let Ok(ClipboardMessage::SendFormatData(response)) = destination.requests.try_recv() else {
            panic!("expected raw format data");
        };
        assert_eq!(response.data(), bytes);
    }

    #[test]
    fn binary_images_survive_both_directions() {
        let mut viewer = Endpoint::new(RelaySide::Viewer);
        let mut target = Endpoint::new(RelaySide::Target);
        let bytes = [0, 0xff, 0xfe, b'A', 0, 0x80, 0xc0, 0xaf];

        copy_image(&mut viewer, &mut target, &bytes);
        copy_image(&mut target, &mut viewer, &bytes);
    }

    #[test]
    fn viewer_text_is_audited_without_being_forwarded_twice() {
        let mut viewer = Endpoint::new(RelaySide::Viewer);
        let mut target = Endpoint::new(RelaySide::Target);
        let formats = vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)];
        viewer.backend.on_remote_copy(&formats);
        let offer_id = expect_offer(viewer.next_relay());
        target
            .clipboard
            .handle(RelayMessage::Offer { offer_id, formats });
        let _ = target.requests.try_recv();
        target.backend.on_format_data_request(FormatDataRequest {
            format: ClipboardFormatId::CF_UNICODETEXT,
        });
        let _ = target.next_relay();
        viewer.clipboard.handle(RelayMessage::FormatDataRequest {
            offer_id,
            request: FormatDataRequest {
                format: ClipboardFormatId::CF_UNICODETEXT,
            },
        });
        let _ = viewer.requests.try_recv();

        viewer
            .backend
            .on_format_data_response(FormatDataResponse::new_unicode_string("secret"));
        assert_eq!(viewer.audit.try_recv().ok().as_deref(), Some("secret"));
        let response = expect_format_response(viewer.next_relay());
        target
            .clipboard
            .handle(RelayMessage::FormatDataResponse { offer_id, response });
        assert!(matches!(
            target.requests.try_recv(),
            Ok(ClipboardMessage::SendFormatData(_))
        ));
        target.no_request();
        target.no_relay();
    }

    fn offer_files(source: &mut Endpoint, destination: &Endpoint, source_lock: u32) -> u64 {
        source.backend.on_remote_copy(&file_formats());
        assert!(matches!(
            source.requests.try_recv(),
            Ok(ClipboardMessage::SendInitiatePaste(_))
        ));
        source.no_relay();
        let files = vec![FileDescriptor::new("image.bin").with_file_size(1234)];
        source
            .backend
            .on_remote_file_list(&files, Some(source_lock));
        let RelayMessage::FileOffer {
            offer_id,
            files: offered,
            clip_data_id,
        } = source.next_relay()
        else {
            panic!("expected structured file offer");
        };
        assert_eq!(offered, files);
        assert_eq!(clip_data_id, Some(source_lock));
        destination.clipboard.handle(RelayMessage::FileOffer {
            offer_id,
            files,
            clip_data_id,
        });
        let Ok(ClipboardMessage::SendInitiateFileCopy(rebuilt)) = destination.requests.try_recv()
        else {
            panic!("expected SendInitiateFileCopy");
        };
        assert_eq!(
            rebuilt,
            vec![FileDescriptor::new("image.bin").with_file_size(1234)]
        );
        destination.no_request();
        source.no_relay();
        offer_id
    }

    #[test]
    fn file_offer_contains_metadata_but_no_file_contents() {
        let mut viewer = Endpoint::new(RelaySide::Viewer);
        let target = Endpoint::new(RelaySide::Target);
        offer_files(&mut viewer, &target, 41);
    }

    fn size_request(stream_id: u32, data_id: Option<u32>) -> FileContentsRequest {
        FileContentsRequest {
            stream_id,
            index: 0,
            flags: FileContentsFlags::SIZE,
            position: 0,
            requested_size: 8,
            data_id,
        }
    }

    fn range_request(stream_id: u32, data_id: Option<u32>, size: u32) -> FileContentsRequest {
        FileContentsRequest {
            stream_id,
            index: 0,
            flags: FileContentsFlags::RANGE,
            position: 0,
            requested_size: size,
            data_id,
        }
    }

    fn relay_file_request(source: &mut Endpoint, destination: &Endpoint, offer_id: u64) -> u32 {
        let RelayMessage::FileContentsRequest { request, .. } = source.next_relay() else {
            panic!("expected file request");
        };
        assert_ne!(request.stream_id, 0);
        destination
            .clipboard
            .handle(RelayMessage::FileContentsRequest {
                offer_id,
                request: request.clone(),
            });
        let Ok(ClipboardMessage::SendFileContentsRequest(forwarded)) =
            destination.requests.try_recv()
        else {
            panic!("expected forwarded file request");
        };
        assert_eq!(forwarded, request);
        request.stream_id
    }

    fn relay_file_response(
        source: &mut Endpoint,
        destination: &Endpoint,
        offer_id: u64,
        response: OwnedFileContentsResponse,
        original_stream_id: u32,
        expected: &[u8],
    ) {
        source.backend.on_file_contents_response(response);
        let RelayMessage::FileContentsResponse { response, .. } = source.next_relay() else {
            panic!("expected relayed file response");
        };
        destination
            .clipboard
            .handle(RelayMessage::FileContentsResponse { offer_id, response });
        let Ok(ClipboardMessage::SendFileContentsResponse(response)) =
            destination.requests.try_recv()
        else {
            panic!("expected restored file response");
        };
        assert_eq!(response.stream_id(), original_stream_id);
        assert_eq!(response.data(), expected);
        assert!(!response.is_error());
    }

    #[test]
    fn file_contents_are_on_demand_with_directional_stream_mapping() {
        let mut viewer = Endpoint::new(RelaySide::Viewer);
        let mut target = Endpoint::new(RelaySide::Target);
        let viewer_offer = offer_files(&mut viewer, &target, 41);

        target.backend.on_lock(LockDataId(90));
        target
            .backend
            .on_file_contents_request(size_request(7, Some(90)));
        let viewer_stream = relay_file_request(&mut target, &viewer, viewer_offer);
        assert_eq!(viewer_stream >> 31, 1);
        relay_file_response(
            &mut viewer,
            &target,
            viewer_offer,
            OwnedFileContentsResponse::new_size_response(viewer_stream, 1234),
            7,
            &1234_u64.to_le_bytes(),
        );

        target
            .backend
            .on_file_contents_request(range_request(8, Some(90), 1024));
        let viewer_stream = relay_file_request(&mut target, &viewer, viewer_offer);
        let bytes = [0, 0xff, 0x80, 1];
        relay_file_response(
            &mut viewer,
            &target,
            viewer_offer,
            OwnedFileContentsResponse::new_data_response(viewer_stream, bytes.to_vec()),
            8,
            &bytes,
        );

        let target_offer = offer_files(&mut target, &viewer, 52);
        viewer.backend.on_lock(LockDataId(91));
        viewer
            .backend
            .on_file_contents_request(size_request(7, Some(91)));
        let target_stream = relay_file_request(&mut viewer, &target, target_offer);
        assert_eq!(target_stream >> 31, 0);
        relay_file_response(
            &mut target,
            &viewer,
            target_offer,
            OwnedFileContentsResponse::new_size_response(target_stream, 99),
            7,
            &99_u64.to_le_bytes(),
        );

        viewer
            .backend
            .on_file_contents_response(OwnedFileContentsResponse::new_size_response(0xdead, 1));
        viewer.no_relay();
        target.clipboard.handle(RelayMessage::FileContentsResponse {
            offer_id: target_offer,
            response: OwnedFileContentsResponse::new_error(0xdead),
        });
        target.no_request();
    }

    #[test]
    fn parallel_file_chunks_can_finish_out_of_order() {
        let mut viewer = Endpoint::new(RelaySide::Viewer);
        let mut target = Endpoint::new(RelaySide::Target);
        let offer_id = offer_files(&mut viewer, &target, 41);
        target.backend.on_lock(LockDataId(90));
        let mut pending = Vec::new();

        for original_stream in 1..=32_u32 {
            target
                .backend
                .on_file_contents_request(range_request(original_stream, Some(90), 1));
            let RelayMessage::FileContentsRequest { request, .. } = target.next_relay() else {
                panic!("expected parallel range request");
            };
            let relay_stream = request.stream_id;
            viewer
                .clipboard
                .handle(RelayMessage::FileContentsRequest { offer_id, request });
            assert!(matches!(
                viewer.requests.try_recv(),
                Ok(ClipboardMessage::SendFileContentsRequest(_))
            ));
            pending.push((original_stream, relay_stream));
        }

        for (original_stream, relay_stream) in pending.into_iter().rev() {
            viewer
                .backend
                .on_file_contents_response(OwnedFileContentsResponse::new_data_response(
                    relay_stream,
                    vec![original_stream as u8],
                ));
            let RelayMessage::FileContentsResponse { response, .. } = viewer.next_relay() else {
                panic!("expected out-of-order range response");
            };
            target
                .clipboard
                .handle(RelayMessage::FileContentsResponse { offer_id, response });
            let Ok(ClipboardMessage::SendFileContentsResponse(response)) =
                target.requests.try_recv()
            else {
                panic!("expected restored out-of-order response");
            };
            assert!(!response.is_error());
            assert_eq!(response.stream_id(), original_stream);
            assert_eq!(response.data(), [original_stream as u8]);
        }
        target.no_relay();
        target.no_request();
        viewer.no_request();
    }

    #[test]
    fn range_requests_are_clamped_to_remaining_bytes_and_eof() {
        let mut viewer = Endpoint::new(RelaySide::Viewer);
        let mut target = Endpoint::new(RelaySide::Target);
        let offer_id = offer_files(&mut viewer, &target, 41);
        target.backend.on_lock(LockDataId(90));

        let mut final_chunk = range_request(8, Some(90), 4096);
        final_chunk.position = 1000;
        target.backend.on_file_contents_request(final_chunk);
        let RelayMessage::FileContentsRequest { request, .. } = target.next_relay() else {
            panic!("expected final range request");
        };
        let relay_stream = request.stream_id;
        viewer
            .clipboard
            .handle(RelayMessage::FileContentsRequest { offer_id, request });
        let Ok(ClipboardMessage::SendFileContentsRequest(forwarded)) = viewer.requests.try_recv()
        else {
            panic!("expected clamped range request");
        };
        assert_eq!(forwarded.requested_size, 234);
        viewer
            .backend
            .on_file_contents_response(OwnedFileContentsResponse::new_data_response(
                relay_stream,
                vec![0xa5; 234],
            ));
        let RelayMessage::FileContentsResponse { response, .. } = viewer.next_relay() else {
            panic!("expected final range response");
        };
        target
            .clipboard
            .handle(RelayMessage::FileContentsResponse { offer_id, response });
        let Ok(ClipboardMessage::SendFileContentsResponse(response)) = target.requests.try_recv()
        else {
            panic!("expected short final response");
        };
        assert!(!response.is_error());
        assert_eq!(response.stream_id(), 8);
        assert_eq!(response.data().len(), 234);

        let mut eof = range_request(9, Some(90), 4096);
        eof.position = 1234;
        target.backend.on_file_contents_request(eof);
        let RelayMessage::FileContentsRequest { request, .. } = target.next_relay() else {
            panic!("expected EOF range request");
        };
        viewer
            .clipboard
            .handle(RelayMessage::FileContentsRequest { offer_id, request });
        viewer.no_request();
        let RelayMessage::FileContentsResponse { response, .. } = viewer.next_relay() else {
            panic!("expected empty EOF response");
        };
        target
            .clipboard
            .handle(RelayMessage::FileContentsResponse { offer_id, response });
        let Ok(ClipboardMessage::SendFileContentsResponse(response)) = target.requests.try_recv()
        else {
            panic!("expected empty EOF response");
        };
        assert!(!response.is_error());
        assert_eq!(response.stream_id(), 9);
        assert!(response.data().is_empty());
    }

    #[test]
    fn a_mismatched_file_response_fails_the_original_request() {
        let mut viewer = Endpoint::new(RelaySide::Viewer);
        let mut target = Endpoint::new(RelaySide::Target);
        let offer_id = offer_files(&mut viewer, &target, 41);
        target.backend.on_lock(LockDataId(90));
        target
            .backend
            .on_file_contents_request(size_request(7, Some(90)));
        let relay_stream = relay_file_request(&mut target, &viewer, offer_id);

        target.clipboard.handle(RelayMessage::FileContentsResponse {
            offer_id: offer_id + 1,
            response: OwnedFileContentsResponse::new_size_response(relay_stream, 1234),
        });
        let Ok(ClipboardMessage::SendFileContentsResponse(response)) = target.requests.try_recv()
        else {
            panic!("expected the original request to fail");
        };
        assert!(response.is_error());
        assert_eq!(response.stream_id(), 7);
    }

    #[test]
    fn unlock_and_source_cleanup_invalidate_clip_data_ids() {
        let mut viewer = Endpoint::new(RelaySide::Viewer);
        let mut target = Endpoint::new(RelaySide::Target);
        let offer_id = offer_files(&mut viewer, &target, 41);
        target.backend.on_lock(LockDataId(90));

        viewer.backend.on_outgoing_locks_cleared(&[LockDataId(41)]);
        let RelayMessage::LocksCleared { locks } = viewer.next_relay() else {
            panic!("expected lock cleanup");
        };
        assert_eq!(locks, [(offer_id, 41)]);
        target
            .clipboard
            .handle(RelayMessage::LocksCleared { locks });
        target
            .backend
            .on_file_contents_request(size_request(11, Some(90)));
        let Ok(ClipboardMessage::SendFileContentsResponse(response)) = target.requests.try_recv()
        else {
            panic!("expected cleared lock error");
        };
        assert!(response.is_error());
        assert_eq!(response.stream_id(), 11);
        target.no_relay();

        target.backend.on_lock(LockDataId(91));
        target.backend.on_unlock(LockDataId(91));
        target
            .backend
            .on_file_contents_request(size_request(12, Some(91)));
        let Ok(ClipboardMessage::SendFileContentsResponse(response)) = target.requests.try_recv()
        else {
            panic!("expected unlocked ID error");
        };
        assert!(response.is_error());
        assert_eq!(response.stream_id(), 12);
        target.no_relay();
    }

    #[test]
    fn invalid_file_requests_and_responses_fail_without_forwarding() {
        let mut viewer = Endpoint::new(RelaySide::Viewer);
        let mut target = Endpoint::new(RelaySide::Target);
        let offer_id = offer_files(&mut viewer, &target, 41);
        target.backend.on_lock(LockDataId(90));

        target.backend.on_file_contents_request(range_request(
            9,
            Some(90),
            MAX_FILE_RANGE_BYTES + 1,
        ));
        let Ok(ClipboardMessage::SendFileContentsResponse(response)) = target.requests.try_recv()
        else {
            panic!("expected local range error");
        };
        assert!(response.is_error());
        assert_eq!(response.stream_id(), 9);
        target.no_relay();

        target
            .backend
            .on_file_contents_request(size_request(10, Some(90)));
        let stream = relay_file_request(&mut target, &viewer, offer_id);
        viewer
            .backend
            .on_file_contents_response(OwnedFileContentsResponse::new_data_response(
                stream,
                vec![1, 2, 3],
            ));
        let RelayMessage::FileContentsResponse { response, .. } = viewer.next_relay() else {
            panic!("expected relay response");
        };
        assert!(response.is_error(), "SIZE must contain exactly eight bytes");
        target
            .clipboard
            .handle(RelayMessage::FileContentsResponse { offer_id, response });
        let Ok(ClipboardMessage::SendFileContentsResponse(response)) = target.requests.try_recv()
        else {
            panic!("expected restored SIZE error");
        };
        assert!(response.is_error());
        assert_eq!(response.stream_id(), 10);
    }

    #[test]
    fn replacement_offer_fails_old_requests_and_drops_late_data() {
        let mut viewer = Endpoint::new(RelaySide::Viewer);
        let mut target = Endpoint::new(RelaySide::Target);
        viewer.backend.on_remote_copy(&image_formats());
        let first = expect_offer(viewer.next_relay());
        target.clipboard.handle(RelayMessage::Offer {
            offer_id: first,
            formats: image_formats(),
        });
        let _ = target.requests.try_recv();
        target.backend.on_format_data_request(FormatDataRequest {
            format: ClipboardFormatId::CF_DIB,
        });
        let _ = target.next_relay();
        viewer.clipboard.handle(RelayMessage::FormatDataRequest {
            offer_id: first,
            request: FormatDataRequest {
                format: ClipboardFormatId::CF_DIB,
            },
        });
        let _ = viewer.requests.try_recv();

        viewer.backend.on_remote_copy(&image_formats());
        let error = expect_format_response(viewer.next_relay());
        assert!(error.is_error());
        let second = expect_offer(viewer.next_relay());
        assert_ne!(first, second);
        target.clipboard.handle(RelayMessage::FormatDataResponse {
            offer_id: first,
            response: error,
        });
        let Ok(ClipboardMessage::SendFormatData(response)) = target.requests.try_recv() else {
            panic!("expected old request failure");
        };
        assert!(response.is_error());
        target.clipboard.handle(RelayMessage::Offer {
            offer_id: second,
            formats: image_formats(),
        });
        let _ = target.requests.try_recv();

        viewer
            .backend
            .on_format_data_response(FormatDataResponse::new_data(vec![0xff, 0, 0x80]));
        viewer.no_relay();

        target.backend.on_format_data_request(FormatDataRequest {
            format: ClipboardFormatId::CF_DIB,
        });
        let RelayMessage::FormatDataRequest {
            offer_id: new_offer,
            ..
        } = target.next_relay()
        else {
            panic!("expected new request");
        };
        assert_eq!(new_offer, second);
        target.clipboard.handle(RelayMessage::FormatDataResponse {
            offer_id: first,
            response: OwnedFormatDataResponse::new_data(vec![0x80]),
        });
        target.no_request();
    }

    #[test]
    fn replay_after_authentication_uses_the_latest_viewer_offer() {
        let mut viewer = Endpoint::new(RelaySide::Viewer);
        viewer.backend.on_remote_copy(&image_formats());
        let _ = expect_offer(viewer.next_relay());
        viewer
            .backend
            .on_remote_copy(&[ClipboardFormat::new(ClipboardFormatId::CF_DIBV5)]);
        let latest = expect_offer(viewer.next_relay());

        // The first copies happened before authorization and their relay messages were
        // dropped. connect_backend replays only the retained newest offer.
        viewer.clipboard.replay_remote_offer();
        let RelayMessage::Offer { offer_id, formats } = viewer.next_relay() else {
            panic!("expected replayed offer");
        };
        assert_eq!(offer_id, latest);
        assert_eq!(formats[0].id(), ClipboardFormatId::CF_DIBV5);
        viewer.no_relay();
    }

    #[test]
    fn deferred_files_initialize_empty_then_announce_on_ready() {
        let mut target = Endpoint::deferred(RelaySide::Target);
        let files = vec![FileDescriptor::new("large.bin").with_file_size(200 * 1024 * 1024)];
        target.clipboard.handle(RelayMessage::FileOffer {
            offer_id: 1,
            files: files.clone(),
            clip_data_id: Some(41),
        });
        target.no_request();

        target.backend.on_request_format_list();
        let Ok(ClipboardMessage::SendInitiateCopy(formats)) = target.requests.try_recv() else {
            panic!("expected an initialization-safe format list");
        };
        assert!(formats.is_empty());

        target.backend.on_ready();
        let Ok(ClipboardMessage::SendInitiateFileCopy(announced)) = target.requests.try_recv()
        else {
            panic!("expected the retained file offer after Ready");
        };
        assert_eq!(announced, files);

        target.backend.on_format_list_response(true);
        assert!(target.clipboard.acks().pending());
        target.backend.on_format_list_response(true);
        assert!(!target.clipboard.acks().pending());
    }

    #[test]
    fn native_format_lists_wait_for_ready_and_acknowledgement() {
        let mut target = Endpoint::deferred(RelaySide::Target);
        target.clipboard.handle(RelayMessage::Offer {
            offer_id: 1,
            formats: image_formats(),
        });
        target.clipboard.handle(RelayMessage::Offer {
            offer_id: 2,
            formats: vec![ClipboardFormat::new(ClipboardFormatId::CF_DIBV5)],
        });
        target.no_request();
        assert!(!target.clipboard.acks().pending());

        target.backend.on_ready();
        let Ok(ClipboardMessage::SendInitiateCopy(formats)) = target.requests.try_recv() else {
            panic!("expected the latest deferred offer");
        };
        assert_eq!(formats.len(), 1);
        assert_eq!(formats[0].id(), ClipboardFormatId::CF_DIBV5);
        assert!(target.clipboard.acks().pending());
        target.backend.on_format_list_response(true);
        assert!(!target.clipboard.acks().pending());
    }

    #[test]
    fn oversized_format_data_is_an_error_not_a_truncation() {
        let response = bounded_format_response_with_limit(
            FormatDataResponse::new_data(vec![0, 0xff, 0x80, 1]),
            3,
        );
        assert!(response.is_error());
        assert!(response.data().is_empty());

        let response = bounded_format_response_with_limit(
            FormatDataResponse::new_data(vec![0, 0xff, 0x80]),
            3,
        );
        assert_eq!(response.data(), [0, 0xff, 0x80]);
    }

    #[test]
    fn unavailable_offer_returns_an_error_response() {
        let mut target = Endpoint::new(RelaySide::Target);
        target.backend.on_format_data_request(FormatDataRequest {
            format: ClipboardFormatId::CF_DIB,
        });
        let Ok(ClipboardMessage::SendFormatData(response)) = target.requests.try_recv() else {
            panic!("expected format error");
        };
        assert!(response.is_error());
        target.no_relay();
    }
}
