//! Passive SFTP v3 observation. Forwarding never depends on this decoder.
use std::collections::HashMap;

use bytes::Bytes;
use russh_sftp::de;
use russh_sftp::extensions::HardlinkExtension;
use russh_sftp::protocol::{OpenFlags, Packet, VERSION};
use uuid::Uuid;
use warpgate_common::{TargetId, UserId};
use warpgate_core::logging::AuditEvent;

#[derive(Clone)]
/// Identity copied into completed events; handles and payloads are never logged.
pub(super) struct SftpAuditSubject {
    pub session_id: Uuid,
    pub user_id: UserId,
    pub username: String,
    pub target_id: TargetId,
    pub target_name: String,
    pub channel: u32,
}

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub packet: usize,
    pub pending: usize,
    // Includes closed handles still awaiting I/O replies.
    pub handles: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            packet: 256 * 1024,
            pending: 1024,
            handles: 256,
        }
    }
}

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Default)]
struct Framer {
    bytes: Vec<u8>,
}

impl Framer {
    fn next(&mut self, input: &mut &[u8], cap: usize) -> Result<Option<Bytes>> {
        loop {
            let needed = if self.bytes.len() < 4 {
                4
            } else {
                let header = self.bytes.get(..4).ok_or("missing packet length")?;
                let size =
                    u32::from_be_bytes(header.try_into().map_err(|_| "invalid packet length")?)
                        as usize;
                if size == 0 || size > cap {
                    return Err("invalid packet length");
                }
                size.checked_add(4).ok_or("invalid packet length")?
            };
            let n = (needed - self.bytes.len()).min(input.len());
            let (chunk, remaining) = input.split_at_checked(n).ok_or("invalid input length")?;
            self.bytes.extend_from_slice(chunk);
            *input = remaining;
            if self.bytes.len() == needed && needed > 4 {
                return Ok(Some(
                    Bytes::from(std::mem::take(&mut self.bytes)).slice(4..),
                ));
            }
            if self.bytes.len() < needed || input.is_empty() && needed > 4 {
                return Ok(None);
            }
        }
    }
}

enum Operation {
    Open(String, OpenFlags),
    Close(Option<String>, u64, u64),
    Remove(String, bool),
    Rename(String, String, bool),
    Mkdir(String, Option<u32>),
    Attrs(Option<String>, Option<u32>),
    Link(String, String, bool),
}

impl Operation {
    fn event(self, s: SftpAuditSubject, result_code: u32) -> AuditEvent {
        macro_rules! event {
            ($kind:ident { $($fields:tt)* }) => {
                AuditEvent::$kind {
                    session_id: s.session_id, user_id: s.user_id, username: s.username,
                    target_id: s.target_id, target_name: s.target_name, channel: s.channel,
                    result_code, $($fields)*
                }
            };
        }
        match self {
            Self::Open(path, flags) => event!(SftpFileOpened {
                path,
                flags: flags.bits()
            }),
            Self::Close(path, bytes_read, bytes_written) => event!(SftpFileClosed {
                path,
                bytes_read,
                bytes_written
            }),
            Self::Remove(path, directory) => event!(SftpPathRemoved { path, directory }),
            Self::Rename(path, new_path, posix) => event!(SftpPathRenamed {
                path,
                new_path,
                posix
            }),
            Self::Mkdir(path, mode) => event!(SftpDirCreated { path, mode }),
            Self::Attrs(path, mode) => event!(SftpAttrsChanged { path, mode }),
            Self::Link(path, target_path, symbolic) => event!(SftpLinkCreated {
                path,
                target_path,
                symbolic
            }),
        }
    }
}

enum Pending {
    Operation(Operation),
    OpenDir(String),
    Close(Option<u64>),
    Io {
        token: Option<u64>,
        read: bool,
        size: u64,
    },
    Ignore,
}

struct Handle {
    wire: Option<Vec<u8>>,
    path: String,
    directory: bool,
    read: u64,
    written: u64,
    close: Option<u32>,
}

pub(super) struct Decoder {
    subject: Option<SftpAuditSubject>,
    limits: Limits,
    client: Framer,
    server: Framer,
    initialized: bool,
    versioned: bool,
    disabled: bool,
    diagnostic: Option<&'static str>,
    pending: HashMap<u32, Pending>,
    handles: HashMap<u64, Handle>,
    next_token: u64,
}

impl Decoder {
    pub(super) fn new(subject: Option<SftpAuditSubject>, limits: Limits) -> Self {
        Self {
            subject,
            limits,
            client: Framer::default(),
            server: Framer::default(),
            initialized: false,
            versioned: false,
            disabled: false,
            diagnostic: None,
            pending: HashMap::new(),
            handles: HashMap::new(),
            next_token: 0,
        }
    }

    pub(super) fn bind_subject(&mut self, subject: SftpAuditSubject) {
        if self.subject.is_none() {
            self.subject = Some(subject);
        }
    }

    pub(super) const fn take_diagnostic(&mut self) -> Option<&'static str> {
        self.diagnostic.take()
    }

    pub(super) fn feed_client(&mut self, bytes: &[u8]) {
        self.feed(true, bytes);
    }

    pub(super) fn feed_server(&mut self, bytes: &[u8]) -> Vec<AuditEvent> {
        self.feed(false, bytes)
    }

    fn feed(&mut self, client: bool, mut bytes: &[u8]) -> Vec<AuditEvent> {
        // At most one event per pending request, even for coalesced input.
        let mut events = Vec::new();
        while !self.disabled && !bytes.is_empty() {
            let frame = if client {
                &mut self.client
            } else {
                &mut self.server
            };
            let result = frame.next(&mut bytes, self.limits.packet).and_then(|body| {
                let Some(mut body) = body else { return Ok(()) };
                let raw = body.clone();
                let packet = Packet::try_from(&mut body).map_err(|_| "malformed packet")?;
                if !body.is_empty() {
                    return Err("trailing packet data");
                }
                // Packet handles are lossy Strings in 2.1.1. Decode only that
                // handle after type/id again as bytes with the native deserializer.
                let wire = match &packet {
                    Packet::Close(_)
                    | Packet::Read(_)
                    | Packet::Write(_)
                    | Packet::FSetStat(_)
                    | Packet::Handle(_) => {
                        de::from_bytes(&mut raw.slice(5..)).map_err(|_| "malformed handle")?
                    }
                    _ => Vec::new(),
                };
                if client {
                    self.request(packet, &wire)
                } else {
                    self.reply(packet, wire, &mut events)
                }
            });
            if let Err(reason) = result {
                self.disable(Some(reason));
            }
        }
        events
    }

    pub(super) fn finish(&mut self) {
        if !self.disabled {
            let partial = !self.client.bytes.is_empty() || !self.server.bytes.is_empty();
            self.disable(partial.then_some("truncated stream"));
        }
    }

    fn disable(&mut self, reason: Option<&'static str>) {
        self.disabled = true;
        self.diagnostic = reason;
        self.client = Framer::default();
        self.server = Framer::default();
        self.pending.clear();
        self.handles.clear();
    }

    fn token(&self, wire: &[u8]) -> Option<u64> {
        self.handles
            .iter()
            .find_map(|(id, h)| (h.wire.as_deref() == Some(wire)).then_some(*id))
    }

    fn request(&mut self, packet: Packet, wire: &[u8]) -> Result<()> {
        if let Packet::Init(init) = packet {
            if self.initialized || init.version != VERSION {
                return Err("invalid INIT");
            }
            self.initialized = true;
            return Ok(());
        }
        if !self.initialized {
            return Err("missing INIT");
        }
        let id = packet.get_request_id();
        if self.pending.contains_key(&id) || self.pending.len() >= self.limits.pending {
            return Err("pending request limit or duplicate id");
        }
        let pending = match packet {
            Packet::Open(p) => Pending::Operation(Operation::Open(p.filename, p.pflags)),
            Packet::OpenDir(p) => Pending::OpenDir(p.path),
            Packet::Close(_) => Pending::Close(self.token(wire)),
            Packet::Read(p) => Pending::Io {
                token: self.token(wire),
                read: true,
                size: p.len.into(),
            },
            Packet::Write(p) => Pending::Io {
                token: self.token(wire),
                read: false,
                size: p.data.len() as u64,
            },
            Packet::Remove(p) => Pending::Operation(Operation::Remove(p.filename, false)),
            Packet::RmDir(p) => Pending::Operation(Operation::Remove(p.path, true)),
            Packet::Rename(p) => Pending::Operation(Operation::Rename(p.oldpath, p.newpath, false)),
            Packet::MkDir(p) => Pending::Operation(Operation::Mkdir(p.path, p.attrs.permissions)),
            Packet::SetStat(p) => {
                Pending::Operation(Operation::Attrs(Some(p.path), p.attrs.permissions))
            }
            Packet::FSetStat(p) => Pending::Operation(Operation::Attrs(
                self.token(wire)
                    .map(|token| {
                        self.handles
                            .get(&token)
                            .map(|handle| handle.path.clone())
                            .ok_or("missing handle")
                    })
                    .transpose()?,
                p.attrs.permissions,
            )),
            // russh-sftp uses the v3 order: linkpath, then targetpath.
            Packet::Symlink(p) => {
                Pending::Operation(Operation::Link(p.linkpath, p.targetpath, true))
            }
            Packet::Extended(p) => {
                let mut data = Bytes::from(p.data);
                let operation = match p.request.as_str() {
                    "posix-rename@openssh.com" => {
                        // No typed posix-rename payload is provided in 2.1.1.
                        let (old, new) =
                            de::from_bytes(&mut data).map_err(|_| "malformed rename")?;
                        Operation::Rename(old, new, true)
                    }
                    "hardlink@openssh.com" => {
                        let p: HardlinkExtension =
                            de::from_bytes(&mut data).map_err(|_| "malformed hardlink")?;
                        Operation::Link(p.newpath, p.oldpath, false)
                    }
                    _ => {
                        self.pending.insert(id, Pending::Ignore);
                        return Ok(());
                    }
                };
                if !data.is_empty() {
                    return Err("trailing extension data");
                }
                Pending::Operation(operation)
            }
            Packet::Lstat(_)
            | Packet::Fstat(_)
            | Packet::ReadDir(_)
            | Packet::RealPath(_)
            | Packet::Stat(_)
            | Packet::ReadLink(_) => Pending::Ignore,
            _ => return Err("unexpected client packet"),
        };
        self.pending.insert(id, pending);
        Ok(())
    }

    fn reply(&mut self, packet: Packet, wire: Vec<u8>, events: &mut Vec<AuditEvent>) -> Result<()> {
        if let Packet::Version(p) = packet {
            if self.versioned || p.version != VERSION {
                return Err("invalid VERSION");
            }
            self.versioned = true;
            return Ok(());
        }
        if !self.versioned {
            return Err("missing VERSION");
        }
        let (id, code) = match &packet {
            Packet::Status(p) => (p.id, p.status_code as u32),
            Packet::Handle(p) => (p.id, 0),
            Packet::Data(p) => (p.id, 0),
            Packet::Name(p) => (p.id, 0),
            Packet::Attrs(p) => (p.id, 0),
            Packet::ExtendedReply(p) => (p.id, 0),
            _ => return Err("unexpected server packet"),
        };
        let Some(pending) = self.pending.remove(&id) else {
            return Ok(());
        };
        let subject = self.subject.clone().ok_or("unbound reply")?;
        match (pending, packet) {
            (Pending::Operation(op @ Operation::Open(..)), Packet::Handle(_)) => {
                let Operation::Open(ref path, _) = op else {
                    unreachable!()
                };
                self.add_handle(wire, path.clone(), false)?;
                events.push(op.event(subject, 0));
            }
            (Pending::OpenDir(path), Packet::Handle(_)) => self.add_handle(wire, path, true)?,
            (Pending::Operation(op), Packet::Status(_)) => {
                if matches!(op, Operation::Open(..)) && code == 0 {
                    return Err("OPEN requires HANDLE");
                }
                events.push(op.event(subject, code));
            }
            (Pending::OpenDir(_), Packet::Status(_)) if code != 0 => {}
            (Pending::Close(token), Packet::Status(_)) => {
                if let Some(token) = token {
                    let h = self.handles.get_mut(&token).ok_or("missing handle")?;
                    if h.close.replace(code).is_some() {
                        return Err("duplicate CLOSE");
                    }
                    if code == 0 {
                        h.wire = None;
                    }
                    self.complete_close(token, events)?;
                } else {
                    events.push(Operation::Close(None, 0, 0).event(subject, code));
                }
            }
            (Pending::Io { token, read, size }, packet) => {
                let count = match packet {
                    Packet::Data(p) if read && p.data.len() as u64 <= size => p.data.len() as u64,
                    Packet::Status(_) if !read || code != 0 => {
                        if code == 0 {
                            size
                        } else {
                            0
                        }
                    }
                    _ => return Err("unexpected I/O reply"),
                };
                if let Some(token) = token {
                    let h = self.handles.get_mut(&token).ok_or("missing handle")?;
                    let counter = if read { &mut h.read } else { &mut h.written };
                    *counter = counter.checked_add(count).ok_or("byte counter overflow")?;
                    self.complete_close(token, events)?;
                }
            }
            (Pending::Ignore, _) => {}
            _ => return Err("unexpected reply type"),
        }
        Ok(())
    }

    fn add_handle(&mut self, wire: Vec<u8>, path: String, directory: bool) -> Result<()> {
        if self.handles.len() >= self.limits.handles || self.token(&wire).is_some() {
            return Err("handle limit or duplicate handle");
        }
        self.next_token = self
            .next_token
            .checked_add(1)
            .ok_or("handle counter overflow")?;
        self.handles.insert(
            self.next_token,
            Handle {
                wire: Some(wire),
                path,
                directory,
                read: 0,
                written: 0,
                close: None,
            },
        );
        Ok(())
    }

    fn complete_close(&mut self, token: u64, events: &mut Vec<AuditEvent>) -> Result<()> {
        if self
            .pending
            .values()
            .any(|p| matches!(p, Pending::Io { token: Some(t), .. } if *t == token))
        {
            return Ok(());
        }
        let h = self.handles.get_mut(&token).ok_or("missing handle")?;
        if let Some(code) = h.close.take() {
            let outcome = (!h.directory).then(|| (h.path.clone(), h.read, h.written));
            if code == 0 {
                self.handles.remove(&token);
            }
            if let Some((path, read, written)) = outcome {
                let subject = self.subject.clone().ok_or("unbound reply")?;
                events.push(Operation::Close(Some(path), read, written).event(subject, code));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(crate) fn subject() -> SftpAuditSubject {
        SftpAuditSubject {
            session_id: Uuid::from_u128(1),
            user_id: UserId(Uuid::from_u128(2)),
            username: "alice".into(),
            target_id: TargetId(Uuid::from_u128(3)),
            target_name: "files".into(),
            channel: 7,
        }
    }

    fn n(value: u32) -> Vec<u8> {
        value.to_be_bytes().to_vec()
    }
    fn s(value: &[u8]) -> Vec<u8> {
        [n(value.len() as u32), value.to_vec()].concat()
    }
    pub(crate) fn req(kind: u8, id: u32, fields: &[Vec<u8>]) -> Vec<u8> {
        let body = [vec![kind], n(id), fields.concat()].concat();
        [n(body.len() as u32), body].concat()
    }
    fn open(id: u32, path: &[u8]) -> Vec<u8> {
        req(3, id, &[s(path), n(0x3f), n(0)])
    }
    fn handle(id: u32, value: &[u8]) -> Vec<u8> {
        req(102, id, &[s(value)])
    }
    pub(crate) fn status(id: u32, code: u32) -> Vec<u8> {
        req(101, id, &[n(code), s(b""), s(b"")])
    }
    fn io(kind: u8, id: u32, handle: &[u8], data: Vec<u8>) -> Vec<u8> {
        req(kind, id, &[s(handle), vec![0; 8], data])
    }
    fn ready(limits: Limits) -> Decoder {
        let mut d = Decoder::new(Some(subject()), limits);
        d.feed_client(&req(1, 3, &[]));
        assert!(d.feed_server(&req(2, 3, &[])).is_empty());
        d
    }

    #[test]
    fn operations_match_reordered_success_and_error_replies() {
        use super::super::channel_registry::tests::Capture;
        for code in [0, 3] {
            let capture = Capture::default();
            let _guard = tracing::subscriber::set_default(capture.clone());
            let mut d = ready(Limits::default());
            d.feed_client(&open(1, b"/file"));
            for event in d.feed_server(&handle(1, b"\xff")) {
                event.emit();
            }
            let mode = [n(4), n(0o640)].concat();
            let posix = s(b"posix-rename@openssh.com");
            let hardlink = s(b"hardlink@openssh.com");
            for request in [
                req(13, 10, &[s(b"/file")]),
                req(15, 11, &[s(b"/dir")]),
                req(18, 12, &[s(b"old"), s(b"new")]),
                req(200, 13, &[posix, s(b"old"), s(b"new")]),
                req(14, 14, &[s(b"/dir"), mode.clone()]),
                req(9, 15, &[s(b"/file"), mode.clone()]),
                req(10, 16, &[s(b"\xff"), mode]),
                req(20, 17, &[s(b"link"), s(b"target")]),
                req(200, 18, &[hardlink, s(b"target"), s(b"link")]),
                open(19, b"denied"),
            ] {
                d.feed_client(&request);
            }
            let replies = [
                status(19, 3),
                (10..=18).rev().flat_map(|id| status(id, code)).collect(),
            ]
            .concat();
            for event in d.feed_server(&replies) {
                event.emit();
            }
            capture.assert_fields(&[
                "_type=SftpFileOpened1 path=/file flags=63 result_code=0 read=true write=true append=true create=true truncate=true exclusive=true",
                "_type=SftpFileOpened1 path=denied flags=63 result_code=3",
                "_type=SftpLinkCreated1 symbolic=false path=link target_path=target result_code=$",
                "_type=SftpLinkCreated1 symbolic=true path=link target_path=target result_code=$",
                "_type=SftpAttrsChanged1 path=/file mode=416 result_code=$",
                "_type=SftpAttrsChanged1 path=/file mode=416 result_code=$",
                "_type=SftpDirCreated1 path=/dir mode=416 result_code=$",
                "_type=SftpPathRenamed1 posix=true path=old new_path=new result_code=$",
                "_type=SftpPathRenamed1 posix=false path=old new_path=new result_code=$",
                "_type=SftpPathRemoved1 directory=true path=/dir result_code=$",
                "_type=SftpPathRemoved1 directory=false path=/file result_code=$",
            ], code);
            assert!(!d.disabled);
        }
    }

    fn check_close(events: Vec<AuditEvent>, expected: (&str, u64, u64, u32)) {
        assert!(
            matches!(events.as_slice(), [AuditEvent::SftpFileClosed { path, bytes_read, bytes_written, result_code, .. }]
            if (path.as_deref().unwrap(), *bytes_read, *bytes_written, *result_code) == expected)
        );
    }

    #[test]
    fn binary_handles_keep_independent_counters_during_close_retry_and_reuse() {
        let mut d = ready(Limits::default());
        d.feed_client(&open(1, b"old"));
        d.feed_server(&handle(1, b"\xff"));
        d.feed_client(&open(20, b"independent"));
        d.feed_server(&handle(20, b"\xfe"));
        for (kind, id, wire, data) in [
            (5, 21, b"\xfe", n(50)),
            (6, 22, b"\xfe", s(b"ok")),
            (5, 2, b"\xff", n(100)),
            (6, 3, b"\xff", s(b"written")),
            (6, 4, b"\xff", s(b"failed")),
        ] {
            d.feed_client(&io(kind, id, wire, data));
        }
        d.feed_client(&[req(4, 23, &[s(b"\xfe")]), req(4, 5, &[s(b"\xff")])].concat());
        assert!(d.feed_server(&status(23, 0)).is_empty());
        assert!(d.feed_server(&status(5, 4)).is_empty());
        let events =
            d.feed_server(&[status(4, 3), req(103, 2, &[s(b"abc")]), status(3, 0)].concat());
        check_close(events, ("old", 3, 7, 4));
        d.feed_client(&[io(5, 6, b"\xff", n(100)), req(4, 7, &[s(b"\xff")])].concat());
        assert!(d.feed_server(&status(7, 0)).is_empty());
        d.feed_client(&open(8, b"new"));
        d.feed_server(&handle(8, b"\xff"));
        let events = d.feed_server(&req(103, 6, &[s(b"more")]));
        check_close(events, ("old", 7, 7, 0));
        let events = d.feed_server(&[status(22, 0), req(103, 21, &[s(b"separate")])].concat());
        check_close(events, ("independent", 8, 2, 0));
        assert!(!d.disabled);
        assert_eq!(d.handles.len(), 1);
        d.finish();
        assert!(d.handles.is_empty());
    }

    #[test]
    fn framing_ignored_operations_and_channel_limits() {
        let traffic = [
            req(1, 3, &[]),
            req(11, 1, &[s(b"dir")]),
            req(200, 2, &[s(b"unknown"), vec![255; 5]]),
        ]
        .concat();
        for boundary in 0..=traffic.len() {
            let mut d = Decoder::new(Some(subject()), Limits::default());
            d.feed_client(&traffic[..boundary]);
            d.feed_client(&traffic[boundary..]);
            let replies = [req(2, 3, &[]), handle(1, b"dir"), status(2, 8)].concat();
            for byte in replies {
                assert!(d.feed_server(&[byte]).is_empty());
            }
            d.feed_client(&[req(4, 3, &[s(b"dir")]), req(17, 4, &[s(b"path")])].concat());
            assert!(
                d.feed_server(&[status(3, 0), req(105, 4, &[n(0)])].concat())
                    .is_empty()
            );
            assert!(!d.disabled);
        }
        for (packet, pending, input) in [
            (256, 10, n(0)),
            (8, 10, n(9)),
            (256, 0, open(1, b"file")),
            (256, 10, req(3, 1, &[n(999)])),
        ] {
            let mut d = ready(Limits::default());
            d.limits.packet = packet;
            d.limits.pending = pending;
            d.feed_client(&input);
            assert!(d.disabled && d.pending.is_empty() && d.handles.is_empty());
            assert!(d.take_diagnostic().is_some());
            d.feed_client(&open(2, b"ignored"));
            assert!(d.feed_server(&status(2, 0)).is_empty());
            assert!(d.take_diagnostic().is_none());
        }
        let mut d = ready(Limits::default());
        d.limits.handles = 0;
        d.feed_client(&open(1, b"file"));
        assert!(d.feed_server(&handle(1, b"\xff")).is_empty());
        assert!(d.disabled && d.handles.is_empty());
    }
}
