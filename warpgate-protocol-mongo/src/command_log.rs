//! Audit logging of the commands a client sends through a MongoDB session.
//!
//! Every client message is logged as one INFO line inside the session span,
//! the way the PostgreSQL protocol logs `Query`: command name, database,
//! collection and the command itself rendered as compact (relaxed) Extended
//! JSON, including OP_MSG document sequences (kind 1 sections such as the
//! `documents` of a bulk insert). Lines are capped at about 4 KiB and
//! credentials are replaced by `***`.
//!
//! The listener's `mongo.command_log` setting ([`CommandLogMode`]) picks how
//! much is logged:
//! - `full` (default): every command gets its own line, like PostgreSQL. Every
//!   log line is also a row in the database log table, so bulk traffic costs
//!   throughput and database space.
//! - `sampled`: each session logs commands individually up to a budget (a
//!   burst of [`LOG_BURST`], then [`LOG_RATE_PER_SEC`] per second); commands
//!   over the budget are only accounted for, by name and count, in a
//!   `Mongo commands not logged individually` line at most once per
//!   [`SUMMARY_INTERVAL`] and when the session ends.
//! - `off`: no command is logged.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use mongowire::MessageBody;
use mongowire::messages::OpMsg;
use tracing::info;
use warpgate_common::CommandLogMode;
use wirebson::{RawBsonRef, RawDocument};

/// Approximate maximum length of the rendered command.
const MAX_BODY_BYTES: usize = 4096;
/// Strings longer than this are cut with `…(N bytes)`.
const MAX_STRING_BYTES: usize = 256;
/// Documents nested deeper than this are elided.
const MAX_DEPTH: usize = 32;

/// `sampled` mode: commands logged individually at the start of a session...
const LOG_BURST: f64 = 20.0;
/// ...and per second after that.
const LOG_RATE_PER_SEC: f64 = 5.0;
const SUMMARY_INTERVAL: Duration = Duration::from_secs(1);
/// Distinct command names listed in a summary; the rest are counted as `…`.
const MAX_SUMMARY_NAMES: usize = 32;
/// Command names come from the client; longer ones are cut in a summary.
const MAX_SUMMARY_NAME_CHARS: usize = 64;

pub const MASK: &str = "\"***\"";

/// Top-level fields that are driver/session plumbing, not part of what the
/// user asked for. `$clusterTime` also carries a signature hash.
const SKIPPED_FIELDS: &[&str] = &["$db", "lsid", "$clusterTime"];

/// Commands that authenticate or manage credentials: in these, any field
/// whose name mentions a key is a secret too (`key`, `nonce`, `payload`...).
const CREDENTIAL_COMMANDS: &[&str] = &[
    "saslstart",
    "saslcontinue",
    "authenticate",
    "createuser",
    "updateuser",
    "copydbsaslstart",
    "copydbgetnonce",
    "copydb",
    "setparameter",
    "getnonce",
    "logout",
    "rotatecertificates",
];

/// Something to log.
enum LogLine<'a> {
    Command(&'a MessageBody),
    /// Commands over the logging budget: total and `name×count, ...`.
    Suppressed {
        count: u64,
        commands: &'a str,
    },
}

fn log_line(line: LogLine<'_>) {
    match line {
        LogLine::Command(body) => log_command(body),
        LogLine::Suppressed { count, commands } => info!(
            count,
            commands = %commands,
            "Mongo commands not logged individually (logging rate limit)"
        ),
    }
}

#[derive(Debug)]
struct Budget {
    tokens: f64,
    last_refill: Option<Instant>,
    suppressed: Vec<(String, u64)>,
    suppressed_other: u64,
    suppressed_total: u64,
    suppressed_since: Option<Instant>,
}

impl Budget {
    fn new() -> Self {
        Self {
            tokens: LOG_BURST,
            last_refill: None,
            suppressed: Vec::new(),
            suppressed_other: 0,
            suppressed_total: 0,
            suppressed_since: None,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        if let Some(last) = self.last_refill {
            let elapsed = now.saturating_duration_since(last).as_secs_f64();
            self.tokens = (self.tokens + elapsed * LOG_RATE_PER_SEC).min(LOG_BURST);
        }
        self.last_refill = Some(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn suppress(&mut self, name: String, now: Instant) {
        self.suppressed_total += 1;
        self.suppressed_since.get_or_insert(now);
        if let Some(entry) = self.suppressed.iter_mut().find(|(n, _)| *n == name) {
            entry.1 += 1;
        } else if self.suppressed.len() < MAX_SUMMARY_NAMES {
            self.suppressed.push((name, 1));
        } else {
            self.suppressed_other += 1;
        }
    }

    /// Emits the pending summary if it is due (or `force`d).
    fn flush(&mut self, now: Instant, force: bool, emit: &mut dyn FnMut(LogLine<'_>)) {
        let Some(since) = self.suppressed_since else {
            return;
        };
        if !force && now.saturating_duration_since(since) < SUMMARY_INTERVAL {
            return;
        }
        let mut commands = String::new();
        for (i, (name, count)) in self.suppressed.iter().enumerate() {
            if i > 0 {
                commands.push_str(", ");
            }
            let _ = write!(commands, "{name}×{count}");
        }
        if self.suppressed_other > 0 {
            let _ = write!(commands, ", …×{}", self.suppressed_other);
        }
        emit(LogLine::Suppressed {
            count: self.suppressed_total,
            commands: &commands,
        });
        self.suppressed.clear();
        self.suppressed_other = 0;
        self.suppressed_total = 0;
        self.suppressed_since = None;
    }
}

/// Logs the commands of one session.
pub struct CommandLogger {
    mode: CommandLogMode,
    budget: Budget,
}

impl CommandLogger {
    pub fn new(mode: CommandLogMode) -> Self {
        Self {
            mode,
            budget: Budget::new(),
        }
    }

    /// Logs one client->target message.
    pub fn log(&mut self, body: &MessageBody) {
        self.log_with(body, Instant::now(), &mut log_line);
    }

    fn log_with(&mut self, body: &MessageBody, now: Instant, emit: &mut dyn FnMut(LogLine<'_>)) {
        match self.mode {
            CommandLogMode::Off => {}
            CommandLogMode::Full => emit(LogLine::Command(body)),
            CommandLogMode::Sampled => {
                self.budget.flush(now, false, emit);
                if self.budget.take(now) {
                    emit(LogLine::Command(body));
                } else {
                    self.budget.suppress(command_name(body), now);
                }
            }
        }
    }
}

impl Drop for CommandLogger {
    /// The session is over, however it ended: account for what is left.
    fn drop(&mut self) {
        self.budget.flush(Instant::now(), true, &mut log_line);
    }
}

fn command_name(body: &MessageBody) -> String {
    let command = match body {
        MessageBody::Msg(msg) => msg.document().command(),
        MessageBody::Query(query) => query.query.command(),
        MessageBody::Compressed(_) | MessageBody::Reply(_) => Ok(""),
    };
    command
        .unwrap_or_default()
        .chars()
        .take(MAX_SUMMARY_NAME_CHARS)
        .collect()
}

fn log_command(body: &MessageBody) {
    match body {
        MessageBody::Msg(msg) => {
            let Some(entry) = describe_msg(msg) else {
                info!("Mongo command (unparseable OP_MSG)");
                return;
            };
            info!(
                command = %entry.command,
                db = %entry.db,
                collection = %entry.collection,
                body = %entry.body,
                "Mongo command"
            );
        }
        MessageBody::Query(query) => {
            let rules = Rules::for_command(query.query.command().unwrap_or_default());
            let mut writer = Writer::new();
            writer.document(&query.query, &rules, 0, true);
            info!(
                command = %query.query.command().unwrap_or_default(),
                namespace = %query.full_collection_name,
                body = %writer.finish(),
                "Mongo OP_QUERY"
            );
        }
        // Compressed messages are refused before they get here.
        MessageBody::Compressed(_) | MessageBody::Reply(_) => {}
    }
}

struct Entry {
    command: String,
    db: String,
    collection: String,
    body: String,
}

fn describe_msg(msg: &OpMsg) -> Option<Entry> {
    let doc = msg.document();
    let command = doc.command().ok()?.to_owned();
    let db = match doc.get("$db") {
        Ok(Some(RawBsonRef::String(db))) => db.to_owned(),
        _ => String::new(),
    };
    // find/insert/update/delete/aggregate/count/distinct/createIndexes...
    // name the collection as the value of the command field
    let collection = match doc.get(&command) {
        Ok(Some(RawBsonRef::String(collection))) => truncate(collection),
        _ => String::new(),
    };
    let rules = Rules::for_command(&command);
    let mut writer = Writer::new();
    writer.open_document_with_sequences(doc, msg, &rules);
    Some(Entry {
        command,
        db,
        collection,
        body: writer.finish(),
    })
}

struct Rules {
    credential_command: bool,
}

impl Rules {
    fn for_command(command: &str) -> Self {
        let lower = command.to_ascii_lowercase();
        Self {
            credential_command: CREDENTIAL_COMMANDS.contains(&lower.as_str()),
        }
    }

    fn is_secret(&self, field: &str) -> bool {
        let lower = field.to_ascii_lowercase();
        if lower.contains("password")
            || lower.contains("pwd")
            || lower.contains("secret")
            || lower == "speculativeauthenticate"
        {
            return true;
        }
        self.credential_command
            && (lower.contains("key")
                || lower == "payload"
                || lower == "nonce"
                || lower.contains("token"))
    }
}

struct Writer {
    out: String,
    truncated: bool,
}

impl Writer {
    fn new() -> Self {
        Self {
            out: String::new(),
            truncated: false,
        }
    }

    fn full(&mut self) -> bool {
        if self.out.len() >= MAX_BODY_BYTES {
            self.truncated = true;
        }
        self.truncated
    }

    fn finish(mut self) -> String {
        if self.truncated {
            let mut cut = MAX_BODY_BYTES.min(self.out.len());
            while !self.out.is_char_boundary(cut) {
                cut -= 1;
            }
            self.out.truncate(cut);
            self.out.push_str("…(truncated)");
        }
        self.out
    }

    fn open_document_with_sequences(&mut self, doc: &RawDocument, msg: &OpMsg, rules: &Rules) {
        self.out.push('{');
        let mut first = self.fields(doc, rules, 0, true);
        for sequence in &msg.sections.sequences {
            if self.full() {
                return;
            }
            if !first {
                self.out.push_str(", ");
            }
            first = false;
            self.string(&sequence.identifier);
            let _ = write!(self.out, ": /* {} docs */ [", sequence.documents.len());
            for (i, item) in sequence.documents.iter().enumerate() {
                if self.full() {
                    return;
                }
                if i > 0 {
                    self.out.push_str(", ");
                }
                self.document(item, rules, 1, false);
            }
            self.out.push(']');
        }
        self.out.push('}');
    }

    fn document(&mut self, doc: &RawDocument, rules: &Rules, depth: usize, top: bool) {
        self.out.push('{');
        self.fields(doc, rules, depth, top);
        self.out.push('}');
    }

    /// Writes the fields of `doc` without braces; returns whether none were
    /// written.
    fn fields(&mut self, doc: &RawDocument, rules: &Rules, depth: usize, top: bool) -> bool {
        if depth >= MAX_DEPTH {
            self.out.push('…');
            return false;
        }
        let mut first = true;
        for field in doc.fields() {
            if self.full() {
                return first;
            }
            let Ok((name, value)) = field else {
                self.out.push_str("<invalid BSON>");
                return first;
            };
            if top && SKIPPED_FIELDS.contains(&name) {
                continue;
            }
            if !first {
                self.out.push_str(", ");
            }
            first = false;
            self.string(name);
            self.out.push_str(": ");
            if rules.is_secret(name) {
                self.out.push_str(MASK);
            } else {
                self.value(&value, rules, depth + 1);
            }
        }
        first
    }

    fn array(&mut self, items: &RawDocument, rules: &Rules, depth: usize) {
        self.out.push('[');
        if depth >= MAX_DEPTH {
            self.out.push('…');
        } else {
            for (i, field) in items.fields().enumerate() {
                if self.full() {
                    break;
                }
                let Ok((_, value)) = field else {
                    self.out.push_str("<invalid BSON>");
                    break;
                };
                if i > 0 {
                    self.out.push_str(", ");
                }
                self.value(&value, rules, depth + 1);
            }
        }
        self.out.push(']');
    }

    fn value(&mut self, value: &RawBsonRef<'_>, rules: &Rules, depth: usize) {
        match value {
            RawBsonRef::Double(v) if v.is_finite() => {
                if v.fract() == 0.0 && v.abs() < 1e15 {
                    let _ = write!(self.out, "{v:.1}");
                } else {
                    let _ = write!(self.out, "{v}");
                }
            }
            RawBsonRef::Double(v) => {
                let _ = write!(self.out, "{{\"$numberDouble\": \"{v}\"}}");
            }
            RawBsonRef::String(s) => self.string(s),
            RawBsonRef::Document(doc) => self.document(doc, rules, depth, false),
            RawBsonRef::Array(array) => {
                // a BSON array is a document keyed "0", "1", ...
                match RawDocument::from_bytes(array.clone().into_bytes()) {
                    Ok(items) => self.array(&items, rules, depth),
                    Err(_) => self.out.push_str("<invalid BSON>"),
                }
            }
            RawBsonRef::Binary(binary) => {
                let _ = write!(
                    self.out,
                    "{{\"$binary\": {{\"bytes\": {}, \"subType\": \"{:02x}\"}}}}",
                    binary.bytes.len(),
                    binary.subtype.to_u8()
                );
            }
            RawBsonRef::Undefined => self.out.push_str("{\"$undefined\": true}"),
            RawBsonRef::ObjectId(oid) => {
                let _ = write!(self.out, "{{\"$oid\": \"{}\"}}", oid.to_hex());
            }
            RawBsonRef::Bool(b) => {
                let _ = write!(self.out, "{b}");
            }
            RawBsonRef::DateTime(ms) => {
                let _ = write!(self.out, "{{\"$date\": {{\"$numberLong\": \"{ms}\"}}}}");
            }
            RawBsonRef::Null => self.out.push_str("null"),
            RawBsonRef::Regex(regex) => {
                self.out.push_str("{\"$regularExpression\": {\"pattern\": ");
                self.string(&regex.pattern);
                self.out.push_str(", \"options\": ");
                self.string(&regex.options);
                self.out.push_str("}}");
            }
            RawBsonRef::DbPointer(pointer) => {
                self.out.push_str("{\"$dbPointer\": {\"$ref\": ");
                self.string(&pointer.namespace);
                let _ = write!(
                    self.out,
                    ", \"$id\": {{\"$oid\": \"{}\"}}}}}}",
                    pointer.id.to_hex()
                );
            }
            RawBsonRef::JavaScript(code) => {
                self.out.push_str("{\"$code\": ");
                self.string(code);
                self.out.push('}');
            }
            RawBsonRef::Symbol(symbol) => {
                self.out.push_str("{\"$symbol\": ");
                self.string(symbol);
                self.out.push('}');
            }
            RawBsonRef::JavaScriptScope { code, scope } => {
                self.out.push_str("{\"$code\": ");
                self.string(code);
                self.out.push_str(", \"$scope\": ");
                self.document(scope, rules, depth, false);
                self.out.push('}');
            }
            RawBsonRef::Int32(v) => {
                let _ = write!(self.out, "{v}");
            }
            RawBsonRef::Timestamp(ts) => {
                let _ = write!(
                    self.out,
                    "{{\"$timestamp\": {{\"t\": {}, \"i\": {}}}}}",
                    ts.seconds, ts.increment
                );
            }
            RawBsonRef::Int64(v) => {
                let _ = write!(self.out, "{v}");
            }
            RawBsonRef::Decimal128(d) => {
                self.out.push_str("{\"$numberDecimal\": \"0x");
                for b in d.to_le_bytes().iter().rev() {
                    let _ = write!(self.out, "{b:02x}");
                }
                self.out.push_str("\"}");
            }
            RawBsonRef::MinKey => self.out.push_str("{\"$minKey\": 1}"),
            RawBsonRef::MaxKey => self.out.push_str("{\"$maxKey\": 1}"),
        }
    }

    fn string(&mut self, s: &str) {
        self.out.push('"');
        let shown = if s.len() > MAX_STRING_BYTES {
            let mut cut = MAX_STRING_BYTES;
            while !s.is_char_boundary(cut) {
                cut -= 1;
            }
            s.get(..cut).unwrap_or_default()
        } else {
            s
        };
        for c in shown.chars() {
            match c {
                '"' => self.out.push_str("\\\""),
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.out, "\\u{:04x}", c as u32);
                }
                c => self.out.push(c),
            }
        }
        if shown.len() < s.len() {
            let _ = write!(self.out, "…({} bytes)", s.len());
        }
        self.out.push('"');
    }
}

fn truncate(s: &str) -> String {
    let mut writer = Writer::new();
    writer.string(s);
    let quoted = writer.finish();
    quoted
        .strip_prefix('"')
        .and_then(|q| q.strip_suffix('"'))
        .unwrap_or(&quoted)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use mongowire::messages::{DocumentSequence, MsgFlags};
    use wirebson::{Array, Bson, Document};

    use super::*;

    fn raw(doc: Document) -> RawDocument {
        doc.encode().unwrap()
    }

    fn msg(body: Document, sequences: Vec<DocumentSequence>) -> OpMsg {
        OpMsg::new(MsgFlags::empty(), raw(body), sequences).unwrap()
    }

    fn doc(pairs: Vec<(&str, Bson)>) -> Document {
        let mut d = Document::new();
        for (k, v) in pairs {
            d.add(k, v);
        }
        d
    }

    #[test]
    fn renders_a_find_with_db_and_collection() {
        let filter = doc(vec![(
            "qty",
            Bson::from(doc(vec![("$gt", Bson::from(5i32))])),
        )]);
        let entry = describe_msg(&msg(
            doc(vec![
                ("find", Bson::from("lab_items")),
                ("filter", Bson::from(filter)),
                ("limit", Bson::from(10i64)),
                ("$db", Bson::from("appdb")),
                ("lsid", Bson::from(doc(vec![("id", Bson::from(1i32))]))),
            ]),
            vec![],
        ))
        .unwrap();
        assert_eq!(entry.command, "find");
        assert_eq!(entry.db, "appdb");
        assert_eq!(entry.collection, "lab_items");
        assert_eq!(
            entry.body,
            r#"{"find": "lab_items", "filter": {"qty": {"$gt": 5}}, "limit": 10}"#
        );
    }

    #[test]
    fn includes_document_sequences() {
        let docs = (0..3)
            .map(|i| raw(doc(vec![("sku", Bson::from(format!("A{i}")))])))
            .collect();
        let entry = describe_msg(&msg(
            doc(vec![
                ("insert", Bson::from("lab_items")),
                ("ordered", Bson::from(true)),
                ("$db", Bson::from("appdb")),
            ]),
            vec![DocumentSequence {
                identifier: "documents".into(),
                documents: docs,
            }],
        ))
        .unwrap();
        assert_eq!(
            entry.body,
            r#"{"insert": "lab_items", "ordered": true, "documents": /* 3 docs */ [{"sku": "A0"}, {"sku": "A1"}, {"sku": "A2"}]}"#
        );
    }

    #[test]
    fn masks_credentials() {
        let mut roles = Array::new();
        roles.push("readWrite");
        let create_user = describe_msg(&msg(
            doc(vec![
                ("createUser", Bson::from("u1")),
                ("pwd", Bson::from("canary")),
                ("roles", Bson::from(roles)),
                ("$db", Bson::from("admin")),
            ]),
            vec![],
        ))
        .unwrap();
        assert_eq!(
            create_user.body,
            r#"{"createUser": "u1", "pwd": "***", "roles": ["readWrite"]}"#
        );

        let sasl = describe_msg(&msg(
            doc(vec![
                ("saslStart", Bson::from(1i32)),
                ("mechanism", Bson::from("PLAIN")),
                ("payload", Bson::from("canary")),
                ("$db", Bson::from("$external")),
            ]),
            vec![],
        ))
        .unwrap();
        assert_eq!(
            sasl.body,
            r#"{"saslStart": 1, "mechanism": "PLAIN", "payload": "***"}"#
        );

        let hello = describe_msg(&msg(
            doc(vec![
                ("hello", Bson::from(1i32)),
                (
                    "speculativeAuthenticate",
                    Bson::from(doc(vec![("payload", Bson::from("canary"))])),
                ),
                ("$db", Bson::from("admin")),
            ]),
            vec![],
        ))
        .unwrap();
        assert!(!hello.body.contains("canary"), "{}", hello.body);

        let insert = describe_msg(&msg(
            doc(vec![("insert", Bson::from("c")), ("$db", Bson::from("x"))]),
            vec![DocumentSequence {
                identifier: "documents".into(),
                documents: vec![raw(doc(vec![
                    ("name", Bson::from("a")),
                    ("db_password", Bson::from("canary")),
                    ("apiSecret", Bson::from("canary")),
                ]))],
            }],
        ))
        .unwrap();
        assert!(!insert.body.contains("canary"), "{}", insert.body);

        // `key` is only a secret in credential commands, not in an index spec
        let index = describe_msg(&msg(
            doc(vec![
                ("createIndexes", Bson::from("c")),
                (
                    "indexes",
                    Bson::from({
                        let mut a = Array::new();
                        a.push(doc(vec![
                            ("key", Bson::from(doc(vec![("sku", Bson::from(1i32))]))),
                            ("name", Bson::from("sku_1")),
                        ]));
                        a
                    }),
                ),
                ("$db", Bson::from("x")),
            ]),
            vec![],
        ))
        .unwrap();
        assert_eq!(
            index.body,
            r#"{"createIndexes": "c", "indexes": [{"key": {"sku": 1}, "name": "sku_1"}]}"#
        );
    }

    #[test]
    fn caps_long_commands() {
        let docs = (0..2000)
            .map(|i| {
                raw(doc(vec![
                    ("i", Bson::from(i)),
                    ("s", Bson::from("x".repeat(1000))),
                ]))
            })
            .collect();
        let entry = describe_msg(&msg(
            doc(vec![("insert", Bson::from("c")), ("$db", Bson::from("x"))]),
            vec![DocumentSequence {
                identifier: "documents".into(),
                documents: docs,
            }],
        ))
        .unwrap();
        assert!(
            entry.body.len() < MAX_BODY_BYTES + 400,
            "{}",
            entry.body.len()
        );
        assert!(entry.body.contains("/* 2000 docs */"));
        assert!(entry.body.contains("…(1000 bytes)"));
        assert!(entry.body.ends_with("…(truncated)"));
    }

    fn command(name: &str, target: &str) -> MessageBody {
        MessageBody::Msg(msg(
            doc(vec![
                (name, Bson::from(target)),
                ("$db", Bson::from("appdb")),
            ]),
            vec![],
        ))
    }

    /// Junk commands, then the ones an auditor cares about.
    fn junk_then_real_commands() -> Vec<MessageBody> {
        let mut commands: Vec<_> = (0..10_000)
            .map(|i| command("find", &format!("junk{i}")))
            .collect();
        commands.push(command("drop", "customers"));
        commands.push(command("createIndexes", "orders"));
        commands
    }

    fn render(line: LogLine<'_>) -> String {
        match line {
            LogLine::Command(MessageBody::Msg(msg)) => describe_msg(msg).unwrap().body,
            LogLine::Command(_) => panic!("expected OP_MSG"),
            LogLine::Suppressed { count, commands } => format!("suppressed {count}: {commands}"),
        }
    }

    fn run_mode(mode: CommandLogMode) -> Vec<String> {
        let mut logger = CommandLogger::new(mode);
        let mut lines = Vec::new();
        let now = Instant::now();
        for body in junk_then_real_commands() {
            logger.log_with(&body, now, &mut |line| lines.push(render(line)));
        }
        lines
    }

    #[test]
    fn full_mode_logs_every_command_with_its_arguments() {
        let lines = run_mode(CommandLogMode::Full);
        assert_eq!(lines.len(), 10_002);
        assert_eq!(
            lines.get(10_000..),
            Some(
                &[
                    r#"{"drop": "customers"}"#.to_string(),
                    r#"{"createIndexes": "orders"}"#.to_string(),
                ][..]
            )
        );
    }

    #[test]
    fn off_mode_logs_nothing() {
        assert!(run_mode(CommandLogMode::Off).is_empty());
    }

    #[test]
    fn sampled_mode_rate_limits_individual_lines_but_accounts_for_every_command() {
        let mut logger = CommandLogger::new(CommandLogMode::Sampled);
        let mut lines = Vec::new();
        let start = Instant::now();
        for body in junk_then_real_commands() {
            logger.log_with(&body, start, &mut |line| lines.push(render(line)));
        }
        // the burst is logged one by one, the rest waits for the summary
        assert_eq!(lines.len(), LOG_BURST as usize);
        // a second later: the summary comes first, then the new command
        let later = start + Duration::from_secs(1);
        logger.log_with(&command("count", "orders"), later, &mut |line| {
            lines.push(render(line))
        });
        assert_eq!(
            lines.get(LOG_BURST as usize..),
            Some(
                &[
                    "suppressed 9982: find×9980, drop×1, createIndexes×1".to_string(),
                    r#"{"count": "orders"}"#.to_string(),
                ][..]
            )
        );
        // the session end flushes whatever is left
        for body in junk_then_real_commands() {
            logger.log_with(&body, later, &mut |line| lines.push(render(line)));
        }
        logger
            .budget
            .flush(later, true, &mut |line| lines.push(render(line)));
        assert!(lines.last().unwrap().starts_with("suppressed "));
    }
}
