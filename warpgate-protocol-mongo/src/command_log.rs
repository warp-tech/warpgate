//! Audit logging of the commands a client sends through a MongoDB session.
//!
//! Every client message is logged as one INFO line inside the session span,
//! the way the PostgreSQL protocol logs `Query`: command name, database,
//! collection and the command itself rendered as compact (relaxed) Extended
//! JSON, including OP_MSG document sequences (kind 1 sections such as the
//! `documents` of a bulk insert). Lines are capped at about 4 KiB and
//! credentials are replaced by `***`.

use std::fmt::Write as _;

use mongowire::MessageBody;
use mongowire::messages::OpMsg;
use tracing::info;
use wirebson::{RawBsonRef, RawDocument};

/// Approximate maximum length of the rendered command.
const MAX_BODY_BYTES: usize = 4096;
/// Strings longer than this are cut with `…(N bytes)`.
const MAX_STRING_BYTES: usize = 256;
/// Documents nested deeper than this are elided.
const MAX_DEPTH: usize = 32;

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

/// Logs one client->target message.
pub fn log_client_message(body: &MessageBody) {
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
        MessageBody::Compressed(_) => info!("Mongo compressed message (not decoded for logging)"),
        MessageBody::Reply(_) => {}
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
}
