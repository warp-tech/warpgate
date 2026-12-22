//! Lets clients read from a replica set member that is not the primary.
//!
//! mongod refuses reads on a secondary (`NotPrimaryNoSecondaryOk`) unless the
//! command carries a `$readPreference`. The driver of a client connected
//! directly to such a member adds one by itself, see "Topology type: Single" in
//! the MongoDB server selection specification. A client of Warpgate does not:
//! it sees a standalone server, for which the specification forbids sending a
//! read preference, even one that the application has set. Warpgate is the
//! direct connection here, so it follows the rule in the client's place.

use mongowire::messages::OpMsg;
use wirebson::{RawArray, RawBsonRef, RawDocument};

use crate::error::MongoError;

/// The BSON element `$readPreference: { mode: "primaryPreferred" }`.
const ELEMENT: &[u8] = b"\x03$readPreference\0\x20\0\0\0\x02mode\0\x11\0\0\0primaryPreferred\0\0";

/// Commands that gain nothing from a read preference. Writes need the primary
/// whatever it says, and a cursor keeps the one it was opened with.
const EXEMPT_COMMANDS: &[&str] = &[
    "insert",
    "update",
    "delete",
    "findAndModify",
    "findandmodify",
    "bulkWrite",
    "getMore",
    "killCursors",
];

/// Adds the read preference to a request that needs one. Every other request
/// is returned as it was.
pub fn with_read_preference(msg: OpMsg) -> Result<OpMsg, MongoError> {
    if !needs_read_preference(msg.document()) {
        return Ok(msg);
    }
    let command = append_element(msg.document())?;
    Ok(OpMsg::new(msg.flags, command, msg.sections.sequences)?)
}

fn needs_read_preference(command: &RawDocument) -> bool {
    let name = command.command().unwrap_or_default();
    if name.is_empty() || EXEMPT_COMMANDS.contains(&name) {
        return false;
    }
    for field in command.fields() {
        match field {
            // The client has made its own choice.
            Ok(("$readPreference", _)) => return false,
            // Every command of a transaction has `autocommit: false`, and the
            // read preference of a transaction is always primary.
            Ok(("autocommit" | "startTransaction", _)) => return false,
            // With a read preference, a secondary runs these two and sends
            // their output to the primary. Keep it refusing the write.
            Ok(("pipeline", RawBsonRef::Array(pipeline))) if has_write_stage(&pipeline) => {
                return false;
            }
            Ok(("out", out))
                if matches!(name, "mapReduce" | "mapreduce") && !is_inline_output(&out) =>
            {
                return false;
            }
            Ok(_) => {}
            // Leave it to the target to reject the command.
            Err(_) => return false,
        }
    }
    true
}

/// `pipeline` is the encoding of an array, which is that of a document whose
/// field names are the indexes. Reports an unreadable pipeline as writing.
fn has_write_stage(pipeline: &RawArray) -> bool {
    let Ok(pipeline) = RawDocument::from_bytes(pipeline.clone().into_bytes()) else {
        return true;
    };
    pipeline.fields().any(|stage| match stage {
        Ok((_, RawBsonRef::Document(stage))) => {
            !matches!(stage.command(), Ok(name) if name != "$out" && name != "$merge")
        }
        Ok(_) => false,
        Err(_) => true,
    })
}

/// Whether a `mapReduce` returns its result (`out: { inline: 1 }`) instead of
/// writing it to a collection.
fn is_inline_output(out: &RawBsonRef<'_>) -> bool {
    matches!(out, RawBsonRef::Document(out) if out.command() == Ok("inline"))
}

/// Works on the encoded document so that the client's own fields stay
/// byte-for-byte the same.
fn append_element(command: &RawDocument) -> Result<RawDocument, MongoError> {
    let bytes = command.as_bytes();
    // A valid document always ends with a NUL; `from_vec` checks the result.
    let fields = bytes.strip_suffix(b"\0").unwrap_or(bytes);
    let length = fields.len() + ELEMENT.len() + 1;
    let mut out = Vec::with_capacity(length);
    out.extend_from_slice(fields);
    out.extend_from_slice(ELEMENT);
    out.push(0);
    if let (Some(prefix), Ok(length)) = (out.first_chunk_mut::<4>(), i32::try_from(length)) {
        *prefix = length.to_le_bytes();
    }
    Ok(RawDocument::from_vec(out)?)
}

#[cfg(test)]
mod tests {
    use mongowire::api::response::op_msg;
    use mongowire::messages::{DocumentSequence, Message, MsgFlags};
    use wirebson::{Array, Bson, Document};

    use super::*;

    fn doc(fields: Vec<(&str, Bson)>) -> Document {
        let mut doc = Document::new();
        for (name, value) in fields {
            doc.add(name, value);
        }
        doc
    }

    fn command(fields: Vec<(&str, Bson)>) -> OpMsg {
        op_msg(MsgFlags::empty(), doc(fields).encode().unwrap()).unwrap()
    }

    fn primary_preferred() -> Bson {
        Bson::from(doc(vec![("mode", Bson::from("primaryPreferred"))]))
    }

    fn pipeline(stages: &[&str]) -> Bson {
        let mut pipeline = Array::new();
        for stage in stages {
            pipeline.push(doc(vec![(*stage, Bson::from("x"))]));
        }
        Bson::from(pipeline)
    }

    fn assert_unchanged(msg: OpMsg) {
        assert_eq!(with_read_preference(msg.clone()).unwrap(), msg);
    }

    /// The result must be exactly what encoding the extended command from
    /// scratch gives, length prefixes included.
    #[test]
    fn appends_the_field_and_updates_the_length() {
        for name in ["find", "aggregate", "count", "listCollections", "explain"] {
            let fields = vec![
                (name, Bson::from("t")),
                ("filter", Bson::from(doc(vec![("a", Bson::from(1_i32))]))),
                ("$db", Bson::from("appdb")),
            ];
            let before = command(fields.clone());
            let mut expected = fields;
            expected.push(("$readPreference", primary_preferred()));

            let after = with_read_preference(before.clone()).unwrap();
            assert_eq!(after, command(expected));
            let encoded = after.document().as_bytes();
            assert_eq!(
                encoded[..4],
                i32::try_from(encoded.len()).unwrap().to_le_bytes()
            );
            assert_eq!(after.body_len(), before.body_len() + ELEMENT.len());
        }
    }

    #[test]
    fn keeps_the_read_preference_of_the_client() {
        for mode in ["primary", "secondaryPreferred"] {
            assert_unchanged(command(vec![
                ("find", Bson::from("t")),
                (
                    "$readPreference",
                    Bson::from(doc(vec![("mode", Bson::from(mode))])),
                ),
            ]));
        }
    }

    #[test]
    fn leaves_transactions_alone() {
        assert_unchanged(command(vec![
            ("find", Bson::from("t")),
            ("startTransaction", Bson::from(true)),
            ("autocommit", Bson::from(false)),
        ]));
        for name in ["find", "commitTransaction", "abortTransaction"] {
            assert_unchanged(command(vec![
                (name, Bson::from("t")),
                ("autocommit", Bson::from(false)),
            ]));
        }
    }

    #[test]
    fn leaves_writes_and_cursor_commands_alone() {
        for name in EXEMPT_COMMANDS {
            assert_unchanged(command(vec![(*name, Bson::from("t"))]));
        }
    }

    #[test]
    fn only_pipelines_without_a_write_stage_qualify() {
        let aggregate = |stages: &[&str]| {
            command(vec![
                ("aggregate", Bson::from("t")),
                ("pipeline", pipeline(stages)),
            ])
        };
        assert_unchanged(aggregate(&["$match", "$out"]));
        assert_unchanged(aggregate(&["$match", "$merge"]));
        for stages in [&[][..], &["$match", "$group"], &["$changeStream"]] {
            let msg = aggregate(stages);
            assert_ne!(with_read_preference(msg.clone()).unwrap(), msg);
        }
    }

    #[test]
    fn only_inline_map_reduce_qualifies() {
        let map_reduce = |name: &str, out: Bson| {
            command(vec![
                (name, Bson::from("t")),
                ("map", Bson::from("function () {}")),
                ("out", out),
            ])
        };
        let field = |name: &str| Bson::from(doc(vec![(name, Bson::from("target"))]));
        for name in ["mapReduce", "mapreduce"] {
            assert_unchanged(map_reduce(name, Bson::from("target")));
            for action in ["replace", "merge", "reduce"] {
                assert_unchanged(map_reduce(name, field(action)));
            }
            let inline = map_reduce(name, field("inline"));
            assert_ne!(with_read_preference(inline.clone()).unwrap(), inline);
        }
    }

    #[test]
    fn keeps_document_sequences_and_flags() {
        let sequences = vec![DocumentSequence {
            identifier: "documents".into(),
            documents: (0..3)
                .map(|n| doc(vec![("n", Bson::from(n))]).encode().unwrap())
                .collect(),
        }];
        let body = doc(vec![("someCommand", Bson::from(1_i32))]);
        let before = OpMsg::new(
            MsgFlags::EXHAUST_ALLOWED,
            body.encode().unwrap(),
            sequences.clone(),
        )
        .unwrap();
        let after = with_read_preference(before.clone()).unwrap();
        assert_eq!(after.sections.sequences, sequences);
        assert_eq!(after.flags, before.flags);
        assert_eq!(after.body_len(), before.body_len() + ELEMENT.len());
        let mut wire = bytes::BytesMut::new();
        after.encode_body(&mut wire);
        assert_eq!(OpMsg::parse_body(wire.freeze()).unwrap(), after);
    }
}
