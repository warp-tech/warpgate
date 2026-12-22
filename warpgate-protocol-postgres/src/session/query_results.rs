//! Optional, synchronous diagnostics in the current session span; messages stay borrowed.
//! Keep at most 10 rows, 64 column names/formats, 256 bytes per name/value/tag,
//! and 16 KiB of JSON columns/rows (including escaping and structural overhead).
//! Metadata follows backend arrival order: Describe names the next result, then
//! completion resets it. Extended Execute without another Describe has no names.
//! Pipelined requests are not correlated with SQL. Logging adds no protocol waits.
//! Completions without tags use ERROR, EMPTY, or PortalSuspended.
use std::fmt::Write;

use pgwire::messages::PgWireBackendMessage;
use pgwire::messages::data::{DataRow, RowDescription};
use serde_json::{Value, json};

const ROWS: usize = 10;
const COLS: usize = 64;
const VALUE: usize = 256;
const PREVIEW: usize = 16 * 1024;

pub(super) struct Observer {
    state: Option<State>,
}

impl Observer {
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            state: enabled.then(State::default),
        }
    }

    pub(super) fn backend(&mut self, msg: &PgWireBackendMessage) {
        let Some(state) = self.state.as_mut() else {
            return;
        };
        let tag = match msg {
            PgWireBackendMessage::RowDescription(desc) => {
                state.describe(desc);
                return;
            }
            PgWireBackendMessage::DataRow(row) => {
                state.row(row);
                return;
            }
            PgWireBackendMessage::CommandComplete(done) => &done.tag,
            PgWireBackendMessage::EmptyQueryResponse(_) => "EMPTY",
            PgWireBackendMessage::ErrorResponse(_) => "ERROR",
            PgWireBackendMessage::PortalSuspended(_) => "PortalSuspended",
            PgWireBackendMessage::NoData(_) | PgWireBackendMessage::ReadyForQuery(_) => {
                *state = State::default();
                return;
            }
            _ => return,
        };
        let result = std::mem::take(state);
        tracing::info!(columns = %json!(result.columns), rows = %json!(result.rows),
            row_count = result.row_count, command_tag = cut(tag, VALUE),
            truncated = result.truncated || tag.len() > VALUE, "Query result");
    }
}

struct State {
    columns: Vec<String>,
    formats: Vec<i16>,
    rows: Vec<Vec<Value>>,
    row_count: u64,
    bytes: usize,
    truncated: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            columns: vec![],
            formats: vec![],
            rows: vec![],
            row_count: 0,
            bytes: 4, // Two empty JSON arrays.
            truncated: false,
        }
    }
}

fn cut(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or_default()
}

// Read length-prefixed fields without copying payloads or trusting wire lengths.
fn field<'a>(data: &mut &'a [u8]) -> Result<Option<&'a [u8]>, ()> {
    let header = data.get(..4).ok_or(())?.try_into().map_err(|_| ())?;
    let length = i32::from_be_bytes(header);
    *data = data.get(4..).ok_or(())?;
    if length == -1 {
        return Ok(None);
    }
    let length = usize::try_from(length).map_err(|_| ())?;
    let value = data.get(..length).ok_or(())?;
    *data = data.get(length..).ok_or(())?;
    Ok(Some(value))
}

impl State {
    fn describe(&mut self, desc: &RowDescription) {
        *self = Self::default();
        self.truncated = desc.fields.len() > COLS;
        self.formats = desc
            .fields
            .iter()
            .take(COLS)
            .map(|field| field.format_code)
            .collect();
        for column in desc.fields.iter().take(COLS) {
            let name = cut(&column.name, VALUE);
            self.truncated |= name.len() < column.name.len();
            let size = json!(name).to_string().len() + usize::from(!self.columns.is_empty());
            if self.bytes + size > PREVIEW {
                self.truncated = true;
                break;
            }
            self.bytes += size;
            self.columns.push(name.to_owned());
        }
    }

    fn row(&mut self, row: &DataRow) {
        self.row_count = self.row_count.saturating_add(1);
        let mut data = row.data.as_ref();
        let valid = row.field_count >= 0
            && (0..row.field_count).all(|_| field(&mut data).is_ok())
            && data.is_empty();
        if !valid {
            // Corrupt sequences must not lend metadata to a later result.
            *self = Self {
                row_count: self.row_count,
                truncated: true,
                ..Self::default()
            };
            return;
        }
        let overhead = 2 + usize::from(!self.rows.is_empty());
        if self.rows.len() >= ROWS || self.bytes + overhead > PREVIEW {
            self.truncated = true;
            return;
        }
        self.bytes += overhead;
        self.truncated |= usize::try_from(row.field_count).unwrap_or_default() > COLS;
        let mut preview = vec![];
        data = row.data.as_ref();
        for index in 0..usize::try_from(row.field_count)
            .unwrap_or_default()
            .min(COLS)
        {
            let Ok(value) = field(&mut data) else {
                break;
            };
            let cell = match value {
                None => Value::Null,
                Some(value) if self.formats.get(index) == Some(&1) => {
                    let mut hex = String::new();
                    for byte in value.iter().take(VALUE / 2) {
                        let _ = write!(hex, "{byte:02x}");
                    }
                    self.truncated |= value.len() > VALUE / 2;
                    json!({"binary_hex": hex})
                }
                Some(value) => {
                    let prefix = value.get(..value.len().min(VALUE)).unwrap_or_default();
                    let text = match std::str::from_utf8(prefix) {
                        Ok(text) => text,
                        Err(error) => std::str::from_utf8(
                            prefix.get(..error.valid_up_to()).unwrap_or_default(),
                        )
                        .unwrap_or_default(),
                    };
                    self.truncated |= text.len() < value.len();
                    json!({"text": text})
                }
            };
            let size = cell.to_string().len() + usize::from(!preview.is_empty());
            if self.bytes + size > PREVIEW {
                self.truncated = true;
                break;
            }
            self.bytes += size;
            preview.push(cell);
        }
        self.rows.push(preview);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use bytes::{BufMut, BytesMut};
    use pgwire::messages::data::{FieldDescription, NoData};
    use pgwire::messages::extendedquery::{BindComplete, ParseComplete, PortalSuspended};
    use pgwire::messages::response::{
        CommandComplete, EmptyQueryResponse, ErrorResponse, ReadyForQuery, TransactionStatus,
    };
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    use super::*;

    #[derive(Default)]
    struct Capture {
        events: Vec<BTreeMap<String, String>>,
        depth: usize,
    }

    #[derive(Clone, Default)]
    struct LocalSubscriber(Arc<Mutex<Capture>>);

    struct Fields(BTreeMap<String, String>);
    impl Visit for Fields {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name().into(), format!("{value:?}"));
        }
        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.insert(field.name().into(), value.into());
        }
    }
    impl Subscriber for LocalSubscriber {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn enter(&self, _: &Id) {
            self.0.lock().unwrap().depth += 1;
        }
        fn exit(&self, _: &Id) {
            self.0.lock().unwrap().depth -= 1;
        }
        fn event(&self, event: &Event<'_>) {
            let mut fields = Fields(BTreeMap::new());
            event.record(&mut fields);
            let mut capture = self.0.lock().unwrap();
            assert_eq!(
                capture.depth, 1,
                "Result must be emitted inside the session span"
            );
            capture.events.push(fields.0);
        }
    }

    fn capture(enabled: bool, run: impl FnOnce(&mut Observer)) -> Vec<Value> {
        let subscriber = LocalSubscriber::default();
        tracing::subscriber::with_default(subscriber.clone(), || {
            let span = tracing::info_span!("session", session = "test-session");
            let _entered = span.enter();
            run(&mut Observer::new(enabled));
        });
        let capture = subscriber.0.lock().unwrap();
        capture
            .events
            .iter()
            .map(|event| {
                assert_eq!(event["message"], "Query result");
                json!({
                    "columns": serde_json::from_str::<Value>(&event["columns"]).unwrap(),
                    "rows": serde_json::from_str::<Value>(&event["rows"]).unwrap(),
                    "row_count": event["row_count"].parse::<u64>().unwrap(),
                    "command_tag": event["command_tag"],
                    "truncated": event["truncated"] == "true",
                })
            })
            .collect()
    }

    fn desc(observer: &mut Observer, names: &[&str], formats: &[i16]) {
        observer.backend(&PgWireBackendMessage::RowDescription(RowDescription::new(
            names
                .iter()
                .enumerate()
                .map(|(index, name)| {
                    let mut field = FieldDescription::default();
                    field.name = (*name).into();
                    field.format_code = formats.get(index).copied().unwrap_or_default();
                    field
                })
                .collect(),
        )));
    }
    fn row(values: &[Option<&[u8]>]) -> PgWireBackendMessage {
        let mut bytes = BytesMut::new();
        for value in values {
            if let Some(value) = value {
                bytes.put_i32(value.len() as i32);
                bytes.extend_from_slice(value);
            } else {
                bytes.put_i32(-1);
            }
        }
        PgWireBackendMessage::DataRow(DataRow::new(bytes, values.len() as i16))
    }
    fn done(observer: &mut Observer) {
        observer.backend(&PgWireBackendMessage::CommandComplete(
            CommandComplete::new("SELECT 1".into()),
        ));
    }
    fn ready(observer: &mut Observer) {
        observer.backend(&PgWireBackendMessage::ReadyForQuery(ReadyForQuery::new(
            TransactionStatus::Idle,
        )));
    }

    #[test]
    fn simple_result_is_inline_and_messages_are_unchanged() {
        let events = capture(true, |observer| {
            desc(observer, &["one"], &[]);
            let msg = row(&[Some(b"1")]);
            let before = format!("{msg:?}");
            observer.backend(&msg);
            assert_eq!(format!("{msg:?}"), before);
            done(observer);
            ready(observer);
        });
        assert_eq!(
            events,
            vec![json!({"columns":["one"], "rows":[[{"text":"1"}]],
            "row_count":1, "command_tag":"SELECT 1", "truncated":false})]
        );
    }

    #[test]
    fn null_empty_and_binary_use_per_column_formats() {
        let events = capture(true, |observer| {
            desc(observer, &["null", "empty", "binary"], &[0, 0, 1]);
            observer.backend(&row(&[None, Some(b""), Some(&[0xff, 0, 0x7f])]));
            done(observer);
        });
        assert_eq!(
            events[0]["rows"],
            json!([[null, {"text":""}, {"binary_hex":"ff007f"}]])
        );
        assert_eq!(events[0]["truncated"], false);
    }

    #[test]
    fn utf8_and_binary_values_are_bounded_before_copying() {
        let events = capture(true, |observer| {
            desc(observer, &["text", "invalid", "binary"], &[0, 0, 1]);
            observer.backend(&row(&[
                Some("界".repeat(200).as_bytes()),
                Some(b"ok\xffignored"),
                Some(&[255; 1000]),
            ]));
            done(observer);
        });
        assert_eq!(events[0]["rows"][0][0], json!({"text":"界".repeat(85)}));
        assert_eq!(events[0]["rows"][0][1], json!({"text":"ok"}));
        assert_eq!(
            events[0]["rows"][0][2],
            json!({"binary_hex":"ff".repeat(128)})
        );
        assert_eq!(events[0]["truncated"], true);
    }

    #[test]
    fn row_limit_keeps_full_saturating_count() {
        let events = capture(true, |observer| {
            for _ in 0..27 {
                observer.backend(&row(&[Some(b"1")]));
            }
            done(observer);
            observer.state.as_mut().unwrap().row_count = u64::MAX;
            observer.backend(&row(&[]));
            done(observer);
        });
        assert_eq!(events[0]["row_count"], 27);
        assert_eq!(events[0]["rows"].as_array().unwrap().len(), ROWS);
        assert_eq!(events[0]["truncated"], true);
        assert_eq!(events[1]["row_count"], u64::MAX);
    }

    #[test]
    fn metadata_and_json_preview_budget_include_escaping_null_and_empty() {
        for value in [Some(&b"\n".repeat(1000)[..]), Some(&b""[..]), None] {
            let events = capture(true, |observer| {
                let name = "\n".repeat(1000);
                desc(observer, &vec![name.as_str(); COLS + 1], &[]);
                for _ in 0..ROWS + 1 {
                    observer.backend(&row(&[value; COLS + 1]));
                }
                observer.backend(&PgWireBackendMessage::CommandComplete(
                    CommandComplete::new("界".repeat(1000)),
                ));
            });
            let result = &events[0];
            assert!(
                result["columns"].to_string().len() + result["rows"].to_string().len() <= PREVIEW
            );
            assert!(result["columns"].as_array().unwrap().len() <= COLS);
            assert!(
                result["columns"].as_array().unwrap().iter().all(|name| name
                    .as_str()
                    .unwrap()
                    .len()
                    <= VALUE)
            );
            assert!(result["command_tag"].as_str().unwrap().len() <= VALUE);
            assert_eq!(result["row_count"], 11);
            assert_eq!(result["truncated"], true);
        }
    }

    #[test]
    fn simple_multi_statement_resets_metadata_per_completion() {
        let events = capture(true, |observer| {
            desc(observer, &["first"], &[1]);
            observer.backend(&row(&[Some(b"1")]));
            done(observer);
            desc(observer, &["second"], &[]);
            observer.backend(&row(&[Some(b"2")]));
            done(observer);
        });
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["columns"], json!(["first"]));
        assert_eq!(events[1]["columns"], json!(["second"]));
        assert_eq!(events[1]["rows"], json!([[{"text":"2"}]]));
    }

    #[test]
    fn error_emits_once_and_resets_even_without_rows() {
        let events = capture(true, |observer| {
            desc(observer, &["failed"], &[1]);
            observer.backend(&PgWireBackendMessage::ErrorResponse(ErrorResponse::new(
                vec![],
            )));
            ready(observer);
            done(observer);
        });
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["command_tag"], "ERROR");
        assert_eq!(events[1]["columns"], json!([]));
        assert_eq!(events[1]["row_count"], 0);
    }

    #[test]
    fn describe_survives_service_messages_but_execute_does_not_restore_it() {
        let events = capture(true, |observer| {
            desc(observer, &["described"], &[1]);
            observer.backend(&PgWireBackendMessage::ParseComplete(ParseComplete::new()));
            observer.backend(&PgWireBackendMessage::BindComplete(BindComplete::new()));
            observer.backend(&row(&[Some(b"a")]));
            done(observer);
            observer.backend(&row(&[Some(b"b")]));
            done(observer);
        });
        assert_eq!(events[0]["columns"], json!(["described"]));
        assert_eq!(events[0]["rows"], json!([[{"binary_hex":"61"}]]));
        assert_eq!(events[1]["columns"], json!([]));
        assert_eq!(events[1]["rows"], json!([[{"text":"b"}]]));
    }

    #[test]
    fn empty_suspended_nodata_ready_and_replacement_description_reset() {
        let events = capture(true, |observer| {
            desc(observer, &["empty"], &[]);
            observer.backend(&PgWireBackendMessage::EmptyQueryResponse(
                EmptyQueryResponse::new(),
            ));
            observer.backend(&PgWireBackendMessage::PortalSuspended(
                PortalSuspended::new(),
            ));
            for reset in [
                PgWireBackendMessage::NoData(NoData::new()),
                PgWireBackendMessage::ReadyForQuery(ReadyForQuery::new(TransactionStatus::Idle)),
            ] {
                desc(observer, &["stale"], &[1]);
                observer.backend(&reset);
                done(observer);
            }
            desc(observer, &["old"], &[1]);
            observer.backend(&row(&[Some(b"discarded")]));
            desc(observer, &["new"], &[]);
            done(observer);
        });
        assert_eq!(events.len(), 5);
        assert_eq!(events[0]["command_tag"], "EMPTY");
        assert_eq!(events[1]["command_tag"], "PortalSuspended");
        for event in &events[1..4] {
            assert_eq!(event["columns"], json!([]));
        }
        assert_eq!(events[4]["columns"], json!(["new"]));
        assert_eq!(events[4]["row_count"], 0);
    }

    #[test]
    fn malformed_rows_drop_stale_metadata_without_panicking() {
        for (data, count) in [
            (vec![0, 0, 0], 1),
            (vec![0, 0, 0, 2, b'x'], 1),
            ((-2_i32).to_be_bytes().to_vec(), 1),
            (vec![0], 0),
            (vec![], -1),
        ] {
            let events = capture(true, |observer| {
                desc(observer, &["stale"], &[1]);
                let msg =
                    PgWireBackendMessage::DataRow(DataRow::new(data.as_slice().into(), count));
                let before = format!("{msg:?}");
                observer.backend(&msg);
                assert_eq!(format!("{msg:?}"), before);
                done(observer);
                observer.backend(&row(&[Some(b"ok")]));
                done(observer);
            });
            assert_eq!(events[0]["truncated"], true);
            assert_eq!(events[0]["row_count"], 1);
            assert_eq!(events[0]["columns"], json!([]));
            assert_eq!(events[1]["rows"], json!([[{"text":"ok"}]]));
            assert_eq!(events[1]["truncated"], false);
        }
    }

    #[test]
    fn disabled_handler_emits_no_result_events() {
        let events = capture(false, |observer| {
            desc(observer, &["hidden"], &[]);
            observer.backend(&row(&[Some(b"secret")]));
            done(observer);
            observer.backend(&PgWireBackendMessage::ErrorResponse(ErrorResponse::new(
                vec![],
            )));
            observer.backend(&PgWireBackendMessage::EmptyQueryResponse(
                EmptyQueryResponse::new(),
            ));
            observer.backend(&PgWireBackendMessage::PortalSuspended(
                PortalSuspended::new(),
            ));
            ready(observer);
            assert!(observer.state.is_none());
        });
        assert!(events.is_empty());
    }
}
