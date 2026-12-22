//! Relays wire messages between an authenticated client and its target.

use std::time::Duration;

use mongowire::api::response::op_msg;
use mongowire::messages::{Header, MsgFlags, OpCompressed, OpMsg};
use mongowire::{MessageBody, OpQuery};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;
use tracing::{debug, warn};
use wirebson::{Document, RawDocument};

use crate::command_log::CommandLogger;
use crate::error::MongoError;
use crate::read_preference::with_read_preference;
use crate::stream::{MongoReader, MongoStream, MongoWriter};

pub const COMPRESSION_ERROR_CODE: i32 = 9003;
pub const COMPRESSION_ERROR_NAME: &str = "WarpgateCompressionNotSupported";
pub const COMPRESSION_ERROR_MESSAGE: &str = "Compressed messages are not supported by Warpgate: disable compression on the client (remove `compressors` from the connection string)";

/// How long a refused client gets to read the error and hang up. Closing with
/// unread input would reset the connection and could discard the error.
const REFUSED_CLIENT_LINGER: Duration = Duration::from_secs(1);

/// Relays messages until either side closes its connection.
///
/// The two directions run independently: a write that blocks in one of them
/// must not stop reads in the other. A target only reads the next request
/// once its current reply is written, so waiting for it to accept a request
/// without reading that reply deadlocks both sides.
///
/// Every client message goes through `logger` as the client sent it, before
/// anything is changed for the target. `add_read_preference` is for targets
/// that are replica set members, see [`crate::read_preference`].
pub async fn relay<C, T>(
    client: MongoStream<C>,
    target: MongoStream<T>,
    logger: CommandLogger,
    add_read_preference: bool,
) -> Result<(), MongoError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (client_reader, client_writer) = client.into_split();
    let (target_reader, target_writer) = target.into_split();
    // Shared so that an error reply is never written into the middle of a
    // reply that is being relayed.
    let client_writer = Mutex::new(client_writer);
    tokio::select! {
        result = relay_requests(
            client_reader,
            &client_writer,
            target_writer,
            logger,
            add_read_preference,
        ) => result,
        result = relay_replies(target_reader, &client_writer) => result,
    }
}

async fn relay_requests<R, CW, W>(
    mut client: MongoReader<R>,
    client_writer: &Mutex<MongoWriter<CW>>,
    mut target: MongoWriter<W>,
    mut logger: CommandLogger,
    add_read_preference: bool,
) -> Result<(), MongoError>
where
    R: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    W: AsyncWrite + Unpin,
{
    while let Some((header, mut body)) = client.recv().await? {
        if let MessageBody::Compressed(message) = &body {
            warn_compressed(message);
            let reply = compression_error_reply()?;
            let reply_header = Header::new(0, header.request_id, reply.opcode());
            client_writer
                .lock()
                .await
                .send(&reply_header, &reply)
                .await?;
            let _ = tokio::time::timeout(REFUSED_CLIENT_LINGER, client.discard()).await;
            return Err(MongoError::CompressedMessage);
        }
        logger.log(&body);
        let checksum = take_checksum(&mut body);
        body = without_compression_offer(body)?;
        if add_read_preference && let MessageBody::Msg(msg) = body {
            body = MessageBody::Msg(with_read_preference(msg)?);
        }
        target.send_with(&header, &body, checksum).await?;
    }
    Ok(())
}

pub fn warn_compressed(message: &OpCompressed) {
    warn!(
        original_opcode = message.original_opcode.to_i32(),
        compressor = message.compressor_id.name(),
        "Refusing a compressed MongoDB message: its contents cannot be logged"
    );
}

fn compression_error_reply() -> Result<MessageBody, MongoError> {
    let mut doc = Document::new();
    doc.add("ok", 0.0_f64);
    doc.add("errmsg", COMPRESSION_ERROR_MESSAGE);
    doc.add("code", COMPRESSION_ERROR_CODE);
    doc.add("codeName", COMPRESSION_ERROR_NAME);
    Ok(MessageBody::Msg(op_msg(MsgFlags::empty(), doc.encode()?)?))
}

/// Removes the checksum that the client computed, which is only good for the
/// exact bytes it sent. Returns whether there was one, in which case the
/// forwarded message has to get a new one.
fn take_checksum(body: &mut MessageBody) -> bool {
    let MessageBody::Msg(msg) = body else {
        return false;
    };
    msg.flags.remove(MsgFlags::CHECKSUM_PRESENT);
    msg.checksum.take().is_some()
}

/// Removes the client's `compression` offer from a `hello` sent after the
/// login. The target would accept it, and a client that then compresses its
/// commands, as agreed, would be refused.
fn without_compression_offer(body: MessageBody) -> Result<MessageBody, MongoError> {
    Ok(match body {
        MessageBody::Msg(msg) => match strip_compression(msg.document())? {
            Some(doc) => MessageBody::Msg(OpMsg::new(msg.flags, doc, msg.sections.sequences)?),
            None => MessageBody::Msg(msg),
        },
        MessageBody::Query(query) => match strip_compression(&query.query)? {
            Some(doc) => MessageBody::Query(OpQuery {
                query: doc,
                ..query
            }),
            None => MessageBody::Query(query),
        },
        other => other,
    })
}

/// The command without its `compression` field, or `None` if there is nothing
/// to remove.
fn strip_compression(command: &RawDocument) -> Result<Option<RawDocument>, MongoError> {
    if !matches!(command.command(), Ok("hello" | "isMaster" | "ismaster"))
        || command.get("compression")?.is_none()
    {
        return Ok(None);
    }
    debug!("Removing the compression offer from a client hello");
    let mut doc = command.shallow()?;
    while doc.remove("compression").is_some() {}
    Ok(Some(doc.encode()?))
}

async fn relay_replies<R, W>(
    mut target: MongoReader<R>,
    client: &Mutex<MongoWriter<W>>,
) -> Result<(), MongoError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    while let Some((header, body)) = target.recv().await? {
        client.lock().await.send(&header, &body).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use mongowire::compression::CompressorId;
    use mongowire::messages::{DocumentSequence, Opcode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::task::JoinHandle;
    use warpgate_common::CommandLogMode;
    use wirebson::{Array, Bson};

    use super::*;

    /// Small enough that every test message blocks its writer.
    const PIPE_BYTES: usize = 1024;

    fn message(fields: Vec<(&str, Bson)>) -> MessageBody {
        let mut doc = Document::new();
        for (name, value) in fields {
            doc.add(name, value);
        }
        MessageBody::Msg(op_msg(MsgFlags::empty(), doc.encode().unwrap()).unwrap())
    }

    fn bulky(command: &str, size: usize) -> MessageBody {
        message(vec![
            (command, Bson::from(1_i32)),
            ("payload", Bson::from("x".repeat(size))),
        ])
    }

    fn encoded(body: &MessageBody) -> Vec<u8> {
        let mut out = bytes::BytesMut::new();
        body.encode_body(&mut out);
        out.to_vec()
    }

    /// Starts a relay; returns the client's and the target's end of it.
    fn start() -> (
        DuplexStream,
        DuplexStream,
        JoinHandle<Result<(), MongoError>>,
    ) {
        start_with(false)
    }

    fn start_with(
        add_read_preference: bool,
    ) -> (
        DuplexStream,
        DuplexStream,
        JoinHandle<Result<(), MongoError>>,
    ) {
        let (client, client_side) = duplex(PIPE_BYTES);
        let (target, target_side) = duplex(PIPE_BYTES);
        let task = tokio::spawn(relay(
            MongoStream::new(client_side),
            MongoStream::new(target_side),
            CommandLogger::new(CommandLogMode::Off),
            add_read_preference,
        ));
        (client, target, task)
    }

    /// The target does not read the second request until its first reply has
    /// been taken. The reply is much longer than that request, so the relay
    /// has the request to deliver while the reply is still coming in.
    #[tokio::test]
    async fn a_blocked_direction_does_not_stop_the_other() {
        const REQUEST: usize = 16 * 1024;
        const REPLY: usize = 1024 * 1024;
        let (client, target, _task) = start();

        let target = tokio::spawn(async move {
            let mut target = MongoStream::new(target);
            for _ in 0..2 {
                let (request, _) = target.recv().await.unwrap().unwrap();
                let header = Header::new(100, request.request_id, Opcode::Msg);
                target.push(&header, &bulky("reply", REPLY)).unwrap();
                target.flush().await.unwrap();
            }
        });

        let (mut reader, mut writer) = MongoStream::new(client).into_split();
        let exchange = async {
            let send = async {
                for id in [1, 2] {
                    let header = Header::new(id, 0, Opcode::Msg);
                    writer
                        .send(&header, &bulky("insert", REQUEST))
                        .await
                        .unwrap();
                }
            };
            let receive = async {
                for id in [1, 2] {
                    let (reply, body) = reader.recv().await.unwrap().unwrap();
                    assert_eq!(reply.response_to, id);
                    assert_eq!(encoded(&body), encoded(&bulky("reply", REPLY)));
                }
            };
            tokio::join!(send, receive);
        };
        tokio::time::timeout(Duration::from_secs(10), exchange)
            .await
            .expect("the relay deadlocked");
        target.await.unwrap();
    }

    /// Frames arriving in odd-sized pieces in both directions at once come
    /// out intact and in order.
    #[tokio::test]
    async fn interleaved_partial_frames_stay_intact() {
        const MESSAGES: i32 = 200;

        async fn exchange(stream: DuplexStream, name: &'static str, peer: &'static str) {
            let (mut read_half, mut write_half) = tokio::io::split(stream);
            let send = async {
                let mut wire = bytes::BytesMut::new();
                for id in 0..MESSAGES {
                    let mut header = Header::new(id, 0, Opcode::Msg);
                    let body = bulky(name, id as usize * 7);
                    mongowire::framing::encode_message(&mut header, &body, false, &mut wire)
                        .unwrap();
                }
                for chunk in wire.chunks(97) {
                    write_half.write_all(chunk).await.unwrap();
                    tokio::task::yield_now().await;
                }
            };
            let receive = async {
                let mut buffer = bytes::BytesMut::new();
                for id in 0..MESSAGES {
                    let (header, body) = loop {
                        if let Some(message) = mongowire::framing::parse_message(
                            &mut buffer,
                            crate::stream::MAX_MESSAGE_SIZE,
                        )
                        .unwrap()
                        {
                            break message;
                        }
                        assert_ne!(read_half.read_buf(&mut buffer).await.unwrap(), 0);
                    };
                    assert_eq!(header.request_id, id);
                    assert_eq!(encoded(&body), encoded(&bulky(peer, id as usize * 7)));
                }
            };
            tokio::join!(send, receive);
        }

        let (client, target, _task) = start();
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(
                exchange(client, "request", "reply"),
                exchange(target, "reply", "request")
            );
        })
        .await
        .expect("the relay stalled");
    }

    fn command_fields(body: &MessageBody) -> Document {
        let doc = match body {
            MessageBody::Msg(msg) => msg.document(),
            MessageBody::Query(query) => &query.query,
            _ => panic!("expected a command"),
        };
        doc.deep().unwrap()
    }

    fn compressors() -> Bson {
        let mut offer = Array::new();
        offer.push("zlib");
        offer.push("snappy");
        Bson::from(offer)
    }

    #[tokio::test]
    async fn compressed_messages_are_refused_and_not_forwarded() {
        let (client, mut target, task) = start();
        let mut client = MongoStream::new(client);
        let hidden = encoded(&message(vec![
            ("insert", Bson::from("t")),
            ("$db", Bson::from("appdb")),
        ]));
        let compressed =
            OpCompressed::wrap(Opcode::Msg, hidden.into(), CompressorId::Noop).unwrap();
        client
            .push(
                &Header::new(7, 0, Opcode::Compressed),
                &MessageBody::Compressed(compressed),
            )
            .unwrap();
        client.flush().await.unwrap();

        let (header, reply) = client.recv().await.unwrap().unwrap();
        assert_eq!(header.response_to, 7);
        let reply = command_fields(&reply);
        assert_eq!(reply.get("ok"), Some(&Bson::Double(0.0)));
        assert_eq!(
            reply.get("code"),
            Some(&Bson::Int32(COMPRESSION_ERROR_CODE))
        );

        // The session ends, and nothing at all reached the target.
        drop(client);
        assert!(matches!(
            task.await.unwrap(),
            Err(MongoError::CompressedMessage)
        ));
        let mut received = Vec::new();
        target.read_to_end(&mut received).await.unwrap();
        assert!(received.is_empty());
    }

    #[tokio::test]
    async fn hello_after_login_is_forwarded_without_compression() {
        for command in ["hello", "isMaster", "ismaster"] {
            let (client, target, _task) = start();
            let mut client = MongoStream::new(client);
            let mut target = MongoStream::new(target);
            let hello = message(vec![
                (command, Bson::from(1_i32)),
                ("compression", compressors()),
                ("helloOk", Bson::from(true)),
                ("$db", Bson::from("admin")),
            ]);
            client
                .push(&Header::new(3, 0, Opcode::Msg), &hello)
                .unwrap();
            client.flush().await.unwrap();
            let (header, forwarded) = target.recv().await.unwrap().unwrap();
            assert_eq!(header.request_id, 3);
            let forwarded = command_fields(&forwarded);
            assert_eq!(
                forwarded.field_names().collect::<Vec<_>>(),
                [command, "helloOk", "$db"]
            );
        }
    }

    #[test]
    fn legacy_hello_loses_its_compression_offer() {
        let mut doc = Document::new();
        doc.add("isMaster", 1_i32);
        doc.add("compression", compressors());
        let query = MessageBody::Query(OpQuery::handshake(doc.encode().unwrap()));
        let stripped = without_compression_offer(query).unwrap();
        assert_eq!(
            command_fields(&stripped).field_names().collect::<Vec<_>>(),
            ["isMaster"]
        );
    }

    /// Sends `body` through a relay; returns the frame the target receives.
    async fn forwarded(body: &MessageBody, checksum: bool, replica_set: bool) -> Vec<u8> {
        let (client, mut target, _task) = start_with(replica_set);
        let mut client = MongoStream::new(client).into_split().1;
        client
            .send_with(&Header::new(9, 0, Opcode::Msg), body, checksum)
            .await
            .unwrap();
        let mut frame = vec![0; 4];
        target.read_exact(&mut frame).await.unwrap();
        let length = i32::from_le_bytes(frame[..4].try_into().unwrap());
        frame.resize(usize::try_from(length).unwrap(), 0);
        target.read_exact(&mut frame[4..]).await.unwrap();
        frame
    }

    fn frame(body: &MessageBody, checksum: bool) -> Vec<u8> {
        let mut out = bytes::BytesMut::new();
        let mut header = Header::new(9, 0, Opcode::Msg);
        mongowire::framing::encode_message(&mut header, body, checksum, &mut out).unwrap();
        out.to_vec()
    }

    /// CRC-32C, bit by bit: independent of the implementation in use.
    fn crc32c(bytes: &[u8]) -> u32 {
        !bytes.iter().fold(u32::MAX, |crc, byte| {
            (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
                (crc >> 1) ^ (0x82f6_3b78 * (crc & 1))
            })
        })
    }

    /// A command that is changed on the way arrives with a matching length
    /// and, if the client used checksums, with a new valid one. This holds
    /// for the document sequences that follow the command as well.
    #[tokio::test]
    async fn changed_messages_arrive_with_a_valid_length_and_checksum() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);

        let mut read_preference = Document::new();
        read_preference.add("mode", "primaryPreferred");
        let hello = |extra: Vec<(&'static str, Bson)>| {
            let mut fields = vec![("hello", Bson::from(1_i32))];
            fields.extend(extra);
            message(fields)
        };
        let find = vec![("find", Bson::from("t")), ("$db", Bson::from("appdb"))];
        let mut find_with_preference = find.clone();
        find_with_preference.push(("$readPreference", Bson::from(read_preference)));
        let with_sequence = |fields: Vec<(&str, Bson)>| {
            let MessageBody::Msg(msg) = message(fields) else {
                unreachable!()
            };
            let mut item = Document::new();
            item.add("n", 1_i32);
            let sequence = DocumentSequence {
                identifier: "items".into(),
                documents: vec![item.encode().unwrap(); 3],
            };
            MessageBody::Msg(OpMsg::new(msg.flags, msg.sections.body, vec![sequence]).unwrap())
        };

        let cases = [
            (
                false,
                hello(vec![("compression", compressors())]),
                hello(vec![]),
            ),
            (
                true,
                message(find.clone()),
                message(find_with_preference.clone()),
            ),
            (
                true,
                with_sequence(find),
                with_sequence(find_with_preference),
            ),
        ];
        for (replica_set, sent, expected) in cases {
            for checksum in [false, true] {
                let received = forwarded(&sent, checksum, replica_set).await;
                assert_eq!(received, frame(&expected, checksum));
                assert_eq!(received[16] & 1 == 1, checksum);
                if checksum {
                    let (covered, trailer) = received.split_at(received.len() - 4);
                    assert_eq!(trailer, crc32c(covered).to_le_bytes());
                }
            }
        }
    }

    /// Nothing changes for a standalone target, nor for a write.
    #[tokio::test]
    async fn other_messages_are_forwarded_byte_for_byte() {
        for (command, replica_set) in [("find", false), ("aggregate", false), ("insert", true)] {
            let body = message(vec![(command, Bson::from("t")), ("$db", Bson::from("d"))]);
            for checksum in [false, true] {
                assert_eq!(
                    forwarded(&body, checksum, replica_set).await,
                    frame(&body, checksum)
                );
            }
        }
    }

    /// `compression` is an ordinary field name everywhere else.
    #[test]
    fn other_commands_keep_their_compression_field() {
        let create = message(vec![
            ("create", Bson::from("t")),
            ("compression", Bson::from("zstd")),
        ]);
        let before = encoded(&create);
        assert_eq!(encoded(&without_compression_offer(create).unwrap()), before);
    }
}
