//! Relays wire messages between an authenticated client and its target.

use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::MongoError;
use crate::stream::{MongoReader, MongoStream, MongoWriter};

/// Relays messages until either side closes its connection.
///
/// The two directions run independently: a write that blocks in one of them
/// must not stop reads in the other. A target only reads the next request
/// once its current reply is written, so waiting for it to accept a request
/// without reading that reply deadlocks both sides.
pub async fn relay<C, T>(client: MongoStream<C>, target: MongoStream<T>) -> Result<(), MongoError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (client_reader, client_writer) = client.into_split();
    let (target_reader, target_writer) = target.into_split();
    tokio::select! {
        result = relay_requests(client_reader, target_writer) => result,
        result = relay_replies(target_reader, client_writer) => result,
    }
}

async fn relay_requests<R, W>(
    mut client: MongoReader<R>,
    mut target: MongoWriter<W>,
) -> Result<(), MongoError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    while let Some((header, body)) = client.recv().await? {
        crate::command_log::log_client_message(&body);
        target.send(&header, &body).await?;
    }
    Ok(())
}

async fn relay_replies<R, W>(
    mut target: MongoReader<R>,
    mut client: MongoWriter<W>,
) -> Result<(), MongoError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    while let Some((header, body)) = target.recv().await? {
        client.send(&header, &body).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use mongowire::MessageBody;
    use mongowire::api::response::op_msg;
    use mongowire::messages::{Header, MsgFlags, Opcode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::task::JoinHandle;
    use wirebson::{Bson, Document};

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
        let (client, client_side) = duplex(PIPE_BYTES);
        let (target, target_side) = duplex(PIPE_BYTES);
        let task = tokio::spawn(relay(
            MongoStream::new(client_side),
            MongoStream::new(target_side),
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
}
