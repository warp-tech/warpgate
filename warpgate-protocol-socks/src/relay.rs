use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify};
use tokio::time::timeout;
use warpgate_core::recordings::ConnectionRecorder;

use crate::session::SocksError;

const BUFFER_SIZE: usize = 32 * 1024;

#[derive(Default)]
pub struct Transferred {
    pub sent: AtomicU64,
    pub received: AtomicU64,
}

#[derive(Clone, Copy)]
enum Direction {
    ToTarget,
    ToClient,
}

async fn copy<R, W>(
    mut from: R,
    mut to: W,
    direction: Direction,
    recorder: &Mutex<Option<ConnectionRecorder>>,
    activity: &Notify,
    copied: &AtomicU64,
) -> Result<(), SocksError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0; BUFFER_SIZE];
    loop {
        let read = from.read(&mut buffer).await?;
        let Some(data) = buffer.get(..read).filter(|data| !data.is_empty()) else {
            break;
        };
        activity.notify_one();
        if let Some(recorder) = recorder.lock().await.as_mut() {
            match direction {
                Direction::ToTarget => recorder.write_tx(data).await,
                Direction::ToClient => recorder.write_rx(data).await,
            }
            .map_err(SocksError::Recording)?;
        }
        to.write_all(data).await?;
        copied.fetch_add(read as u64, Ordering::Relaxed);
    }
    to.shutdown().await?;
    Ok(())
}

pub async fn relay<C>(
    client: C,
    mut target: TcpStream,
    recorder: Option<ConnectionRecorder>,
    inactivity_timeout: Option<Duration>,
    transferred: &Transferred,
) -> Result<(), SocksError>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let (client_reader, client_writer) = tokio::io::split(client);
    let (target_reader, target_writer) = target.split();
    let recorder = Mutex::new(recorder);
    let activity = Notify::new();

    let to_target = copy(
        client_reader,
        target_writer,
        Direction::ToTarget,
        &recorder,
        &activity,
        &transferred.sent,
    );
    let to_client = copy(
        target_reader,
        client_writer,
        Direction::ToClient,
        &recorder,
        &activity,
        &transferred.received,
    );
    let inactive = async {
        let Some(inactivity_timeout) = inactivity_timeout else {
            return std::future::pending().await;
        };
        while timeout(inactivity_timeout, activity.notified())
            .await
            .is_ok()
        {}
    };

    tokio::select! {
        result = async { tokio::try_join!(to_target, to_client) } => result.map(drop),
        () = inactive => Err(SocksError::Inactivity),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (connected, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        (connected.unwrap(), accepted.unwrap().0)
    }

    #[tokio::test]
    async fn relays_both_ways_and_passes_eof_on() {
        let (mut client, proxy_client) = duplex(64);
        let (proxy_target, mut target) = tcp_pair().await;
        let transferred = Arc::new(Transferred::default());
        let relayed = tokio::spawn({
            let transferred = transferred.clone();
            async move { relay(proxy_client, proxy_target, None, None, &transferred).await }
        });

        client.write_all(b"ping").await.unwrap();
        let mut buffer = [0; 4];
        target.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"ping");

        target.write_all(b"pong!").await.unwrap();
        target.shutdown().await.unwrap();
        let mut reply = vec![];
        client.shutdown().await.unwrap();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"pong!");

        relayed.await.unwrap().unwrap();
        assert_eq!(transferred.sent.load(Ordering::Relaxed), 4);
        assert_eq!(transferred.received.load(Ordering::Relaxed), 5);
    }

    #[tokio::test]
    async fn an_idle_connection_is_closed() {
        let (_client, proxy_client) = duplex(64);
        let (proxy_target, _target) = tcp_pair().await;
        let transferred = Transferred::default();
        let relayed = relay(
            proxy_client,
            proxy_target,
            None,
            Some(Duration::from_millis(50)),
            &transferred,
        );
        assert!(matches!(relayed.await, Err(SocksError::Inactivity)));
    }
}
