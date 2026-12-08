use std::io;
use std::net::Ipv4Addr;

use ironrdp_connector::sspi::generator::NetworkRequest;
use ironrdp_connector::sspi::network_client::NetworkProtocol;
use ironrdp_connector::{ConnectorResult, custom_err, reason_err};
use ironrdp_tokio::NetworkClient;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tracing::warn;
use warpgate_tls::{ServerVerification, TlsCryptoLevel, UnencryptedHttp, http_client_builder};

/// PQ policy aware client
pub(super) struct KdcClient {
    crypto_level: TlsCryptoLevel,
    proxy: Option<reqwest::Client>,
}

impl KdcClient {
    pub(super) const fn new(crypto_level: TlsCryptoLevel) -> Self {
        Self {
            crypto_level,
            proxy: None,
        }
    }

    async fn send_to_proxy(&mut self, request: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        let client = match self.proxy.take() {
            Some(client) => client,
            None => http_client_builder(
                ServerVerification::SYSTEM_ROOTS,
                self.crypto_level,
                UnencryptedHttp::Refuse,
            )
            .map_err(|e| custom_err!("KDC proxy TLS setup", e))?
            .build()
            .map_err(|e| custom_err!("KDC proxy client", e))?,
        };
        let response = self
            .proxy
            .insert(client)
            .post(request.url.clone())
            .body(request.data.clone())
            .send()
            .await
            .map_err(|e| custom_err!("failed to send KDC request over proxy", e))?
            .error_for_status()
            .map_err(|e| custom_err!("KdcProxy", e))?;
        let body = response
            .bytes()
            .await
            .map_err(|e| custom_err!("failed to receive KDC response", e))?;
        Ok(body.into())
    }
}

impl NetworkClient for KdcClient {
    async fn send(&mut self, request: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        match (request.protocol, self.crypto_level) {
            (NetworkProtocol::Https, _) | (NetworkProtocol::Http, TlsCryptoLevel::Normal) => {
                self.send_to_proxy(request).await
            }
            (NetworkProtocol::Tcp, TlsCryptoLevel::Normal) => send_tcp(request)
                .await
                .map_err(|e| custom_err!("KDC request over TCP", e)),
            (NetworkProtocol::Udp, TlsCryptoLevel::Normal) => send_udp(request)
                .await
                .map_err(|e| custom_err!("KDC request over UDP", e)),
            (
                NetworkProtocol::Tcp | NetworkProtocol::Udp | NetworkProtocol::Http,
                TlsCryptoLevel::PostQuantumOnly,
            ) => {
                warn!(url = %request.url, "The post-quantum policy refuses this KDC");
                Err(reason_err!(
                    "KDC",
                    "the post-quantum policy allows only an https:// KDC proxy"
                ))
            }
        }
    }
}

const KDC_PORT: u16 = 88;
const MAX_TCP_REPLY: u32 = 1 << 20;
/// The default maximum token size in Windows
const MAX_UDP_REPLY: usize = 48_000;

fn kdc_address(request: &NetworkRequest) -> String {
    format!(
        "{}:{}",
        request.url.host_str().unwrap_or_default(),
        request.url.port().unwrap_or(KDC_PORT)
    )
}

/// Kerberos over TCP prefixes each message with its length. sspi sends the
/// request with the prefix and expects it on the reply
async fn send_tcp(request: &NetworkRequest) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(kdc_address(request)).await?;
    stream.write_all(&request.data).await?;

    let len = stream.read_u32().await?;
    if len > MAX_TCP_REPLY {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; len as usize];
    stream.read_exact(&mut body).await?;

    let mut reply = len.to_be_bytes().to_vec();
    reply.extend(body);
    Ok(reply)
}

/// Kerberos over UDP has no length prefix. sspi sends the request without
/// one and expects one on the reply
async fn send_udp(request: &NetworkRequest) -> io::Result<Vec<u8>> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    socket.send_to(&request.data, kdc_address(request)).await?;

    let mut body = vec![0; MAX_UDP_REPLY];
    let len = socket.recv(&mut body).await?;
    body.truncate(len);

    let mut reply = u32::try_from(len)
        .map_err(io::Error::other)?
        .to_be_bytes()
        .to_vec();
    reply.extend(body);
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use ironrdp_connector::{ConnectorError, ConnectorErrorKind};
    use tokio::net::TcpListener;

    use super::*;

    fn request(protocol: NetworkProtocol, url: &str, data: &[u8]) -> NetworkRequest {
        NetworkRequest {
            protocol,
            url: url.parse().unwrap(),
            data: data.to_vec(),
        }
    }

    async fn error(protocol: NetworkProtocol, url: &str) -> ConnectorError {
        KdcClient::new(TlsCryptoLevel::PostQuantumOnly)
            .send(&request(protocol, url, b""))
            .await
            .unwrap_err()
    }

    #[tokio::test]
    async fn a_tcp_reply_keeps_its_length_prefix() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("tcp://{}", listener.local_addr().unwrap());
        let kdc = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = [0; 7];
            stream.read_exact(&mut received).await.unwrap();
            stream.write_all(b"\0\0\0\x05reply").await.unwrap();
            received
        });

        let reply = KdcClient::new(TlsCryptoLevel::Normal)
            .send(&request(NetworkProtocol::Tcp, &url, b"\0\0\0\x03req"))
            .await
            .unwrap();
        assert_eq!(reply, b"\0\0\0\x05reply");
        assert_eq!(&kdc.await.unwrap(), b"\0\0\0\x03req");
    }

    #[tokio::test]
    async fn a_udp_reply_gains_a_length_prefix() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let url = format!("udp://{}", socket.local_addr().unwrap());
        let kdc = tokio::spawn(async move {
            let mut received = vec![0; 16];
            let (len, from) = socket.recv_from(&mut received).await.unwrap();
            socket.send_to(b"reply", from).await.unwrap();
            received.truncate(len);
            received
        });

        let reply = KdcClient::new(TlsCryptoLevel::Normal)
            .send(&request(NetworkProtocol::Udp, &url, b"req"))
            .await
            .unwrap();
        assert_eq!(reply, b"\0\0\0\x05reply");
        assert_eq!(kdc.await.unwrap(), b"req");
    }

    /// Nothing listens at these URLs. A request that is sent fails with a
    /// connect error
    #[tokio::test]
    async fn a_post_quantum_only_level_allows_only_an_https_kdc_proxy() {
        let sent = error(NetworkProtocol::Https, "https://127.0.0.1:1/KdcProxy").await;
        assert!(
            sent.source()
                .and_then(|source| source.downcast_ref::<reqwest::Error>())
                .is_some_and(reqwest::Error::is_connect)
        );

        for (protocol, url) in [
            (NetworkProtocol::Tcp, "tcp://127.0.0.1:1"),
            (NetworkProtocol::Udp, "udp://127.0.0.1:1"),
            (NetworkProtocol::Http, "http://127.0.0.1:1/KdcProxy"),
        ] {
            let refused = error(protocol, url).await;
            assert!(
                matches!(refused.kind(), ConnectorErrorKind::Reason(_)),
                "{url}"
            );
        }
    }
}
