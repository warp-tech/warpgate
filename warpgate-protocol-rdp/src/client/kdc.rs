use ironrdp_connector::sspi::generator::NetworkRequest;
use ironrdp_connector::sspi::network_client::NetworkProtocol;
use ironrdp_connector::{ConnectorResult, custom_err, reason_err};
use ironrdp_tokio::NetworkClient;
use ironrdp_tokio::reqwest::ReqwestNetworkClient;
use tracing::warn;
use warpgate_tls::{TlsCryptoLevel, UnencryptedHttp, http_client_builder};

/// PQ policy aware client
pub(super) struct KdcClient {
    direct: ReqwestNetworkClient,
    crypto_level: TlsCryptoLevel,
    proxy: Option<reqwest::Client>,
}

impl KdcClient {
    pub(super) fn new(crypto_level: TlsCryptoLevel) -> Self {
        Self {
            direct: ReqwestNetworkClient::new(),
            crypto_level,
            proxy: None,
        }
    }

    async fn send_to_proxy(&mut self, request: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        let client = match self.proxy.take() {
            Some(client) => client,
            None => http_client_builder(false, self.crypto_level, UnencryptedHttp::Refuse)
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
            (NetworkProtocol::Tcp | NetworkProtocol::Udp, TlsCryptoLevel::Normal) => {
                self.direct.send_request(request).await
            }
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

#[cfg(test)]
mod tests {
    use std::error::Error;

    use ironrdp_connector::{ConnectorError, ConnectorErrorKind};

    use super::*;

    async fn error(protocol: NetworkProtocol, url: &str) -> ConnectorError {
        let request = NetworkRequest {
            protocol,
            url: url.parse().unwrap(),
            data: vec![],
        };
        KdcClient::new(TlsCryptoLevel::PostQuantumOnly)
            .send(&request)
            .await
            .unwrap_err()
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
