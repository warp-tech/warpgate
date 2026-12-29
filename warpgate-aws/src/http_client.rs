use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aws_smithy_runtime_api::client::http::{
    HttpClient, HttpConnector, HttpConnectorFuture, HttpConnectorSettings, SharedHttpClient,
    SharedHttpConnector,
};
use aws_smithy_runtime_api::client::orchestrator::{HttpRequest, HttpResponse};
use aws_smithy_runtime_api::client::result::ConnectorError;
use aws_smithy_runtime_api::client::runtime_components::RuntimeComponents;
use aws_smithy_types::body::SdkBody;
use warpgate_tls::{
    ServerVerification, TlsCryptoLevel, UnencryptedHttp, http_client_builder, refuses_plain_text,
};

/// An SDK HTTP client restricted to `crypto_level`
pub fn http_client(crypto_level: TlsCryptoLevel) -> SharedHttpClient {
    SharedHttpClient::new(ReqwestHttpClient {
        crypto_level,
        connector: Arc::default(),
    })
}

type Timeouts = (Option<Duration>, Option<Duration>);

/// The SDK's default client picks its own crypto provider and trust store. This
/// one sends requests through reqwest with Warpgate's TLS setup
#[derive(Debug)]
struct ReqwestHttpClient {
    crypto_level: TlsCryptoLevel,
    /// The SDK asks for a connector for every request. Reusing it keeps the
    /// connection pool
    connector: Arc<Mutex<Option<(Timeouts, SharedHttpConnector)>>>,
}

impl HttpClient for ReqwestHttpClient {
    fn http_connector(
        &self,
        settings: &HttpConnectorSettings,
        _components: &RuntimeComponents,
    ) -> SharedHttpConnector {
        let timeouts = (settings.connect_timeout(), settings.read_timeout());
        let mut cached = self
            .connector
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((cached_timeouts, connector)) = cached.as_ref()
            && *cached_timeouts == timeouts
        {
            return connector.clone();
        }

        let connector = SharedHttpConnector::new(ReqwestConnector {
            crypto_level: self.crypto_level,
            client: build_client(self.crypto_level, timeouts).map_err(|e| e.to_string()),
        });
        *cached = Some((timeouts, connector.clone()));
        connector
    }
}

/// The SDK expects a client that follows no redirects. A proxy from the
/// environment would receive the plain HTTP credential requests
fn build_client(
    crypto_level: TlsCryptoLevel,
    (connect_timeout, read_timeout): Timeouts,
) -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    let mut builder = http_client_builder(
        ServerVerification::SYSTEM_ROOTS,
        crypto_level,
        UnencryptedHttp::Allow,
    )?
    .redirect(reqwest::redirect::Policy::none())
    .no_proxy();
    if let Some(timeout) = connect_timeout {
        builder = builder.connect_timeout(timeout);
    }
    if let Some(timeout) = read_timeout {
        builder = builder.read_timeout(timeout);
    }
    Ok(builder.build()?)
}

/// A client that could not be built fails every request with the reason
#[derive(Debug)]
struct ReqwestConnector {
    crypto_level: TlsCryptoLevel,
    client: Result<reqwest::Client, String>,
}

impl HttpConnector for ReqwestConnector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let crypto_level = self.crypto_level;
        let client = self.client.clone();
        HttpConnectorFuture::new(async move {
            let client = client.map_err(|e| ConnectorError::other(e.into(), None))?;
            let request = request
                .try_into_http1x()
                .map_err(|e| ConnectorError::user(e.into()))?
                .map(reqwest::Body::wrap);
            let uri = request.uri();
            if refuses_plain_text(crypto_level, uri.scheme_str(), uri.host()) {
                return Err(ConnectorError::user(
                    format!("the post-quantum policy refuses the plain-text endpoint {uri}").into(),
                ));
            }
            let request =
                reqwest::Request::try_from(request).map_err(|e| ConnectorError::user(e.into()))?;
            let response = client.execute(request).await.map_err(connector_error)?;
            let response = http::Response::from(response).map(SdkBody::from_body_1_x);
            HttpResponse::try_from(response).map_err(|e| ConnectorError::other(e.into(), None))
        })
    }
}

/// The SDK retries I/O errors and timeouts
fn connector_error(error: reqwest::Error) -> ConnectorError {
    if error.is_timeout() {
        ConnectorError::timeout(error.into())
    } else if error.is_connect() || error.is_request() || error.is_body() {
        ConnectorError::io(error.into())
    } else {
        ConnectorError::other(error.into(), None)
    }
}

#[cfg(test)]
mod tests {
    use aws_smithy_types::byte_stream::ByteStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    fn connector() -> ReqwestConnector {
        let crypto_level = TlsCryptoLevel::PostQuantumOnly;
        ReqwestConnector {
            crypto_level,
            client: build_client(crypto_level, (None, None)).map_err(|e| e.to_string()),
        }
    }

    #[tokio::test]
    async fn a_plain_text_request_to_another_host_is_refused() {
        let request = http::Request::get("http://minio.example.com:9000/bucket")
            .body(SdkBody::empty())
            .unwrap();
        let error = connector()
            .call(HttpRequest::try_from(request).unwrap())
            .await
            .unwrap_err();
        assert!(error.is_user(), "{error}");
    }

    #[tokio::test]
    async fn the_connector_sends_the_body_and_streams_the_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"payload") {
                assert_ne!(socket.read_buf(&mut request).await.unwrap(), 0);
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\nresponse")
                .await
                .unwrap();
            String::from_utf8(request).unwrap()
        });

        let request = http::Request::put(format!("http://{address}/object"))
            .body(SdkBody::from("payload"))
            .unwrap();
        let response = connector()
            .call(HttpRequest::try_from(request).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status().as_u16(), 200);
        let body = ByteStream::new(response.into_body())
            .collect()
            .await
            .unwrap()
            .into_bytes();
        assert_eq!(&body[..], b"response");
        assert!(server.await.unwrap().starts_with("PUT /object HTTP/1.1"));
    }
}
