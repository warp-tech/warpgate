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
use rustls::ClientConfig;
use warpgate_tls::{TlsCryptoLevel, configure_http_tls_override};

use crate::AwsError;

/// An SDK HTTP client restricted to `crypto_level`. `None` keeps the SDK's
/// own client
pub(crate) fn http_client(
    crypto_level: TlsCryptoLevel,
) -> Result<Option<SharedHttpClient>, AwsError> {
    let tls = configure_http_tls_override(false, crypto_level, false)
        .map_err(|e| AwsError::Other(Box::new(e)))?;
    Ok(tls.map(|tls| {
        SharedHttpClient::new(ReqwestHttpClient {
            tls,
            connector: Arc::default(),
        })
    }))
}

type Timeouts = (Option<Duration>, Option<Duration>);

/// The SDK's own client builds its TLS from a crypto provider of its choice,
/// which can't be restricted to post-quantum groups. This one sends requests
/// through reqwest with Warpgate's TLS setup. IMDS is plain HTTP, so it is not
/// limited to HTTPS
#[derive(Debug)]
struct ReqwestHttpClient {
    tls: ClientConfig,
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

        let mut builder = reqwest::Client::builder().tls_backend_preconfigured(self.tls.clone());
        if let Some(timeout) = timeouts.0 {
            builder = builder.connect_timeout(timeout);
        }
        if let Some(timeout) = timeouts.1 {
            builder = builder.read_timeout(timeout);
        }
        let connector =
            SharedHttpConnector::new(ReqwestConnector(builder.build().map_err(|e| e.to_string())));
        *cached = Some((timeouts, connector.clone()));
        connector
    }
}

/// A client that could not be built fails every request with the reason
#[derive(Debug)]
struct ReqwestConnector(Result<reqwest::Client, String>);

impl HttpConnector for ReqwestConnector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let client = self.0.clone();
        HttpConnectorFuture::new(async move {
            let client = client.map_err(|e| ConnectorError::other(e.into(), None))?;
            let request = request
                .try_into_http1x()
                .map_err(|e| ConnectorError::user(e.into()))?
                .map(reqwest::Body::wrap);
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
        let tls = configure_http_tls_override(false, TlsCryptoLevel::PostQuantumOnly, false)
            .unwrap()
            .unwrap();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .build()
            .unwrap();
        let response = ReqwestConnector(Ok(client))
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
