use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use warpgate_common::TargetHTTPOptions;
use warpgate_tls::UpgradableStream;

const TIMEOUT: Duration = Duration::from_secs(10);

fn run_without_proxy(test: &str) -> bool {
    const CHILD: &str = "WARPGATE_CA_TEST_WITHOUT_PROXY";
    if std::env::var_os(CHILD).is_some() {
        return false;
    }
    // Set proxy overrides only in a child process, without racing other tests
    // by mutating the environment of the multithreaded test runner.
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            &format!("client_cache::ca_tests::{test}"),
            "--exact",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env("NO_PROXY", "*")
        .env("no_proxy", "*")
        .status()
        .unwrap();
    assert!(status.success(), "HTTPS regression test failed: {status}");
    true
}

struct Server {
    port: u16,
    task: JoinHandle<()>,
}

impl Server {
    async fn start() -> Self {
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            CertificateDer::pem_slice_iter(SERVER_CERT.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            PrivateKeyDer::from_pem_slice(SERVER_KEY.as_bytes()).unwrap(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let _ = timeout(TIMEOUT, async move {
                let (stream, _) = listener.accept().await.unwrap();
                // Rejected certificates cause the client to close the handshake.
                type TlsStream = warpgate_tls::ServerTlsStream<tokio::net::TcpStream>;
                let upgraded = UpgradableStream::<TlsStream>::upgrade(
                    stream,
                    Arc::new(config),
                    Default::default(),
                )
                .await;
                let Ok(mut stream) = upgraded else {
                    return;
                };
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if stream.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    request.push(byte[0]);
                    assert!(request.len() < 8192);
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await
                    .unwrap();
                let _ = stream.shutdown().await;
            })
            .await;
        });
        Self { port, task }
    }

    fn url(&self, host: &str) -> String {
        format!("https://{host}:{}/", self.port)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Also clean up when a request or assertion fails.
        self.task.abort();
    }
}

fn options(url: &str, ca: Option<&str>, verify: bool) -> TargetHTTPOptions {
    serde_json::from_value(serde_json::json!({
        "url": url,
        "tls": { "ca": ca, "verify": verify }
    }))
    .unwrap()
}

async fn request(ca: Option<&str>, verify: bool, host: &str) -> Result<String, reqwest::Error> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut server = Server::start().await;
    let url = server.url(host);
    let client = super::build_client(&options(&url, ca, verify)).unwrap();
    let result = timeout(TIMEOUT, async {
        client
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await
    })
    .await
    .expect("HTTPS request timed out");
    timeout(TIMEOUT, &mut server.task)
        .await
        .expect("HTTPS server timed out")
        .unwrap();
    result
}

#[tokio::test]
async fn private_ca_bundle_verifies_http_target() {
    if run_without_proxy("private_ca_bundle_verifies_http_target") {
        return;
    }
    // The signing CA is second: parsing only the first certificate must fail.
    let bundle = format!("{FIRST_CA}\n{SECOND_CA}");
    let response = request(Some(&bundle), true, "127.0.0.1")
        .await
        .expect("the second private CA in tls.ca must verify the HTTPS target");
    assert_eq!(response, "ok");
}

#[tokio::test]
async fn missing_ca_rejects_private_http_target() {
    if run_without_proxy("missing_ca_rejects_private_http_target") {
        return;
    }
    let error = request(None, true, "127.0.0.1").await.unwrap_err();
    assert!(format!("{error:?}").contains("UnknownIssuer"), "{error:?}");
}

#[tokio::test]
async fn unrelated_ca_rejects_private_http_target() {
    if run_without_proxy("unrelated_ca_rejects_private_http_target") {
        return;
    }
    let error = request(Some(FIRST_CA), true, "127.0.0.1")
        .await
        .unwrap_err();
    assert!(format!("{error:?}").contains("UnknownIssuer"), "{error:?}");
}

#[tokio::test]
async fn private_ca_does_not_bypass_server_name_verification() {
    if run_without_proxy("private_ca_does_not_bypass_server_name_verification") {
        return;
    }
    let error = request(Some(SECOND_CA), true, "localhost")
        .await
        .unwrap_err();
    assert!(
        format!("{error:?}").contains("NotValidForName"),
        "{error:?}"
    );
}

#[test]
fn malformed_ca_rejected_when_verifying() {
    for ca in [
        "not a PEM certificate",
        "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----",
    ] {
        let error = super::build_client(&options("https://127.0.0.1", Some(ca), true)).unwrap_err();
        assert!(format!("{error:#}").contains("HTTP target CA"), "{error:#}");
    }
}

#[tokio::test]
async fn verification_bypass_ignores_malformed_ca() {
    if run_without_proxy("verification_bypass_ignores_malformed_ca") {
        return;
    }
    assert_eq!(
        request(Some("not a PEM certificate"), false, "localhost")
            .await
            .unwrap(),
        "ok"
    );
}

// Test-only keys and independent private CAs. Never use these credentials outside tests.
// Certificates are valid from 2020-01-01 to 2120-01-01; the leaf SAN is 127.0.0.1.
const FIRST_CA: &str = r#"-----BEGIN CERTIFICATE-----
MIIBdTCCARugAwIBAgIBATAKBggqhkjOPQQDAjAhMR8wHQYDVQQDDBZXYXJwZ2F0
ZSB0ZXN0IGZpcnN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAwMTAxMDAwMDAw
WjAhMR8wHQYDVQQDDBZXYXJwZ2F0ZSB0ZXN0IGZpcnN0IENBMFkwEwYHKoZIzj0C
AQYIKoZIzj0DAQcDQgAEskTGHs+QPDEAn7sYh16tHw/RKyQ004b5z7CUPANJgkP3
h54WjZE/inRn4Aknle1BmlK+RPRrmnWF+BXoUnvIbqNCMEAwDwYDVR0TAQH/BAUw
AwEB/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFPrxIRf0H3ArlyXBMj3nMO+q
aty0MAoGCCqGSM49BAMCA0gAMEUCIGWfwRIpyfks9srrIqWGSxfOqaR6PI9CZlWJ
ulD5cVx/AiEAqbEt1AAgu++QwrbTZf80pHTpXmagVt0SowUQJfFIxxU=
-----END CERTIFICATE-----
"#;

const SECOND_CA: &str = r#"-----BEGIN CERTIFICATE-----
MIIBeDCCAR2gAwIBAgIBAjAKBggqhkjOPQQDAjAiMSAwHgYDVQQDDBdXYXJwZ2F0
ZSB0ZXN0IHNlY29uZCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAw
MFowIjEgMB4GA1UEAwwXV2FycGdhdGUgdGVzdCBzZWNvbmQgQ0EwWTATBgcqhkjO
PQIBBggqhkjOPQMBBwNCAARcxvP+kEMXdjGwtYxgThmu2rjwwF0UPrO3PRYmFfgc
4KYo2WVrvgHDateOMkUBluxGkgqdEvF9QSyuw/J6w7Xeo0IwQDAPBgNVHRMBAf8E
BTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUgOBGyQWXu6fLfMHZM0rV
qjJbkZQwCgYIKoZIzj0EAwIDSQAwRgIhAJq/QGXs61E7i3LIqorB2NC+iIHZzBMz
L5EyuZRKiixmAiEAyHjzEKDWgwdkeDN75XHjQm9LQ58EGx08CrRMO2aOEU4=
-----END CERTIFICATE-----
"#;

const SERVER_CERT: &str = r#"-----BEGIN CERTIFICATE-----
MIIBtDCCAVmgAwIBAgIBAzAKBggqhkjOPQQDAjAiMSAwHgYDVQQDDBdXYXJwZ2F0
ZSB0ZXN0IHNlY29uZCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAw
MFowGDEWMBQGA1UEAwwNd2FycGdhdGUtdGVzdDBZMBMGByqGSM49AgEGCCqGSM49
AwEHA0IABGwX1S9ApAJeA+acOrwcjAHRu31Na7psFd87OfhsTc6onKg8r+vEB0K2
j0KMjYdcddH+ITjShUsKTcb97guzF6GjgYcwgYQwDAYDVR0TAQH/BAIwADAOBgNV
HQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDwYDVR0RBAgwBocEfwAA
ATAdBgNVHQ4EFgQUPhjRq3bgS5imyFstLmvSUJ5SWTIwHwYDVR0jBBgwFoAUgOBG
yQWXu6fLfMHZM0rVqjJbkZQwCgYIKoZIzj0EAwIDSQAwRgIhAMSrnxa9ungpoh+i
ADc6vSae9evS//DMxXCXApEOvleMAiEAgEZTZxhDfuc5IgwPZF+imvuF0w4iiALq
pqG0pX8f3nA=
-----END CERTIFICATE-----
"#;

const SERVER_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgQedEQdO8XB67ACjv
u24iBEwferGGJv0kQC0a1sfixw2hRANCAARsF9UvQKQCXgPmnDq8HIwB0bt9TWu6
bBXfOzn4bE3OqJyoPK/rxAdCto9CjI2HXHXR/iE40oVLCk3G/e4Lsxeh
-----END PRIVATE KEY-----
"#;
