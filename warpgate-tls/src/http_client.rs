use std::net::IpAddr;

use reqwest::ClientBuilder;

use crate::{RustlsSetupError, ServerVerification, TlsCryptoLevel, configure_http_tls_connector};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnencryptedHttp {
    Refuse,
    // used by cloud SDKs that need to talk to plain metadata endpoints
    Allow,
}

/// A post-quantum only level refuses plain HTTP to anything but a credential
/// endpoint. A client built with [`UnencryptedHttp::Allow`] checks each request
pub fn refuses_plain_text(
    crypto_level: TlsCryptoLevel,
    scheme: Option<&str>,
    host: Option<&str>,
) -> bool {
    crypto_level == TlsCryptoLevel::PostQuantumOnly
        && scheme != Some("https")
        && !host.is_some_and(is_credential_endpoint)
}

/// Instance metadata services and local credential agents are link-local or
/// loopback addresses, `fd00:ec2::/32` or `localhost`
fn is_credential_endpoint(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host.parse().is_ok_and(|address| match address {
            IpAddr::V4(address) => address.is_link_local() || address.is_loopback(),
            IpAddr::V6(address) => {
                address.is_loopback() || matches!(address.segments(), [0xfd00, 0x0ec2, ..])
            }
        })
}

/// A reqwest client builder restricted to `crypto_level`
pub fn http_client_builder(
    verification: ServerVerification<'_>,
    crypto_level: TlsCryptoLevel,
    plain_text: UnencryptedHttp,
) -> Result<ClientBuilder, RustlsSetupError> {
    #[allow(clippy::disallowed_methods)] // every client is built here
    let builder = reqwest::Client::builder().tls_backend_preconfigured(
        configure_http_tls_connector(verification, crypto_level, false)?,
    );
    Ok(builder.https_only(
        crypto_level == TlsCryptoLevel::PostQuantumOnly && plain_text == UnencryptedHttp::Refuse,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_endpoints_are_local() {
        for host in [
            "169.254.169.254",
            "169.254.170.2",
            "127.0.0.1",
            "[fd00:ec2::254]",
            "[::1]",
            "localhost",
        ] {
            assert!(is_credential_endpoint(host), "{host}");
        }
        for host in [
            "minio.example.com",
            "10.0.0.1",
            "[fd00::1]",
            "169.254.169.254.example.com",
            "localhost.example.com",
        ] {
            assert!(!is_credential_endpoint(host), "{host}");
        }
    }

    /// reqwest rejects a TLS config built with another rustls version. It does
    /// so only when the client is built
    #[test]
    fn every_level_gets_a_client() {
        for crypto_level in [TlsCryptoLevel::Normal, TlsCryptoLevel::PostQuantumOnly] {
            for verification in [ServerVerification::SYSTEM_ROOTS, ServerVerification::Skip] {
                for plain_text in [UnencryptedHttp::Refuse, UnencryptedHttp::Allow] {
                    http_client_builder(verification, crypto_level, plain_text)
                        .unwrap()
                        .build()
                        .unwrap();
                }
            }
        }
    }

    #[test]
    fn only_a_post_quantum_only_level_refuses_plain_text() {
        use TlsCryptoLevel::{Normal, PostQuantumOnly};
        let refuses = |level, scheme, host| refuses_plain_text(level, Some(scheme), Some(host));
        assert!(refuses(PostQuantumOnly, "http", "minio.example.com"));
        assert!(!refuses(PostQuantumOnly, "https", "minio.example.com"));
        assert!(!refuses(PostQuantumOnly, "http", "169.254.169.254"));
        assert!(!refuses(Normal, "http", "minio.example.com"));
    }
}
