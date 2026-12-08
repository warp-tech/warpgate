use std::net::IpAddr;

use reqwest::ClientBuilder;

use crate::{RustlsSetupError, TlsCryptoLevel, configure_http_tls_override};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnencryptedHttp {
    Refuse,
    // used by cloud SDKs that need to talk to plain metadata endpoints
    Allow,
}

/// Instance metadata services and local credential agents are link-local or
/// loopback addresses, `fd00:ec2::/32` or `localhost`
pub fn is_credential_endpoint(host: &str) -> bool {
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
    accept_invalid_certs: bool,
    crypto_level: TlsCryptoLevel,
    plain_text: UnencryptedHttp,
) -> Result<ClientBuilder, RustlsSetupError> {
    #[allow(clippy::disallowed_methods)] // every client is built here
    let builder = reqwest::Client::builder();
    let Some(tls) = configure_http_tls_override(accept_invalid_certs, crypto_level, false)? else {
        return Ok(builder.danger_accept_invalid_certs(accept_invalid_certs));
    };
    let builder = builder.tls_backend_preconfigured(tls);
    Ok(match plain_text {
        UnencryptedHttp::Refuse => builder.https_only(true),
        UnencryptedHttp::Allow => builder,
    })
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
    fn a_post_quantum_only_level_gets_a_client() {
        for accept_invalid_certs in [false, true] {
            for plain_text in [UnencryptedHttp::Refuse, UnencryptedHttp::Allow] {
                http_client_builder(
                    accept_invalid_certs,
                    TlsCryptoLevel::PostQuantumOnly,
                    plain_text,
                )
                .unwrap()
                .build()
                .unwrap();
            }
        }
    }
}
