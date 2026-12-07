use poem::Request;
use poem::web::RemoteAddr;
use rustls::{ProtocolVersion, ServerConnection};
use warpgate_tls::is_post_quantum_group;

use crate::mtls_acceptor::{RemoteAddrExtension, annotate_remote_addr, remote_addr_annotation};

const ADDR_SCHEME: &str = "tls";

/// The outcome of a client connection's TLS handshake
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsConnectionInfo {
    /// For display, such as `TLS 1.3`
    pub version: String,
    /// The name of the key exchange group. `None` for a resumed TLS 1.2
    /// session, which exchanges no key
    pub key_exchange: Option<String>,
    pub post_quantum: bool,
}

impl TlsConnectionInfo {
    pub fn of(connection: &ServerConnection) -> Self {
        let group = connection
            .negotiated_key_exchange_group()
            .map(|group| group.name());
        Self {
            version: match connection.protocol_version() {
                Some(ProtocolVersion::TLSv1_3) => "TLS 1.3".into(),
                Some(ProtocolVersion::TLSv1_2) => "TLS 1.2".into(),
                Some(other) => format!("{other:?}"),
                None => "unknown".into(),
            },
            key_exchange: group.map(|group| format!("{group:?}")),
            post_quantum: group.is_some_and(is_post_quantum_group),
        }
    }

    /// Encodes the info into `remote_addr`.
    /// [`tls_connection_info_extension`] decodes it
    pub fn annotate(&self, remote_addr: &RemoteAddr) -> RemoteAddr {
        let payload = format!(
            "{}/{}/{}",
            self.version,
            self.key_exchange.as_deref().unwrap_or_default(),
            u8::from(self.post_quantum),
        );
        annotate_remote_addr(remote_addr, ADDR_SCHEME, &payload)
    }

    pub(crate) fn from_remote_addr(remote_addr: &RemoteAddr) -> Option<Self> {
        let mut parts = remote_addr_annotation(remote_addr, ADDR_SCHEME)?.split('/');
        let (version, key_exchange, post_quantum) = (parts.next()?, parts.next()?, parts.next()?);
        Some(Self {
            version: version.to_owned(),
            key_exchange: Some(key_exchange)
                .filter(|group| !group.is_empty())
                .map(str::to_owned),
            post_quantum: post_quantum == "1",
        })
    }
}

/// The TLS parameters of the client's connection to this node. `None` for a
/// request that another node forwarded
pub fn tls_connection_info(req: &Request) -> Option<&TlsConnectionInfo> {
    req.extensions().get::<TlsConnectionInfo>()
}

/// Middleware that turns the acceptor's annotation into a
/// [`TlsConnectionInfo`] request extension
pub fn tls_connection_info_extension()
-> RemoteAddrExtension<fn(&RemoteAddr) -> Option<TlsConnectionInfo>> {
    RemoteAddrExtension::new(TlsConnectionInfo::from_remote_addr)
}

#[cfg(test)]
mod tests {
    use poem::Addr;

    use super::*;

    #[test]
    fn survives_the_trip_through_the_remote_address() {
        let plain = RemoteAddr(Addr::SocketAddr("127.0.0.1:4000".parse().unwrap()));
        assert_eq!(TlsConnectionInfo::from_remote_addr(&plain), None);

        for info in [
            TlsConnectionInfo {
                version: "TLS 1.3".into(),
                key_exchange: Some("X25519MLKEM768".into()),
                post_quantum: true,
            },
            TlsConnectionInfo {
                version: "TLS 1.2".into(),
                key_exchange: None,
                post_quantum: false,
            },
        ] {
            let annotated = info.annotate(&plain);
            assert_eq!(TlsConnectionInfo::from_remote_addr(&annotated), Some(info));
        }
    }
}
