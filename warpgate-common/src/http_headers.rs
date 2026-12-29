use std::collections::HashSet;
use std::sync::LazyLock;

use poem::http::{self, HeaderName};

/// Headers that should not be forwarded to upstream when proxying HTTP requests
static DONT_FORWARD_HEADERS: LazyLock<HashSet<HeaderName>> = LazyLock::new(|| {
    #[allow(clippy::mutable_key_type)]
    let mut s = HashSet::new();
    s.insert(http::header::ACCEPT_ENCODING);
    s.insert(http::header::SEC_WEBSOCKET_EXTENSIONS);
    s.insert(http::header::SEC_WEBSOCKET_ACCEPT);
    s.insert(http::header::SEC_WEBSOCKET_KEY);
    s.insert(http::header::SEC_WEBSOCKET_VERSION);
    s.insert(http::header::UPGRADE);
    s.insert(http::header::HOST);
    s.insert(http::header::CONNECTION);
    s.insert(http::header::STRICT_TRANSPORT_SECURITY);
    s.insert(http::header::UPGRADE_INSECURE_REQUESTS);
    s
});

pub fn is_forwarding_header(header_name: &HeaderName) -> bool {
    header_name == http::header::FORWARDED
        || header_name == X_FORWARDED_FOR
        || header_name == X_FORWARDED_HOST
        || header_name == X_FORWARDED_PROTO
        || header_name == X_REAL_IP
}

pub static X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
pub static X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
pub static X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
pub static X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");

pub static X_WARPGATE_TOKEN: HeaderName = HeaderName::from_static("x-warpgate-token");
pub static X_WARPGATE_TICKET: HeaderName = HeaderName::from_static("x-warpgate-ticket");
pub static X_WARPGATE_CLUSTER_NODE: HeaderName = HeaderName::from_static("x-warpgate-cluster-node");
/// Acting user ID of intra cluster request
pub static X_WARPGATE_CLUSTER_IDENTITY: HeaderName =
    HeaderName::from_static("x-warpgate-cluster-identity");
/// Set when the acting user of an intra cluster request used an API token
pub static X_WARPGATE_CLUSTER_IDENTITY_TOKEN: HeaderName =
    HeaderName::from_static("x-warpgate-cluster-identity-token");
/// Acting origin client IP for intra cluster request
pub static X_WARPGATE_CLUSTER_CLIENT_IP: HeaderName =
    HeaderName::from_static("x-warpgate-cluster-client-ip");

pub fn may_forward_header(header_name: &HeaderName) -> bool {
    // CGI-style backends map both `-` and `_` to the same variable
    if header_name.as_str().contains('_') {
        return HeaderName::from_bytes(header_name.as_str().replace('_', "-").as_bytes())
            .is_ok_and(|normalized| may_forward_header(&normalized));
    }
    !DONT_FORWARD_HEADERS.contains(header_name)
        && !is_forwarding_header(header_name)
        && !header_name.as_str().starts_with("x-warpgate-")
}
