pub mod concurrent_acceptor;
pub mod fs;
pub mod hash;
pub mod ipnet;
pub mod locks;
pub mod logging;
pub mod net;
pub mod object_key;
pub mod otp;
pub mod password_policy;
pub mod proxy_protocol;
pub mod rng;
pub mod serde_base64;
pub mod serde_base64_secret;
pub mod username;
pub mod websocket;

/// Compare display names naturally and break ties by their original spelling.
pub fn natural_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    natord::compare_ignore_case(a, b).then_with(|| a.cmp(b))
}
