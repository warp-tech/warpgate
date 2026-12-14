use std::sync::LazyLock;

use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use tracing::warn;

pub static ROOT_CERT_STORE: LazyLock<RootCertStore> = LazyLock::new(|| {
    let mut roots = RootCertStore::empty();
    let (_, ignored) = roots.add_parsable_certificates(native_root_certificates());
    if ignored > 0 {
        warn!(
            ignored,
            "Skipped OS root certificates that rustls cannot parse"
        );
    }
    roots
});

/// The OS's trusted root certificates. Unreadable entries are logged and left
/// out. One bad entry must not break every verified connection
pub fn native_root_certificates() -> Vec<CertificateDer<'static>> {
    let result = rustls_native_certs::load_native_certs();
    for error in result.errors {
        warn!(%error, "Skipped an unreadable OS root certificate");
    }
    result.certs
}
