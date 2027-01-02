//! Tests the Key Vault backend against a real vault.
//!
//! There is no Key Vault emulator, and these tests are `#[ignore]`d. Run them with
//! `cargo test -p warpgate-azure --test keyvault -- --ignored`.
//!
//! Required:
//!     WARPGATE_AZURE_TEST_KEYVAULT_URL    https://<name>.vault.azure.net
//!     WARPGATE_AZURE_TEST_TENANT_ID
//!     WARPGATE_AZURE_TEST_CLIENT_ID
//!     WARPGATE_AZURE_TEST_CLIENT_SECRET
//! Optional:
//!     WARPGATE_AZURE_TEST_CERT_OUT        file to write the signed certificate to
//!
//! The principal needs the Secrets User and Crypto User roles on the vault,
//! and the vault holds, with the `wgtest-` prefix:
//!     secrets  tagged (value hunter2, tags warpgate=true team=a)
//!              flag (tag warpgate, empty value)
//!              untagged (no tags)
//!     keys     key (EC P-256, tag warpgate=true), key-plain (EC P-256)

use russh::keys::ssh_key::public::KeyData;
use russh::keys::ssh_key::{Algorithm, Certificate, PrivateKey};
use warpgate_azure::{AzureCredentials, KeyVaultBackend, ServicePrincipalCredentials};
use warpgate_common::helpers::rng::get_crypto_rng;
use warpgate_common::{
    ItemKind, ListScope, SecretBackendConfig, SecretBackendConnection, SecretError, SecretRef,
    SecretResolver, SshCertificateRequest,
};
use warpgate_tls::TlsCryptoLevel;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn backend(allowed_paths: &[&str], allowed_tags: &[&str]) -> KeyVaultBackend {
    let credentials = AzureCredentials::ServicePrincipal(ServicePrincipalCredentials {
        tenant_id: env("WARPGATE_AZURE_TEST_TENANT_ID"),
        client_id: env("WARPGATE_AZURE_TEST_CLIENT_ID"),
        client_secret: env("WARPGATE_AZURE_TEST_CLIENT_SECRET").into(),
    });
    let config = SecretBackendConfig {
        name: "kv".into(),
        address: env("WARPGATE_AZURE_TEST_KEYVAULT_URL"),
        namespace: None,
        connection: SecretBackendConnection::AzureKeyVault(credentials.clone()),
        tls_skip_verify: false,
        allowed_paths: allowed_paths.iter().map(|s| (*s).to_owned()).collect(),
        allowed_tags: allowed_tags.iter().map(|s| (*s).to_owned()).collect(),
    };
    KeyVaultBackend::new(&config, &credentials, TlsCryptoLevel::Normal).unwrap()
}

async fn read(backend: &KeyVaultBackend, name: &str) -> Result<String, SecretError> {
    let reference: SecretRef = format!("secret://kv/{name}").parse().unwrap();
    backend
        .resolve(&reference)
        .await
        .map(|s| s.expose_secret().clone())
}

async fn sign(backend: &KeyVaultBackend, key: &str) -> Result<String, SecretError> {
    let subject = PrivateKey::random(&mut get_crypto_rng(), Algorithm::Ed25519).unwrap();
    backend
        .sign_ssh_key(
            key,
            SshCertificateRequest::new(&subject.public_key().to_openssh().unwrap(), "root", "test")
                .unwrap(),
        )
        .await
}

fn not_allowed<T: std::fmt::Debug>(result: Result<T, SecretError>) -> bool {
    matches!(result, Err(SecretError::PathNotAllowed { .. }))
}

#[tokio::test]
#[ignore = "needs a real Azure key vault"]
async fn an_exact_tag_admits_a_secret() {
    let b = backend(&[], &["warpgate=true"]);
    assert_eq!(read(&b, "wgtest-tagged").await.unwrap(), "hunter2");
    assert!(not_allowed(read(&b, "wgtest-untagged").await));
    // This one has the tag with another value
    assert!(not_allowed(read(&b, "wgtest-flag").await));
}

#[tokio::test]
#[ignore = "needs a real Azure key vault"]
async fn a_bare_key_admits_any_value_of_the_tag() {
    let b = backend(&[], &["warpgate"]);
    assert_eq!(read(&b, "wgtest-tagged").await.unwrap(), "hunter2");
    assert_eq!(read(&b, "wgtest-flag").await.unwrap(), "flagval");
    assert!(not_allowed(read(&b, "wgtest-untagged").await));
}

#[tokio::test]
#[ignore = "needs a real Azure key vault"]
async fn a_prefix_or_a_tag_admits_a_secret() {
    let b = backend(&["wgtest-untagged"], &["team=a"]);
    assert_eq!(read(&b, "wgtest-tagged").await.unwrap(), "hunter2");
    assert_eq!(read(&b, "wgtest-untagged").await.unwrap(), "plainval");
    assert!(not_allowed(read(&b, "wgtest-flag").await));
}

#[tokio::test]
#[ignore = "needs a real Azure key vault"]
async fn a_missing_item_is_a_refusal_when_only_tags_admit() {
    // The error must not reveal which names or versions exist
    let b = backend(&[], &["warpgate=true"]);
    assert!(not_allowed(read(&b, "wgtest-absent").await));
    assert!(not_allowed(
        read(&b, &format!("wgtest-tagged/{}", "0".repeat(32))).await
    ));
    assert!(not_allowed(sign(&b, "wgtest-absent-key").await));
    // A name on the allowed list may be reported as missing
    let b = backend(&["wgtest-absent"], &["warpgate=true"]);
    assert!(matches!(
        read(&b, "wgtest-absent").await,
        Err(SecretError::NotFound { .. })
    ));
}

#[tokio::test]
#[ignore = "needs a real Azure key vault"]
async fn a_tag_admits_a_signing_key() {
    let b = backend(&[], &["warpgate=true"]);
    let certificate = sign(&b, "wgtest-key").await.unwrap();
    if let Ok(out) = std::env::var("WARPGATE_AZURE_TEST_CERT_OUT") {
        std::fs::write(out, &certificate).unwrap();
    }
    let certificate = Certificate::from_openssh(&certificate).unwrap();
    assert_eq!(certificate.valid_principals(), ["root"]);
    assert!(matches!(certificate.signature_key(), KeyData::Ecdsa(_)));
    let ca = certificate.signature_key().fingerprint(Default::default());
    certificate.validate([&ca]).unwrap();
    assert!(not_allowed(sign(&b, "wgtest-key-plain").await));
}

#[tokio::test]
#[ignore = "needs a real Azure key vault"]
async fn a_prefix_admits_a_signing_key_without_a_tag() {
    let b = backend(&["wgtest-key-plain"], &["warpgate=true"]);
    assert!(sign(&b, "wgtest-key-plain").await.is_ok());
    assert!(sign(&b, "wgtest-key").await.is_ok());
}

#[tokio::test]
#[ignore = "needs a real Azure key vault"]
async fn a_listing_marks_what_the_filters_admit_and_shows_no_value() {
    let listing = backend(&[], &["warpgate=true"])
        .list(ListScope::All)
        .await
        .unwrap();
    let find = |name: &str, kind: ItemKind| {
        listing
            .items
            .iter()
            .find(|i| i.name == name && i.kind == kind)
            .unwrap_or_else(|| panic!("{name} is not listed"))
    };
    let tagged = find("wgtest-tagged", ItemKind::Secret);
    assert!(tagged.allowed && tagged.enabled);
    assert_eq!(tagged.tags.get("team").map(String::as_str), Some("a"));
    assert!(!find("wgtest-untagged", ItemKind::Secret).allowed);
    assert!(!find("wgtest-flag", ItemKind::Secret).allowed);
    assert!(find("wgtest-key", ItemKind::Key).allowed);
    assert!(!find("wgtest-key-plain", ItemKind::Key).allowed);
    assert!(!listing.truncated);
    let shown = format!("{listing:?}");
    assert!(
        ["hunter2", "flagval", "plainval"]
            .iter()
            .all(|v| !shown.contains(v))
    );

    // An allowed name needs no tag
    let listing = backend(&["wgtest-untagged"], &[])
        .list(ListScope::All)
        .await
        .unwrap();
    assert!(
        listing
            .items
            .iter()
            .any(|i| i.name == "wgtest-untagged" && i.allowed)
    );
    assert!(
        listing
            .items
            .iter()
            .all(|i| i.allowed == (i.name == "wgtest-untagged"))
    );
}

#[tokio::test]
#[ignore = "needs a real Azure key vault"]
async fn details_list_versions_and_refuse_fields_of_a_plain_secret() {
    let b = backend(&[], &["warpgate=true"]);
    let details = b.details("wgtest-tagged", None, false).await.unwrap();
    assert!(!details.versions.is_empty());
    assert!(details.versions[0].enabled);
    assert!(details.fields.is_empty());
    // The value is not a JSON object and has no fields
    assert!(matches!(
        b.details("wgtest-tagged", None, true).await,
        Err(SecretError::InvalidRef(_))
    ));
    // Versions are only listed for allowed items
    assert!(not_allowed(b.details("wgtest-untagged", None, false).await));
}
