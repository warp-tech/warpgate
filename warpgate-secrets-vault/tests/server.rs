//! Exercises the Vault backend against a real Vault or OpenBao server.
//!
//! These are `#[ignore]`d, so an ordinary `cargo test` reports them as
//! ignored. Start a seeded dev server, export what it prints and run
//!
//!     tests/seed.sh bao        # or: vault
//!     cargo test -p warpgate-secrets-vault --test server -- --ignored
//!
//! Required:
//!     WARPGATE_VAULT_TEST_ADDR    http://127.0.0.1:<port>
//!     WARPGATE_VAULT_TEST_TOKEN   a root token

use warpgate_common::{
    BackendItem, ItemKind, Secret, SecretBackendConfig, SecretError, SecretRef, SecretResolver,
    StoredSecret, VaultAuthConfig, VaultTokenAuth,
};
use warpgate_secrets_vault::VaultBackend;
use warpgate_tls::TlsCryptoLevel;

const PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SzG0lAjgNy4cBkrrQBqlLrO5CBHd9OX3 test";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

async fn backend(allowed_paths: &[&str], allowed_tags: &[&str]) -> VaultBackend {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let config = SecretBackendConfig {
        name: "v".into(),
        address: env("WARPGATE_VAULT_TEST_ADDR"),
        namespace: None,
        auth: VaultAuthConfig::Token(VaultTokenAuth {
            token: StoredSecret::new(Secret::new(env("WARPGATE_VAULT_TEST_TOKEN"))),
        }),
        tls_skip_verify: false,
        allowed_paths: allowed_paths.iter().map(|s| (*s).to_owned()).collect(),
        allowed_tags: allowed_tags.iter().map(|s| (*s).to_owned()).collect(),
    };
    VaultBackend::new(&config, TlsCryptoLevel::Normal)
        .await
        .unwrap()
}

async fn read(backend: &VaultBackend, path: &str) -> Result<String, SecretError> {
    let reference: SecretRef = format!("secret://v/{path}#password").parse().unwrap();
    backend
        .resolve(&reference)
        .await
        .map(|s| s.expose_secret().clone())
}

fn not_allowed<T: std::fmt::Debug>(result: Result<T, SecretError>) -> bool {
    matches!(result, Err(SecretError::PathNotAllowed { .. }))
}

fn item<'a>(items: &'a [BackendItem], name: &str) -> &'a BackendItem {
    items
        .iter()
        .find(|i| i.name == name)
        .unwrap_or_else(|| panic!("{name} is not listed"))
}

#[tokio::test]
#[ignore = "needs a Vault or OpenBao server, see the module docs"]
async fn an_exact_tag_admits_an_entry() {
    let b = backend(&[], &["warpgate=true"]).await;
    assert_eq!(read(&b, "secret/wgtest/tagged").await.unwrap(), "hunter2");
    assert!(not_allowed(read(&b, "secret/wgtest/untagged").await));
    // The tag exists on this one, with another value
    assert!(not_allowed(read(&b, "secret/wgtest/flag").await));
}

#[tokio::test]
#[ignore = "needs a Vault or OpenBao server, see the module docs"]
async fn a_bare_key_admits_any_value_of_the_tag() {
    let b = backend(&[], &["warpgate"]).await;
    assert_eq!(read(&b, "secret/wgtest/tagged").await.unwrap(), "hunter2");
    assert_eq!(read(&b, "secret/wgtest/flag").await.unwrap(), "flagval");
    assert!(not_allowed(read(&b, "secret/wgtest/untagged").await));
}

#[tokio::test]
#[ignore = "needs a Vault or OpenBao server, see the module docs"]
async fn a_prefix_or_a_tag_admits_an_entry() {
    let b = backend(&["secret/wgtest/untagged"], &["team=a"]).await;
    assert_eq!(read(&b, "secret/wgtest/tagged").await.unwrap(), "hunter2");
    assert_eq!(
        read(&b, "secret/wgtest/untagged").await.unwrap(),
        "plainval"
    );
    assert!(not_allowed(read(&b, "secret/wgtest/flag").await));
}

#[tokio::test]
#[ignore = "needs a Vault or OpenBao server, see the module docs"]
async fn a_missing_entry_is_a_refusal_when_only_tags_admit() {
    let b = backend(&[], &["warpgate"]).await;
    assert!(
        read(&b, "secret/wgtest/nothing").await.is_err(),
        "a missing entry must not read as a value"
    );
}

#[tokio::test]
#[ignore = "needs a Vault or OpenBao server, see the module docs"]
async fn a_listing_walks_every_mount_and_marks_what_the_filters_admit() {
    let b = backend(&["ssh/sign/wgtest-role"], &["warpgate"]).await;
    let listing = b.list().await.unwrap();
    assert!(!listing.truncated);
    let items = &listing.items;

    // A folder is followed down to its entries, on every KV v2 mount
    for name in [
        "secret/wgtest/deep/er/entry",
        "team/app/db",
        "secret/wgtest/tagged",
    ] {
        assert_eq!(item(items, name).kind, ItemKind::Secret);
    }
    assert!(item(items, "secret/wgtest/tagged").allowed);
    assert!(item(items, "secret/wgtest/flag").allowed);
    assert!(!item(items, "secret/wgtest/untagged").allowed);
    assert!(!item(items, "secret/wgtest/deep/er/entry").allowed);
    assert!(!item(items, "team/app/db").allowed);

    // A role has no tags, so only a prefix admits it
    let role = item(items, "ssh/sign/wgtest-role");
    assert_eq!(role.kind, ItemKind::SshRole);
    assert!(role.allowed && role.enabled);
    assert!(!item(items, "ssh/sign/wgtest-other").allowed);

    // Tags are shown where they decided admission
    assert_eq!(
        item(items, "secret/wgtest/tagged").tags.get("team"),
        Some(&"a".to_owned())
    );
}

#[tokio::test]
#[ignore = "needs a Vault or OpenBao server, see the module docs"]
async fn field_names_are_listed_without_their_values() {
    let b = backend(&[], &[]).await;
    assert_eq!(
        b.fields("secret/wgtest/tagged").await.unwrap(),
        ["password", "user"]
    );
    assert!(matches!(
        b.fields("secret/wgtest/nothing").await,
        Err(SecretError::NotFound { .. })
    ));
    assert!(matches!(
        b.fields("secret").await,
        Err(SecretError::InvalidRef(_))
    ));
}

#[tokio::test]
#[ignore = "needs a Vault or OpenBao server, see the module docs"]
async fn signing_needs_a_prefix_since_roles_have_no_tags() {
    async fn sign(b: &VaultBackend, role: &str) -> Result<String, SecretError> {
        b.sign_ssh_key("ssh", role, PUBLIC_KEY, "root", "test")
            .await
    }

    let by_prefix = backend(&["ssh/sign/wgtest-role"], &[]).await;
    let cert = sign(&by_prefix, "wgtest-role").await.unwrap();
    assert!(
        cert.starts_with("ssh-ed25519-cert-v01@openssh.com "),
        "{cert}"
    );
    assert!(not_allowed(sign(&by_prefix, "wgtest-other").await));

    let by_tag = backend(&[], &["warpgate"]).await;
    assert!(not_allowed(sign(&by_tag, "wgtest-role").await));
}
