//! Tests the Vault backend against a real Vault or OpenBao server.
//!
//! These tests are `#[ignore]`d. Start a seeded dev server, export the variables
//! that it prints and run
//!
//!     tests/seed.sh bao        # or: vault
//!     cargo test -p warpgate-secrets-vault --test server -- --ignored
//!
//! Required:
//!     WARPGATE_VAULT_TEST_ADDR    http://127.0.0.1:<port>
//!     WARPGATE_VAULT_TEST_TOKEN   a root token

use warpgate_common::{
    BackendItem, ItemKind, ListScope, Secret, SecretBackendConfig, SecretBackendConnection,
    SecretError, SecretRef, SecretResolver, SshCertificateRequest, StoredSecret, VaultAuthConfig,
    VaultTokenAuth,
};
use warpgate_secrets_vault::VaultBackend;
use warpgate_tls::TlsCryptoLevel;

const PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SzG0lAjgNy4cBkrrQBqlLrO5CBHd9OX3 test";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

async fn backend(allowed_paths: &[&str], allowed_tags: &[&str]) -> VaultBackend {
    let token = env("WARPGATE_VAULT_TEST_TOKEN");
    backend_with(token, allowed_paths, allowed_tags).await
}

async fn backend_with(
    token: String,
    allowed_paths: &[&str],
    allowed_tags: &[&str],
) -> VaultBackend {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let auth = VaultAuthConfig::Token(VaultTokenAuth {
        token: StoredSecret::new(Secret::new(token)),
    });
    let config = SecretBackendConfig {
        name: "v".into(),
        address: env("WARPGATE_VAULT_TEST_ADDR"),
        namespace: None,
        connection: SecretBackendConnection::Vault(auth.clone()),
        tls_skip_verify: false,
        allowed_paths: allowed_paths.iter().map(|s| (*s).to_owned()).collect(),
        allowed_tags: allowed_tags.iter().map(|s| (*s).to_owned()).collect(),
    };
    VaultBackend::new(&config, &auth, TlsCryptoLevel::Normal)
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
    // This one has the tag with another value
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
    assert!(not_allowed(read(&b, "secret/wgtest/nothing").await));
}

#[tokio::test]
#[ignore = "needs a Vault or OpenBao server, see the module docs"]
async fn a_listing_walks_every_mount_and_marks_what_the_filters_admit() {
    let b = backend(&["ssh/sign/wgtest-role"], &["warpgate"]).await;
    let listing = b.list(ListScope::All).await.unwrap();
    assert!(!listing.truncated);
    let items = &listing.items;

    // Entries in subfolders are listed, on every KV v2 mount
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

    // Roles have no tags and can only be allowed by a prefix
    let role = item(items, "ssh/sign/wgtest-role");
    assert_eq!(role.kind, ItemKind::SshRole);
    assert!(role.allowed && role.enabled);
    assert!(!item(items, "ssh/sign/wgtest-other").allowed);

    // Tags are only returned if a filter needs them
    assert_eq!(
        item(items, "secret/wgtest/tagged").tags.get("team"),
        Some(&"a".to_owned())
    );
}

#[tokio::test]
#[ignore = "needs a Vault or OpenBao server, see the module docs"]
async fn a_listing_has_tags_that_no_filter_needs() {
    for paths in [&[][..], &["secret/wgtest"], &["elsewhere"]] {
        let listing = backend(paths, &[])
            .await
            .list(ListScope::All)
            .await
            .unwrap();
        let tagged = item(&listing.items, "secret/wgtest/tagged");
        assert_eq!(
            tagged.tags.get("team").map(String::as_str),
            Some("a"),
            "{paths:?}"
        );
    }
}

#[tokio::test]
#[ignore = "needs a Vault or OpenBao server, see the module docs"]
async fn a_listing_skips_what_the_token_may_not_list() {
    let b = backend_with("wgtest-limited".into(), &[], &[]).await;
    let listing = b.list(ListScope::All).await.unwrap();
    assert!(listing.items.is_empty());
    assert_eq!(listing.skipped, ["ssh/roles", "secret/wgtest/", "team/"]);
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
        let request = SshCertificateRequest::new(PUBLIC_KEY, "root", "test")?;
        b.sign_ssh_key("ssh", role, request).await
    }

    let by_prefix = backend(&["ssh/sign/wgtest-role"], &[]).await;
    let cert = sign(&by_prefix, "wgtest-role").await.unwrap();
    assert!(cert.starts_with("ssh-ed25519-cert-v01@openssh.com "));
    assert!(not_allowed(sign(&by_prefix, "wgtest-other").await));

    let by_tag = backend(&[], &["warpgate"]).await;
    assert!(not_allowed(sign(&by_tag, "wgtest-role").await));
}
