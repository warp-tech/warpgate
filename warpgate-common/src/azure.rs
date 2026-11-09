use poem_openapi::{Object, Union};
use serde::{Deserialize, Serialize};

use crate::StoredSecret;

/// How a client authenticates to Azure Storage or Key Vault.
///
/// Every mode is Entra ID, because that is all the SDK has: `azure_storage_blob`
/// 1.x accepts an `Option<Arc<dyn TokenCredential>>` and ships no shared-key
/// credential, so a storage-account key cannot be used to authenticate here.
/// `ServicePrincipal` is the way to hand Warpgate explicit credentials.
// Defined here rather than in `warpgate-azure` so that secret backend
// settings, which live in this crate, can carry it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "mode")]
#[oai(discriminator_name = "mode", one_of)]
pub enum AzureCredentials {
    /// Managed identity — how a Warpgate on a VM or App Service authenticates.
    ManagedIdentity(ManagedIdentityCredentials),
    /// Federated workload identity, configured entirely by environment:
    /// `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_FEDERATED_TOKEN_FILE`.
    /// This is how a Warpgate pod on AKS authenticates.
    WorkloadIdentity(WorkloadIdentityCredentials),
    /// An explicit service principal — tenant, client and secret supplied here.
    ///
    /// The fallback for a Warpgate that cannot use an identity assigned to it,
    /// and the only mode that works from outside Azure. It is also the only one
    /// that puts a long-lived secret in the database, which is precisely what
    /// the identity-based modes above exist to avoid; prefer them where the
    /// host can provide an identity.
    ServicePrincipal(ServicePrincipalCredentials),
    /// Azure CLI / azd sign-in — for running Warpgate on a workstation.
    DeveloperTools(DeveloperToolsCredentials),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object, Default)]
pub struct ManagedIdentityCredentials {
    /// Client ID of a user-assigned identity; `None` selects the system-assigned one.
    pub client_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object, Default)]
pub struct WorkloadIdentityCredentials {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct ServicePrincipalCredentials {
    /// Directory (tenant) ID.
    #[oai(validator(min_length = 1))]
    pub tenant_id: String,
    /// Application (client) ID.
    #[oai(validator(min_length = 1))]
    pub client_id: String,
    /// Blank in responses; blank in an update keeps the stored secret.
    pub client_secret: StoredSecret,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object, Default)]
pub struct DeveloperToolsCredentials {}

impl AzureCredentials {
    /// Whether this mode carries a secret Warpgate has to store.
    ///
    /// The other three resolve their credential from the environment, so there
    /// is nothing to redact on the way out or refill on the way back in.
    pub const fn stored_secret(&self) -> Option<&StoredSecret> {
        match self {
            Self::ServicePrincipal(sp) => Some(&sp.client_secret),
            _ => None,
        }
    }

    /// The stored secret, for redacting it on the way out or restoring it on
    /// the way back in.
    pub const fn stored_secret_mut(&mut self) -> Option<&mut StoredSecret> {
        match self {
            Self::ServicePrincipal(sp) => Some(&mut sp.client_secret),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only the service principal carries something Warpgate stores. The other
    /// three resolve from the environment, so there is nothing to encrypt,
    /// redact or refill.
    #[test]
    fn only_the_service_principal_carries_a_stored_secret() {
        assert!(
            AzureCredentials::ManagedIdentity(ManagedIdentityCredentials::default())
                .stored_secret()
                .is_none()
        );
        assert!(
            AzureCredentials::WorkloadIdentity(WorkloadIdentityCredentials {})
                .stored_secret()
                .is_none()
        );
        assert!(
            AzureCredentials::DeveloperTools(DeveloperToolsCredentials {})
                .stored_secret()
                .is_none()
        );
        assert!(
            AzureCredentials::ServicePrincipal(ServicePrincipalCredentials {
                tenant_id: "t".into(),
                client_id: "c".into(),
                client_secret: "s".to_owned().into(),
            })
            .stored_secret()
            .is_some()
        );
    }

    /// Pins the stored form. A round trip would still pass after a variant or
    /// field rename, while every configuration already saved stopped loading.
    #[test]
    fn saved_credentials_keep_loading() {
        for (json, expected) in [
            (
                r#"{"mode":"ManagedIdentity"}"#,
                AzureCredentials::ManagedIdentity(ManagedIdentityCredentials { client_id: None }),
            ),
            (
                r#"{"mode":"ManagedIdentity","client_id":"a-user-assigned-id"}"#,
                AzureCredentials::ManagedIdentity(ManagedIdentityCredentials {
                    client_id: Some("a-user-assigned-id".into()),
                }),
            ),
            (
                r#"{"mode":"WorkloadIdentity"}"#,
                AzureCredentials::WorkloadIdentity(WorkloadIdentityCredentials {}),
            ),
            (
                r#"{"mode":"DeveloperTools"}"#,
                AzureCredentials::DeveloperTools(DeveloperToolsCredentials {}),
            ),
            (
                r#"{"mode":"ServicePrincipal","tenant_id":"t","client_id":"c","client_secret":"s"}"#,
                AzureCredentials::ServicePrincipal(ServicePrincipalCredentials {
                    tenant_id: "t".into(),
                    client_id: "c".into(),
                    client_secret: "s".to_owned().into(),
                }),
            ),
        ] {
            let parsed: AzureCredentials =
                serde_json::from_str(json).unwrap_or_else(|e| panic!("{json} did not parse: {e}"));
            assert_eq!(parsed, expected, "{json}");
        }
    }
}
