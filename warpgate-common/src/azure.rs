use poem_openapi::{Object, Union};
use serde::{Deserialize, Serialize};

use crate::StoredSecret;

/// Entra ID credentials for Azure Storage and Key Vault. The storage SDK has no
/// shared-key support
// Defined in this crate because the secret backend settings use it
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
#[serde(tag = "mode")]
#[oai(discriminator_name = "mode", one_of)]
pub enum AzureCredentials {
    /// Identity assigned to an Azure VM or App Service
    ManagedIdentity(ManagedIdentityCredentials),
    /// Federated identity of an AKS pod. Configured through `AZURE_TENANT_ID`,
    /// `AZURE_CLIENT_ID` and `AZURE_FEDERATED_TOKEN_FILE`
    WorkloadIdentity(WorkloadIdentityCredentials),
    /// Works outside Azure. The only mode that stores a long-lived secret in the
    /// database
    ServicePrincipal(ServicePrincipalCredentials),
    /// Azure CLI or azd sign-in on a workstation
    DeveloperTools(DeveloperToolsCredentials),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object, Default)]
pub struct ManagedIdentityCredentials {
    /// Client ID of a user-assigned identity. `None` selects the system-assigned one
    pub client_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object, Default)]
pub struct WorkloadIdentityCredentials {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct ServicePrincipalCredentials {
    /// Directory (tenant) ID
    #[oai(validator(min_length = 1))]
    pub tenant_id: String,
    /// Application (client) ID
    #[oai(validator(min_length = 1))]
    pub client_id: String,
    /// Blank in responses. A blank value in an update keeps the stored secret
    pub client_secret: StoredSecret,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object, Default)]
pub struct DeveloperToolsCredentials {}

impl AzureCredentials {
    /// `None` for modes that get their credentials from the environment
    pub const fn stored_secret(&self) -> Option<&StoredSecret> {
        match self {
            Self::ServicePrincipal(sp) => Some(&sp.client_secret),
            _ => None,
        }
    }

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

    /// Saved configurations use this format. A round-trip test would not catch a
    /// renamed variant or field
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
