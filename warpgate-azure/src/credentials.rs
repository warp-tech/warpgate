use std::sync::Arc;

use azure_core::credentials::{Secret, TokenCredential};
use azure_core::http::ClientOptions;
use azure_identity::{
    ClientAssertionCredentialOptions, ClientSecretCredential, ClientSecretCredentialOptions,
    DeveloperToolsCredential, ManagedIdentityCredential, ManagedIdentityCredentialOptions,
    UserAssignedId, WorkloadIdentityCredential, WorkloadIdentityCredentialOptions,
};
use warpgate_common::AzureCredentials;

use crate::AzureError;

pub fn token_credential(
    credentials: &AzureCredentials,
    client_options: &ClientOptions,
) -> Result<Arc<dyn TokenCredential>, AzureError> {
    let client_options = client_options.clone();
    match credentials {
        AzureCredentials::ManagedIdentity(mi) => {
            let options = ManagedIdentityCredentialOptions {
                user_assigned_id: mi.client_id.clone().map(UserAssignedId::ClientId),
                client_options,
            };
            Ok(ManagedIdentityCredential::new(Some(options))?)
        }
        AzureCredentials::WorkloadIdentity(_) => Ok(WorkloadIdentityCredential::new(Some(
            WorkloadIdentityCredentialOptions {
                credential_options: ClientAssertionCredentialOptions { client_options },
                ..Default::default()
            },
        ))?),
        AzureCredentials::ServicePrincipal(sp) => {
            let secret = sp
                .client_secret
                .reveal()
                .map_err(|e| AzureError::Config(format!("client secret: {e}")))?;
            Ok(ClientSecretCredential::new(
                &sp.tenant_id,
                sp.client_id.clone(),
                Secret::new(secret.expose_secret().clone()),
                Some(ClientSecretCredentialOptions { client_options }),
            )?)
        }
        AzureCredentials::DeveloperTools(_) => Ok(DeveloperToolsCredential::new(None)?),
    }
}
