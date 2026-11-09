mod blob;
mod credentials;
mod error;
mod keyvault;

pub use blob::{AzureBlobConfig, AzureBlobStorage, AzureBlockUpload};
pub use error::AzureError;
pub use keyvault::KeyVaultBackend;
pub use warpgate_common::{
    AzureCredentials, DeveloperToolsCredentials, ManagedIdentityCredentials,
    ServicePrincipalCredentials, WorkloadIdentityCredentials,
};
