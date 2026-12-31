pub mod api;
pub mod auth;
pub mod azure;
mod config;
pub mod consts;
pub mod encryption;
mod error;
pub mod eventhub;
pub mod fuzzy;
pub mod helpers;
pub mod http_headers;
pub mod secrets;
mod sso_error;
mod state;
mod try_macro;
mod types;
pub mod version;

pub use azure::{
    AzureCredentials, DeveloperToolsCredentials, ManagedIdentityCredentials,
    ServicePrincipalCredentials, WorkloadIdentityCredentials,
};
pub use config::*;
pub use error::{LoginRefusal, UserFacingReason, WarpgateError, io_connect_reason};
pub use helpers::password_policy::{PasswordPolicy, PasswordPolicyViolation, validate_password};
pub use helpers::sort::natural_cmp;
pub use secrets::{
    AzureKeyVaultAuth, BackendItem, BackendType, Health, ItemDetails, ItemKind, ItemVersion,
    ListScope, Listing, MaybeSecretRef, SecretBackendAuth, SecretBackendConfig,
    SecretBackendConnection, SecretError, SecretRef, SecretResolver, SshCertificateRequest,
    StoredSecrets, VaultAppRoleAuth, VaultAuthConfig, VaultKubernetesAuth, VaultTokenAuth,
};
pub use sso_error::SsoError;
pub use state::GlobalParams;
pub use types::*;
