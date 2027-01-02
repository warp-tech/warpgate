use std::collections::HashSet;
use std::mem::{Discriminant, discriminant};

use poem::Request;
use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, DatabaseConnection, EntityTrait, ModelTrait, QuerySelect,
    Set,
};
use uuid::Uuid;
use warpgate_common::{
    AdminPermission, GoogleProviderConfig, MaybeSecretRef, RoleMappings, SsoInternalProviderConfig,
    SsoProviderConfig, StoredSecrets, WarpgateConfig, WarpgateError, natural_cmp,
};
use warpgate_common_http::ext::{construct_external_url, sso_return_url};
use warpgate_core::logging::CredentialChange;
use warpgate_core::resources::audit::{self, Audited, ComparableValues, RowKind, Subject};
use warpgate_core::resources::{ResourceError, secret_backends};
use warpgate_core::{Services, role_key, sso_providers};
use warpgate_db_entities::Parameters::PasswordLoginMode;
use warpgate_db_entities::{AdminRole, Parameters, Role, SsoProvider, User};

use super::AdminContext;
use crate::api::common::{audit_credential, is_unique_violation};

#[derive(Object)]
#[oai(rename = "SsoProvider")]
pub struct SsoProviderModel {
    pub id: Uuid,
    #[oai(flatten)]
    pub config: SsoProviderConfig,
    pub service_account_key_set: bool,
    /// Number of SSO credentials for this provider
    pub credential_count: u64,
    /// Number of them that have no subject yet
    pub pending_credential_count: u64,
    #[oai(flatten)]
    pub urls: SsoProviderUrls,
}

/// URLs to register at the provider. A URL is `null` if it cannot be determined
#[derive(Object)]
pub struct SsoProviderUrls {
    pub return_url: Option<String>,
    pub backchannel_logout_url: Option<String>,
    /// Reason the URLs are unknown
    pub url_error: Option<String>,
}

impl SsoProviderUrls {
    async fn new(provider: &SsoProviderConfig, req: &Request, config: &WarpgateConfig) -> Self {
        let (return_url, url_error) = match sso_return_url(req, config, provider).await {
            Ok(url) => (Some(url.to_string()), None),
            Err(error) => (None, Some(error.to_string())),
        };
        let backchannel_logout_url =
            construct_external_url(None, config, None)
                .await
                .ok()
                .map(|mut url| {
                    url.set_path(&format!(
                        "@warpgate/api/sso/providers/{}/backchannel-logout",
                        provider.name
                    ));
                    url.to_string()
                });
        Self {
            return_url,
            backchannel_logout_url,
            url_error,
        }
    }
}

impl SsoProviderModel {
    async fn new(
        model: SsoProvider::Model,
        req: &Request,
        services: &Services,
    ) -> Result<Self, WarpgateError> {
        let urls = SsoProviderUrls::new(&model.config, req, &*services.config.lock().await).await;
        Ok(Self {
            id: model.id,
            service_account_key_set: model.config.provider.service_account_key().is_some(),
            credential_count: sso_providers::credential_count(&services.db, &model).await?,
            pending_credential_count: sso_providers::pending_credential_count(&services.db, &model)
                .await?,
            urls,
            config: model.config.redacted(),
        })
    }
}

struct Audit<'a>(&'a SsoProvider::Model);

impl Audited for Audit<'_> {
    fn subject(&self) -> Subject {
        Subject::Row(RowKind::SsoProvider, self.0.id)
    }

    fn name(&self) -> String {
        self.0.name.clone()
    }

    async fn compared<C: ConnectionTrait>(
        &self,
        _db: &C,
    ) -> Result<ComparableValues, WarpgateError> {
        audit::columns(&self.0.config, &self.0.config.redacted())
    }
}

#[derive(Object)]
pub struct SsoProviderRequest {
    #[oai(flatten)]
    pub config: SsoProviderConfig,
    /// Save even if the provider's discovery document cannot be fetched or a
    /// mapped role does not exist
    #[oai(default)]
    pub skip_verification: bool,
}

#[derive(Object)]
pub struct TestSsoProviderResponse {
    pub error: Option<String>,
    pub scopes_supported: Option<Vec<String>>,
    pub claims_supported: Option<Vec<String>>,
}

#[derive(ApiResponse)]
enum GetSsoProvidersResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<SsoProviderModel>>),
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum GetSsoProviderResponse {
    #[oai(status = 200)]
    Ok(Json<SsoProviderModel>),
    #[oai(status = 404)]
    NotFound,
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum CreateSsoProviderResponse {
    #[oai(status = 201)]
    Created(Json<SsoProviderModel>),
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(ApiResponse)]
enum DeleteSsoProviderResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(Object)]
struct SsoBindingsReset {
    /// Number of credentials that are pending again
    credentials: u64,
    /// Number of credentials left bound because another credential has the
    /// same value
    ambiguous: u64,
}

#[derive(ApiResponse)]
enum ResetSsoProviderBindingsResponse {
    #[oai(status = 200)]
    Ok(Json<SsoBindingsReset>),
    #[oai(status = 404)]
    NotFound,
}

#[derive(ApiResponse)]
enum TestSsoProviderApiResponse {
    #[oai(status = 200)]
    Ok(Json<TestSsoProviderResponse>),
}

#[derive(ApiResponse)]
enum PreviewSsoProviderUrlsResponse {
    #[oai(status = 200)]
    Ok(Json<SsoProviderUrls>),
}

// By value, so that it can be passed to `map_err`
#[allow(clippy::needless_pass_by_value)]
fn invalid(message: impl ToString) -> WarpgateError {
    WarpgateError::InvalidRequest(message.to_string())
}

/// Provider kind, issuer URL, discovery URL and client ID
type SecretDestination<'a> = (
    Discriminant<SsoInternalProviderConfig>,
    String,
    Option<String>,
    &'a str,
);

/// The client secret is sent to this issuer and discovery URL for this client ID
fn secret_destination(
    provider: &SsoInternalProviderConfig,
) -> Result<SecretDestination<'_>, WarpgateError> {
    Ok((
        discriminant(provider),
        provider.issuer_url()?,
        provider.discovery_url()?.map(|url| url.to_string()),
        provider.client_id(),
    ))
}

/// Replaces a blank secret with the stored one and encrypts the rest
fn with_stored_secrets(
    mut config: SsoProviderConfig,
    existing: Option<&SsoProviderConfig>,
) -> Result<SsoProviderConfig, WarpgateError> {
    let existing = existing.map(|existing| &existing.provider);
    let destination = secret_destination(&config.provider).map_err(invalid)?;

    if config.provider.client_secret().is_blank() {
        // The stored secret must not be sent to a different issuer
        let stored = existing.filter(|existing| {
            secret_destination(existing).is_ok_and(|stored| stored == destination)
        });
        let Some(stored) = stored else {
            return Err(invalid(if existing.is_some() {
                "The client secret is required when changing the issuer or the client ID"
            } else {
                "The client secret is required"
            }));
        };
        *config.provider.client_secret_mut() = stored.client_secret().clone();
    }

    if let SsoInternalProviderConfig::Google(GoogleProviderConfig {
        service_account_email,
        service_account_key,
        admin_email,
        ..
    }) = &mut config.provider
    {
        // The lookup needs all three. Without it the mappings do nothing
        if service_account_email.is_some() != admin_email.is_some() {
            return Err(invalid(
                "The Workspace directory lookup needs both the service account e-mail and the admin e-mail",
            ));
        }
        if service_account_email.is_none() {
            *service_account_key = None;
        } else if service_account_key
            .as_ref()
            .is_none_or(MaybeSecretRef::is_blank)
        {
            let stored = existing.and_then(SsoInternalProviderConfig::service_account_key);
            let Some(stored) = stored else {
                return Err(invalid("The service account key is required"));
            };
            *service_account_key = Some(stored.clone());
        }
    }

    config.encrypt_all()?;
    Ok(config)
}

/// Names as `role_key` keys
async fn names<E: EntityTrait>(
    db: &DatabaseConnection,
    column: E::Column,
) -> Result<HashSet<String>, WarpgateError> {
    Ok(E::find()
        .select_only()
        .column(column)
        .into_tuple::<String>()
        .all(db)
        .await?
        .into_iter()
        .map(|name| role_key(&name))
        .collect())
}

fn require_known_roles(
    description: &str,
    mappings: Option<&RoleMappings>,
    known: &HashSet<String>,
) -> Result<(), WarpgateError> {
    let mut unknown: Vec<_> = mappings
        .iter()
        .flat_map(|mappings| mappings.values().flatten().map(String::as_str))
        .filter(|role| !known.contains(&role_key(role)))
        .collect();
    unknown.sort_unstable();
    unknown.dedup();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(invalid(format!(
            "The {description} mappings mention non-existing roles: {}",
            unknown.join(", ")
        )))
    }
}

/// The name is part of URLs, and credentials refer to it. Imported providers
/// are not checked and keep their names
fn check_new_name(name: &str) -> Result<(), WarpgateError> {
    let valid = name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if valid {
        Ok(())
    } else {
        Err(invalid(
            "The name may hold up to 64 letters, digits, `-` and `_`",
        ))
    }
}

/// With password login disabled, at least one provider must stay enabled
async fn require_a_way_to_log_in(
    db: &DatabaseConnection,
    removed: &SsoProvider::Model,
) -> Result<(), WarpgateError> {
    if Parameters::Entity::get(db).await?.password_login_mode != PasswordLoginMode::Disabled {
        return Ok(());
    }
    let another = sso_providers::list_enabled(db)
        .await?
        .iter()
        .any(|provider| provider.name != removed.name);
    if another || !removed.config.enabled {
        Ok(())
    } else {
        Err(invalid(
            "This is the only enabled SSO provider and password login is disabled. Enable password login first",
        ))
    }
}

/// Validates the request and returns the config to store
async fn checked(
    admin: &AdminContext,
    body: SsoProviderRequest,
    existing: Option<&SsoProviderConfig>,
) -> Result<SsoProviderConfig, WarpgateError> {
    let db = &admin.services().db;
    let config = with_stored_secrets(body.config, existing)?;
    config.check_role_mappings().map_err(invalid)?;
    secret_backends::check_references(db, &config.provider.secret_references())
        .await
        .map_err(|e| match e {
            ResourceError::Other(e) => e,
            e => invalid(e),
        })?;

    if !body.skip_verification {
        require_known_roles(
            "role",
            config.role_mappings.as_ref(),
            &names::<Role::Entity>(db, Role::Column::Name).await?,
        )?;
        require_known_roles(
            "admin role",
            config.admin_role_mappings.as_ref(),
            &names::<AdminRole::Entity>(db, AdminRole::Column::Name).await?,
        )?;
        let client = sso_providers::client_for(admin.services(), &config).await?;
        client.check_keys().await.map_err(invalid)?;
        client
            .discover()
            .await
            .map_err(|e| invalid(format!("Could not verify the provider: {e}")))?;
    }
    Ok(config)
}

const NAME_TAKEN: &str = "An SSO provider with this name already exists";

pub struct Api;

#[OpenApi]
impl Api {
    #[oai(
        path = "/sso-providers",
        method = "get",
        operation_id = "get_sso_providers"
    )]
    async fn api_get_sso_providers(
        &self,
        req: &Request,
        admin: AdminContext,
    ) -> Result<GetSsoProvidersResponse, WarpgateError> {
        admin.require(AdminPermission::SsoProvidersManage)?;

        let mut providers = SsoProvider::Entity::find()
            .all(&admin.services().db)
            .await?;
        providers.sort_by(|a, b| natural_cmp(&a.name, &b.name));
        let mut models = Vec::with_capacity(providers.len());
        for provider in providers {
            models.push(SsoProviderModel::new(provider, req, admin.services()).await?);
        }
        Ok(GetSsoProvidersResponse::Ok(Json(models)))
    }

    #[oai(
        path = "/sso-providers",
        method = "post",
        operation_id = "create_sso_provider"
    )]
    async fn api_create_sso_provider(
        &self,
        req: &Request,
        admin: AdminContext,
        body: Json<SsoProviderRequest>,
    ) -> Result<CreateSsoProviderResponse, WarpgateError> {
        admin.require(AdminPermission::SsoProvidersManage)?;
        let db = &admin.services().db;

        check_new_name(&body.config.name)?;
        let config = checked(&admin, body.0, None).await?;
        let model = SsoProvider::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(config.name.clone()),
            config: Set(config),
        };
        match model.insert(db).await {
            Ok(model) => {
                audit::created(db, admin.changed_by(), &Audit(&model)).await;
                Ok(CreateSsoProviderResponse::Created(Json(
                    SsoProviderModel::new(model, req, admin.services()).await?,
                )))
            }
            Err(e) if is_unique_violation(&e) => {
                Ok(CreateSsoProviderResponse::Conflict(Json(NAME_TAKEN.into())))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Fetches the discovery document of a provider that is not saved yet
    #[oai(
        path = "/sso-providers/test",
        method = "post",
        operation_id = "test_sso_provider"
    )]
    async fn api_test_sso_provider(
        &self,
        admin: AdminContext,
        body: Json<SsoProviderConfig>,
    ) -> Result<TestSsoProviderApiResponse, WarpgateError> {
        admin.require(AdminPermission::SsoProvidersManage)?;

        let discovered = match sso_providers::client_for(admin.services(), &body.0).await {
            Ok(client) => client.discover().await.map_err(WarpgateError::from),
            Err(error) => Err(error),
        };
        let response = match discovered {
            Ok(capabilities) => TestSsoProviderResponse {
                error: None,
                scopes_supported: capabilities.scopes_supported,
                claims_supported: capabilities.claims_supported,
            },
            Err(error) => TestSsoProviderResponse {
                error: Some(error.to_string()),
                scopes_supported: None,
                claims_supported: None,
            },
        };
        Ok(TestSsoProviderApiResponse::Ok(Json(response)))
    }

    /// URLs that a provider with these settings would have
    #[oai(
        path = "/sso-providers/preview-urls",
        method = "post",
        operation_id = "preview_sso_provider_urls"
    )]
    async fn api_preview_sso_provider_urls(
        &self,
        req: &Request,
        admin: AdminContext,
        body: Json<SsoProviderConfig>,
    ) -> Result<PreviewSsoProviderUrlsResponse, WarpgateError> {
        admin.require(AdminPermission::SsoProvidersManage)?;

        let config = admin.services().config.lock().await;
        Ok(PreviewSsoProviderUrlsResponse::Ok(Json(
            SsoProviderUrls::new(&body, req, &config).await,
        )))
    }

    #[oai(
        path = "/sso-providers/:id",
        method = "get",
        operation_id = "get_sso_provider_config"
    )]
    async fn api_get_sso_provider(
        &self,
        req: &Request,
        admin: AdminContext,
        Path(id): Path<Uuid>,
    ) -> Result<GetSsoProviderResponse, WarpgateError> {
        admin.require(AdminPermission::SsoProvidersManage)?;

        let Some(provider) = SsoProvider::Entity::find_by_id(id)
            .one(&admin.services().db)
            .await?
        else {
            return Ok(GetSsoProviderResponse::NotFound);
        };
        Ok(GetSsoProviderResponse::Ok(Json(
            SsoProviderModel::new(provider, req, admin.services()).await?,
        )))
    }

    #[oai(
        path = "/sso-providers/:id",
        method = "put",
        operation_id = "update_sso_provider"
    )]
    async fn api_update_sso_provider(
        &self,
        req: &Request,
        admin: AdminContext,
        Path(id): Path<Uuid>,
        body: Json<SsoProviderRequest>,
    ) -> Result<GetSsoProviderResponse, WarpgateError> {
        admin.require(AdminPermission::SsoProvidersManage)?;
        let db = &admin.services().db;

        let Some(existing) = SsoProvider::Entity::find_by_id(id).one(db).await? else {
            return Ok(GetSsoProviderResponse::NotFound);
        };
        if existing.name != body.config.name {
            return Err(invalid(
                "An SSO provider cannot be renamed: its URLs and sessions refer to it by name",
            ));
        }

        if existing.config.enabled && !body.config.enabled {
            require_a_way_to_log_in(db, &existing).await?;
        }
        let config = checked(&admin, body.0, Some(&existing.config)).await?;
        let model = SsoProvider::ActiveModel {
            id: Set(existing.id),
            config: Set(config),
            ..Default::default()
        }
        .update(db)
        .await?;
        audit::updated(db, admin.changed_by(), &Audit(&existing), &Audit(&model)).await;

        Ok(GetSsoProviderResponse::Ok(Json(
            SsoProviderModel::new(model, req, admin.services()).await?,
        )))
    }

    #[oai(
        path = "/sso-providers/:id",
        method = "delete",
        operation_id = "delete_sso_provider"
    )]
    async fn api_delete_sso_provider(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
    ) -> Result<DeleteSsoProviderResponse, WarpgateError> {
        admin.require(AdminPermission::SsoProvidersManage)?;
        let db = &admin.services().db;

        let Some(model) = SsoProvider::Entity::find_by_id(id).one(db).await? else {
            return Ok(DeleteSsoProviderResponse::NotFound);
        };
        if let Err(error) = require_a_way_to_log_in(db, &model).await {
            return Ok(DeleteSsoProviderResponse::Conflict(Json(error.to_string())));
        }
        model.clone().delete(db).await?;
        audit::deleted(admin.changed_by(), &Audit(&model));
        Ok(DeleteSsoProviderResponse::Deleted)
    }

    /// Clears the subject of the credentials that have a bootstrap value
    #[oai(
        path = "/sso-providers/:id/reset-bindings",
        method = "post",
        operation_id = "reset_sso_provider_bindings"
    )]
    async fn api_reset_sso_provider_bindings(
        &self,
        admin: AdminContext,
        Path(id): Path<Uuid>,
    ) -> Result<ResetSsoProviderBindingsResponse, WarpgateError> {
        admin.require(AdminPermission::SsoProvidersManage)?;
        admin.require(AdminPermission::UsersEdit)?;
        let db = &admin.services().db;

        let Some(provider) = SsoProvider::Entity::find_by_id(id).one(db).await? else {
            return Ok(ResetSsoProviderBindingsResponse::NotFound);
        };
        let outcome = sso_providers::reset_bindings(db, &provider).await?;
        for credential in &outcome.reset {
            if let Some(user) = credential.find_related(User::Entity).one(db).await? {
                audit_credential(
                    &admin,
                    CredentialChange::Updated,
                    "sso",
                    Some(credential.label()),
                    &user,
                );
            }
        }
        Ok(ResetSsoProviderBindingsResponse::Ok(Json(
            SsoBindingsReset {
                credentials: outcome.reset.len() as u64,
                ambiguous: outcome.ambiguous,
            },
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use serde_json::json;

    use super::*;

    fn config(issuer: &str, secret: &str) -> SsoProviderConfig {
        serde_json::from_value(json!({
            "name": "idp",
            "provider": {
                "type": "custom", "client_id": "warpgate", "client_secret": secret,
                "issuer_url": issuer, "scopes": [],
            },
        }))
        .unwrap()
    }

    #[test]
    fn a_blank_secret_is_kept_only_for_the_same_issuer_and_client() {
        let existing = with_stored_secrets(config("https://idp.example", "s3cret"), None).unwrap();

        let same = with_stored_secrets(config("https://idp.example", ""), Some(&existing)).unwrap();
        assert_eq!(
            same.provider.client_secret(),
            existing.provider.client_secret()
        );

        assert!(with_stored_secrets(config("https://evil.example", ""), Some(&existing)).is_err());

        let mut apple = config("https://appleid.apple.com", "key");
        apple.provider = serde_json::from_value(json!({
            "type": "apple", "client_id": "warpgate", "client_secret": "key",
            "key_id": "k", "team_id": "t",
        }))
        .unwrap();
        let custom = config("https://appleid.apple.com", "");
        assert!(with_stored_secrets(custom, Some(&apple)).is_err());
        assert!(with_stored_secrets(config("https://idp.example", ""), None).is_err());
    }

    #[test]
    fn role_names_are_checked_as_logins_match_them() {
        let known = HashSet::from(["ssh admins".to_owned()]);
        let mappings = |role: &str| HashMap::from([("group".to_owned(), vec![role.to_owned()])]);
        assert!(require_known_roles("role", Some(&mappings("SSH Admins")), &known).is_ok());
        assert!(require_known_roles("role", Some(&mappings("nope")), &known).is_err());
    }

    #[test]
    fn new_names_are_url_safe() {
        assert!(check_new_name("corp-sso_2").is_ok());
        assert!(check_new_name("corp sso").is_err());
        assert!(check_new_name("a/b").is_err());
        assert!(check_new_name(&"a".repeat(65)).is_err());
    }
}
