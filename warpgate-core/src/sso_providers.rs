use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, ModelTrait, PaginatorTrait, QueryFilter,
    QueryOrder,
};
use warpgate_common::auth::SsoIdentity;
use warpgate_common::{PostQuantumService, SsoProviderConfig, WarpgateError};
use warpgate_db_entities::{SsoCredential, SsoProvider, User};
use warpgate_sso::SsoClient;

use crate::Services;

pub async fn list_enabled(
    db: &DatabaseConnection,
) -> Result<Vec<SsoProviderConfig>, WarpgateError> {
    Ok(SsoProvider::Entity::find()
        .order_by_asc(SsoProvider::Column::Name)
        .all(db)
        .await?
        .into_iter()
        .map(|provider| provider.config)
        .filter(|config| config.enabled)
        .collect())
}

pub async fn find(
    db: &DatabaseConnection,
    name: &str,
) -> Result<Option<SsoProvider::Model>, WarpgateError> {
    Ok(SsoProvider::Entity::find()
        .filter(SsoProvider::Column::Name.eq(name))
        .one(db)
        .await?)
}

pub async fn client(
    services: &Services,
    name: &str,
) -> Result<Option<(SsoProviderConfig, SsoClient)>, WarpgateError> {
    let Some(provider) = find(&services.db, name).await? else {
        return Ok(None);
    };
    let config = provider.config;
    let client = client_for(services, &config).await?;
    Ok(Some((config, client)))
}

pub async fn client_for(
    services: &Services,
    config: &SsoProviderConfig,
) -> Result<SsoClient, WarpgateError> {
    Ok(SsoClient::new(
        config,
        services.secret_backends.clone(),
        services
            .service_crypto_level(PostQuantumService::Sso)
            .await?,
    )?)
}

/// Number of SSO credentials for `provider`. Deleting the provider leaves
/// them unusable
pub async fn credential_count(
    db: &DatabaseConnection,
    provider: &str,
) -> Result<u64, WarpgateError> {
    Ok(SsoCredential::Entity::find()
        .filter(SsoCredential::Column::Provider.eq(provider))
        .count(db)
        .await?)
}

/// Username that a login with `identity` at `provider` matches. Read-only
pub async fn matching_username(
    db: &DatabaseConnection,
    provider: &str,
    identity: &SsoIdentity,
) -> Result<Option<String>, WarpgateError> {
    let Some(credential) = SsoCredential::Entity::find()
        .filter(SsoCredential::Entity::matching(provider, identity))
        .order_by_asc(SsoCredential::Column::Id)
        .one(db)
        .await?
    else {
        return Ok(None);
    };
    Ok(credential
        .find_related(User::Entity)
        .one(db)
        .await?
        .map(|user| user.username))
}
