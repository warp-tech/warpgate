use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder};
use warpgate_common::{PostQuantumService, SsoProviderConfig, WarpgateError};
use warpgate_db_entities::SsoProvider;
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
    let client = SsoClient::new(
        &config,
        &*services.secret_backends,
        services
            .service_crypto_level(PostQuantumService::Sso)
            .await?,
    )
    .await?;
    Ok(Some((config, client)))
}
