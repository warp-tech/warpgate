use std::collections::HashMap;

use poem_openapi::Object;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, ModelTrait, PaginatorTrait,
    QueryFilter,
};
use tracing::warn;
use uuid::Uuid;
use warpgate_common::auth::{SsoBootstrap, SsoIdentity};
use warpgate_common::{
    EMAIL_CLAIM, PostQuantumService, SsoProviderConfig, WarpgateError, natural_cmp,
};
use warpgate_db_entities::{SsoCredential, SsoProvider, User};
use warpgate_sso::SsoClient;

use crate::Services;

pub async fn list_enabled_models(
    db: &DatabaseConnection,
) -> Result<Vec<SsoProvider::Model>, WarpgateError> {
    let mut providers: Vec<_> = SsoProvider::Entity::find()
        .all(db)
        .await?
        .into_iter()
        .filter(|provider| provider.config.enabled)
        .collect();
    providers.sort_by(|a, b| natural_cmp(a.config.label(), b.config.label()));
    Ok(providers)
}

pub async fn list_enabled(
    db: &DatabaseConnection,
) -> Result<Vec<SsoProviderConfig>, WarpgateError> {
    Ok(list_enabled_models(db)
        .await?
        .into_iter()
        .map(|provider| provider.config)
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

/// An SSO credential as the APIs return it
#[derive(Object)]
pub struct ExistingSsoCredential {
    pub id: Uuid,
    pub provider_id: Uuid,
    pub provider_name: String,
    pub bootstrap_value: Option<String>,
    /// The claim that matches an unbound credential to the user
    pub bootstrap_claim: Option<String>,
    /// `null` until the first login with the bootstrap value
    pub subject: Option<String>,
    /// Same as `provider_name`
    #[oai(deprecated)]
    pub provider: Option<String>,
    /// `bootstrap_value`, if it is a value of the `email` claim
    #[oai(deprecated)]
    pub email: Option<String>,
}

impl ExistingSsoCredential {
    fn new(credential: SsoCredential::Model, provider: Option<&SsoProvider::Model>) -> Self {
        let provider = provider.map(|p| p.name.clone());
        Self {
            id: credential.id,
            provider_id: credential.provider_id,
            provider_name: provider.clone().unwrap_or_default(),
            provider,
            email: credential
                .bootstrap_value
                .clone()
                .filter(|_| credential.bootstrap_claim.as_deref() == Some(EMAIL_CLAIM)),
            bootstrap_value: credential.bootstrap_value,
            bootstrap_claim: credential.bootstrap_claim,
            subject: credential.subject,
        }
    }

    pub async fn load(
        db: &DatabaseConnection,
        credentials: Vec<SsoCredential::Model>,
    ) -> Result<Vec<Self>, WarpgateError> {
        let providers = SsoProvider::Entity::find().all(db).await?;
        Ok(credentials
            .into_iter()
            .map(|credential| {
                let provider = providers.iter().find(|p| p.id == credential.provider_id);
                Self::new(credential, provider)
            })
            .collect())
    }

    pub async fn load_one(
        db: &DatabaseConnection,
        credential: SsoCredential::Model,
    ) -> Result<Self, WarpgateError> {
        let provider = SsoProvider::Entity::find_by_id(credential.provider_id)
            .one(db)
            .await?;
        Ok(Self::new(credential, provider.as_ref()))
    }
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

pub async fn credential_count(
    db: &DatabaseConnection,
    provider: &SsoProvider::Model,
) -> Result<u64, WarpgateError> {
    Ok(provider
        .find_related(SsoCredential::Entity)
        .count(db)
        .await?)
}

/// Number of credentials without a subject
pub async fn pending_credential_count(
    db: &DatabaseConnection,
    provider: &SsoProvider::Model,
) -> Result<u64, WarpgateError> {
    Ok(provider
        .find_related(SsoCredential::Entity)
        .filter(SsoCredential::Entity::pending())
        .count(db)
        .await?)
}

/// Pending credentials with this value of the bootstrap claim. Case is ignored
pub async fn pending_credentials<C: ConnectionTrait>(
    db: &C,
    provider_id: Uuid,
    bootstrap: &SsoBootstrap,
) -> Result<Vec<SsoCredential::Model>, WarpgateError> {
    Ok(SsoCredential::Entity::find()
        .filter(SsoCredential::Entity::with_bootstrap(
            provider_id,
            bootstrap,
        ))
        .filter(SsoCredential::Entity::pending())
        .all(db)
        .await?)
}

/// The pending credential that a login with `value` may bind. `None` if
/// there are several: binding any of them could give one user another
/// user's account
fn unambiguous(
    mut candidates: Vec<SsoCredential::Model>,
    value: &str,
) -> Option<SsoCredential::Model> {
    if candidates.len() > 1 {
        warn!(
            "Several pending SSO credentials have the value {value}, and a login cannot bind any of them"
        );
        return None;
    }
    candidates.pop()
}

pub enum SsoCredentialMatch {
    /// The credential has the login's subject
    Bound(SsoCredential::Model),
    /// The credential has no subject yet and the login's bootstrap value
    Pending(SsoCredential::Model),
}

impl SsoCredentialMatch {
    pub const fn credential(&self) -> &SsoCredential::Model {
        match self {
            Self::Bound(credential) | Self::Pending(credential) => credential,
        }
    }
}

/// The credential that a login with `identity` matches. Read-only
pub async fn matching_credential(
    db: &DatabaseConnection,
    provider_id: Uuid,
    identity: &SsoIdentity,
) -> Result<Option<SsoCredentialMatch>, WarpgateError> {
    let bound = SsoCredential::Entity::find()
        .filter(SsoCredential::Entity::bound_to(provider_id, identity))
        .one(db)
        .await?;
    if let Some(bound) = bound {
        return Ok(Some(SsoCredentialMatch::Bound(bound)));
    }
    let Some(bootstrap) = &identity.bootstrap else {
        return Ok(None);
    };
    let pending = pending_credentials(db, provider_id, bootstrap).await?;
    Ok(unambiguous(pending, &bootstrap.value).map(SsoCredentialMatch::Pending))
}

/// Stores the login's subject on a pending credential. `None` if another
/// login has bound it to a different subject
pub async fn bind_credential(
    db: &DatabaseConnection,
    credential: SsoCredential::Model,
    identity: &SsoIdentity,
) -> Result<Option<SsoCredential::Model>, WarpgateError> {
    use SsoCredential::{Column, Entity};
    let bound = Entity::update_many()
        .col_expr(Column::Subject, Expr::value(&identity.subject))
        .filter(Column::Id.eq(credential.id))
        .filter(Entity::pending())
        .exec(db)
        .await;
    match bound {
        Ok(_) => {}
        Err(e) if crate::db::is_unique_violation(&e) => {
            warn!(
                credential = %credential.id,
                "Not binding the SSO credential: another one has the subject {}",
                identity.subject
            );
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    }
    Ok(Entity::find_by_id(credential.id)
        .filter(Column::Subject.eq(&identity.subject))
        .one(db)
        .await?)
}

pub struct BindingsReset {
    /// Credentials that are pending again, in their state before the reset
    pub reset: Vec<SsoCredential::Model>,
    /// Number of credentials left bound because another credential has the
    /// same value
    pub ambiguous: u64,
}

/// Removes the subject from the provider's credentials that have a bootstrap
/// claim value. Credentials that share a value stay bound
pub async fn reset_bindings(
    db: &DatabaseConnection,
    provider: &SsoProvider::Model,
) -> Result<BindingsReset, WarpgateError> {
    use SsoCredential::{Column, Entity};
    let Some(claim) = &provider.config.bootstrap_claim else {
        return Ok(BindingsReset {
            reset: Vec::new(),
            ambiguous: 0,
        });
    };
    let mut by_value: HashMap<String, Vec<SsoCredential::Model>> = HashMap::new();
    for credential in provider
        .find_related(Entity)
        .filter(Column::BootstrapClaim.eq(claim))
        .all(db)
        .await?
    {
        if let Some(value) = &credential.bootstrap_value {
            by_value
                .entry(value.to_lowercase())
                .or_default()
                .push(credential);
        }
    }

    let mut reset = Vec::new();
    let mut ambiguous = 0;
    for mut credentials in by_value.into_values() {
        let bound = credentials
            .iter()
            .filter(|credential| !credential.is_pending())
            .count() as u64;
        match credentials.pop() {
            Some(only) if credentials.is_empty() && bound == 1 => reset.push(only),
            _ => ambiguous += bound,
        }
    }
    // Chunked to stay under the limit of bound parameters
    for chunk in reset.chunks(500) {
        Entity::update_many()
            .col_expr(Column::Subject, Expr::value(Option::<String>::None))
            .filter(Column::Id.is_in(chunk.iter().map(|credential| credential.id)))
            .exec(db)
            .await?;
    }
    Ok(BindingsReset { reset, ambiguous })
}

/// User and credential that a login with `identity` at `provider` matches.
/// Read-only
pub async fn matching_user(
    db: &DatabaseConnection,
    provider: &str,
    identity: &SsoIdentity,
) -> Result<Option<(String, SsoCredentialMatch)>, WarpgateError> {
    let Some(provider) = find(db, provider).await? else {
        return Ok(None);
    };
    let Some(matched) = matching_credential(db, provider.id, identity).await? else {
        return Ok(None);
    };
    let user = matched
        .credential()
        .find_related(User::Entity)
        .one(db)
        .await?;
    Ok(user.map(|user| (user.username, matched)))
}
