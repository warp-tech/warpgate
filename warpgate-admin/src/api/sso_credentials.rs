use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, ModelTrait, QueryFilter,
    QuerySelect, Set,
};
use uuid::Uuid;
use warpgate_common::auth::SsoBootstrap;
use warpgate_common::{AdminPermission, EMAIL_CLAIM, UserId, UserSsoCredential, WarpgateError};
use warpgate_core::logging::CredentialChange;
use warpgate_core::sso_providers::{self, ExistingSsoCredential};
use warpgate_db_entities::{SsoCredential, SsoProvider, User};

use super::common::{audit_credential, is_unique_violation};
use super::{AdminContext, guard_user_mutation};

#[derive(Object)]
struct NewSsoCredential {
    /// May be omitted to keep the credential's provider, or if there is
    /// only one provider
    provider_id: Option<Uuid>,
    /// Name of the provider. Read if there is no `provider_id`
    #[oai(deprecated, validator(min_length = 1, max_length = 255))]
    provider: Option<String>,
    /// Value of the provider's bootstrap claim that the user's first login has
    #[oai(validator(min_length = 1, max_length = 255))]
    bootstrap_value: Option<String>,
    /// A value of the `email` claim. Read if there is no `bootstrap_value`
    #[oai(deprecated, validator(min_length = 1, max_length = 255))]
    email: Option<String>,
    /// The provider's `sub` claim. `null` leaves the credential pending or
    /// makes it pending again
    #[oai(validator(min_length = 1, max_length = 255))]
    subject: Option<String>,
}

enum Refusal {
    BadRequest(String),
    Conflict(String),
}

const SUBJECT_TAKEN: &str = "Another SSO credential has this subject at this provider";

/// Checks that the credential can match a login and that no other credential
/// would match the same one. `existing` is the credential being replaced
// ponytail: the check runs before the write. Two concurrent requests can both
// store a pending credential for one value, and no login binds either until
// one is removed. A unique index on the lowercased value would close this
async fn checked(
    db: &DatabaseConnection,
    body: &NewSsoCredential,
    existing: Option<&SsoCredential::Model>,
) -> Result<Result<UserSsoCredential, Refusal>, WarpgateError> {
    let provider_id = body
        .provider_id
        .or(existing.map(|existing| existing.provider_id))
        .filter(|_| body.provider_id.is_some() || body.provider.is_none());
    let provider = match (provider_id, &body.provider) {
        (Some(id), _) => SsoProvider::Entity::find_by_id(id).one(db).await?,
        (None, Some(name)) => sso_providers::find(db, name).await?,
        (None, None) => {
            let mut providers = SsoProvider::Entity::find().limit(2).all(db).await?;
            providers.pop().filter(|_| providers.is_empty())
        }
    };
    let Some(provider) = provider else {
        return Ok(Err(Refusal::BadRequest(
            "No such SSO provider. `provider_id` is required unless there is only one provider"
                .into(),
        )));
    };
    let claim = provider.config.bootstrap_claim.as_deref();
    let value = body.bootstrap_value.as_ref().or(body.email.as_ref());

    // A new value belongs to the provider's current claim. An unchanged value
    // keeps its claim. Otherwise a save would make a value of a retired claim
    // match logins
    let unchanged = existing.filter(|existing| {
        existing.provider_id == provider.id && existing.bootstrap_value.as_ref() == value
    });
    let bootstrap_claim = match (&body.bootstrap_value, claim, unchanged) {
        (None, ..) => body.email.as_ref().map(|_| EMAIL_CLAIM.to_owned()),
        (Some(_), _, Some(unchanged)) => unchanged.bootstrap_claim.clone(),
        (Some(_), Some(claim), None) => Some(claim.to_owned()),
        (Some(_), None, None) => {
            return Ok(Err(Refusal::BadRequest(
                "This provider has no bootstrap claim to have a value of".into(),
            )));
        }
    };

    if body.subject.is_none() {
        // A value of another claim matches no login
        let pending = claim
            .zip(value)
            .filter(|(claim, _)| bootstrap_claim.as_deref() == Some(claim));
        let Some((claim, value)) = pending else {
            return Ok(Err(Refusal::BadRequest(match claim {
                Some(claim) => format!("An SSO credential needs the {claim} or a subject"),
                None => {
                    "This provider has no bootstrap claim, so the credential needs a subject".into()
                }
            })));
        };
        if bootstrap_claim.as_deref() != Some(claim) {
            return Ok(Err(Refusal::BadRequest(format!(
                "The stored value is not a value of the provider's claim {claim}. Enter the {claim} or a subject"
            ))));
        }
        let bootstrap = SsoBootstrap {
            claim: claim.to_owned(),
            value: value.clone(),
        };
        let taken = sso_providers::pending_credentials(db, provider.id, &bootstrap)
            .await?
            .iter()
            .any(|other| Some(other.id) != existing.map(|existing| existing.id));
        if taken {
            return Ok(Err(Refusal::Conflict(format!(
                "Another pending SSO credential has this {claim} at this provider"
            ))));
        }
    }
    Ok(Ok(UserSsoCredential {
        provider_id: provider.id,
        bootstrap_value: value.cloned(),
        bootstrap_claim,
        subject: body.subject.clone(),
    }))
}

#[derive(ApiResponse)]
enum GetSsoCredentialsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<ExistingSsoCredential>>),
}

#[derive(ApiResponse)]
enum CreateSsoCredentialResponse {
    #[oai(status = 201)]
    Created(Json<ExistingSsoCredential>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(ApiResponse)]
enum UpdateSsoCredentialResponse {
    #[oai(status = 200)]
    Updated(Json<ExistingSsoCredential>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
    #[oai(status = 409)]
    Conflict(Json<String>),
}

macro_rules! refusals {
    ($($response:ident),+) => {$(
        impl From<Refusal> for $response {
            fn from(refusal: Refusal) -> Self {
                match refusal {
                    Refusal::BadRequest(message) => Self::BadRequest(Json(message)),
                    Refusal::Conflict(message) => Self::Conflict(Json(message)),
                }
            }
        }
    )+};
}
refusals!(CreateSsoCredentialResponse, UpdateSsoCredentialResponse);

pub struct ListApi;

#[OpenApi]
impl ListApi {
    #[oai(
        path = "/users/:user_id/credentials/sso",
        method = "get",
        operation_id = "get_sso_credentials"
    )]
    async fn api_get_all(
        &self,
        admin: AdminContext,
        user_id: Path<UserId>,
    ) -> Result<GetSsoCredentialsResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let objects = SsoCredential::Entity::find()
            .filter(SsoCredential::Column::UserId.eq(*user_id))
            .all(db)
            .await?;

        Ok(GetSsoCredentialsResponse::Ok(Json(
            ExistingSsoCredential::load(db, objects).await?,
        )))
    }

    #[oai(
        path = "/users/:user_id/credentials/sso",
        method = "post",
        operation_id = "create_sso_credential",
        transform = "guard_user_mutation"
    )]
    async fn api_create(
        &self,
        admin: AdminContext,
        body: Json<NewSsoCredential>,
        user_id: Path<UserId>,
    ) -> Result<CreateSsoCredentialResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let credential = match checked(db, &body, None).await? {
            Ok(credential) => credential,
            Err(refusal) => return Ok(refusal.into()),
        };

        let object = match (SsoCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(*user_id),
            ..SsoCredential::ActiveModel::from(credential)
        })
        .insert(db)
        .await
        {
            Ok(object) => object,
            Err(e) if is_unique_violation(&e) => {
                return Ok(CreateSsoCredentialResponse::Conflict(Json(
                    SUBJECT_TAKEN.into(),
                )));
            }
            Err(e) => return Err(e.into()),
        };

        let Some(user) = User::Entity::find_by_id(*user_id).one(db).await? else {
            return Ok(CreateSsoCredentialResponse::NotFound);
        };

        audit_credential(
            &admin,
            CredentialChange::Created,
            "sso",
            Some(object.label()),
            &user,
        );

        Ok(CreateSsoCredentialResponse::Created(Json(
            ExistingSsoCredential::load_one(db, object).await?,
        )))
    }
}

#[derive(ApiResponse)]
enum DeleteCredentialResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

pub struct DetailApi;

#[OpenApi]
impl DetailApi {
    #[oai(
        path = "/users/:user_id/credentials/sso/:id",
        method = "put",
        operation_id = "update_sso_credential",
        transform = "guard_user_mutation"
    )]
    async fn api_update(
        &self,
        admin: AdminContext,
        body: Json<NewSsoCredential>,
        user_id: Path<UserId>,
        id: Path<Uuid>,
    ) -> Result<UpdateSsoCredentialResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let Some(existing) = SsoCredential::Entity::find_by_id(id.0)
            .filter(SsoCredential::Column::UserId.eq(*user_id))
            .one(db)
            .await?
        else {
            return Ok(UpdateSsoCredentialResponse::NotFound);
        };
        let credential = match checked(db, &body, Some(&existing)).await? {
            Ok(credential) => credential,
            Err(refusal) => return Ok(refusal.into()),
        };

        let Some(user) = User::Entity::find_by_id(*user_id).one(db).await? else {
            return Ok(UpdateSsoCredentialResponse::NotFound);
        };

        let updated = match SsoCredential::Entity::update_many()
            .set(SsoCredential::ActiveModel::from(credential))
            .filter(SsoCredential::Column::Id.eq(id.0))
            .filter(SsoCredential::Column::UserId.eq(*user_id))
            .exec(db)
            .await
        {
            Ok(updated) => updated,
            Err(e) if is_unique_violation(&e) => {
                return Ok(UpdateSsoCredentialResponse::Conflict(Json(
                    SUBJECT_TAKEN.into(),
                )));
            }
            Err(e) => return Err(e.into()),
        };

        if updated.rows_affected == 0 {
            return Ok(UpdateSsoCredentialResponse::NotFound);
        }
        let Some(model) = SsoCredential::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(UpdateSsoCredentialResponse::NotFound);
        };

        audit_credential(
            &admin,
            CredentialChange::Updated,
            "sso",
            Some(model.label()),
            &user,
        );

        Ok(UpdateSsoCredentialResponse::Updated(Json(
            ExistingSsoCredential::load_one(db, model).await?,
        )))
    }

    #[oai(
        path = "/users/:user_id/credentials/sso/:id",
        method = "delete",
        operation_id = "delete_sso_credential",
        transform = "guard_user_mutation"
    )]
    async fn api_delete(
        &self,
        admin: AdminContext,
        user_id: Path<UserId>,
        id: Path<Uuid>,
    ) -> Result<DeleteCredentialResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let Some(role) = SsoCredential::Entity::find_by_id(id.0)
            .filter(SsoCredential::Column::UserId.eq(*user_id))
            .one(db)
            .await?
        else {
            return Ok(DeleteCredentialResponse::NotFound);
        };

        let Some(user) = User::Entity::find_by_id(*user_id).one(db).await? else {
            return Ok(DeleteCredentialResponse::NotFound);
        };

        let credential_name = role.label().to_owned();

        role.delete(db).await?;

        audit_credential(
            &admin,
            CredentialChange::Deleted,
            "sso",
            Some(&credential_name),
            &user,
        );

        Ok(DeleteCredentialResponse::Deleted)
    }
}
