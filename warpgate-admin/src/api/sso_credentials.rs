use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, ModelTrait, QueryFilter, Set};
use uuid::Uuid;
use warpgate_common::{
    AdminPermission, SsoCredentialClaim, UserId, UserSsoCredential, WarpgateError,
};
use warpgate_core::logging::CredentialChange;
use warpgate_db_entities::{SsoCredential, User};

use super::common::{audit_credential, is_unique_violation};
use super::{AdminContext, guard_user_mutation};

#[derive(Object)]
struct ExistingSsoCredential {
    id: Uuid,
    provider: String,
    claim: SsoCredentialClaim,
}

#[derive(Object)]
struct NewSsoCredential {
    #[oai(validator(min_length = 1))]
    provider: String,
    claim: SsoCredentialClaim,
}

impl From<SsoCredential::Model> for ExistingSsoCredential {
    fn from(credential: SsoCredential::Model) -> Self {
        let id = credential.id;
        let credential = UserSsoCredential::from(credential);
        Self {
            id,
            provider: credential.provider,
            claim: credential.claim,
        }
    }
}

impl From<&NewSsoCredential> for UserSsoCredential {
    fn from(credential: &NewSsoCredential) -> Self {
        Self {
            provider: credential.provider.clone(),
            claim: credential.claim.clone(),
        }
    }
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

impl NewSsoCredential {
    fn validation_error(&self) -> Option<&'static str> {
        if !self.claim.is_valid() {
            return Some("An SSO claim needs a non-empty name and value");
        }
        if self.provider.trim().is_empty() || self.provider.contains('\0') {
            return Some("An SSO credential needs a specific provider");
        }
        None
    }
}

const CLAIM_TAKEN: &str = "Another SSO credential has this claim value at this provider";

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
            objects.into_iter().map(Into::into).collect(),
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
        if let Some(message) = body.validation_error() {
            return Ok(CreateSsoCredentialResponse::BadRequest(Json(
                message.into(),
            )));
        }

        let db = &admin.services().db;

        let object = match (SsoCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(*user_id),
            ..SsoCredential::ActiveModel::from(UserSsoCredential::from(&*body))
        })
        .insert(db)
        .await
        {
            Ok(object) => object,
            Err(e) if is_unique_violation(&e) => {
                return Ok(CreateSsoCredentialResponse::Conflict(Json(
                    CLAIM_TAKEN.into(),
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

        Ok(CreateSsoCredentialResponse::Created(Json(object.into())))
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
        if let Some(message) = body.validation_error() {
            return Ok(UpdateSsoCredentialResponse::BadRequest(Json(
                message.into(),
            )));
        }

        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(*user_id).one(db).await? else {
            return Ok(UpdateSsoCredentialResponse::NotFound);
        };

        let updated = match SsoCredential::Entity::update_many()
            .set(SsoCredential::ActiveModel::from(UserSsoCredential::from(
                &*body,
            )))
            .filter(SsoCredential::Column::Id.eq(id.0))
            .filter(SsoCredential::Column::UserId.eq(*user_id))
            .exec(db)
            .await
        {
            Ok(updated) => updated,
            Err(e) if is_unique_violation(&e) => {
                return Ok(UpdateSsoCredentialResponse::Conflict(Json(
                    CLAIM_TAKEN.into(),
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

        Ok(UpdateSsoCredentialResponse::Updated(Json(model.into())))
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
