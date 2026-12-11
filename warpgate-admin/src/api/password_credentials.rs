use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, ModelTrait, QueryFilter, Set};
use uuid::Uuid;
use warpgate_common::{
    AdminPermission, PasswordPolicyViolation, Secret, UserId, UserPasswordCredential,
    WarpgateError, validate_password,
};
use warpgate_core::logging::CredentialChange;
use warpgate_db_entities::{PasswordCredential, User};

use super::common::audit_credential;
use super::{AdminContext, guard_user_mutation};

#[derive(Object)]
struct ExistingPasswordCredential {
    id: Uuid,
}

#[derive(Object)]
struct NewPasswordCredential {
    password: Secret<String>,
}

impl From<PasswordCredential::Model> for ExistingPasswordCredential {
    fn from(credential: PasswordCredential::Model) -> Self {
        Self { id: credential.id }
    }
}

#[derive(ApiResponse)]
enum GetPasswordCredentialsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<ExistingPasswordCredential>>),
}

#[derive(ApiResponse)]
enum CreatePasswordCredentialResponse {
    #[oai(status = 201)]
    Created(Json<ExistingPasswordCredential>),
    #[oai(status = 404)]
    NotFound,
    /// The user signs in with their directory password.
    #[oai(status = 409)]
    Conflict(Json<String>),
    #[oai(status = 422)]
    PolicyViolation(Json<Vec<PasswordPolicyViolation>>),
}

pub struct ListApi;

#[OpenApi]
impl ListApi {
    #[oai(
        path = "/users/:user_id/credentials/passwords",
        method = "get",
        operation_id = "get_password_credentials"
    )]
    async fn api_get_all(
        &self,
        admin: AdminContext,
        user_id: Path<UserId>,
    ) -> Result<GetPasswordCredentialsResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let objects = PasswordCredential::Entity::find()
            .filter(PasswordCredential::Column::UserId.eq(*user_id))
            .all(db)
            .await?;

        Ok(GetPasswordCredentialsResponse::Ok(Json(
            objects.into_iter().map(Into::into).collect(),
        )))
    }

    #[oai(
        path = "/users/:user_id/credentials/passwords",
        method = "post",
        operation_id = "create_password_credential",
        transform = "guard_user_mutation"
    )]
    async fn api_create(
        &self,
        admin: AdminContext,
        body: Json<NewPasswordCredential>,
        user_id: Path<UserId>,
    ) -> Result<CreatePasswordCredentialResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(*user_id).one(db).await? else {
            return Ok(CreatePasswordCredentialResponse::NotFound);
        };

        // It would never be checked, and a directory password typed in here
        // would be one Warpgate then holds a hash of.
        if let Some(server) = user.ldap_password_server(db).await? {
            return Ok(CreatePasswordCredentialResponse::Conflict(Json(format!(
                "{} signs in with their password from the LDAP server {}; Warpgate does not store a password for them.",
                user.username, server.name
            ))));
        }

        let parameters = admin.parameters().await?;
        let policy = parameters.password_policy();
        let violations = validate_password(body.password.expose_secret(), &policy);
        if !violations.is_empty() {
            return Ok(CreatePasswordCredentialResponse::PolicyViolation(Json(
                violations,
            )));
        }

        let object = PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(*user_id),
            ..PasswordCredential::ActiveModel::from(UserPasswordCredential::from_password(
                &body.password,
            ))
        }
        .insert(db)
        .await
        .map_err(WarpgateError::from)?;

        audit_credential(&admin, CredentialChange::Created, "password", None, &user);

        Ok(CreatePasswordCredentialResponse::Created(Json(
            object.into(),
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
        path = "/users/:user_id/credentials/passwords/:id",
        method = "delete",
        operation_id = "delete_password_credential",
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

        let Some(model) = PasswordCredential::Entity::find_by_id(id.0)
            .filter(PasswordCredential::Column::UserId.eq(*user_id))
            .one(db)
            .await?
        else {
            return Ok(DeleteCredentialResponse::NotFound);
        };

        model.delete(db).await?;

        let Some(user) = User::Entity::find_by_id(*user_id).one(db).await? else {
            return Ok(DeleteCredentialResponse::NotFound);
        };

        audit_credential(&admin, CredentialChange::Deleted, "password", None, &user);

        Ok(DeleteCredentialResponse::Deleted)
    }
}
