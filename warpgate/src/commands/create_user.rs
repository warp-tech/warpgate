use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set, SqlErr};
use tracing::info;
use uuid::Uuid;
use warpgate_common::{GlobalParams, Secret, UserId, UserPasswordCredential, WarpgateError};
use warpgate_core::Services;
use warpgate_core::oracle_verifier::sync_oracle_verifier_from_password;
use warpgate_db_entities::{
    AdminRole, Parameters, PasswordCredential, Role, User, UserAdminRoleAssignment,
    UserRoleAssignment,
};

use crate::config::load_config;

pub async fn command(
    params: &GlobalParams,
    username: &str,
    password: &Secret<String>,
    role: Option<&String>,
) -> anyhow::Result<bool> {
    let config = load_config(params, true)?;
    let services = Services::new(config.clone(), None, params.clone()).await?;

    let db = &services.db;
    let parameters = Parameters::Entity::get(db).await?;

    let existing_user = User::Entity::find()
        .filter(User::Entity::username_eq_ci(username))
        .all(db)
        .await?
        .first()
        .map(ToOwned::to_owned);

    let (db_user, created) = if let Some(x) = existing_user {
        info!("User {username} already exists, leaving its credentials untouched");
        (x, false)
    } else {
        let values = User::ActiveModel {
            id: Set(UserId(Uuid::new_v4())),
            username: Set(username.to_owned()),
            description: Set("".into()),
            credential_policy: Set(serde_json::to_value(
                parameters.default_credential_policy()?,
            )?),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        };
        match values.insert(db).await {
            Ok(user) => {
                PasswordCredential::ActiveModel {
                    user_id: Set(user.id),
                    id: Set(Uuid::new_v4()),
                    ..UserPasswordCredential::from_password(password).into()
                }
                .insert(db)
                .await?;
                // Derive the matching Oracle O5LOGON verifier (if Oracle is
                // enabled) so the new user can reach Oracle targets with this
                // same password.
                sync_oracle_verifier_from_password(
                    db,
                    user.id,
                    password,
                    config.store.oracle.enable,
                )
                .await?;
                (user, true)
            }
            // Another node raced, realistically during DB bootstrap in cluster
            Err(err) if matches!(err.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) => {
                info!("User {username} was just created elsewhere");
                let user = User::Entity::find()
                    .filter(User::Entity::username_eq_ci(username))
                    .one(db)
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("User {username} vanished after a conflict"))?;
                (user, false)
            }
            Err(err) => return Err(WarpgateError::from(err).into()),
        }
    };

    Role::Entity::grant_default_roles(db, db_user.id).await?;

    if let Some(role_name) = role {
        // try regular role first
        if let Some(db_role) = Role::Entity::find()
            .filter(Role::Column::Name.eq(role_name.clone()))
            .one(db)
            .await?
        {
            UserRoleAssignment::Entity::idempotent_grant(db, db_user.id, db_role.id, None).await?;
        }

        // admin role
        if let Some(db_admin) = AdminRole::Entity::find()
            .filter(AdminRole::Column::Name.eq(role_name.clone()))
            .one(db)
            .await?
            && UserAdminRoleAssignment::Entity::find()
                .filter(UserAdminRoleAssignment::Column::UserId.eq(db_user.id))
                .filter(UserAdminRoleAssignment::Column::AdminRoleId.eq(db_admin.id))
                .all(db)
                .await?
                .is_empty()
        {
            let values = UserAdminRoleAssignment::ActiveModel {
                user_id: Set(db_user.id),
                admin_role_id: Set(db_admin.id),
            };
            values.insert(db).await.map_err(WarpgateError::from)?;
        }
    }

    Ok(created)
}
