use std::str::FromStr;

use ipnet::IpNet;
use poem_openapi::Object;
use sea_orm::Set;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{Func, IntoCondition};
use serde::Serialize;
use uuid::Uuid;
use warpgate_common::auth::CredentialKind;
use warpgate_common::{ProviderId, User, UserDetails, UserId, WarpgateError};

use crate::{
    CertificateCredential, OtpCredential, PasswordCredential, PublicKeyCredential, Role,
    SsoCredential,
};

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Object)]
#[sea_orm(table_name = "users")]
#[oai(rename = "User")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: UserId,
    #[sea_orm(unique)]
    pub username: String,
    pub credential_policy: serde_json::Value,
    #[sea_orm(column_type = "Text")]
    pub description: String,
    pub rate_limit_bytes_per_second: Option<i64>,
    pub ldap_server_id: Option<Uuid>,
    #[sea_orm(column_type = "Text", nullable)]
    pub ldap_object_uuid: Option<Uuid>,
    #[sea_orm(column_type = "Text", nullable)]
    pub allowed_ip_ranges: serde_json::Value,
    pub provider: Option<ProviderId>,
}

impl Related<super::Role::Entity> for Entity {
    fn to() -> RelationDef {
        super::UserRoleAssignment::Relation::Role.def()
    }

    fn via() -> Option<RelationDef> {
        Some(
            super::UserRoleAssignment::Relation::User
                .def()
                .rev()
                .on_condition(|_user, assignment| {
                    super::UserRoleAssignment::Entity::active_condition(assignment)
                }),
        )
    }
}

impl Related<super::AdminRole::Entity> for Entity {
    fn to() -> RelationDef {
        super::UserAdminRoleAssignment::Relation::AdminRole.def()
    }

    fn via() -> Option<RelationDef> {
        Some(super::UserAdminRoleAssignment::Relation::User.def().rev())
    }
}

impl Related<super::OtpCredential::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::OtpCredentials.def()
    }
}

impl Related<super::PasswordCredential::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::PasswordCredentials.def()
    }
}

impl Related<super::PublicKeyCredential::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::PublicKeyCredentials.def()
    }
}

impl Related<super::CertificateCredential::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::CertificateCredentials.def()
    }
}

impl Related<super::SsoCredential::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::SsoCredentials.def()
    }
}

impl Related<super::ApiToken::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ApiTokens.def()
    }
}

#[derive(Copy, Clone, Debug, EnumIter)]
#[allow(clippy::enum_variant_names)]
pub enum Relation {
    OtpCredentials,
    PasswordCredentials,
    PublicKeyCredentials,
    CertificateCredentials,
    SsoCredentials,
    ApiTokens,
    AdminRoles,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::OtpCredentials => Entity::has_many(super::OtpCredential::Entity)
                .from(Column::Id)
                .to(super::OtpCredential::Column::UserId)
                .into(),
            Self::PasswordCredentials => Entity::has_many(super::PasswordCredential::Entity)
                .from(Column::Id)
                .to(super::PasswordCredential::Column::UserId)
                .into(),
            Self::PublicKeyCredentials => Entity::has_many(super::PublicKeyCredential::Entity)
                .from(Column::Id)
                .to(super::PublicKeyCredential::Column::UserId)
                .into(),
            Self::CertificateCredentials => Entity::has_many(super::CertificateCredential::Entity)
                .from(Column::Id)
                .to(super::CertificateCredential::Column::UserId)
                .into(),
            Self::SsoCredentials => Entity::has_many(super::SsoCredential::Entity)
                .from(Column::Id)
                .to(super::SsoCredential::Column::UserId)
                .into(),
            Self::ApiTokens => Entity::has_many(super::ApiToken::Entity)
                .from(Column::Id)
                .to(super::ApiToken::Column::UserId)
                .into(),
            Self::AdminRoles => Entity::has_many(super::UserAdminRoleAssignment::Entity)
                .from(Column::Id)
                .to(super::UserAdminRoleAssignment::Column::UserId)
                .into(),
        }
    }
}

impl ActiveModelBehavior for ActiveModel {}

impl Entity {
    pub fn username_eq_ci(username: &str) -> impl IntoCondition {
        // Imported here because `ExprTrait::is_null` shadows `serde_json::Value::is_null`.
        use sea_orm::sea_query::ExprTrait;
        Expr::expr(Func::lower(Expr::col(Column::Username))).eq(username.to_lowercase())
    }
}

impl Model {
    /// The LDAP server that checks this user's password, if one does.
    ///
    /// That is the server the user is linked to, when it has
    /// `authenticate_users` on. Such a user's password is checked only by
    /// binding to that server — whether or not the server is currently
    /// enabled or reachable — and never against local password credentials,
    /// which would let a password the directory has since disabled, locked or
    /// changed keep working. Warpgate stores no password for these users.
    ///
    /// A user linked to a server that no longer exists has nothing to bind
    /// to and keeps local passwords, as before; deleting a server that
    /// authenticates its linked users is refused for that reason.
    pub async fn ldap_password_server<C: ConnectionTrait>(
        &self,
        db: &C,
    ) -> Result<Option<crate::LdapServer::Model>, DbErr> {
        let Some(server_id) = self.ldap_server_id else {
            return Ok(None);
        };
        Ok(crate::LdapServer::Entity::find_by_id(server_id)
            .one(db)
            .await?
            .filter(|server| server.authenticate_users))
    }
}

/// Parse a user's allowed source ranges.
///
/// The column is read on every login (through `list_users`), so one entry that does not parse
/// fails authentication for everyone. Every writer has to validate through this before storing.
pub fn parse_allowed_ip_ranges(ranges: Vec<String>) -> Result<Vec<IpNet>, WarpgateError> {
    ranges
        .into_iter()
        .map(|x| IpNet::from_str(&x).map_err(|_| WarpgateError::InvalidNetworkAddress(x)))
        .collect()
}

impl TryFrom<Model> for User {
    type Error = WarpgateError;

    fn try_from(model: Model) -> Result<Self, WarpgateError> {
        let allowed_ip_ranges = if model.allowed_ip_ranges.is_null() {
            None
        } else {
            let ranges: Vec<String> = serde_json::from_value(model.allowed_ip_ranges)?;
            Some(parse_allowed_ip_ranges(ranges)?)
        };

        Ok(Self {
            id: model.id,
            username: model.username,
            credential_policy: serde_json::from_value(model.credential_policy)?,
            description: model.description,
            rate_limit_bytes_per_second: model.rate_limit_bytes_per_second,
            ldap_server_id: model.ldap_server_id,
            allowed_ip_ranges: allowed_ip_ranges
                .map(|ranges| ranges.into_iter().map(Into::into).collect()),
        })
    }
}

impl Model {
    pub async fn load_details(self, db: &DatabaseConnection) -> Result<UserDetails, WarpgateError> {
        let roles: Vec<String> = self
            .find_related(Role::Entity)
            .all(db)
            .await?
            .into_iter()
            .map(Into::<warpgate_common::Role>::into)
            .map(|x| x.name)
            .collect();

        let mut credentials = vec![];
        credentials.extend(
            self.find_related(OtpCredential::Entity)
                .all(db)
                .await?
                .into_iter()
                .map(Into::into),
        );
        credentials.extend(
            self.find_related(PasswordCredential::Entity)
                .all(db)
                .await?
                .into_iter()
                .map(Into::into),
        );
        credentials.extend(
            self.find_related(SsoCredential::Entity)
                .all(db)
                .await?
                .into_iter()
                .map(Into::into),
        );
        credentials.extend(
            self.find_related(PublicKeyCredential::Entity)
                .all(db)
                .await?
                .into_iter()
                .map(Into::into),
        );
        credentials.extend(
            self.find_related(CertificateCredential::Entity)
                .all(db)
                .await?
                .into_iter()
                .map(Into::into),
        );

        Ok(warpgate_common::UserDetails {
            inner: self.try_into()?,
            roles,
            credentials,
        })
    }

    pub async fn require_otp_in_policy(self, db: &DatabaseConnection) -> Result<(), WarpgateError> {
        let password_from_ldap = self.ldap_password_server(db).await?.is_some();
        let details = self.load_details(db).await?;
        let mut existing_kinds: Vec<CredentialKind> = details
            .credentials
            .iter()
            .map(warpgate_common::UserAuthCredential::kind)
            .collect();
        if password_from_ldap {
            existing_kinds.push(CredentialKind::Password);
        }
        let credential_policy = details
            .inner
            .credential_policy
            .unwrap_or_default()
            .upgrade_to_otp(&existing_kinds);
        ActiveModel {
            id: Set(details.inner.id),
            credential_policy: Set(serde_json::to_value(Some(credential_policy))?),
            ..Default::default()
        }
        .update(db)
        .await?;
        Ok(())
    }
}
