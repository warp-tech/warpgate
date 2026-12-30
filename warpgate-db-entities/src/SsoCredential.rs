use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{ExprTrait, ForeignKeyAction, Func};
use sea_orm::{Condition, Set};
use serde::Serialize;
use uuid::Uuid;
use warpgate_common::auth::{SsoBootstrap, SsoIdentity};
use warpgate_common::{UserAuthCredential, UserId, UserSsoCredential};

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize)]
#[sea_orm(table_name = "credentials_sso")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub user_id: UserId,
    pub provider_id: Uuid,
    pub bootstrap_value: Option<String>,
    pub bootstrap_claim: Option<String>,
    pub subject: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    User,
    Provider,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::User => Entity::belongs_to(super::User::Entity)
                .from(Column::UserId)
                .to(super::User::Column::Id)
                .on_delete(ForeignKeyAction::Cascade)
                .into(),
            Self::Provider => Entity::belongs_to(super::SsoProvider::Entity)
                .from(Column::ProviderId)
                .to(super::SsoProvider::Column::Id)
                .on_delete(ForeignKeyAction::Cascade)
                .into(),
        }
    }
}

impl Related<super::User::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::User.def()
    }
}

impl Related<super::SsoProvider::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Provider.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

impl From<Model> for UserSsoCredential {
    fn from(credential: Model) -> Self {
        Self {
            provider_id: credential.provider_id,
            bootstrap_value: credential.bootstrap_value,
            bootstrap_claim: credential.bootstrap_claim,
            subject: credential.subject,
        }
    }
}

impl From<Model> for UserAuthCredential {
    fn from(model: Model) -> Self {
        Self::Sso(model.into())
    }
}

impl From<UserSsoCredential> for ActiveModel {
    fn from(credential: UserSsoCredential) -> Self {
        Self {
            provider_id: Set(credential.provider_id),
            bootstrap_value: Set(credential.bootstrap_value),
            bootstrap_claim: Set(credential.bootstrap_claim),
            subject: Set(credential.subject),
            ..Default::default()
        }
    }
}

impl Entity {
    /// The credential that a login is bound to
    pub fn bound_to(provider_id: Uuid, identity: &SsoIdentity) -> Condition {
        Condition::all()
            .add(Column::ProviderId.eq(provider_id))
            .add(Column::Subject.eq(&identity.subject))
    }

    /// Credentials that the next login with their bootstrap value binds
    pub fn pending() -> Condition {
        Condition::all().add(Column::Subject.is_null())
    }

    /// Credentials with this value of the claim. Case is ignored
    pub fn with_bootstrap(provider_id: Uuid, bootstrap: &SsoBootstrap) -> Condition {
        Condition::all()
            .add(Column::ProviderId.eq(provider_id))
            .add(Column::BootstrapClaim.eq(&bootstrap.claim))
            .add(ExprTrait::eq(
                Func::lower(Expr::col(Column::BootstrapValue)),
                Func::lower(Expr::val(&bootstrap.value)),
            ))
    }
}

impl Model {
    pub const fn is_pending(&self) -> bool {
        self.subject.is_none()
    }

    /// How logs and the UI name the credential
    pub fn label(&self) -> &str {
        self.bootstrap_value
            .as_deref()
            .or(self.subject.as_deref())
            .unwrap_or_default()
    }

    /// A new subject invalidates remembered approvals
    pub fn as_fingerprintable_bytes(&self) -> Vec<u8> {
        let mut buf = self.provider_id.as_bytes().to_vec();
        buf.extend_from_slice(self.subject.as_deref().unwrap_or_default().as_bytes());
        buf
    }
}
