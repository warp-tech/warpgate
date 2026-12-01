use warpgate_common::UserId;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::ForeignKeyAction;
use sea_orm::Set;
use serde::Serialize;
use uuid::Uuid;
use warpgate_common::{UserAuthCredential, UserSsoCredential};
use warpgate_sso::SsoMatchBy;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize)]
#[sea_orm(table_name = "credentials_sso")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub user_id: UserId,
    pub provider: Option<String>,
    pub email: String,
    pub subject: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    User,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::User => Entity::belongs_to(super::User::Entity)
                .from(Column::UserId)
                .to(super::User::Column::Id)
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

impl ActiveModelBehavior for ActiveModel {}

impl From<Model> for UserSsoCredential {
    fn from(credential: Model) -> Self {
        Self {
            provider: credential.provider,
            email: credential.email,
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
            provider: Set(credential.provider),
            email: Set(credential.email),
            subject: Set(credential.subject),
            ..Default::default()
        }
    }
}

impl Model {
    /// Covers what `match_by` checks. E-mail-mode bytes ignore the subject, so
    /// recording one keeps remembered approvals valid
    pub fn as_fingerprintable_bytes(&self, match_by: SsoMatchBy) -> Vec<u8> {
        let mut buf = self.provider.clone().unwrap_or_default().into_bytes();
        buf.push(0);
        buf.extend_from_slice(self.email.as_bytes());
        if match_by == SsoMatchBy::Subject {
            buf.push(0);
            buf.extend_from_slice(self.subject.as_deref().unwrap_or_default().as_bytes());
        }
        buf
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_sso::SsoMatchBy;

    use super::Model;

    #[test]
    fn fingerprint_covers_what_match_by_checks() {
        let with = |subject: Option<&str>, match_by| {
            Model {
                id: Uuid::nil(),
                user_id: UserId(Uuid::nil()),
                provider: Some("idp".into()),
                email: "a@b".into(),
                subject: subject.map(str::to_owned),
            }
            .as_fingerprintable_bytes(match_by)
        };
        assert_eq!(with(None, SsoMatchBy::Email), b"idp\0a@b");
        assert_eq!(with(Some("1"), SsoMatchBy::Email), b"idp\0a@b");
        assert_ne!(
            with(Some("1"), SsoMatchBy::Subject),
            with(Some("2"), SsoMatchBy::Subject)
        );
    }
}
