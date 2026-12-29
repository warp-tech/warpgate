use sea_orm::entity::prelude::*;
use sea_orm::sea_query::ForeignKeyAction;
use sea_orm::{Condition, Set};
use serde::Serialize;
use uuid::Uuid;
use warpgate_common::auth::SsoIdentity;
use warpgate_common::{UserAuthCredential, UserId, UserSsoCredential};

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize)]
#[sea_orm(table_name = "credentials_sso")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub user_id: UserId,
    pub provider: Option<String>,
    pub email: Option<String>,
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

impl Entity {
    /// The credentials a verified login matches. `Model::as_fingerprintable_bytes`
    /// must cover the same columns
    pub fn matching(provider: &str, identity: &SsoIdentity) -> Condition {
        match identity {
            // A credential without a provider matches the e-mail at any provider
            SsoIdentity::Email { email, .. } => Condition::all().add(Column::Email.eq(email)).add(
                Condition::any()
                    .add(Column::Provider.eq(provider))
                    .add(Column::Provider.is_null()),
            ),
            // A `sub` is unique per issuer only, so a credential without a provider
            // never matches
            SsoIdentity::Subject { subject, .. } => Condition::all()
                .add(Column::Subject.eq(subject))
                .add(Column::Provider.eq(provider)),
        }
    }
}

impl Model {
    /// How logs and the UI name the credential
    pub fn label(&self) -> &str {
        self.email
            .as_deref()
            .or(self.subject.as_deref())
            .unwrap_or_default()
    }

    /// E-mail-mode bytes ignore the subject, so recording one keeps remembered
    /// approvals valid
    pub fn as_fingerprintable_bytes(&self, identity: &SsoIdentity) -> Vec<u8> {
        let mut buf = self.provider.clone().unwrap_or_default().into_bytes();
        buf.push(0);
        buf.extend_from_slice(self.email.as_deref().unwrap_or_default().as_bytes());
        if let SsoIdentity::Subject { .. } = identity {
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
    use warpgate_common::auth::SsoIdentity;

    use super::Model;

    #[test]
    fn fingerprint_covers_what_match_by_checks() {
        let by_email = SsoIdentity::Email {
            email: "a@b".into(),
            subject: "1".into(),
        };
        let by_subject = SsoIdentity::Subject {
            subject: "1".into(),
            email: None,
        };
        let with = |subject: Option<&str>, identity: &SsoIdentity| {
            Model {
                id: Uuid::nil(),
                user_id: UserId(Uuid::nil()),
                provider: Some("idp".into()),
                email: Some("a@b".into()),
                subject: subject.map(str::to_owned),
            }
            .as_fingerprintable_bytes(identity)
        };
        assert_eq!(with(None, &by_email), b"idp\0a@b");
        assert_eq!(with(Some("1"), &by_email), b"idp\0a@b");
        assert_ne!(with(Some("1"), &by_subject), with(Some("2"), &by_subject));
    }
}
