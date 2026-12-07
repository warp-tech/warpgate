use data_encoding::HEXLOWER;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::ForeignKeyAction;
use sea_orm::{Condition, Set};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use warpgate_common::auth::SsoIdentity;
use warpgate_common::{SsoCredentialClaim, UserAuthCredential, UserId, UserSsoCredential};

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize)]
#[sea_orm(table_name = "credentials_sso")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub user_id: UserId,
    pub provider: String,
    pub claim_name: String,
    pub claim_value: String,
    #[serde(skip)]
    pub claim_key: String,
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
            claim: SsoCredentialClaim {
                name: credential.claim_name,
                value: credential.claim_value,
            },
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
        let claim_key = scoped_claim_key(
            &credential.provider,
            &credential.claim.name,
            &credential.claim.value,
        );
        Self {
            provider: Set(credential.provider),
            claim_name: Set(credential.claim.name),
            claim_value: Set(credential.claim.value),
            claim_key: Set(claim_key),
            ..Default::default()
        }
    }
}

// A fixed-size key makes lookups and uniqueness independent of the database's
// collation and of the length of the claim. Lengths delimit each component.
pub fn scoped_claim_key(provider: &str, name: &str, value: &str) -> String {
    let mut hash = Sha256::new();
    for part in [provider, name, value] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    HEXLOWER.encode(&hash.finalize())
}

impl Entity {
    /// The credentials a verified login matches. `Model::as_fingerprintable_bytes`
    /// must cover the same columns
    pub fn matching(provider: &str, identity: &SsoIdentity) -> Condition {
        let SsoCredentialClaim { name, value } = &identity.claim;
        Condition::all().add(Column::ClaimKey.eq(scoped_claim_key(provider, name, value)))
    }
}

impl Model {
    /// How logs and the UI name the credential
    pub fn label(&self) -> &str {
        &self.claim_value
    }

    pub fn as_fingerprintable_bytes(&self) -> Vec<u8> {
        format!("\0oidc\0claim\0{}", self.claim_key).into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use warpgate_common::UserId;
    use super::Model;

    #[test]
    fn fingerprint_covers_what_match_by_checks() {
        let fingerprint = |provider: &str, name: &str, value: &str| {
            Model {
                id: Uuid::nil(),
                user_id: UserId(Uuid::nil()),
                provider: provider.into(),
                claim_name: name.into(),
                claim_value: value.into(),
                claim_key: super::scoped_claim_key(provider, name, value),
            }
            .as_fingerprintable_bytes()
        };
        let original = fingerprint("idp", "email", "a@b");
        let key = super::scoped_claim_key("idp", "email", "a@b");
        assert_eq!(
            original.strip_prefix(b"\0oidc\0claim\0".as_slice()),
            Some(key.as_bytes())
        );
        assert_ne!(original, fingerprint("other", "email", "a@b"));
        assert_ne!(original, fingerprint("idp", "sub", "a@b"));
        assert_ne!(original, fingerprint("idp", "email", "c@d"));
    }
}
