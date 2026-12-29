use std::collections::BTreeSet;

use poem_openapi::Object;
use sea_orm::ActiveValue::Set;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{ExprTrait, IntoIden};
use sea_orm::{Condition, FromJsonQueryResult};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use warpgate_common::{RoleId, UserId};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, FromJsonQueryResult)]
#[serde(transparent)]
pub struct GroupNames(pub BTreeSet<String>);

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Object)]
#[sea_orm(table_name = "user_roles")]
#[oai(rename = "UserRoleAssignment")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: UserId,
    #[sea_orm(primary_key, auto_increment = false)]
    pub role_id: RoleId,
    /// When this role assignment was granted
    pub granted_at: Option<OffsetDateTime>,
    /// When this role assignment expires (null = never)
    pub expires_at: Option<OffsetDateTime>,
    /// When this role assignment was revoked (null = not revoked)
    pub revoked_at: Option<OffsetDateTime>,
    /// IdP groups that activated this role assignment during the last login
    #[sea_orm(column_type = "Json")]
    #[oai(skip)]
    pub sso_groups: Option<GroupNames>,
}

impl Model {
    pub fn expired(&self) -> bool {
        self.expires_at
            .is_some_and(|expires_at| expires_at <= OffsetDateTime::now_utc())
    }
    pub fn active(&self) -> bool {
        self.revoked_at.is_none() && !self.expired()
    }

    /// The recorded SSO groups, none unless the assignment is active
    pub fn active_sso_groups(&self) -> impl Iterator<Item = &String> {
        self.sso_groups
            .iter()
            .filter(|_| self.active())
            .flat_map(|groups| groups.0.iter())
    }

    /// Records the SSO groups on the assignment. `None` when they are recorded
    /// already
    pub fn with_sso_groups(self, groups: GroupNames) -> Option<ActiveModel> {
        let groups = Some(groups);
        if self.sso_groups == groups {
            return None;
        }
        let mut model: ActiveModel = self.into();
        model.sso_groups = Set(groups);
        Some(model)
    }

    /// Revokes the assignment and clears its SSO groups
    pub fn revoked(self) -> ActiveModel {
        let mut model: ActiveModel = self.into();
        model.revoked_at = Set(Some(OffsetDateTime::now_utc()));
        model.sso_groups = Set(None);
        model
    }

    /// Un-revokes the assignment with a new expiry. An expired assignment
    /// still has the SSO groups of the grant that ended. They are dropped
    pub fn renewed(self, expires_at: Option<OffsetDateTime>) -> ActiveModel {
        let was_active = self.active();
        let mut model: ActiveModel = self.into();
        model.expires_at = Set(expires_at);
        model.revoked_at = Set(None);
        if !was_active {
            model.sso_groups = Set(None);
        }
        model
    }
}

impl Entity {
    /// Matches assignments that are neither revoked nor past their expiry.
    /// `table` qualifies the columns so this also holds for joined or aliased
    /// uses of `user_roles`.
    pub fn active_condition(table: DynIden) -> Condition {
        Condition::all()
            .add(Expr::col((table.clone(), Column::RevokedAt)).is_null())
            .add(
                Expr::col((table.clone(), Column::ExpiresAt))
                    .is_null()
                    .or(Expr::col((table, Column::ExpiresAt)).gt(OffsetDateTime::now_utc())),
            )
    }

    pub fn find_active() -> Select<Self> {
        Self::find().filter(Self::active_condition(Self.into_iden()))
    }

    /// Names of the user's active roles, each with the identity provider groups
    /// recorded on its assignment
    pub async fn active_roles_with_sso_groups(
        db: &DatabaseConnection,
        user_id: UserId,
    ) -> Result<Vec<(String, BTreeSet<String>)>, DbErr> {
        let assignments = Self::find_active()
            .filter(Column::UserId.eq(user_id))
            .find_also_related(super::Role::Entity)
            .all(db)
            .await?;
        Ok(assignments
            .into_iter()
            .filter_map(|(assignment, role)| {
                Some((role?.name, assignment.sso_groups.unwrap_or_default().0))
            })
            .collect())
    }

    pub async fn idempotent_grant(
        db: &DatabaseConnection,
        user_id: UserId,
        role_id: RoleId,
        expires_at: Option<OffsetDateTime>,
    ) -> Result<Model, DbErr> {
        let existing = Self::find()
            .filter(Column::UserId.eq(user_id))
            .filter(Column::RoleId.eq(role_id))
            .one(db)
            .await?;

        let now = OffsetDateTime::now_utc();

        Ok(if let Some(existing) = existing {
            if existing.active() {
                return Ok(existing);
            }
            let mut model = existing.renewed(expires_at);
            model.granted_at = Set(Some(now));
            model.update(db).await?
        } else {
            let values = ActiveModel {
                user_id: Set(user_id),
                role_id: Set(role_id),
                granted_at: Set(Some(now)),
                expires_at: Set(expires_at),
                revoked_at: Set(None),
                sso_groups: Set(None),
            };
            values.insert(db).await?
        })
    }
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    User,
    Role,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::User => Entity::belongs_to(super::User::Entity)
                .from(Column::UserId)
                .to(super::User::Column::Id)
                .into(),
            Self::Role => Entity::belongs_to(super::Role::Entity)
                .from(Column::RoleId)
                .to(super::Role::Column::Id)
                .into(),
        }
    }
}

impl Related<super::Role::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Role.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

#[cfg(test)]
mod tests {
    use sea_orm::{DbBackend, QueryTrait, Related};

    /// Traversing users <-> roles must not surface revoked or expired grants,
    /// or the admin UI would disagree with what authorization allows.
    #[test]
    fn related_queries_exclude_inactive_assignments() {
        let queries = [
            <crate::Role::Entity as Related<crate::User::Entity>>::find_related()
                .build(DbBackend::Sqlite)
                .to_string(),
            <crate::User::Entity as Related<crate::Role::Entity>>::find_related()
                .build(DbBackend::Sqlite)
                .to_string(),
        ];
        for sql in queries {
            assert!(
                sql.contains(r#""user_roles"."revoked_at" IS NULL"#),
                "{sql}"
            );
            assert!(
                sql.contains(r#""user_roles"."expires_at" IS NULL"#),
                "{sql}"
            );
        }
    }

    #[test]
    fn lifecycle_keeps_groups_only_with_the_grant() {
        use sea_orm::ActiveValue;
        use sea_orm::prelude::Uuid;
        use time::{Duration, OffsetDateTime};

        use super::{BTreeSet, GroupNames, Model, RoleId, UserId};

        let now = OffsetDateTime::now_utc();
        let names = |names: &[&str]| {
            GroupNames(
                names
                    .iter()
                    .map(|n| (*n).to_owned())
                    .collect::<BTreeSet<_>>(),
            )
        };
        let groups = Some(names(&["eng-prod"]));
        let assignment = |expires_at, revoked_at| Model {
            user_id: UserId(Uuid::new_v4()),
            role_id: RoleId(Uuid::new_v4()),
            granted_at: Some(now),
            expires_at,
            revoked_at,
            sso_groups: groups.clone(),
        };
        let later = Some(now + Duration::days(1));

        for ended in [
            assignment(Some(now - Duration::days(1)), None),
            assignment(None, Some(now)),
        ] {
            let renewed = ended.renewed(later);
            assert_eq!(renewed.sso_groups, ActiveValue::Set(None));
            assert_eq!(renewed.revoked_at, ActiveValue::Set(None));
        }

        assert!(
            assignment(None, None)
                .with_sso_groups(groups.clone().unwrap())
                .is_none()
        );
        let recorded = assignment(None, None).with_sso_groups(names(&["sre"]));
        assert_eq!(
            recorded.map(|m| m.sso_groups),
            Some(ActiveValue::Set(Some(names(&["sre"]))))
        );

        let revoked = assignment(None, None).revoked();
        assert_eq!(revoked.sso_groups, ActiveValue::Set(None));
        assert!(matches!(revoked.revoked_at, ActiveValue::Set(Some(_))));

        let renewed = assignment(None, None).renewed(later);
        assert_eq!(renewed.sso_groups, ActiveValue::Unchanged(groups));
        assert_eq!(renewed.expires_at, ActiveValue::Set(later));
    }
}
