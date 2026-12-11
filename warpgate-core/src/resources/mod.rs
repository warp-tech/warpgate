pub mod access_groups;
pub mod audit;
pub mod export;
pub mod reconcile;
pub mod roles;
pub mod ssh_client_keys;
pub mod sync;
pub mod target_accounts;
pub mod target_groups;
pub mod targets;

use std::collections::HashMap;
use std::hash::Hash;

use sea_orm::prelude::Expr;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QuerySelect, TryGetable,
};
use warpgate_common::{ProviderId, RowId, UserSessionId, WarpgateError};
use warpgate_resources::ResourceKind;
use warpgate_tls::RustlsSetupError;

use crate::db::is_unique_violation;

#[derive(Debug, thiserror::Error)]
pub enum ResourceError {
    #[error("name is empty")]
    EmptyName,
    #[error("name already taken")]
    NameTaken,
    #[error("not found")]
    NotFound,
    #[error("a target's protocol cannot be changed after creation")]
    ProtocolChange,
    #[error("the role is already assigned")]
    RoleAlreadyAssigned,
    /// The target already has an account by that name (or a linked directory account in
    /// that format).
    #[error("the target already has this account")]
    AccountTaken,
    /// A legacy role grant on a target with accounts, and the target has no primary
    /// account for it to grant: the grant has to name an account (Access Control).
    #[error(
        "this target has no primary account to grant: grant one of its accounts in Access Control, Access groups"
    )]
    NoPrimaryAccount,
    #[error("{0}")]
    Invalid(&'static str),
    #[error("managed by {}", .0.label())]
    OwnedBy(ProviderId),
    #[error("created by hand; a provider may not change it")]
    Manual,
    #[error("this key is already stored")]
    KeyTaken,
    #[error("at least one SSH client key must remain")]
    LastClientKey,
    #[error("invalid TLS CA certificate: {0}")]
    InvalidTlsCa(RustlsSetupError),

    #[error(transparent)]
    Other(#[from] WarpgateError),
}

impl From<DbErr> for ResourceError {
    fn from(err: DbErr) -> Self {
        Self::Other(err.into())
    }
}

impl From<ResourceError> for WarpgateError {
    fn from(err: ResourceError) -> Self {
        match err {
            ResourceError::Other(err) => err,
            ResourceError::NameTaken => Self::NameTaken,
            err => Self::Other(Box::new(err)),
        }
    }
}

/// Who is writing. Only a row's owner may change it: an admin for a row
/// created by hand, the owning provider for a reconciled one. The admin API
/// writes as [`Actor::Admin`], so a provider's rows are read-only there until
/// an admin releases them. A provider writes only through
/// [`reconcile::apply`], and takes over a hand-made row only when the
/// resource sets `metadata.adopt_existing`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    Admin,
    Provider(ProviderId),
}

impl Actor {
    fn may_write(self, owner: Option<ProviderId>) -> Result<(), ResourceError> {
        match (owner, self) {
            (None, Self::Admin) => Ok(()),
            (None, Self::Provider(_)) => Err(ResourceError::Manual),
            (Some(owner), Self::Provider(me)) if owner == me => Ok(()),
            (Some(owner), _) => Err(ResourceError::OwnedBy(owner)),
        }
    }

    const fn provider_id(self) -> Option<ProviderId> {
        match self {
            Self::Admin => None,
            Self::Provider(id) => Some(id),
        }
    }
}

/// Open sessions admitted by rows that a delete removed. Closing them needs the
/// session registry and cluster peers, so the caller does it once the delete has
/// committed, with [`crate::Services::close_admitted_sessions`].
#[derive(Debug)]
#[must_use]
pub struct AdmittedSessions(pub Vec<UserSessionId>);

/// A table whose rows a provider can own
pub trait OwnedEntity: EntityTrait {
    type Id: RowId + Into<sea_orm::Value>;
    const KIND: ResourceKind;
    const ID: Self::Column;
    const NAME: Self::Column;
    const PROVIDER: Self::Column;
}

async fn names_of<E: OwnedEntity, C: ConnectionTrait>(
    db: &C,
    ids: Vec<E::Id>,
) -> Result<HashMap<E::Id, String>, DbErr>
where
    E::Id: TryGetable + Hash + Eq,
{
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let names = E::find()
        .select_only()
        .columns([E::ID, E::NAME])
        .filter(E::ID.is_in(ids))
        .into_tuple()
        .all(db)
        .await?;
    Ok(names.into_iter().collect())
}

/// Sets a row's owner and nothing else. This is the only write that skips
/// [`Actor::may_write`]. The reconciler assigns a row to a provider only for
/// a resource that sets `metadata.adopt_existing`.
pub(crate) async fn set_owner<E: OwnedEntity, C: ConnectionTrait>(
    db: &C,
    id: E::Id,
    owner: Option<ProviderId>,
) -> Result<(), ResourceError> {
    E::update_many()
        .col_expr(E::PROVIDER, Expr::value(owner))
        .filter(E::ID.eq(id))
        .exec(db)
        .await?;
    Ok(())
}

/// Clears a row's provider, which makes the row editable by hand again.
/// Returns the previous provider, or `None` if the row is gone or had none.
pub async fn release<E: OwnedEntity, C: ConnectionTrait>(
    db: &C,
    id: E::Id,
) -> Result<Option<ProviderId>, ResourceError> {
    let owner: Option<Option<ProviderId>> = E::find()
        .select_only()
        .column(E::PROVIDER)
        .filter(E::ID.eq(id))
        .into_tuple()
        .one(db)
        .await?;
    let Some(Some(owner)) = owner else {
        return Ok(None);
    };
    set_owner::<E, C>(db, id, None).await?;
    Ok(Some(owner))
}

const fn check_name(name: &str) -> Result<(), ResourceError> {
    if name.is_empty() {
        return Err(ResourceError::EmptyName);
    }
    Ok(())
}

fn name_taken(err: DbErr) -> ResourceError {
    if is_unique_violation(&err) {
        ResourceError::NameTaken
    } else {
        err.into()
    }
}

#[cfg(all(test, feature = "sqlite"))]
pub(crate) mod tests {
    use sea_orm::{Database, DatabaseConnection, EntityTrait};
    use serde_json::json;
    use uuid::Uuid;
    use warpgate_common::{ProviderId, TargetId};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::{Target, TargetRoleAssignment};
    use warpgate_db_migrations::migrate_database;

    use super::roles::RoleDataRequest;
    use super::target_groups::TargetGroupDataRequest;
    use super::targets::TargetDataRequest;
    use super::*;

    pub(crate) async fn db() -> DatabaseConnection {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();
        db
    }

    pub(crate) fn target(name: &str, options: serde_json::Value) -> TargetDataRequest {
        TargetDataRequest {
            name: name.into(),
            description: None,
            options: serde_json::from_value(options).unwrap(),
            rate_limit_bytes_per_second: Some(1000),
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
        }
    }

    fn ssh(name: &str) -> TargetDataRequest {
        target(name, json!({"ssh": {"host": "h"}}))
    }

    fn role(name: &str, is_default: Option<bool>) -> RoleDataRequest {
        RoleDataRequest {
            name: name.into(),
            description: None,
            is_default,
        }
    }

    async fn assignments(db: &DatabaseConnection) -> usize {
        TargetRoleAssignment::Entity::find()
            .all(db)
            .await
            .unwrap()
            .len()
    }

    #[tokio::test]
    async fn targets() {
        let db = db().await;
        let web = targets::create(&db, Actor::Admin, &ssh("web"))
            .await
            .unwrap()
            .skip_audit();
        assert_eq!(web.rate_limit_bytes_per_second, Some(1000));

        let result = targets::create(&db, Actor::Admin, &ssh("web")).await;
        assert!(matches!(result, Err(ResourceError::NameTaken)));
        let result = targets::create(&db, Actor::Admin, &ssh("")).await;
        assert!(matches!(result, Err(ResourceError::EmptyName)));
        let http = target("web", json!({"http": {"url": "https://web"}}));
        let result = targets::update(&db, Actor::Admin, web.id, &http).await;
        assert!(matches!(result, Err(ResourceError::ProtocolChange)));
        let result =
            targets::update(&db, Actor::Admin, TargetId(Uuid::new_v4()), &ssh("other")).await;
        assert!(matches!(result, Err(ResourceError::NotFound)));

        let dba = roles::create(&db, Actor::Admin, &role("dba", None))
            .await
            .unwrap()
            .skip_audit();
        let _ = targets::add_role(&db, Actor::Admin, web.id, dba.id)
            .await
            .unwrap();
        let result = targets::add_role(&db, Actor::Admin, web.id, dba.id).await;
        assert!(matches!(result, Err(ResourceError::RoleAlreadyAssigned)));

        let (_, admitted) = targets::delete(&db, Actor::Admin, web.id).await.unwrap();
        assert!(admitted.0.is_empty());
        assert_eq!(assignments(&db).await, 0);
        let result = targets::delete(&db, Actor::Admin, web.id).await;
        assert!(matches!(result, Err(ResourceError::NotFound)));
    }

    #[tokio::test]
    async fn roles() {
        let db = db().await;
        let dba = roles::create(&db, Actor::Admin, &role("dba", Some(true)))
            .await
            .unwrap()
            .skip_audit();
        let result = roles::create(&db, Actor::Admin, &role("dba", None)).await;
        assert!(matches!(result, Err(ResourceError::NameTaken)));

        let ops = roles::create(&db, Actor::Admin, &role("ops", None))
            .await
            .unwrap()
            .skip_audit();
        assert!(!ops.is_default);
        let result = roles::update(&db, Actor::Admin, ops.id, &role("dba", None)).await;
        assert!(matches!(result, Err(ResourceError::NameTaken)));

        let renamed = roles::update(&db, Actor::Admin, dba.id, &role("dbas", None))
            .await
            .unwrap()
            .skip_audit();
        assert_eq!(renamed.name, "dbas");
        assert!(renamed.is_default, "an omitted is_default stays as it was");

        let web = targets::create(&db, Actor::Admin, &ssh("web"))
            .await
            .unwrap()
            .skip_audit();
        let _ = targets::add_role(&db, Actor::Admin, web.id, dba.id)
            .await
            .unwrap();
        let _ = roles::delete(&db, Actor::Admin, dba.id).await.unwrap();
        assert_eq!(assignments(&db).await, 0);
        let result = targets::remove_role(&db, Actor::Admin, web.id, dba.id).await;
        assert!(matches!(result, Err(ResourceError::NotFound)));
    }

    #[tokio::test]
    async fn deleting_a_group_ungroups_its_targets() {
        let db = db().await;
        let group = TargetGroupDataRequest {
            name: "prod".into(),
            description: None,
            color: None,
        };
        let prod = target_groups::create(&db, Actor::Admin, &group)
            .await
            .unwrap()
            .skip_audit();
        let mut web = ssh("web");
        web.group_id = Some(prod.id);
        let web = targets::create(&db, Actor::Admin, &web)
            .await
            .unwrap()
            .skip_audit();

        let _ = target_groups::delete(&db, Actor::Admin, prod.id)
            .await
            .unwrap();
        let web = Target::Entity::find_by_id(web.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(web.group_id, None);
    }

    /// 11, 13 and the legacy API: a credential in a target's settings (as API clients
    /// written before target accounts send it) becomes its primary account, stored once
    /// there; the settings keep none, and reading the target shows the account again with
    /// no secret in it. A role allowed on the target grants that account.
    #[tokio::test]
    async fn a_legacy_target_credential_becomes_its_primary_account() {
        use warpgate_common::{StoredSecrets, TargetOptions};
        use warpgate_db_entities::{AccessGroupGrant, TargetAccount};

        let db = db().await;
        let mysql = targets::create(
            &db,
            Actor::Admin,
            &target(
                "db",
                json!({"mysql": {"host": "d", "username": "app",
                    "auth": {"kind": "password", "password": "hunter2"}}}),
            ),
        )
        .await
        .unwrap()
        .skip_audit();

        let stored: TargetOptions = serde_json::from_value(mysql.options.clone()).unwrap();
        let TargetOptions::MySql(settings) = &stored else {
            unreachable!()
        };
        assert_eq!(settings.username, "", "the settings keep no account");
        assert!(
            TargetOptions::MySql(settings.clone())
                .stored_secrets_mut()
                .iter()
                .all(|secret| secret.stored_value().is_empty()),
            "nor any password"
        );

        let accounts = target_accounts::list(&db, mysql.id.0).await.unwrap();
        assert_eq!(accounts.len(), 1, "one account, the password stored once");
        let primary = &accounts[0];
        assert!(primary.is_primary);
        assert_eq!(primary.name, "app");

        let mut shown = [warpgate_common::Target::try_from(mysql.clone()).unwrap()];
        target_accounts::show_primaries(&db, &mut shown)
            .await
            .unwrap();
        let TargetOptions::MySql(shown) = &shown[0].options else {
            unreachable!()
        };
        assert_eq!(shown.username, "app");
        assert!(
            !serde_json::to_string(&shown.auth)
                .unwrap()
                .contains("hunter2"),
            "never the password"
        );

        // Saving the same settings with the password left blank keeps it.
        let again = target(
            "db",
            json!({"mysql": {"host": "d", "username": "app",
                "auth": {"kind": "password", "password": ""}}}),
        );
        targets::update(&db, Actor::Admin, mysql.id, &again)
            .await
            .unwrap()
            .skip_audit();
        let after = TargetAccount::Entity::find().all(&db).await.unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].credential, primary.credential);

        // The legacy role grant is a grant of the primary account.
        let dba = roles::create(&db, Actor::Admin, &role("dba", None))
            .await
            .unwrap()
            .skip_audit();
        let change = targets::add_role(&db, Actor::Admin, mysql.id, dba.id)
            .await
            .unwrap();
        assert_eq!(change.grants[0].target_account_id, Some(primary.id));
        assert_eq!(
            AccessGroupGrant::Entity::find()
                .all(&db)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(assignments(&db).await, 1, "kept in step with target_roles");

        // A target with no primary account refuses, rather than pick an account.
        let bare = targets::create(
            &db,
            Actor::Admin,
            &target(
                "bare",
                json!({"ssh": {"host": "h", "username": "", "auth": {"kind": "publickey"}}}),
            ),
        )
        .await
        .unwrap()
        .skip_audit();
        assert!(matches!(
            targets::add_role(&db, Actor::Admin, bare.id, dba.id).await,
            Err(ResourceError::NoPrimaryAccount)
        ));
    }

    #[tokio::test]
    async fn provider_rows_are_read_only_for_everyone_else() {
        let db = db().await;
        let gitops = Actor::Provider(ProviderId::GITOPS);
        let other = Actor::Provider(ProviderId(Uuid::new_v4()));

        let web = targets::create(&db, gitops, &ssh("web"))
            .await
            .unwrap()
            .skip_audit();
        assert_eq!(web.provider, Some(ProviderId::GITOPS));
        let dba = roles::create(&db, gitops, &role("dba", None))
            .await
            .unwrap()
            .skip_audit();
        let prod = target_groups::create(
            &db,
            gitops,
            &TargetGroupDataRequest {
                name: "prod".into(),
                description: None,
                color: None,
            },
        )
        .await
        .unwrap()
        .skip_audit();

        fn owned<T: std::fmt::Debug>(r: Result<T, ResourceError>) {
            assert!(
                matches!(r, Err(ResourceError::OwnedBy(ProviderId::GITOPS))),
                "{r:?}"
            );
        }
        for actor in [Actor::Admin, other] {
            owned(targets::update(&db, actor, web.id, &ssh("web")).await);
            owned(targets::delete(&db, actor, web.id).await);
            owned(targets::add_role(&db, actor, web.id, dba.id).await);
            owned(targets::remove_role(&db, actor, web.id, dba.id).await);
            owned(roles::update(&db, actor, dba.id, &role("dba", None)).await);
            owned(roles::delete(&db, actor, dba.id).await);
            owned(target_groups::delete(&db, actor, prod.id).await);
        }

        let _ = targets::add_role(&db, gitops, web.id, dba.id)
            .await
            .unwrap();
        targets::update(&db, gitops, web.id, &ssh("web2"))
            .await
            .unwrap()
            .skip_audit();
        let (_, admitted) = targets::delete(&db, gitops, web.id).await.unwrap();
        assert!(admitted.0.is_empty());

        // A row created by hand is never a provider's to change
        let manual = targets::create(&db, Actor::Admin, &ssh("manual"))
            .await
            .unwrap()
            .skip_audit();
        assert_eq!(manual.provider, None);
        for result in [
            targets::update(&db, gitops, manual.id, &ssh("manual"))
                .await
                .map(|_| ()),
            targets::delete(&db, gitops, manual.id).await.map(|_| ()),
            targets::add_role(&db, gitops, manual.id, dba.id)
                .await
                .map(|_| ()),
        ] {
            assert!(matches!(result, Err(ResourceError::Manual)), "{result:?}");
        }
        targets::update(&db, Actor::Admin, manual.id, &ssh("manual"))
            .await
            .unwrap()
            .skip_audit();
    }
}
