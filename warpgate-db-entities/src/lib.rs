#![allow(non_snake_case)]

// macro list allows compile-time iteration

#[macro_export]
macro_rules! with_every_entity {
    ($callback:ident) => {
        $callback![
            AccessApprovalContext,
            AccessAssignment,
            AccessGroupExclusion,
            AccessGroupGrant,
            AccessMigrationReview,
            AccessPolicy,
            AdminRole,
            ApiToken,
            CertificateCredential,
            CertificateRevocation,
            FailedLoginAttempt,
            HttpSession,
            IpBlock,
            KnownHost,
            KubernetesSession,
            LdapServer,
            LogEntry,
            Node,
            OtpCredential,
            Parameters,
            PasswordCredential,
            ProviderSync,
            PublicKeyCredential,
            Recording,
            Role,
            SecretBackend,
            SessionApprovalRequest,
            SshClientKey,
            SsoCredential,
            Target,
            TargetAccount,
            TargetAccountBinding,
            TargetGroup,
            TargetRoleAssignment,
            TargetSession,
            Ticket,
            TicketRequest,
            User,
            UserAdminRoleAssignment,
            UserLockout,
            UserRoleAssignment,
            UserSession,
        ];
    };
}

macro_rules! declare_modules {
    ($($name:ident),* $(,)?) => {
        $( pub mod $name; )*
    };
}

with_every_entity!(declare_modules);

/// SQLite fails a read transaction's first write without waiting for the busy
/// timeout if another connection has written since. `BEGIN IMMEDIATE` takes
/// the write lock up front, so writers queue. Other backends ignore the mode
pub async fn begin_write<C: sea_orm::TransactionTrait>(
    db: &C,
) -> Result<C::Transaction, sea_orm::DbErr> {
    db.begin_with_options(sea_orm::TransactionOptions {
        sqlite_transaction_mode: Some(sea_orm::SqliteTransactionMode::Immediate),
        ..Default::default()
    })
    .await
}

/// Inserts `model` unless a row with the same `key` exists, which is left as
/// it is. `OnConflict::do_nothing()` renders `ON DUPLICATE KEY IGNORE` on
/// MySQL, which is not MySQL syntax; self-assigning the key is the portable
/// no-op.
pub(crate) fn insert_unless_exists<A, C>(
    model: A,
    key: impl IntoIterator<Item = C> + Clone,
) -> sea_orm::Insert<A>
where
    A: sea_orm::ActiveModelTrait,
    C: sea_orm::sea_query::IntoIden,
{
    <A::Entity as sea_orm::EntityTrait>::insert(model).on_conflict(
        sea_orm::sea_query::OnConflict::columns(key.clone())
            .update_columns(key)
            .to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use sea_orm::{DbBackend, QueryTrait, Set};
    use time::OffsetDateTime;
    use uuid::Uuid;
    use warpgate_common::UserSessionId;

    use super::*;

    /// The protocol test suites run on SQLite, so an invalid MySQL rendering
    /// would only surface as ERROR 1064 on a MySQL deployment.
    #[test]
    fn insert_unless_exists_renders_valid_sql_on_every_backend() {
        let model = KubernetesSession::ActiveModel {
            key: Set("k".into()),
            user_session_id: Set(UserSessionId(Uuid::new_v4())),
            created: Set(OffsetDateTime::now_utc()),
            target_session_id: Set(None),
        };

        for backend in [DbBackend::MySql, DbBackend::Postgres, DbBackend::Sqlite] {
            let sql = insert_unless_exists(model.clone(), [KubernetesSession::Column::Key])
                .build(backend)
                .to_string();
            assert!(
                !sql.contains("ON DUPLICATE KEY IGNORE"),
                "{backend:?} rendered sea-query's invalid MySQL construct: {sql}",
            );
            let has_valid_conflict_action =
                sql.contains("ON DUPLICATE KEY UPDATE") || sql.contains("ON CONFLICT");
            assert!(has_valid_conflict_action, "{backend:?}: {sql}");
        }
    }
}
