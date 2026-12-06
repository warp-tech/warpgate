use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(Iden)]
enum AdminRoleApprovalTargets {
    Table,
    AdminRoleId,
    TargetId,
}

#[derive(Iden)]
enum AdminRoles {
    Table,
    Id,
    ApproveSessionsLimitedToTargets,
}

#[derive(Iden)]
enum Targets {
    Table,
    Id,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(AdminRoles::Table)
                    .add_column(
                        ColumnDef::new(AdminRoles::ApproveSessionsLimitedToTargets)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table(AdminRoleApprovalTargets::Table)
                    .col(
                        ColumnDef::new(AdminRoleApprovalTargets::AdminRoleId)
                            .uuid()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(AdminRoleApprovalTargets::TargetId)
                            .uuid()
                            .not_null(),
                    )
                    .primary_key(
                        Index::create()
                            .col(AdminRoleApprovalTargets::AdminRoleId)
                            .col(AdminRoleApprovalTargets::TargetId),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("admin_role_approval_targets_admin_role_fk")
                            .from(
                                AdminRoleApprovalTargets::Table,
                                AdminRoleApprovalTargets::AdminRoleId,
                            )
                            .to(AdminRoles::Table, AdminRoles::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("admin_role_approval_targets_target_fk")
                            .from(
                                AdminRoleApprovalTargets::Table,
                                AdminRoleApprovalTargets::TargetId,
                            )
                            .to(Targets::Table, Targets::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        // The primary key already covers lookups by admin_role_id.
        manager
            .create_index(
                Index::create()
                    .name("admin_role_approval_targets_target_id")
                    .table(AdminRoleApprovalTargets::Table)
                    .col(AdminRoleApprovalTargets::TargetId)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(AdminRoleApprovalTargets::Table)
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(AdminRoles::Table)
                    .drop_column(AdminRoles::ApproveSessionsLimitedToTargets)
                    .to_owned(),
            )
            .await
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::ActiveValue::NotSet;
    use sea_orm::{
        ActiveModelTrait, ConnectionTrait, Database, DatabaseConnection, DbBackend, EntityTrait,
        PaginatorTrait, Set, Statement,
    };
    use uuid::Uuid;
    use warpgate_common::TargetId;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::{AdminRole, AdminRoleApprovalTarget, Target};

    use super::*;
    use crate::Migrator;

    async fn table_exists(db: &DatabaseConnection) -> Result<bool, DbErr> {
        Ok(db.query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'admin_role_approval_targets'",
        )).await?.is_some())
    }

    fn assignment(role: Uuid, target: TargetId) -> AdminRoleApprovalTarget::ActiveModel {
        AdminRoleApprovalTarget::ActiveModel {
            admin_role_id: Set(role),
            target_id: Set(target),
        }
    }

    #[tokio::test]
    async fn scope_constraints_cascades_and_rollback() -> Result<(), DbErr> {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await?;
        crate::migrate_up_to(&db, "m00106_admin_role_approval_targets").await;
        assert!(!table_exists(&db).await?);

        let role_id = Uuid::new_v4();
        let role = AdminRole::ActiveModel {
            id: Set(role_id),
            name: Set("scoped approver".into()),
            description: Set(String::new()),
            builtin: Set(false),
            targets_create: Set(false),
            targets_edit: Set(false),
            targets_delete: Set(false),
            users_create: Set(false),
            users_edit: Set(false),
            users_delete: Set(false),
            access_roles_create: Set(false),
            access_roles_edit: Set(false),
            access_roles_delete: Set(false),
            access_roles_assign: Set(false),
            sessions_view: Set(false),
            sessions_terminate: Set(false),
            approve_sessions: Set(true),
            approve_sessions_limited_to_targets: NotSet,
            recordings_view: Set(false),
            tickets_create: Set(false),
            tickets_delete: Set(false),
            config_edit: Set(false),
            admin_roles_manage: Set(false),
            ticket_requests_manage: Set(false),
            ..Default::default()
        };
        AdminRole::Entity::insert(role)
            .exec_without_returning(&db)
            .await?;
        let target = Target::ActiveModel {
            id: Set(TargetId(Uuid::new_v4())),
            name: Set("approval target".into()),
            description: Set(String::new()),
            kind: Set(Target::TargetKind::Ssh),
            options: Set(serde_json::json!({})),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            require_approval: Set(false),
            ..Default::default()
        }
        .insert(&db)
        .await?;
        Migrator::up(&db, Some(1)).await?;
        assert!(table_exists(&db).await?);
        assert_eq!(AdminRoleApprovalTarget::Entity::find().count(&db).await?, 0);
        assert!(
            !AdminRole::Entity::find_by_id(role_id)
                .one(&db)
                .await?
                .unwrap()
                .approve_sessions_limited_to_targets
        );

        let mut scoped: AdminRole::ActiveModel = AdminRole::Entity::find_by_id(role_id)
            .one(&db)
            .await?
            .unwrap()
            .into();
        scoped.approve_sessions_limited_to_targets = Set(true);
        scoped.update(&db).await?;
        let second_id = Uuid::new_v4();
        let mut second: AdminRole::ActiveModel = AdminRole::Entity::find_by_id(role_id)
            .one(&db)
            .await?
            .unwrap()
            .into();
        second.id = Set(second_id);
        second.name = Set("second approver".into());
        second.approve_sessions_limited_to_targets = NotSet;
        let second = second.insert(&db).await?;
        assert!(!second.approve_sessions_limited_to_targets);
        let mut second: AdminRole::ActiveModel = second.into();
        second.approve_sessions_limited_to_targets = Set(true);
        second.update(&db).await?;
        assignment(role_id, target.id).insert(&db).await?;
        for (role, target) in [
            (role_id, target.id),
            (Uuid::new_v4(), target.id),
            (role_id, TargetId(Uuid::new_v4())),
        ] {
            assert!(assignment(role, target).insert(&db).await.is_err());
        }
        assignment(second_id, target.id).insert(&db).await?;

        AdminRole::Entity::delete_by_id(role_id).exec(&db).await?;
        assert_eq!(AdminRoleApprovalTarget::Entity::find().count(&db).await?, 1);
        Target::Entity::delete_by_id(target.id).exec(&db).await?;
        assert_eq!(AdminRoleApprovalTarget::Entity::find().count(&db).await?, 0);
        // Removing the last scope row preserves the explicit restricted mode.
        let scoped = AdminRole::Entity::find_by_id(second_id)
            .one(&db)
            .await?
            .unwrap();
        assert!(scoped.approve_sessions);
        assert!(scoped.approve_sessions_limited_to_targets);

        Migrator::down(&db, Some(1)).await?;
        assert!(!table_exists(&db).await?);
        Migrator::up(&db, Some(1)).await?;
        assert!(table_exists(&db).await?);
        assert_eq!(AdminRoleApprovalTarget::Entity::find().count(&db).await?, 0);
        assert!(
            !AdminRole::Entity::find_by_id(second_id)
                .one(&db)
                .await?
                .unwrap()
                .approve_sessions_limited_to_targets
        );
        db.close().await
    }
}
