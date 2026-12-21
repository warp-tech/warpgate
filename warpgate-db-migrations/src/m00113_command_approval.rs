use sea_orm::Schema;
use sea_orm_migration::prelude::*;

use crate::m00007_targets_and_roles::target;

pub mod command_approval_request {
    use sea_orm::entity::prelude::*;
    use time::OffsetDateTime;
    use uuid::Uuid;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "command_approval_requests")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub id: Uuid,
        pub session_id: Uuid,
        pub node_id: Uuid,
        pub username: String,
        pub user_id: Uuid,
        pub target_id: Uuid,
        pub target: String,
        pub remote_address: Option<String>,
        /// The exact exec string the client sent, shown to the approver
        #[sea_orm(column_type = "Text")]
        pub command: String,
        /// JSON array of `[name, value]` environment pairs requested
        /// before the exec
        #[sea_orm(column_type = "Text")]
        pub environment: String,
        /// The ticket this session spent; refunded unless approved
        pub ticket_id: Option<Uuid>,
        pub started: OffsetDateTime,
        #[sea_orm(column_type = "String(StringLen::N(16))")]
        pub status: String,
        pub resolved_by_username: Option<String>,
        /// Null for a resolver that isn't a user, such as the admin API token
        pub resolved_by_user_id: Option<Uuid>,
        pub resolved_at: Option<OffsetDateTime>,
        /// When the approved command was forwarded to the target
        pub executed_at: Option<OffsetDateTime>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// Per-command administrator approval for SSH targets: a target flag plus
/// the table holding each held exec request and its decision.
#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(target::Entity)
                    .add_column(
                        ColumnDef::new(Alias::new("require_command_approval"))
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await?;

        let schema = Schema::new(manager.get_database_backend());
        manager
            .create_table(schema.create_table_from_entity(command_approval_request::Entity))
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(command_approval_request::Entity)
                    .to_owned(),
            )
            .await?;

        manager
            .alter_table(
                Table::alter()
                    .table(target::Entity)
                    .drop_column(Alias::new("require_command_approval"))
                    .to_owned(),
            )
            .await
    }
}
