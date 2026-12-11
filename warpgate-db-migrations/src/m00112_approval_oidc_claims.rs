use sea_orm_migration::prelude::*;

use crate::m00086_jit_session_approval::session_approval_request;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in [
            ColumnDef::new(Alias::new("oidc_issuer"))
                .string()
                .to_owned(),
            ColumnDef::new(Alias::new("oidc_subject"))
                .string()
                .to_owned(),
            ColumnDef::new(Alias::new("oidc_groups")).json().to_owned(),
            ColumnDef::new(Alias::new("oidc_expires_at"))
                .timestamp_with_time_zone()
                .to_owned(),
        ] {
            manager
                .alter_table(
                    Table::alter()
                        .table(session_approval_request::Entity)
                        .add_column(column)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for name in [
            "oidc_expires_at",
            "oidc_groups",
            "oidc_subject",
            "oidc_issuer",
        ] {
            manager
                .alter_table(
                    Table::alter()
                        .table(session_approval_request::Entity)
                        .drop_column(Alias::new(name))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
