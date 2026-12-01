use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(Iden)]
enum CredentialsSso {
    Table,
    Provider,
    Subject,
}

const INDEX: &str = "credentials_sso__provider_subject";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(CredentialsSso::Table)
                    .add_column(ColumnDef::new(CredentialsSso::Subject).string().null())
                    .to_owned(),
            )
            .await?;
        // A `sub` identifies one account per provider. NULLs do not collide
        manager
            .create_index(
                Index::create()
                    .name(INDEX)
                    .table(CredentialsSso::Table)
                    .col(CredentialsSso::Provider)
                    .col(CredentialsSso::Subject)
                    .unique()
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_index(
                Index::drop()
                    .name(INDEX)
                    .table(CredentialsSso::Table)
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(CredentialsSso::Table)
                    .drop_column(CredentialsSso::Subject)
                    .to_owned(),
            )
            .await
    }
}
