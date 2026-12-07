use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(Iden, Clone, Copy)]
enum CredentialsSso {
    Table,
    ClaimName,
    ClaimValue,
    ClaimKey,
}

const INDEX: &str = "credentials_sso__claim_key";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in [
            ColumnDef::new(CredentialsSso::ClaimName)
                .text()
                .null()
                .to_owned(),
            ColumnDef::new(CredentialsSso::ClaimValue)
                .text()
                .null()
                .to_owned(),
            ColumnDef::new(CredentialsSso::ClaimKey)
                .string_len(64)
                .null()
                .to_owned(),
        ] {
            manager
                .alter_table(
                    Table::alter()
                        .table(CredentialsSso::Table)
                        .add_column(column)
                        .to_owned(),
                )
                .await?;
        }

        manager
            .create_index(
                Index::create()
                    .name(INDEX)
                    .table(CredentialsSso::Table)
                    .col(CredentialsSso::ClaimKey)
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
        for column in [
            CredentialsSso::ClaimKey,
            CredentialsSso::ClaimValue,
            CredentialsSso::ClaimName,
        ] {
            manager
                .alter_table(
                    Table::alter()
                        .table(CredentialsSso::Table)
                        .drop_column(column)
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
