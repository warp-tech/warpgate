use sea_orm_migration::prelude::*;
use warpgate_common::SshHostKeyKind;

use crate::helpers::string_default_value;
use crate::m00010_parameters::parameters;
use crate::m00088_ssh_host_keys::column;

/// Columns for the post-quantum hybrid SSH host keys. Like the ones added in
/// m00088, they start out empty and `ensure_host_keys` generates the keys at
/// the next startup.
#[derive(DeriveMigrationName)]
pub struct Migration;

const KINDS: [SshHostKeyKind; 2] = [SshHostKeyKind::MlDsa44Ed25519, SshHostKeyKind::MlDsa87P384];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        for kind in KINDS {
            manager
                .alter_table(
                    Table::alter()
                        .table(parameters::Entity)
                        .add_column(
                            ColumnDef::new(column(kind))
                                .text()
                                .not_null()
                                .default(string_default_value(backend, "")),
                        )
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for kind in KINDS {
            manager
                .alter_table(
                    Table::alter()
                        .table(parameters::Entity)
                        .drop_column(column(kind))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
