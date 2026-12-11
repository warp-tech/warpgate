use sea_orm::ConnectionTrait;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const ADMIN_ISSUED: &str = "admin_issued";
const ADMIN_APPROVED: &str = "admin_approved";
const ROLE_ACCESS: &str = "role_access";

fn tickets() -> Alias {
    Alias::new("tickets")
}

fn origin() -> Alias {
    Alias::new("origin")
}

fn self_service() -> Alias {
    Alias::new("self_service")
}

/// Replaces `tickets.self_service` with `origin`. A self-service ticket whose
/// request has no resolving user becomes `role_access`. Approvals made with
/// the admin token record no user either, so their live tickets land there
/// too and start needing role access.
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let db = manager.get_connection();
        let ticket_id = Alias::new("ticket_id");

        manager
            .alter_table(
                Table::alter()
                    .table(tickets())
                    .add_column(
                        ColumnDef::new(origin())
                            .string_len(16)
                            .not_null()
                            .default(ADMIN_ISSUED),
                    )
                    .to_owned(),
            )
            .await?;

        db.execute(
            &Query::update()
                .table(tickets())
                .value(origin(), ADMIN_APPROVED)
                .and_where(Expr::col(self_service()).eq(true))
                .to_owned(),
        )
        .await?;
        db.execute(
            &Query::update()
                .table(tickets())
                .value(origin(), ROLE_ACCESS)
                .and_where(
                    Expr::col(Alias::new("id")).in_subquery(
                        Query::select()
                            .column(ticket_id.clone())
                            .from(Alias::new("ticket_requests"))
                            .and_where(Expr::col(ticket_id).is_not_null())
                            .and_where(Expr::col(Alias::new("resolved_by_user_id")).is_null())
                            .to_owned(),
                    ),
                )
                .to_owned(),
        )
        .await?;

        manager
            .alter_table(
                Table::alter()
                    .table(tickets())
                    .drop_column(self_service())
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(tickets())
                    .add_column(
                        ColumnDef::new(self_service())
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .get_connection()
            .execute(
                &Query::update()
                    .table(tickets())
                    .value(self_service(), true)
                    .and_where(Expr::col(origin()).ne(ADMIN_ISSUED))
                    .to_owned(),
            )
            .await?;
        manager
            .alter_table(
                Table::alter()
                    .table(tickets())
                    .drop_column(origin())
                    .to_owned(),
            )
            .await
    }
}
