use poem_openapi::Object;
use sea_orm::entity::prelude::*;
use serde::Serialize;
use uuid::Uuid;
use warpgate_common::TargetId;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Object)]
#[sea_orm(table_name = "admin_role_approval_targets")]
#[oai(rename = "AdminRoleApprovalTarget")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub admin_role_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub target_id: TargetId,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::AdminRole::Entity",
        from = "Column::AdminRoleId",
        to = "super::AdminRole::Column::Id",
        on_delete = "Cascade"
    )]
    AdminRole,
    #[sea_orm(
        belongs_to = "super::Target::Entity",
        from = "Column::TargetId",
        to = "super::Target::Column::Id",
        on_delete = "Cascade"
    )]
    Target,
}

impl Related<super::AdminRole::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::AdminRole.def()
    }
}

impl Related<super::Target::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Target.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
