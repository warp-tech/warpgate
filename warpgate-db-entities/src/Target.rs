use warpgate_common::TargetGroupId;
use warpgate_common::TargetId;
use std::collections::HashMap;

use poem_openapi::{Enum, Object};
use sea_orm::entity::prelude::*;
use serde::Serialize;
use warpgate_common::fuzzy::fuzzy_rank;
use warpgate_common::{ProviderId, Target, TargetOptions};

use crate::TargetGroup;

#[derive(Debug, PartialEq, Eq, Serialize, Clone, Copy, Enum, EnumIter, DeriveActiveEnum)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::N(16))")]
pub enum TargetKind {
    #[sea_orm(string_value = "http")]
    Http,
    #[sea_orm(string_value = "kubernetes")]
    Kubernetes,
    #[sea_orm(string_value = "mysql")]
    MySql,
    #[sea_orm(string_value = "ssh")]
    Ssh,
    #[sea_orm(string_value = "postgres")]
    Postgres,
    #[sea_orm(string_value = "oracle")]
    Oracle,
    #[sea_orm(string_value = "vnc")]
    Vnc,
    #[sea_orm(string_value = "rdp")]
    Rdp,
}

impl From<&TargetOptions> for TargetKind {
    fn from(options: &TargetOptions) -> Self {
        match options {
            TargetOptions::Http(_) => Self::Http,
            TargetOptions::Kubernetes(_) => Self::Kubernetes,
            TargetOptions::MySql(_) => Self::MySql,
            TargetOptions::Postgres(_) => Self::Postgres,
            TargetOptions::Oracle(_) => Self::Oracle,
            TargetOptions::Ssh(_) => Self::Ssh,
            TargetOptions::Vnc(_) => Self::Vnc,
            TargetOptions::Rdp(_) => Self::Rdp,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize, Object)]
#[sea_orm(table_name = "targets")]
#[oai(rename = "Target")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: TargetId,
    pub name: String,
    #[sea_orm(column_type = "Text")]
    pub description: String,
    pub kind: TargetKind,
    pub options: serde_json::Value,
    pub rate_limit_bytes_per_second: Option<i64>,
    pub group_id: Option<TargetGroupId>,
    pub ticket_max_duration_seconds: Option<i64>,
    pub ticket_requests_disabled: bool,
    pub ticket_require_approval: bool,
    pub ticket_max_uses: Option<i16>,
    pub require_approval: bool,
    pub provider: Option<ProviderId>,
}

impl Related<super::Role::Entity> for Entity {
    fn to() -> RelationDef {
        super::TargetRoleAssignment::Relation::Role.def()
    }

    fn via() -> Option<RelationDef> {
        Some(super::TargetRoleAssignment::Relation::Target.def().rev())
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::TargetGroup::Entity",
        from = "Column::GroupId",
        to = "super::TargetGroup::Column::Id"
    )]
    TargetGroup,
}

impl Related<super::TargetGroup::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::TargetGroup.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

impl TryFrom<Model> for Target {
    type Error = serde_json::Error;

    fn try_from(model: Model) -> Result<Self, Self::Error> {
        let options: TargetOptions = serde_json::from_value(model.options)?;
        Ok(Self {
            id: model.id,
            name: model.name,
            description: model.description,
            allow_roles: vec![],
            options,
            rate_limit_bytes_per_second: model.rate_limit_bytes_per_second.map(|v| v as u32),
            group_id: model.group_id,
            ticket_max_duration_seconds: model.ticket_max_duration_seconds,
            ticket_requests_disabled: model.ticket_requests_disabled,
            ticket_require_approval: model.ticket_require_approval,
            ticket_max_uses: model.ticket_max_uses,
            provider: model.provider,
            require_approval: model.require_approval,
        })
    }
}

pub fn fuzzy_filter_targets<'a, M>(
    targets: &'a [M],
    groups: &'a [TargetGroup::Model],
    query: &str,
) -> Vec<&'a M>
where
    Target: TryFrom<M>,
    M: Clone,
{
    let targets: Vec<(&M, Target)> = targets
        .iter()
        .filter_map(|x| x.clone().try_into().ok().map(|t| (x, t)))
        .collect::<Vec<_>>();
    let group_map: HashMap<TargetGroupId, &TargetGroup::Model> = groups.iter().map(|g| (g.id, g)).collect();
    fuzzy_rank(&targets, query, |(_, t)| {
        let group = t.group_id.and_then(|group_id| group_map.get(&group_id));
        [
            t.name.as_str(),
            t.description.as_str(),
            group.map(|g| g.name.as_str()).unwrap_or_default(),
        ]
    })
    .iter()
    .map(|x| x.0)
    .collect()
}
