use sea_orm::FromJsonQueryResult;
use sea_orm::entity::prelude::*;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Exact audit `_type` discriminators, e.g. `UserAuthenticated1` and
/// `TargetSessionStarted1`. Stored as a JSON array of strings on every backend;
/// an empty array subscribes to all audit events.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, FromJsonQueryResult)]
#[serde(transparent)]
pub struct EventTypes(pub Vec<String>);

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize)]
#[sea_orm(table_name = "audit_webhooks")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    /// Kept verbatim for delivery, but never exposed through serialization.
    #[sea_orm(column_type = "Text")]
    #[serde(skip_serializing)]
    pub url: String,
    #[sea_orm(column_type = "Text", nullable)]
    #[serde(skip_serializing)]
    pub secret: Option<String>,
    pub enabled: bool,
    #[sea_orm(column_type = "Json")]
    pub events: EventTypes,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl Model {
    /// Disabled webhooks accept no events. Names match the audit `_type` exactly.
    pub fn accepts_event(&self, event_type: &str) -> bool {
        self.enabled
            && (self.events.0.is_empty() || self.events.0.iter().any(|name| name == event_type))
    }
}
