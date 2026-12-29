use std::collections::BTreeSet;

use poem_openapi::Enum;
use sea_orm::sea_query::{ArrayType, ColumnType, Nullable, ValueType, ValueTypeErr};
use sea_orm::{ActiveValue, IntoActiveValue, TryGetableFromJson, Value};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use strum::IntoEnumIterator;
use tracing::warn;
use warpgate_tls::TlsCryptoLevel;

use super::Protocol;

/// A set of enum values stored as a JSON list
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct StoredSet<T: Ord>(BTreeSet<T>);

pub type ProtocolSet = StoredSet<Protocol>;
pub type ServiceSet = StoredSet<PostQuantumService>;

impl<T: Ord + Copy> StoredSet<T> {
    pub fn contains(&self, value: T) -> bool {
        self.0.contains(&value)
    }

    pub fn iter(&self) -> impl Iterator<Item = T> + '_ {
        self.0.iter().copied()
    }
}

impl<T: Ord> Default for StoredSet<T> {
    fn default() -> Self {
        Self(BTreeSet::new())
    }
}

impl<T: Ord> FromIterator<T> for StoredSet<T> {
    fn from_iter<I: IntoIterator<Item = T>>(values: I) -> Self {
        Self(values.into_iter().collect())
    }
}

impl<'de, T: Ord + DeserializeOwned> Deserialize<'de> for StoredSet<T> {
    /// Unknown entries are skipped, and anything other than a list is the
    /// empty set. Failing would make the whole parameters row unreadable
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let serde_json::Value::Array(entries) = serde_json::Value::deserialize(deserializer)?
        else {
            warn!("Ignoring a stored set that is not a list");
            return Ok(Self::default());
        };
        Ok(entries
            .into_iter()
            .filter_map(|entry| {
                let value = T::deserialize(&entry).ok();
                if value.is_none() {
                    warn!(%entry, "Ignoring an unknown entry in a stored set");
                }
                value
            })
            .collect())
    }
}

// The JSON column impls that `FromJsonQueryResult` would derive. The derive
// does not support generic types
impl<T: Ord + DeserializeOwned> TryGetableFromJson for StoredSet<T> {}

impl<T: Ord + Serialize> From<StoredSet<T>> for Value {
    fn from(set: StoredSet<T>) -> Self {
        Self::Json(serde_json::to_value(&set).ok().map(Box::new))
    }
}

impl<T: Ord + DeserializeOwned> ValueType for StoredSet<T> {
    fn try_from(value: Value) -> Result<Self, ValueTypeErr> {
        match value {
            Value::Json(Some(json)) => serde_json::from_value(*json).map_err(|_| ValueTypeErr),
            _ => Err(ValueTypeErr),
        }
    }

    fn type_name() -> String {
        "StoredSet".to_owned()
    }

    fn array_type() -> ArrayType {
        ArrayType::Json
    }

    fn column_type() -> ColumnType {
        ColumnType::Json
    }
}

impl<T: Ord> Nullable for StoredSet<T> {
    fn null() -> Value {
        Value::Json(None)
    }
}

impl<T: Ord + Serialize> IntoActiveValue<Self> for StoredSet<T> {
    fn into_active_value(self) -> ActiveValue<Self> {
        ActiveValue::set(self)
    }
}

/// A protocol whose target connections can be required to use a
/// post-quantum key exchange
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Enum, strum::EnumIter)]
pub enum PostQuantumTargetProtocol {
    Http,
    Ssh,
    MySql,
    Postgres,
    Kubernetes,
    Rdp,
}

impl PostQuantumTargetProtocol {
    pub fn of(protocol: Protocol) -> Option<Self> {
        Self::iter().find(|candidate| Protocol::from(*candidate) == protocol)
    }
}

impl From<PostQuantumTargetProtocol> for Protocol {
    fn from(protocol: PostQuantumTargetProtocol) -> Self {
        match protocol {
            PostQuantumTargetProtocol::Http => Self::Http,
            PostQuantumTargetProtocol::Ssh => Self::Ssh,
            PostQuantumTargetProtocol::MySql => Self::MySql,
            PostQuantumTargetProtocol::Postgres => Self::Postgres,
            PostQuantumTargetProtocol::Kubernetes => Self::Kubernetes,
            PostQuantumTargetProtocol::Rdp => Self::Rdp,
        }
    }
}

/// A service that Warpgate itself connects to
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    Enum,
    strum::EnumIter,
)]
pub enum PostQuantumService {
    Ldap,
    /// OpenID Connect providers and the Google Directory API
    Sso,
    /// Vault, OpenBao and Azure Key Vault
    SecretBackends,
    /// S3 and Azure Blob Storage
    RecordingStorage,
    /// AWS APIs used for IAM role authentication to targets
    Aws,
    Gitops,
    /// The usage report, when the admin has enabled it
    Analytics,
}

/// Connections that are refused without a post-quantum key exchange
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostQuantumPolicy {
    /// Connections that clients make to Warpgate
    pub clients: ProtocolSet,
    /// Connections that Warpgate makes to targets
    pub targets: ProtocolSet,
    /// Connections that Warpgate makes to services
    pub services: ServiceSet,
}

impl PostQuantumPolicy {
    pub fn service_level(&self, service: PostQuantumService) -> TlsCryptoLevel {
        if self.services.contains(service) {
            TlsCryptoLevel::PostQuantumOnly
        } else {
            TlsCryptoLevel::Normal
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stored_set_survives_an_entry_that_names_no_protocol() {
        let stored: ProtocolSet = serde_json::from_str(r#"["Ssh", "http", "Gopher"]"#).unwrap();
        assert_eq!(stored, [Protocol::Ssh].into_iter().collect());
        assert_eq!(serde_json::to_string(&stored).unwrap(), r#"["Ssh"]"#);

        for not_a_list in ["null", "{}", r#""Ssh""#] {
            let stored: ProtocolSet = serde_json::from_str(not_a_list).unwrap();
            assert_eq!(stored, ProtocolSet::default(), "{not_a_list}");
        }
    }

    /// A stored name that matches no variant is skipped. That removes the
    /// service's requirement
    #[test]
    fn stored_service_names_are_fixed() {
        let all: ServiceSet = PostQuantumService::iter().collect();
        assert_eq!(
            serde_json::to_string(&all).unwrap(),
            r#"["Ldap","Sso","SecretBackends","RecordingStorage","Aws","Gitops","Analytics"]"#
        );
    }
}
