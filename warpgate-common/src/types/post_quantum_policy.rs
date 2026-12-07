use std::collections::BTreeSet;

use poem_openapi::Enum;
use sea_orm::FromJsonQueryResult;
use serde::{Deserialize, Deserializer, Serialize};
use strum::IntoEnumIterator;
use tracing::warn;

use super::Protocol;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, FromJsonQueryResult)]
#[serde(transparent)]
pub struct ProtocolSet(BTreeSet<Protocol>);

impl ProtocolSet {
    pub fn contains(&self, protocol: Protocol) -> bool {
        self.0.contains(&protocol)
    }

    pub fn iter(&self) -> impl Iterator<Item = Protocol> + '_ {
        self.0.iter().copied()
    }
}

impl FromIterator<Protocol> for ProtocolSet {
    fn from_iter<I: IntoIterator<Item = Protocol>>(protocols: I) -> Self {
        Self(protocols.into_iter().collect())
    }
}

impl<'de> Deserialize<'de> for ProtocolSet {
    /// Unknown entries are skipped, and anything other than a list is the
    /// empty set. Failing would make the whole parameters row unreadable
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let serde_json::Value::Array(entries) = serde_json::Value::deserialize(deserializer)?
        else {
            warn!("Ignoring a stored protocol set that is not a list");
            return Ok(Self::default());
        };
        Ok(entries
            .into_iter()
            .filter_map(|entry| {
                let protocol = Protocol::deserialize(&entry).ok();
                if protocol.is_none() {
                    warn!(%entry, "Ignoring an unknown protocol in a stored protocol set");
                }
                protocol
            })
            .collect())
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

/// Protocols whose connections are refused without a post-quantum key exchange
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostQuantumPolicy {
    /// Connections that clients make to Warpgate
    pub clients: ProtocolSet,
    /// Connections that Warpgate makes to targets
    pub targets: ProtocolSet,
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
}
