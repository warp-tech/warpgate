use std::borrow::Cow;

use poem_openapi::registry::{MetaSchemaRef, Registry};
use poem_openapi::types::{ParseError, ParseFromJSON, ParseResult, ToJSON, Type};
use poem_openapi::{Enum, NewType, Object};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::TargetKind;

/// A row ID that code generic over the kind of row can erase to its UUID and
/// rebuild. Deliberately not `From`/`Into`: sea-orm takes `impl Into<Id>`, and
/// a blanket conversion would let any UUID pass as any kind of ID again.
pub trait RowId: Copy {
    fn from_uuid(id: Uuid) -> Self;
    fn uuid(self) -> Uuid;
}

// TODO reuse for other IDs
macro_rules! uuid_newtype {
    ($(#[$attr:meta])* $name:ident) => {
        $(#[$attr])*
        #[derive(
            Debug,
            Clone,
            Copy,
            PartialEq,
            Eq,
            PartialOrd,
            Ord,
            Hash,
            Serialize,
            Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt(f)
            }
        }

        impl From<$name> for sea_orm::Value {
            fn from(id: $name) -> Self {
                id.0.into()
            }
        }

        impl sea_orm::TryGetable for $name {
            fn try_get_by<I: sea_orm::ColIdx>(
                res: &sea_orm::QueryResult,
                index: I,
            ) -> Result<Self, sea_orm::TryGetError> {
                Uuid::try_get_by(res, index).map(Self)
            }
        }

        impl sea_orm::sea_query::ValueType for $name {
            fn try_from(
                v: sea_orm::Value,
            ) -> Result<Self, sea_orm::sea_query::ValueTypeErr> {
                <Uuid as sea_orm::sea_query::ValueType>::try_from(v).map(Self)
            }

            fn type_name() -> String {
                stringify!($name).to_owned()
            }

            fn array_type() -> sea_orm::sea_query::ArrayType {
                <Uuid as sea_orm::sea_query::ValueType>::array_type()
            }

            fn column_type() -> sea_orm::sea_query::ColumnType {
                <Uuid as sea_orm::sea_query::ValueType>::column_type()
            }
        }

        impl sea_orm::sea_query::Nullable for $name {
            fn null() -> sea_orm::Value {
                <Uuid as sea_orm::sea_query::Nullable>::null()
            }
        }

        impl RowId for $name {
            fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }

            fn uuid(self) -> Uuid {
                self.0
            }
        }

        impl sea_orm::TryFromU64 for $name {
            fn try_from_u64(n: u64) -> Result<Self, sea_orm::DbErr> {
                <Uuid as sea_orm::TryFromU64>::try_from_u64(n).map(Self)
            }
        }
    };
}

uuid_newtype!(
    #[derive(NewType)]
    UserSessionId
);
uuid_newtype!(
    #[derive(NewType)]
    TargetSessionId
);
uuid_newtype!(
    #[derive(NewType)]
    NodeId
);
uuid_newtype!(
    #[derive(NewType)]
    UserId
);
uuid_newtype!(
    #[derive(NewType, Default)]
    TargetId
);
uuid_newtype!(
    #[derive(NewType)]
    RoleId
);
uuid_newtype!(
    #[derive(NewType)]
    TargetGroupId
);
uuid_newtype!(
    #[derive(NewType)]
    SshClientKeyId
);
uuid_newtype!(ProviderId);

impl ProviderId {
    pub const GITOPS: Self = Self(Uuid::nil());

    pub fn label(self) -> String {
        if self == Self::GITOPS {
            "GitOps".to_owned()
        } else {
            self.to_string()
        }
    }
}

/// A provider as the API returns it: its ID and display name
#[derive(Object)]
#[oai(rename = "Provider")]
struct ProviderRepr {
    id: Uuid,
    label: String,
}

impl Type for ProviderId {
    const IS_REQUIRED: bool = true;
    type RawValueType = Self;
    type RawElementValueType = Self;

    fn name() -> Cow<'static, str> {
        ProviderRepr::name()
    }

    fn schema_ref() -> MetaSchemaRef {
        ProviderRepr::schema_ref()
    }

    fn register(registry: &mut Registry) {
        ProviderRepr::register(registry);
    }

    fn as_raw_value(&self) -> Option<&Self::RawValueType> {
        Some(self)
    }

    fn raw_element_iter<'a>(
        &'a self,
    ) -> Box<dyn Iterator<Item = &'a Self::RawElementValueType> + 'a> {
        Box::new(std::iter::once(self))
    }
}

impl ParseFromJSON for ProviderId {
    fn parse_from_json(value: Option<serde_json::Value>) -> ParseResult<Self> {
        ProviderRepr::parse_from_json(value)
            .map(|provider| Self(provider.id))
            .map_err(|e| ParseError::custom(e.into_message()))
    }
}

impl ToJSON for ProviderId {
    fn to_json(&self) -> Option<serde_json::Value> {
        ProviderRepr {
            id: self.0,
            label: self.label(),
        }
        .to_json()
    }
}

// Code branches on this enum and not on protocol names, to get exhaustive
// matches. Stored policies and audit entries use `Protocol::name`. serde and
// the API use the variant name.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    Enum,
    strum::EnumIter,
)]
pub enum Protocol {
    Http,
    Ssh,
    MySql,
    Postgres,
    Kubernetes,
    Vnc,
    Rdp,
    Socks,
}

impl Protocol {
    pub fn all() -> impl Iterator<Item = Self> {
        <Self as strum::IntoEnumIterator>::iter()
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Ssh => "SSH",
            Self::MySql => "MySQL",
            Self::Postgres => "PostgreSQL",
            Self::Kubernetes => "Kubernetes",
            Self::Vnc => "VNC",
            Self::Rdp => "RDP",
            Self::Socks => "SOCKS",
        }
    }

    /// A client that connected over this protocol may open a target of this
    /// kind
    pub const fn serves(self, kind: TargetKind) -> bool {
        matches!(
            (self, kind),
            (Self::Http, TargetKind::Http)
                | (Self::Ssh, TargetKind::Ssh | TargetKind::Tcp)
                | (Self::MySql, TargetKind::MySql)
                | (Self::Postgres, TargetKind::Postgres)
                | (Self::Kubernetes, TargetKind::Kubernetes)
                | (Self::Vnc, TargetKind::Vnc)
                | (Self::Rdp, TargetKind::Rdp)
                | (Self::Socks, TargetKind::Tcp)
        )
    }
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::Iterable;

    use super::*;

    #[test]
    fn every_target_kind_has_a_protocol() {
        for kind in TargetKind::iter() {
            assert!(Protocol::all().any(|p| p.serves(kind)), "{kind:?}");
        }
    }

    #[test]
    fn a_tcp_target_is_served_over_ssh_and_socks_only() {
        for protocol in Protocol::all() {
            assert_eq!(
                protocol.serves(TargetKind::Tcp),
                matches!(protocol, Protocol::Ssh | Protocol::Socks),
                "{protocol}"
            );
        }
    }

    #[test]
    fn socks_serves_tcp_targets_only() {
        for kind in TargetKind::iter() {
            assert_eq!(
                Protocol::Socks.serves(kind),
                kind == TargetKind::Tcp,
                "{kind:?}"
            );
        }
    }
}
