use poem_openapi::Enum;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(
    Debug,
    Deserialize,
    Serialize,
    Clone,
    Copy,
    Enum,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Default,
    JsonSchema,
)]
pub enum TlsMode {
    #[serde(rename = "disabled")]
    Disabled,
    #[serde(rename = "preferred")]
    #[default]
    Preferred,
    #[serde(rename = "required")]
    Required,
}

impl From<&str> for TlsMode {
    fn from(s: &str) -> Self {
        #[allow(clippy::match_same_arms)]
        match s {
            "Disabled" => Self::Disabled,
            "Preferred" => Self::Preferred,
            "Required" => Self::Required,
            _ => Self::Preferred,
        }
    }
}

impl From<TlsMode> for String {
    fn from(mode: TlsMode) -> Self {
        match mode {
            TlsMode::Disabled => "Disabled".to_string(),
            TlsMode::Preferred => "Preferred".to_string(),
            TlsMode::Required => "Required".to_string(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, Enum, PartialEq, Eq, Default, JsonSchema)]
pub enum TlsCryptoLevel {
    #[serde(rename = "normal")]
    #[default]
    Normal,
    #[serde(rename = "post_quantum_only")]
    PostQuantumOnly,
}
