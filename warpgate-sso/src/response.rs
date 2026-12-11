use std::collections::BTreeMap;

use crate::WarpgateIdToken;

/// Security-sensitive OIDC identity claims projected from a verified ID token.
///
/// The fields and constructor are intentionally not public: normal code outside
/// this crate can inspect and clone this value but cannot construct one. Its
/// serde representation is used only inside Warpgate's server-side browser
/// session storage. In particular, this projection does not include UserInfo
/// or provider API responses, which have different trust and subject-binding
/// properties from the ID token.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VerifiedOidcClaims {
    issuer: String,
    subject: String,
    /// `None` means the configured authorization claim was absent or malformed
    /// in the verified ID token.  It is distinct from a present, empty claim.
    groups: Option<Vec<String>>,
    expires_at: i64,
    /// Additional compact verified ID-token claims (excluding reserved OIDC
    /// protocol/security claims) available for explicit allowlisted forwarding
    /// to external authorization PDPs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    extra_claims: BTreeMap<String, serde_json::Value>,
}

impl VerifiedOidcClaims {
    pub(crate) fn new(
        issuer: String,
        subject: String,
        groups: Option<Vec<String>>,
        expires_at: i64,
        extra_claims: BTreeMap<String, serde_json::Value>,
    ) -> Self {
        Self {
            issuer,
            subject,
            groups,
            expires_at,
            extra_claims,
        }
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub fn groups(&self) -> Option<&[String]> {
        self.groups.as_deref()
    }

    /// Unix timestamp copied from the verified ID token's `exp` claim.
    pub fn expires_at(&self) -> i64 {
        self.expires_at
    }

    pub fn extra_claims(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.extra_claims
    }
}

#[derive(Clone, Debug)]
pub struct SsoLoginResponse {
    pub name: Option<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub access_roles: Option<Vec<String>>,
    pub admin_roles: Option<Vec<String>>,
    pub id_token: WarpgateIdToken,
    pub subject: String,
    pub sid: Option<String>,
    pub preferred_username: Option<String>,
    /// Claims sourced exclusively from the ID token after OIDC verification.
    pub verified_oidc_claims: VerifiedOidcClaims,
}
