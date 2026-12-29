use warpgate_common::EMAIL_CLAIM;
use warpgate_common::auth::{SsoBootstrap, SsoBootstrapError, SsoIdentity};

use crate::WarpgateIdToken;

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
    /// All received claims, shown to an admin by a test login
    pub claims: SsoClaims,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct SsoClaims {
    pub id_token: serde_json::Value,
    pub userinfo: Option<serde_json::Value>,
}

impl SsoLoginResponse {
    /// Value of the provider's bootstrap claim. The ID token is read first,
    /// then userinfo
    fn bootstrap_value(&self, claim: &str) -> Result<String, SsoBootstrapError> {
        let value = if claim == EMAIL_CLAIM {
            if self.email_verified == Some(false) {
                return Err(SsoBootstrapError::EmailNotVerified);
            }
            self.email.clone()
        } else {
            [Some(&self.claims.id_token), self.claims.userinfo.as_ref()]
                .into_iter()
                .flatten()
                .find_map(|claims| claims.get(claim)?.as_str())
                .map(str::to_owned)
        };
        value
            .filter(|value| !value.is_empty())
            .ok_or(SsoBootstrapError::MissingClaim)
    }

    pub fn identity(
        &self,
        bootstrap_claim: Option<&str>,
    ) -> (SsoIdentity, Option<SsoBootstrapError>) {
        let (bootstrap, error) = match bootstrap_claim {
            Some(claim) => match self.bootstrap_value(claim) {
                Ok(value) => (
                    Some(SsoBootstrap {
                        claim: claim.to_owned(),
                        value,
                    }),
                    None,
                ),
                Err(error) => (None, Some(error)),
            },
            None => (None, None),
        };
        let identity = SsoIdentity {
            subject: self.subject.clone(),
            bootstrap,
        };
        (identity, error)
    }
}
