use warpgate_common::SsoMatchBy;
use warpgate_common::auth::{SsoIdentity, SsoIdentityError};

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
    /// Fails if `match_by` needs an e-mail that is missing or unverified
    pub fn identity(&self, match_by: SsoMatchBy) -> Result<SsoIdentity, SsoIdentityError> {
        let email = self.email.clone().filter(|e| !e.is_empty());
        let subject = self.subject.clone();
        match match_by {
            SsoMatchBy::Email => {
                let Some(email) = email else {
                    return Err(SsoIdentityError::NoEmail);
                };
                if self.email_verified == Some(false) {
                    return Err(SsoIdentityError::EmailNotVerified);
                }
                Ok(SsoIdentity::Email { email, subject })
            }
            SsoMatchBy::Subject => Ok(SsoIdentity::Subject { subject, email }),
        }
    }
}
