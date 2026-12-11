use openidconnect::url::Url;
use openidconnect::{CsrfToken, Nonce, PkceCodeVerifier, RedirectUrl};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tracing::{debug, error, warn};
use warpgate_tls::TlsCryptoLevel;

use crate::{
    GroupClaim, SsoClient, SsoError, SsoInternalProviderConfig, SsoLoginResponse, SsoResult,
    VerifiedOidcClaims, flatten_group_claim,
};

#[derive(Serialize, Deserialize, Debug)]
pub struct SsoLoginRequest {
    pub(crate) auth_url: Url,
    pub(crate) csrf_token: CsrfToken,
    pub(crate) nonce: Nonce,
    pub(crate) redirect_url: RedirectUrl,
    pub(crate) pkce_verifier: Option<PkceCodeVerifier>,
    pub(crate) config: SsoInternalProviderConfig,
}

impl SsoLoginRequest {
    pub const fn auth_url(&self) -> &Url {
        &self.auth_url
    }

    pub const fn csrf_token(&self) -> &CsrfToken {
        &self.csrf_token
    }

    pub fn verify_state(&self, state: &str) -> bool {
        self.csrf_token()
            .secret()
            .as_bytes()
            .ct_eq(state.as_bytes())
            .into()
    }

    pub const fn redirect_url(&self) -> &RedirectUrl {
        &self.redirect_url
    }

    pub async fn verify_code(
        self,
        code: String,
        crypto_level: TlsCryptoLevel,
    ) -> Result<SsoLoginResponse, SsoError> {
        let client = SsoClient::new(self.config, crypto_level)?;
        let result = client
            .finish_login(self.pkce_verifier, self.redirect_url, &self.nonce, code)
            .await?;
        Ok(map_sso_result(&client, result).await)
    }
}

/// Map verified OIDC claims (+ optional userinfo claims) into a SsoLoginResponse.
/// Shared by the interactive code flow and the bearer-token (kubectl) flow.
pub(crate) async fn map_sso_result(client: &SsoClient, result: SsoResult) -> SsoLoginResponse {
    let config = client.config();
    debug!("OIDC claims: {:?}", result.claims);
    debug!("OIDC userinfo claims: {:?}", result.userinfo_claims);

    macro_rules! get_claim {
        ($method:ident) => {
            result
                .claims
                .$method()
                .or(result.userinfo_claims.as_ref().and_then(|x| x.$method()))
        };
    }

    // If preferred_username is absent or empty, fall back to `email`
    let preferred_username = [
        result.claims.preferred_username(),
        result
            .userinfo_claims
            .as_ref()
            .and_then(|x| x.preferred_username()),
    ]
    .into_iter()
    .flatten()
    .map(|x| x.as_str())
    .find(|x| !x.is_empty())
    .map(ToString::to_string)
    .or_else(|| {
        get_claim!(email)
            .map(|x| x.as_str())
            .map(ToString::to_string)
    });

    let name = get_claim!(name)
        .and_then(|x| x.get(None))
        .map(|x| x.as_str())
        .map(ToString::to_string);

    let email = get_claim!(email)
        .map(|x| x.as_str())
        .map(ToString::to_string);
    let email_verified = get_claim!(email_verified);

    // This is the deliberately narrow security boundary for claims intended
    // for future authorization use. `result.claims` exists only after the OIDC
    // verifier has checked the ID token; do not fall back to SsoLoginResponse
    // fields, UserInfo, or caller-provided JSON here.
    let verified_oidc_claims = VerifiedOidcClaims::new(
        result.claims.issuer().as_str().to_owned(),
        result.claims.subject().as_str().to_owned(),
        extract_id_token_groups(&result, config.roles_claim()),
        result.claims.expiration().timestamp(),
        extract_id_token_extra_claims(&result),
    );

    let (access_groups, admin_groups) = match crate::google_groups::fetch_groups_if_configured(
        config,
        client.http_client(),
        email.as_deref(),
    )
    .await
    {
        Ok(Some(google_groups)) => (Some(google_groups.clone()), Some(google_groups)),
        Ok(None) if !config.supports_role_claims() => (None, None),
        Ok(None) => (
            extract_groups(
                &result,
                config.roles_claim(),
                config.role_mappings().is_some(),
            ),
            extract_groups(
                &result,
                config.admin_roles_claim(),
                config.admin_role_mappings().is_some(),
            ),
        ),
        Err(e) => {
            error!("Failed to fetch Google groups: {e}");
            (None, None)
        }
    };

    SsoLoginResponse {
        preferred_username,
        name,
        email,
        email_verified,
        access_roles: access_groups,
        admin_roles: admin_groups,
        id_token: result.token.clone(),
        subject: result.claims.subject().to_string(),
        sid: result
            .claims
            .additional_claims()
            .0
            .get("sid")
            .and_then(|sid| sid.as_str())
            .map(ToString::to_string),
        verified_oidc_claims,
    }
}

/// Read groups only from claims covered by the verified ID token signature.
/// Identity providers commonly omit the groups claim when a user belongs to no
/// groups, so an absent claim maps to an empty list `Some(vec![])` (allowing
/// direct user-to-target PDP grants while never matching group conditions).
/// A present but malformed claim still returns `None` so callers fail closed.
fn extract_id_token_groups(result: &SsoResult, claim: &str) -> Option<Vec<String>> {
    match result.claims.additional_claims().0.get(claim) {
        None => Some(Vec::new()),
        Some(raw) => serde_json::from_value::<GroupClaim>(raw.clone())
            .ok()
            .map(flatten_group_claim),
    }
}

const MAX_CAPTURED_EXTRA_CLAIMS: usize = 32;
const MAX_CAPTURED_CLAIM_BYTES: usize = 1024;
const RESERVED_EXTRA_CLAIM_NAMES: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "nbf",
    "nonce",
    "at_hash",
    "c_hash",
    "s_hash",
    "jti",
    "sid",
    "auth_time",
    "azp",
    "issuer",
    "groups",
    "id",
    "type",
];

fn is_allowed_extra_claim_value(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(_)
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_) => true,
        serde_json::Value::Array(items) => items.iter().all(|item| {
            matches!(
                item,
                serde_json::Value::String(_)
                    | serde_json::Value::Bool(_)
                    | serde_json::Value::Number(_)
            )
        }),
        serde_json::Value::Null | serde_json::Value::Object(_) => false,
    }
}

/// Extract compact, non-reserved claims exclusively from the verified ID token
/// so that downstream PEPs (e.g. AuthZEN) can project an explicit allowlist of
/// attributes (such as `roles`, `department`, `acr`) into `subject.properties`.
fn extract_id_token_extra_claims(
    result: &SsoResult,
) -> std::collections::BTreeMap<String, serde_json::Value> {
    let mut out = std::collections::BTreeMap::new();
    if let Some(acr) = result.claims.auth_context_ref() {
        out.insert(
            "acr".to_owned(),
            serde_json::Value::String(acr.as_str().to_owned()),
        );
    }
    for (key, value) in &result.claims.additional_claims().0 {
        if out.len() >= MAX_CAPTURED_EXTRA_CLAIMS {
            break;
        }
        if key.is_empty() || RESERVED_EXTRA_CLAIM_NAMES.contains(&key.as_str()) {
            continue;
        }
        if !is_allowed_extra_claim_value(value) {
            continue;
        }
        let encoded_len = serde_json::to_vec(value)
            .map(|v| v.len())
            .unwrap_or(usize::MAX);
        if encoded_len > MAX_CAPTURED_CLAIM_BYTES {
            continue;
        }
        out.insert(key.clone(), value.clone());
    }
    out
}

/// `None` leaves the user's roles as they are.
///
/// `mapped`: the provider maps the claim's groups to roles. The claim is then
/// the whole list of the user's groups, and identity providers leave it out
/// for a user who has none, so a login without it has no groups. That only
/// holds once userinfo was read as well: a failed userinfo request must not
/// take roles away.
fn extract_groups(result: &SsoResult, claim: &str, mapped: bool) -> Option<Vec<String>> {
    let userinfo_claims = result
        .userinfo_claims
        .as_ref()
        .map(|u| &u.additional_claims().0);
    let Some(raw) = result
        .claims
        .additional_claims()
        .0
        .get(claim)
        .or_else(|| userinfo_claims.and_then(|c| c.get(claim)))
    else {
        if !mapped {
            return None;
        }
        let id_token_claims = result.claims.additional_claims().0.keys();
        let Some(userinfo_claims) = userinfo_claims else {
            warn!(
                "Claim {claim:?} not found and userinfo was not read - roles will not be synced. ID token claims: {:?}",
                id_token_claims.collect::<Vec<_>>(),
            );
            return None;
        };
        debug!(
            "Claim {claim:?} not found - the user has no groups. ID token claims: {:?}, userinfo claims: {:?}",
            id_token_claims.collect::<Vec<_>>(),
            userinfo_claims.keys().collect::<Vec<_>>(),
        );
        return Some(Vec::new());
    };
    match serde_json::from_value::<GroupClaim>(raw.clone()) {
        Ok(claim) => Some(flatten_group_claim(claim)),
        Err(e) => {
            warn!("Claim {claim:?} is not a list of role names, ignoring: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[tokio::test]
    async fn empty_preferred_username_falls_back_to_userinfo_email() {
        let claims = json!({
            "iss": "https://idp.example.com", "sub": "alice",
            "aud": "warpgate", "iat": 1, "exp": 2,
            "preferred_username": "",
        });
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let key =
            jsonwebtoken::EncodingKey::from_ec_pem(key_pair.serialize_pem().as_bytes()).unwrap();
        let token = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256),
            &claims,
            &key,
        )
        .unwrap()
        .parse()
        .unwrap();
        let result = crate::SsoResult {
            token,
            claims: serde_json::from_value(claims).unwrap(),
            userinfo_claims: Some(
                openidconnect::UserInfoClaims::from_json::<std::io::Error>(
                    &serde_json::to_vec(&json!({
                        "sub": "alice", "email": "alice@example.com", "email_verified": true,
                    }))
                    .unwrap(),
                    None,
                )
                .unwrap(),
            ),
        };
        let config = serde_json::from_value(json!({
            "type": "custom", "client_id": "warpgate", "client_secret": "secret",
            "issuer_url": "https://idp.example.com", "scopes": [],
        }))
        .unwrap();
        let client = crate::SsoClient::new(config, warpgate_tls::TlsCryptoLevel::Normal).unwrap();
        let response = super::map_sso_result(&client, result).await;
        assert_eq!(
            response.preferred_username.as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(
            response.verified_oidc_claims.issuer(),
            "https://idp.example.com"
        );
        assert_eq!(response.verified_oidc_claims.subject(), "alice");
        assert_eq!(response.verified_oidc_claims.groups(), Some(&[][..]));
        assert_eq!(response.verified_oidc_claims.expires_at(), 2);
    }

    #[tokio::test]
    async fn verified_projection_uses_only_id_token_claims() {
        let claims = json!({
            "iss": "https://idp.example.com", "sub": "id-token-subject",
            "aud": "warpgate", "iat": 1, "exp": 2,
            "groups": ["ssh-users", "ops", "ops"],
        });
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let key =
            jsonwebtoken::EncodingKey::from_ec_pem(key_pair.serialize_pem().as_bytes()).unwrap();
        let token = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256),
            &claims,
            &key,
        )
        .unwrap()
        .parse()
        .unwrap();
        let result = crate::SsoResult {
            token,
            claims: serde_json::from_value(claims).unwrap(),
            userinfo_claims: Some(
                openidconnect::UserInfoClaims::from_json::<std::io::Error>(
                    &serde_json::to_vec(&json!({
                        "sub": "different-subject",
                        "groups": ["userinfo-admins"],
                    }))
                    .unwrap(),
                    None,
                )
                .unwrap(),
            ),
        };
        let config: crate::SsoInternalProviderConfig = serde_json::from_value(json!({
            "type": "custom", "client_id": "warpgate", "client_secret": "secret",
            "issuer_url": "https://idp.example.com", "scopes": [],
            "roles_claim": "groups",
        }))
        .unwrap();
        let client =
            crate::SsoClient::new(config, warpgate_tls::TlsCryptoLevel::default()).unwrap();

        let response = super::map_sso_result(&client, result).await;

        assert_eq!(
            response.verified_oidc_claims.issuer(),
            "https://idp.example.com"
        );
        assert_eq!(response.verified_oidc_claims.subject(), "id-token-subject");
        assert_eq!(
            response.verified_oidc_claims.groups(),
            Some(["ops".to_string(), "ssh-users".to_string()].as_slice())
        );
    }
}
