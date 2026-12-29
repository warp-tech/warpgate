use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};
use warpgate_common::{GoogleProviderConfig, Secret, SsoInternalProviderConfig};

use crate::SsoError;

#[derive(Debug, Deserialize)]
struct DirectoryGroupsResponse {
    #[serde(default)]
    groups: Vec<DirectoryGroup>,
    #[serde(rename = "nextPageToken")]
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DirectoryGroup {
    email: String,
}

const DIRECTORY_SCOPE: &str = "https://www.googleapis.com/auth/admin.directory.group.readonly";
const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const DIRECTORY_GROUPS_URL: &str = "https://admin.googleapis.com/admin/directory/v1/groups";
const JWT_BEARER_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const ASSERTION_LIFETIME_SECONDS: u64 = 3600;

/// The service account's assertion for a token as `sub`, through domain-wide
/// delegation
#[derive(Serialize)]
struct ServiceAccountAssertion<'a> {
    iss: &'a str,
    sub: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

/// Fetches the user's Google Workspace group memberships via the Directory API.
///
/// Requires `service_account_email`, `service_account_key`, and `admin_email`
/// to be configured on the Google SSO provider.
///
/// Returns `Ok(None)` if not a Google provider or service account is not configured.
pub async fn fetch_groups_if_configured(
    config: &SsoInternalProviderConfig,
    http_client: &reqwest::Client,
    service_account_key: Option<&Secret<String>>,
    user_email: Option<&str>,
) -> Result<Option<Vec<String>>, SsoError> {
    let (
        SsoInternalProviderConfig::Google(GoogleProviderConfig {
            service_account_email: Some(sa_email),
            admin_email: Some(admin_email),
            ..
        }),
        Some(sa_key),
    ) = (config, service_account_key)
    else {
        return Ok(None);
    };

    let Some(user_email) = user_email else {
        warn!("Google group sync configured but user email not available from OIDC claims");
        return Ok(None);
    };

    debug!("Fetching Google groups for {user_email}");

    let access_token = get_access_token(http_client, sa_email, sa_key.expose_secret(), admin_email)
        .await
        .inspect_err(|_| {
            warn!("Ensure that domain-wide delegation is enabled for your service account's client ID with a {DIRECTORY_SCOPE} scope and that Admin SDK API is enabled for your Google Cloud project: https://console.cloud.google.com/apis/library/admin.googleapis.com");
        })?;
    let groups = fetch_user_groups(http_client, &access_token, user_email).await?;

    debug!("Google groups for {user_email}: {groups:?}");
    Ok(Some(groups))
}

async fn parse_json_response<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    context: &str,
) -> Result<T, SsoError> {
    let body = response
        .text()
        .await
        .map_err(|e| SsoError::GoogleDirectory(format!("{context} read failed: {e}")))?;
    serde_json::from_str(&body)
        .map_err(|e| SsoError::GoogleDirectory(format!("{context} parse failed: {e}")))
}

async fn get_access_token(
    http_client: &reqwest::Client,
    service_account_email: &str,
    private_key_pem: &str,
    admin_email: &str,
) -> Result<String, SsoError> {
    let iat = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| token_error("request failed", e))?
        .as_secs();
    let assertion = sign_assertion(service_account_email, private_key_pem, admin_email, iat)?;

    let response = http_client
        .post(GOOGLE_TOKEN_URL)
        .form(&[("grant_type", JWT_BEARER_GRANT), ("assertion", &assertion)])
        .send()
        .await
        .map_err(|e| token_error("request failed", e))?;
    if !response.status().is_success() {
        return Err(SsoError::GoogleDirectory(format!(
            "service account token request failed with status {}: {}",
            response.status(),
            response.text().await.unwrap_or_default()
        )));
    }
    let token: TokenResponse = parse_json_response(response, "token response").await?;
    Ok(token.access_token)
}

pub(crate) fn check_key(private_key_pem: &str) -> Result<(), SsoError> {
    EncodingKey::from_rsa_pem(private_key_pem.as_bytes())
        .map(|_| ())
        .map_err(|e| token_error("key is invalid", e))
}

fn sign_assertion(
    service_account_email: &str,
    private_key_pem: &str,
    admin_email: &str,
    iat: u64,
) -> Result<String, SsoError> {
    let key = EncodingKey::from_rsa_pem(private_key_pem.as_bytes())
        .map_err(|e| token_error("key is invalid", e))?;
    jsonwebtoken::encode(
        &Header::new(Algorithm::RS256),
        &ServiceAccountAssertion {
            iss: service_account_email,
            sub: admin_email,
            scope: DIRECTORY_SCOPE,
            aud: GOOGLE_TOKEN_URL,
            iat,
            exp: iat + ASSERTION_LIFETIME_SECONDS,
        },
        &key,
    )
    .map_err(|e| token_error("signing failed", e))
}

fn token_error(context: &str, error: impl std::fmt::Display) -> SsoError {
    SsoError::GoogleDirectory(format!("service account token {context}: {error}"))
}

async fn fetch_user_groups(
    http_client: &reqwest::Client,
    access_token: &str,
    user_email: &str,
) -> Result<Vec<String>, SsoError> {
    let mut all_groups = Vec::new();
    let mut page_token: Option<String> = None;

    loop {
        let mut req = http_client
            .get(DIRECTORY_GROUPS_URL)
            .bearer_auth(access_token)
            .query(&[("userKey", user_email)]);

        if let Some(ref token) = page_token {
            req = req.query(&[("pageToken", token.as_str())]);
        }

        let response = req
            .send()
            .await
            .map_err(|e| SsoError::GoogleDirectory(format!("group lookup failed: {e}")))?;

        if response.status() != 200 {
            return Err(SsoError::GoogleDirectory(format!(
                "Google group lookup failed with status {}: {}",
                response.status(),
                response.text().await.unwrap_or_default()
            )));
        }

        let response = response
            .error_for_status()
            .map_err(|e| SsoError::GoogleDirectory(format!("group lookup failed: {e}")))?;

        let resp: DirectoryGroupsResponse = parse_json_response(response, "group response").await?;

        all_groups.extend(resp.groups.into_iter().map(|g| g.email));

        if let Some(token) = resp.next_page_token
            && !token.is_empty()
        {
            page_token = Some(token);
            continue;
        }
        break;
    }

    Ok(all_groups)
}

#[cfg(test)]
mod tests {
    use jsonwebtoken::{DecodingKey, Validation};

    use super::*;

    #[test]
    fn the_assertion_asks_for_the_directory_scope_as_the_admin() {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
        let assertion = sign_assertion(
            "sync@project.iam.gserviceaccount.com",
            &key_pair.serialize_pem(),
            "admin@example.com",
            1_000,
        )
        .unwrap();

        let mut validation = Validation::new(Algorithm::RS256);
        validation.validate_exp = false;
        validation.set_audience(&[GOOGLE_TOKEN_URL]);
        let claims = jsonwebtoken::decode::<serde_json::Value>(
            &assertion,
            &DecodingKey::from_rsa_der(key_pair.public_key_raw()),
            &validation,
        )
        .unwrap()
        .claims;
        assert_eq!(
            claims,
            serde_json::json!({
                "iss": "sync@project.iam.gserviceaccount.com",
                "sub": "admin@example.com",
                "scope": DIRECTORY_SCOPE,
                "aud": GOOGLE_TOKEN_URL,
                "iat": 1_000,
                "exp": 4_600,
            })
        );
    }
}
