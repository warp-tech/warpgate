use std::collections::HashMap;
use std::time::SystemTime;

use data_encoding::BASE64;
use openidconnect::{AuthType, ClientId, ClientSecret, IssuerUrl};
use serde::Serialize;
use warpgate_common::{AppleProviderConfig, Secret, SsoInternalProviderConfig};

use crate::SsoError;

const APPLE_ISSUER_URL: &str = "https://appleid.apple.com";

#[derive(Debug, Serialize)]
struct AppleIDClaims<'a> {
    sub: &'a str,
    aud: &'a str,
    exp: usize,
    nbf: usize,
    iss: &'a str,
}

pub(crate) fn client_id(config: &SsoInternalProviderConfig) -> ClientId {
    ClientId::new(config.client_id().to_owned())
}

pub(crate) fn issuer_url(config: &SsoInternalProviderConfig) -> Result<IssuerUrl, SsoError> {
    Ok(IssuerUrl::new(config.issuer_url()?)?)
}

/// `secret` is the configured secret. For Apple it is the key that signs a
/// short-lived client secret
pub(crate) fn client_secret(
    config: &SsoInternalProviderConfig,
    secret: &Secret<String>,
) -> Result<ClientSecret, SsoError> {
    let SsoInternalProviderConfig::Apple(AppleProviderConfig {
        client_id,
        key_id,
        team_id,
        ..
    }) = config
    else {
        return Ok(ClientSecret::new(secret.expose_secret().clone()));
    };

    let raw = secret.expose_secret().trim();
    let key_content = if raw.starts_with("-----BEGIN") {
        raw.as_bytes().to_vec()
    } else {
        BASE64.decode(raw.as_bytes()).map_err(|e| {
            SsoError::ConfigError(format!("could not decode base64 client_secret: {e}"))
        })?
    };
    let key = jsonwebtoken::EncodingKey::from_ec_pem(&key_content).map_err(|e| {
        SsoError::ConfigError(format!(
            "could not parse client_secret as a private key: {e}"
        ))
    })?;
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some(key_id.into());

    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|e| SsoError::ConfigError(format!("system clock: {e}")))?
        .as_secs() as usize;
    Ok(ClientSecret::new(jsonwebtoken::encode(
        &header,
        &AppleIDClaims {
            aud: APPLE_ISSUER_URL,
            sub: client_id,
            exp: now + 600,
            nbf: now,
            iss: team_id,
        },
        &key,
    )?))
}

pub(crate) fn extra_parameters(config: &SsoInternalProviderConfig) -> HashMap<String, String> {
    match config {
        SsoInternalProviderConfig::Apple(_) => {
            HashMap::from([("response_mode".to_string(), "form_post".to_string())])
        }
        _ => HashMap::new(),
    }
}

pub(crate) const fn auth_type(config: &SsoInternalProviderConfig) -> AuthType {
    match config {
        SsoInternalProviderConfig::Apple(_) => AuthType::RequestBody,
        _ => AuthType::BasicAuth,
    }
}

pub(crate) const fn needs_pkce_verifier(config: &SsoInternalProviderConfig) -> bool {
    !matches!(config, SsoInternalProviderConfig::Apple(_))
}
