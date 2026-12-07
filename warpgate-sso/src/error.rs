use openidconnect::{
    ClaimsVerificationError, ConfigurationError, SignatureVerificationError, SigningError, reqwest,
};

#[derive(thiserror::Error, Debug)]
pub enum SsoError {
    #[error("provider is OAuth2, not OIDC")]
    NotOidc,
    #[error("the token was replaced in flight")]
    Mitm,
    #[error("config parse error: {0}")]
    UrlParse(#[from] openidconnect::url::ParseError),
    #[error("config error: {0}")]
    ConfigError(String),
    #[error("provider discovery error: {0}")]
    Discovery(String),
    #[error("code verification error: {0}")]
    Verification(String),
    #[error("claims verification error: {0}")]
    ClaimsVerification(#[from] ClaimsVerificationError),
    #[error("signing error: {0}")]
    Signing(#[from] SigningError),
    #[error("reqwest: {0}")]
    Reqwest(#[from] reqwest::Error),
    #[error("TLS setup: {0}")]
    Tls(#[from] warpgate_tls::RustlsSetupError),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("JWT error: {0}")]
    Jwt(#[from] jsonwebtoken::errors::Error),
    #[error("signature verification: {0}")]
    SignatureVerification(#[from] SignatureVerificationError),
    #[error("configuration: {0}")]
    Configuration(#[from] ConfigurationError),
    #[error("Google Directory API error: {0}")]
    GoogleDirectory(String),
    #[error("the OIDC provider doesn't support RP-initiated logout")]
    LogoutNotSupported,
    #[error(
        "the OIDC provider advertised a {endpoint} of `{url}`: only http and https endpoints are accepted"
    )]
    UnsupportedEndpointScheme { endpoint: String, url: String },
}

impl SsoError {
    /// The token names a signing key missing from the provider's JWKS, which a
    /// key rotation since the JWKS was cached explains.
    pub(crate) const fn is_unknown_signing_key(&self) -> bool {
        matches!(
            self,
            Self::SignatureVerification(SignatureVerificationError::NoMatchingKey)
                | Self::ClaimsVerification(ClaimsVerificationError::SignatureVerification(
                    SignatureVerificationError::NoMatchingKey,
                ))
        )
    }
}
