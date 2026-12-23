use std::error::Error;

use poem::error::ResponseError;
use poem_openapi::ApiResponse;
use uuid::Uuid;
use warpgate_ca::CaError;
use warpgate_ldap::LdapError;
use warpgate_sso::SsoError;
use warpgate_tls::RustlsSetupError;

use crate::{AdminPermission, SecretError};

/// The reason that login protection refused a login
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginRefusal {
    #[error("the address is blocked")]
    IpBlocked,
    #[error("the account is locked")]
    UserLocked,
}

#[derive(thiserror::Error, Debug)]
pub enum WarpgateError {
    #[error("database error: {0}")]
    DatabaseError(#[from] sea_orm::DbErr),
    #[error("ticket not found: {0}")]
    InvalidTicket(Uuid),
    #[error("invalid target")]
    InvalidTarget,
    #[error("invalid credential type")]
    InvalidCredentialType,
    #[error(transparent)]
    Other(Box<dyn Error + Send + Sync>),
    #[error("user {0} not found")]
    UserNotFound(String),
    #[error("name already exists")]
    NameTaken,
    #[error("role {0} not found")]
    RoleNotFound(String),
    #[error("failed to parse URL: {0}")]
    UrlParse(#[from] url::ParseError),
    #[error("deserialization failed: {0}")]
    DeserializeJson(#[from] serde_json::Error),
    #[error("invalid UTF-8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
    #[error("no valid Host header found and `external_host` config option is not set")]
    ExternalHostUnknown,
    #[error("current hostname ({0}) is not on the whitelist ({1:?})")]
    ExternalHostNotWhitelisted(String, Vec<String>),
    #[error("URL contains no host")]
    NoHostInUrl,
    #[error("Inconsistent state: {0}")]
    InconsistentState(String),
    /// A request that passed schema validation but is still not acceptable
    #[error("{0}")]
    InvalidRequest(String),
    #[error("request body too large")]
    RequestBodyTooLarge,
    #[error("timed out reading the request body")]
    RequestBodyTimeout,
    /// Somebody called WarpgateServerHandle::set_user_info twice
    #[error("user session is already attributed to another user")]
    UserSessionAlreadyAttributed,
    #[error("user session is no longer open")]
    UserSessionEnded,
    #[error(
        "an administrator terminated your session on this target; sign out and sign in again to reconnect"
    )]
    TargetSessionTerminated,
    #[error(transparent)]
    Anyhow(#[from] anyhow::Error),
    #[error(transparent)]
    Sso(#[from] SsoError),
    #[error(transparent)]
    Ca(#[from] CaError),
    #[error(transparent)]
    Ldap(#[from] LdapError),
    #[error(transparent)]
    RusshKeys(#[from] russh::keys::Error),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    RateLimiterInsufficientCapacity(#[from] governor::InsufficientCapacity),
    #[error("Invalid rate limiter quota: {0}")]
    RateLimiterInvalidQuota(u32),
    #[error("Session end")]
    SessionEnd,
    #[error("rcgen: {0}")]
    RcGen(#[from] rcgen::Error),
    #[error("rustls setup: {0}")]
    TlsSetup(#[from] RustlsSetupError),
    #[error("reqwest: {0}")]
    Reqwest(#[from] reqwest::Error),
    #[error("admin role required")]
    NoAdminAccess,
    #[error("admin permission required: {0:?}")]
    NoAdminPermission(AdminPermission),
    #[error("cannot modify a user with admin permissions you do not hold")]
    TargetUserOutranksAdmin,
    #[error("AWS: {0}")]
    Aws(Box<dyn Error + Send + Sync>),
    #[error("IP address {0} is not in the allowed range for user {1}")]
    IpAddrNotAllowed(String, String),
    #[error("login refused: {0}")]
    LoginRefused(LoginRefusal),
    #[error("could not parse IP network address: {0}")]
    InvalidNetworkAddress(String),
    #[error("session limit reached")]
    SessionLimitReached,
    #[error("secret backend: {0}")]
    SecretBackend(#[from] SecretError),
    #[error("an administrator did not approve this session")]
    SessionNotApproved,
    /// An access policy refuses the connection (a schedule, or an approval that is no longer
    /// good). The text is written for the user.
    #[error("{0}")]
    AccessPolicyDenied(String),
    #[error("cluster peer unreachable: {0}")]
    ClusterPeerUnreachable(String),
    #[error(transparent)]
    Encryption(#[from] crate::encryption::EncryptionError),
}

/// An alternative to the poem's ResponseError that provides a simplified error reason for the client without sensitive info
pub trait UserFacingReason {
    fn user_facing_reason(&self) -> String;
}

impl<T: UserFacingReason + ?Sized> UserFacingReason for std::sync::Arc<T> {
    fn user_facing_reason(&self) -> String {
        (**self).user_facing_reason()
    }
}

pub fn io_connect_reason(error: &std::io::Error) -> &'static str {
    match error.kind() {
        std::io::ErrorKind::ConnectionRefused => "Target refused the connection",
        std::io::ErrorKind::TimedOut => "Connection to the target timed out",
        _ => "Could not connect to the target",
    }
}

impl UserFacingReason for WarpgateError {
    fn user_facing_reason(&self) -> String {
        match self {
            Self::InvalidTicket(_)
            | Self::InvalidTarget
            | Self::InvalidCredentialType
            | Self::UserNotFound(_)
            | Self::NameTaken
            | Self::SessionNotApproved
            | Self::AccessPolicyDenied(_)
            | Self::UserSessionAlreadyAttributed
            | Self::UserSessionEnded
            | Self::TargetSessionTerminated
            | Self::NoAdminAccess
            | Self::NoAdminPermission(_)
            | Self::TargetUserOutranksAdmin
            | Self::IpAddrNotAllowed(..)
            | Self::LoginRefused(_)
            | Self::InvalidNetworkAddress(_)
            | Self::SessionLimitReached
            | Self::RateLimiterInvalidQuota(_)
            | Self::ExternalHostUnknown
            | Self::NoHostInUrl
            | Self::InvalidRequest(_)
            | Self::RequestBodyTooLarge
            | Self::RequestBodyTimeout
            | Self::SessionEnd => self.to_string(),

            Self::Sso(e) => e.user_facing_reason(),
            Self::Ldap(e) => e.user_facing_reason(),
            Self::SecretBackend(e) => e.user_facing_reason(),

            // Wraps an error this crate does not control, or names a
            // server-side detail. `ExternalHostNotWhitelisted` and
            // `RoleNotFound` read as caller-authored but interpolate the
            // administrator's configuration: a domain whitelist to an
            // anonymous caller, a configured role name to any SSO user.
            Self::DatabaseError(_) => "database error".into(),
            Self::UrlParse(_) => "failed to parse URL".into(),
            Self::DeserializeJson(_) => "deserialization failed".into(),
            Self::Utf8(_) => "invalid UTF-8".into(),
            Self::InconsistentState(_) => "inconsistent state".into(),
            Self::ExternalHostNotWhitelisted(..) => "hostname is not on the whitelist".into(),
            Self::RoleNotFound(_) => "role not found".into(),
            Self::Io(_) => "I/O error".into(),
            Self::RateLimiterInsufficientCapacity(_) => "rate limiter capacity exceeded".into(),
            Self::RcGen(_) => "certificate generation failed".into(),
            Self::TlsSetup(_) => "TLS setup failed".into(),
            Self::Reqwest(_) => "outbound HTTP request failed".into(),
            Self::ClusterPeerUnreachable(_) => "cluster peer unreachable".into(),
            Self::Aws(_) => "AWS error".into(),
            Self::Ca(_) => "certificate authority error".into(),
            Self::RusshKeys(_) => "SSH key error".into(),
            Self::Encryption(_) => "credential encryption error".into(),
            Self::Other(_) | Self::Anyhow(_) => self
                .status()
                .canonical_reason()
                .unwrap_or("Error")
                .to_owned(),
        }
    }
}

impl UserFacingReason for SsoError {
    fn user_facing_reason(&self) -> String {
        match self {
            Self::NotOidc | Self::Mitm | Self::LogoutNotSupported => self.to_string(),
            Self::UrlParse(_)
            | Self::ConfigError(_)
            | Self::Configuration(_)
            | Self::UnsupportedEndpointScheme { .. } => "SSO provider configuration error".into(),
            Self::Discovery(_) => "provider discovery error".into(),
            Self::Verification(_)
            | Self::ClaimsVerification(_)
            | Self::Signing(_)
            | Self::Jwt(_)
            | Self::SignatureVerification(_) => "SSO token verification failed".into(),
            Self::Reqwest(_) | Self::Io(_) | Self::Tls(_) => "SSO provider request failed".into(),
            Self::GoogleDirectory(_) => "Google Directory API error".into(),
        }
    }
}

impl UserFacingReason for LdapError {
    fn user_facing_reason(&self) -> String {
        match self {
            Self::ConnectionFailed(_) => "LDAP connection failed",
            Self::AuthenticationFailed(_) => "LDAP authentication failed",
            Self::QueryFailed(_) => "LDAP query failed",
            Self::TlsError(_) | Self::RustlSetup(_) => "LDAP TLS error",
            Self::InvalidConfiguration(_) => "LDAP configuration is invalid",
            Self::NoUsername(_) => "cannot determine username for user",
            Self::NoUUID(_) => "cannot determine UUID for user",
            Self::AmbiguousMatch { .. } => "LDAP lookup matched more than one entry",
            Self::InsecureTransport => "LDAP sign-in requires LDAPS or StartTLS",
            Self::BindFailed { .. } => "LDAP server could not check the password",
            Self::LdapClientError(_) | Self::JsonError(_) => "LDAP error",
        }
        .into()
    }
}

impl ResponseError for WarpgateError {
    fn status(&self) -> poem::http::StatusCode {
        match self {
            Self::InvalidTicket(_)
            | Self::UserNotFound(_)
            | Self::RoleNotFound(_)
            | Self::IpAddrNotAllowed(..)
            | Self::LoginRefused(_) => poem::http::StatusCode::UNAUTHORIZED,
            Self::NameTaken => poem::http::StatusCode::CONFLICT,
            Self::InvalidRequest(_) => poem::http::StatusCode::BAD_REQUEST,
            Self::RequestBodyTooLarge => poem::http::StatusCode::PAYLOAD_TOO_LARGE,
            Self::RequestBodyTimeout => poem::http::StatusCode::REQUEST_TIMEOUT,
            Self::NoAdminAccess | Self::NoAdminPermission(_) | Self::TargetUserOutranksAdmin => {
                poem::http::StatusCode::FORBIDDEN
            }
            Self::SessionLimitReached => poem::http::StatusCode::TOO_MANY_REQUESTS,
            Self::SessionNotApproved
            | Self::AccessPolicyDenied(_)
            | Self::TargetSessionTerminated => poem::http::StatusCode::FORBIDDEN,
            Self::ClusterPeerUnreachable(_) => poem::http::StatusCode::BAD_GATEWAY,
            _ => poem::http::StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl From<Box<dyn Error + Send + Sync + 'static>> for WarpgateError {
    fn from(err: Box<dyn Error + Send + Sync + 'static>) -> Self {
        Self::Other(err)
    }
}

impl ApiResponse for WarpgateError {
    fn meta() -> poem_openapi::registry::MetaResponses {
        poem::error::Error::meta()
    }

    fn register(registry: &mut poem_openapi::registry::Registry) {
        poem::error::Error::register(registry);
    }
}

#[cfg(test)]
mod tests {
    use super::{UserFacingReason, WarpgateError};

    const LEAK: &str = "database error: SELECT secret FROM credentials";

    /// The variant this exists for: `#[error(transparent)]` around an error
    /// this crate does not control, whose `Display` was never written with an
    /// HTTP client as its audience.
    #[test]
    fn a_wrapped_foreign_error_never_reaches_the_client() {
        let leaky = WarpgateError::Other(LEAK.into());
        // Asserted first, or this test would keep passing if the fixture ever
        // stopped carrying the text and would prove nothing about the boundary.
        assert!(leaky.to_string().contains("SELECT"));
        assert_eq!(leaky.user_facing_reason(), "Internal Server Error");
    }

    /// The other half of the split. Without this the test above would also
    /// pass on a blanket flattening that told every caller nothing at all.
    #[test]
    fn a_message_written_for_the_caller_is_kept() {
        let refusal = WarpgateError::UserNotFound("alice".into());
        assert_eq!(refusal.user_facing_reason(), refusal.to_string());
    }

    /// `ExternalHostNotWhitelisted` reads as caller-authored and is not: its
    /// second field is the admin-configured whitelist, and this fires from the
    /// pre-auth redirect check, so the caller is anonymous.
    #[test]
    fn the_configured_whitelist_is_not_disclosed() {
        let spoofed = WarpgateError::ExternalHostNotWhitelisted(
            "evil.example".into(),
            vec!["internal.corp.example".into()],
        );
        assert!(spoofed.to_string().contains("internal.corp.example"));
        let reason = spoofed.user_facing_reason();
        assert!(!reason.contains("internal.corp.example"), "{reason}");
        assert!(!reason.contains("evil.example"), "{reason}");
    }

    /// A nested error keeps its own kind, and only that.
    #[test]
    fn a_nested_error_passes_its_canonical_reason_through() {
        let sso = WarpgateError::Sso(super::SsoError::Discovery(
            "https://idp.corp.example/.well-known: connection refused".into(),
        ));
        assert_eq!(sso.user_facing_reason(), "provider discovery error");

        let ldap = WarpgateError::Ldap(super::LdapError::AuthenticationFailed(
            "invalid credentials for cn=svc,dc=corp".into(),
        ));
        assert_eq!(ldap.user_facing_reason(), "LDAP authentication failed");
    }
}
