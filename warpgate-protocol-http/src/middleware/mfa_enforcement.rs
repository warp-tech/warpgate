use std::sync::LazyLock;

use poem::error::ResponseError;
use poem::http::header::HeaderValue;
use poem::http::{HeaderName, Method, StatusCode};
use poem::session::Session;
use poem::web::Redirect;
use poem::{IntoResponse, Request, Response};
use regex::Regex;
use thiserror::Error;
use warpgate_common_http::auth::{
    AuthenticatedRequestContext, RequestAuthorization, SessionAuthorization,
};
use warpgate_common_http::ext::is_navigation_request;
use warpgate_common_http::is_cluster_peer_request;
use warpgate_db_entities::Parameters::MfaEnforcement;

pub static MFA_SETUP_REQUIRED_HEADER: HeaderName =
    HeaderName::from_static("x-warpgate-mfa-setup-required");

const MFA_GATE_PASSED_SESSION_KEY: &str = "mfa_gate_passed";

/// The path relative to the @warpgate prefix, None for proxied paths
pub fn warpgate_surface_path(path: &str) -> Option<&str> {
    path.strip_prefix("/@warpgate")
        .or_else(|| path.strip_prefix("/_warpgate"))
}

/// Whether a request is allowed while MFA setup is pending.
pub fn is_mfa_setup_path(method: &Method, path: &str) -> bool {
    is_session_bootstrap_path(method, path)
        || (*method == Method::POST
            && warpgate_surface_path(path) == Some("/api/profile/credentials/otp"))
}

/// Whether a request may use the session outside the control plane host.
/// Scripts of a host-bound target can send these requests, so no path here
/// may modify the account.
pub fn is_session_bootstrap_path(method: &Method, path: &str) -> bool {
    #[allow(clippy::unwrap_used)]
    static ALLOW_ANY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?x)
            (
            |   / # root doc
            |   /assets/.*
            |   /api/auth/state
            |   /api/sso/(logout|return)
            )$",
        )
        .unwrap()
    });
    #[allow(clippy::unwrap_used)]
    static ALLOW_GET: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?x)(
                /admin # admin doc
            |   /api/(
                    info
                |   logo
                |   sso/providers(/[^/]+/start)?
                )
            )$",
        )
        .unwrap()
    });
    #[allow(clippy::unwrap_used)]
    static ALLOW_POST: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?x)
                /api/auth/(login|otp|logout)
            $",
        )
        .unwrap()
    });

    let Some(path) = warpgate_surface_path(path) else {
        return false;
    };

    ALLOW_ANY.is_match(path)
        || match *method {
            Method::GET => ALLOW_GET.is_match(path),
            Method::POST => ALLOW_POST.is_match(path),
            _ => false,
        }
}

#[derive(Debug, Error)]
#[error("MFA setup required")]
struct MfaSetupRequiredError {
    should_redirect: bool,
}

impl MfaSetupRequiredError {
    fn for_request(req: &Request) -> Self {
        Self {
            should_redirect: is_navigation_request(req),
        }
    }
}

impl ResponseError for MfaSetupRequiredError {
    fn status(&self) -> StatusCode {
        StatusCode::FORBIDDEN
    }

    fn as_response(&self) -> Response
    where
        Self: std::error::Error + Send + Sync + 'static,
    {
        let mut response = if self.should_redirect {
            Redirect::temporary("/@warpgate#/mfa-setup").into_response()
        } else {
            Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body("MFA setup required")
        };
        response.headers_mut().insert(
            MFA_SETUP_REQUIRED_HEADER.clone(),
            HeaderValue::from_static("1"),
        );
        response
    }
}

pub async fn assert_mfa_setup_gate(
    actx: &AuthenticatedRequestContext,
    req: &Request,
    session: &Session,
) -> poem::Result<()> {
    if is_mfa_setup_path(req.method(), req.original_uri().path()) {
        return Ok(());
    }

    // The forwarding node has already run this check against the browser
    // session. A request forwarded as a user comes without the session
    // cookie. Writing to its empty session would store a new one
    if is_cluster_peer_request(req) {
        return Ok(());
    }

    let RequestAuthorization::Session(SessionAuthorization::User { user_id, .. }) = &actx.auth
    else {
        return Ok(());
    };
    let user_id = *user_id;

    let parameters = actx.parameters().await?;
    if parameters.mfa_enforcement == MfaEnforcement::Off {
        return Ok(());
    }

    if session.get::<bool>(MFA_GATE_PASSED_SESSION_KEY) == Some(true) {
        return Ok(());
    }

    if actx
        .services()
        .mfa_setup_required(parameters, user_id)
        .await?
    {
        return Err(MfaSetupRequiredError::for_request(req).into());
    }

    session.set(MFA_GATE_PASSED_SESSION_KEY, true);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist() {
        for (method, path, allowed) in [
            // SPA shell and assets, on both prefixes
            (Method::GET, "/@warpgate", true),
            (Method::GET, "/@warpgate/", true),
            (Method::GET, "/_warpgate", true),
            (Method::GET, "/@warpgate/assets/index.js", true),
            (Method::GET, "/_warpgate/assets/index.css", true),
            // Enrollment essentials
            (Method::GET, "/@warpgate/api/info", true),
            (Method::POST, "/_warpgate/api/auth/logout", true),
            (Method::POST, "/@warpgate/api/sso/logout", true),
            (Method::GET, "/@warpgate/api/auth/state", true),
            (Method::DELETE, "/@warpgate/api/auth/state", true),
            (Method::POST, "/@warpgate/api/auth/login", true),
            (Method::POST, "/@warpgate/api/auth/otp", true),
            // Login page essentials
            (Method::GET, "/@warpgate/api/logo", true),
            (Method::GET, "/@warpgate/api/sso/providers", true),
            (
                Method::GET,
                "/@warpgate/api/sso/providers/google/start",
                true,
            ),
            (Method::GET, "/@warpgate/api/sso/return", true),
            (Method::POST, "/@warpgate/api/sso/return", true),
            (
                Method::POST,
                "/@warpgate/api/sso/providers/google/backchannel-logout",
                false,
            ),
            (Method::GET, "/@warpgate/api/sso/providers/a/b/start", false),
            // Wrong methods
            (Method::POST, "/@warpgate/api/info", false),
            (Method::GET, "/@warpgate/api/profile/credentials/otp", false),
            (
                Method::DELETE,
                "/@warpgate/api/profile/credentials/otp",
                false,
            ),
            // Everything else
            (Method::GET, "/@warpgate/api/targets", false),
            (Method::GET, "/@warpgate/api/profile/credentials", false),
            (
                Method::POST,
                "/@warpgate/api/auth/state/123e4567-e89b-12d3-a456-426614174000/approve",
                false,
            ),
            (Method::GET, "/@warpgate/api/auth/web-auth-requests", false),
            // The admin shell may load (it redirects held users itself);
            // the admin API stays blocked
            (Method::GET, "/@warpgate/admin", true),
            (Method::POST, "/@warpgate/admin", false),
            (Method::GET, "/@warpgate/admin/api/users", false),
            (
                Method::GET,
                "/@warpgate/api/web-ssh/sessions/x/stream",
                false,
            ),
            // Target proxying (catchall)
            (Method::GET, "/", false),
            (Method::GET, "/some/target/path", false),
            (Method::POST, "/warpgate-target=x", false),
        ] {
            assert_eq!(
                is_session_bootstrap_path(&method, path),
                allowed,
                "{method} {path}"
            );
            assert_eq!(is_mfa_setup_path(&method, path), allowed, "{method} {path}");
        }

        // OTP enrollment passes the MFA gate, but not from a target's host
        for path in [
            "/@warpgate/api/profile/credentials/otp",
            "/_warpgate/api/profile/credentials/otp",
        ] {
            assert!(is_mfa_setup_path(&Method::POST, path));
            assert!(!is_session_bootstrap_path(&Method::POST, path));
        }
    }
}
