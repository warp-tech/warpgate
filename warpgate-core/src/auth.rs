use warpgate_common::WarpgateError;
use warpgate_common::auth::{AuthCredential, AuthState, SubmitOutcome};

use crate::ConfigProvider;
use crate::login_protection::LoginProtectionService;

/// The label under which a wrong credential of this kind counts toward
/// brute-force protection. `None` for kinds that fail in normal use. An SSH
/// client tries each of its keys
pub const fn rate_limited_credential_type(credential: &AuthCredential) -> Option<&'static str> {
    match credential {
        AuthCredential::Password(_) => Some("password"),
        AuthCredential::Otp(_) => Some("otp"),
        AuthCredential::Sso { .. } => Some("sso"),
        _ => None,
    }
}

/// The single credential submission chokepoint. Fails with
/// [`WarpgateError::LoginRefused`] when login protection refuses the login.
/// Counts an invalid credential as a failed attempt. Callers do neither
pub async fn submit_credential<C: ConfigProvider>(
    state: &mut AuthState,
    credential: AuthCredential,
    cp: &C,
    login_protection: &LoginProtectionService,
) -> Result<SubmitOutcome, WarpgateError> {
    login_protection
        .ensure_login_allowed(state.remote_ip(), &state.user_info().username)
        .await?;

    let credential_type = rate_limited_credential_type(&credential);
    let outcome = state
        .submit_credential(credential, |username, credential| async move {
            cp.validate_credential(&username, &credential).await
        })
        .await?;

    if !outcome.is_valid()
        && let (Some(remote_ip), Some(credential_type)) = (state.remote_ip(), credential_type)
    {
        login_protection
            .note_failed_login(
                remote_ip,
                &state.user_info().username,
                state.protocol(),
                credential_type,
            )
            .await;
    }
    Ok(outcome)
}

/// Turns a login-protection refusal into `None`. For callers that treat a
/// refusal like any other denied login
pub fn unless_refused<T>(result: Result<T, WarpgateError>) -> Result<Option<T>, WarpgateError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(WarpgateError::LoginRefused(_)) => Ok(None),
        Err(error) => Err(error),
    }
}
