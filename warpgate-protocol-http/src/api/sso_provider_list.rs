use std::sync::Arc;

use poem::Request;
use poem::session::Session;
use poem::web::{Data, Form};
use poem_openapi::param::Query;
use poem_openapi::payload::{Html, Json, Response};
use poem_openapi::{ApiResponse, Enum, Object, OpenApi};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};
use url::form_urlencoded;
use uuid::Uuid;
use warpgate_admin::api::admin_permission_set;
use warpgate_common::auth::{AuthCredential, SsoBootstrapError, SubmitOutcome};
use warpgate_common::{AdminPermission, SsoInternalProviderConfig, WarpgateError};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::ext::construct_external_url;
use warpgate_common_http::logging::get_client_ip_addr;
use warpgate_common_http::{AuthenticatedRequestContext, warpgate_csp_with_script_nonce};
use warpgate_core::auth::{submit_credential, unless_refused};
use warpgate_core::sso_providers::SsoCredentialMatch;
use warpgate_core::{ConfigProvider, Services, preview_sso_roles};

use super::sso_provider_detail::{SSO_CONTEXT_SESSION_KEY, SsoContext};
use crate::SsoLoginState;
use crate::api::auth_scheme::AuthedSession;
use crate::api::common::{emit_unknown_authentication_failed_event, logout};
use crate::common::{
    SessionExt, authorize_session, get_or_create_auth_state_for_request,
    is_request_from_session_host, session_id_for_request,
};
use crate::session::SessionStore;

pub struct Api;

#[derive(Enum)]
pub enum SsoProviderKind {
    Google,
    Apple,
    Azure,
    Custom,
}

#[derive(Object)]
pub struct SsoProviderDescription {
    pub id: Uuid,
    pub name: String,
    pub label: String,
    pub kind: SsoProviderKind,
    pub bootstrap_claim: Option<String>,
}

#[derive(ApiResponse)]
enum GetSsoProvidersResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<SsoProviderDescription>>),
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum ReturnToSsoResponse {
    #[oai(status = 307)]
    Ok,
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum HtmlRedirectResponse {
    #[oai(status = 200)]
    Redirect(Html<String>),
}

/// A page that navigates to `url`. Chrome applies the submitting page's
/// `form-action` policy to a 3xx answer to a form POST
fn html_redirect(url: &str) -> Result<Response<HtmlRedirectResponse>, WarpgateError> {
    let csp_nonce = Uuid::new_v4().simple().to_string();
    let serialized_url = html_escape::encode_script(&serde_json::to_string(url)?).to_string();
    let attr_url = html_escape::encode_double_quoted_attribute(url);
    let text_url = html_escape::encode_text(url);
    Ok(
        Response::new(HtmlRedirectResponse::Redirect(poem_openapi::payload::Html(
            format!(
                "<!doctype html>\n
                <html>
                    <script nonce=\"{csp_nonce}\">location.href = {serialized_url};</script>
                    <body>
                        Redirecting to <a href=\"{attr_url}\">{text_url}</a>...
                    </body>
                </html>
            "
            ),
        )))
        .header(
            "content-security-policy",
            warpgate_csp_with_script_nonce(&csp_nonce),
        ),
    )
}

#[derive(Deserialize)]
pub struct ReturnToSsoFormData {
    pub code: Option<String>,
    pub state: Option<String>,
}

#[derive(Object)]
pub struct SsoKubernetesConfigDescription {
    pub name: String,
    pub label: String,
    pub issuer_url: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub client_secret: Option<String>,
}

#[derive(ApiResponse)]
enum GetSsoKubernetesConfigsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<SsoKubernetesConfigDescription>>),
    #[oai(status = 403)]
    Forbidden,
}

pub static SSO_TEST_RESULT_SESSION_KEY: &str = "sso_test_result";

#[derive(Debug, Default, Serialize, Deserialize, Object)]
pub struct SsoTestResult {
    pub provider: String,
    pub error: Option<String>,
    pub id_token_claims: Option<serde_json::Value>,
    pub userinfo_claims: Option<serde_json::Value>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub subject: Option<String>,
    pub preferred_username: Option<String>,
    /// Groups read for access roles. `null` if the provider sent none
    pub groups: Option<Vec<String>>,
    pub admin_groups: Option<Vec<String>>,
    /// Value of the provider's bootstrap claim. `null` if the provider has
    /// no such claim or the login has no usable value for it
    pub bootstrap_value: Option<String>,
    pub matched_user: Option<String>,
    /// The matched credential has no subject yet. A login would store it
    pub would_bind_credential: bool,
    /// No user matches and the provider creates users on first login
    pub would_create_user: bool,
    /// Roles that the user would have through this provider. `null` leaves
    /// the user's roles unchanged
    pub roles: Option<Vec<String>>,
    pub admin_roles: Option<Vec<String>>,
    /// A login would remove roles that are not in `roles`
    pub manages_all_roles: bool,
    pub manages_all_admin_roles: bool,
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum GetSsoTestResultResponse {
    #[oai(status = 200)]
    Ok(Json<SsoTestResult>),
    #[oai(status = 403)]
    Forbidden,
    #[oai(status = 404)]
    NotFound,
}

async fn test_login(services: &Services, context: SsoContext, code: &str) -> SsoTestResult {
    let mut result = SsoTestResult {
        provider: context.provider.clone(),
        ..Default::default()
    };
    let (provider_config, client) =
        match warpgate_core::sso_providers::client(services, &context.provider).await {
            Ok(Some(found)) => found,
            Ok(None) => {
                result.error = Some("The provider no longer exists".into());
                return result;
            }
            Err(error) => {
                result.error = Some(error.to_string());
                return result;
            }
        };
    let response = match context.request.verify_code(&client, code.to_owned()).await {
        Ok(response) => response,
        Err(error) => {
            result.error = Some(error.to_string());
            return result;
        }
    };

    let roles = preview_sso_roles(&provider_config, &response);
    result.roles = roles.roles;
    result.admin_roles = roles.admin_roles;
    result.manages_all_roles = roles.manages_all_roles;
    result.manages_all_admin_roles = roles.manages_all_admin_roles;

    let (identity, bootstrap_error) = response.identity(provider_config.bootstrap_claim.as_deref());
    match warpgate_core::sso_providers::matching_user(
        &services.db,
        &provider_config.name,
        &identity,
    )
    .await
    {
        Ok(matched) => {
            result.would_create_user = matched.is_none()
                && provider_config.creates_user_for(&identity)
                && response.preferred_username.is_some();
            if let Some((username, credential)) = matched {
                result.matched_user = Some(username);
                result.would_bind_credential = matches!(credential, SsoCredentialMatch::Pending(_));
            } else if let Some(error) = bootstrap_error
                && let Some(claim) = &provider_config.bootstrap_claim
            {
                // Only a credential that has the subject can match such a login
                result.error = Some(match error {
                    SsoBootstrapError::EmailNotVerified => {
                        "The provider reports the e-mail as not verified".into()
                    }
                    SsoBootstrapError::MissingClaim => {
                        format!("The provider sent no {claim} claim")
                    }
                });
            }
        }
        Err(error) => result.error = Some(error.to_string()),
    }
    result.bootstrap_value = identity.bootstrap.map(|bootstrap| bootstrap.value);

    result.id_token_claims = Some(response.claims.id_token);
    result.userinfo_claims = response.claims.userinfo;
    result.email = response.email;
    result.email_verified = response.email_verified;
    result.subject = Some(response.subject);
    result.preferred_username = response.preferred_username;
    result.groups = response.access_roles;
    result.admin_groups = response.admin_roles;
    result
}

fn make_redirect_url(err: &str) -> String {
    error!("SSO error: {err}");
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("login_error", err)
        .finish();
    format!("/@warpgate?{query}")
}

/// Only site-relative paths are accepted as post-login redirect targets. An
/// absolute URL names its own authority, so allowing one would let `?next=`
/// carry the user to another site with a freshly authenticated session — the
/// origin is decided by the SSO return URL, never by the caller.
fn is_safe_redirect_target(next: &str) -> bool {
    let Some(rest) = next.strip_prefix('/') else {
        return false;
    };
    // Browsers read both `//host` and `/\host` as protocol-relative
    // authorities, so a leading slash alone doesn't make a path site-relative.
    !rest.starts_with(['/', '\\'])
}

/// Resolves the post-login redirect against the origin the identity provider
/// returned the browser to. Both halves are checked before they meet here — the
/// path by [`is_safe_redirect_target`], the origin by `construct_external_url`'s
/// domain whitelist — so neither a crafted `next` nor a forged `Host` header can
/// send the user off-site.
fn post_login_redirect(next: Option<&str>, return_origin: &str) -> String {
    let next = next
        .filter(|next| is_safe_redirect_target(next))
        .unwrap_or("/@warpgate#/login");
    format!("{return_origin}{next}")
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/sso/providers",
        method = "get",
        operation_id = "get_sso_providers"
    )]
    async fn api_get_all_sso_providers(
        &self,
        ctx: Data<&UnauthenticatedRequestContext>,
        auth_ctx: Option<Data<&AuthenticatedRequestContext>>,
    ) -> Result<GetSsoProvidersResponse, WarpgateError> {
        let can_edit_users = match auth_ctx {
            Some(auth_ctx) => admin_permission_set(&auth_ctx)
                .await?
                .contains(AdminPermission::UsersEdit),
            None => false,
        };
        let providers =
            warpgate_core::sso_providers::list_enabled_models(&ctx.services().db).await?;
        Ok(GetSsoProvidersResponse::Ok(Json(
            providers
                .into_iter()
                .map(|provider| (provider.id, provider.config))
                .map(|(id, p)| SsoProviderDescription {
                    id,
                    name: p.name.clone(),
                    label: p.label().to_string(),
                    kind: match p.provider {
                        SsoInternalProviderConfig::Google { .. } => SsoProviderKind::Google,
                        SsoInternalProviderConfig::Apple { .. } => SsoProviderKind::Apple,
                        SsoInternalProviderConfig::Azure { .. } => SsoProviderKind::Azure,
                        SsoInternalProviderConfig::Custom { .. } => SsoProviderKind::Custom,
                    },
                    bootstrap_claim: p.bootstrap_claim.filter(|_| can_edit_users),
                })
                .collect(),
        )))
    }

    #[oai(path = "/sso/return", method = "get", operation_id = "return_to_sso")]
    async fn api_return_to_sso_get(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        code: Query<Option<String>>,
        state: Query<Option<String>>,
    ) -> Result<Response<ReturnToSsoResponse>, WarpgateError> {
        let url = Box::pin(self.api_return_to_sso_get_common(
            req,
            session,
            ctx,
            code.as_ref(),
            state.as_ref(),
        ))
        .await?
        .unwrap_or_else(|x| make_redirect_url(&x));

        Ok(Response::new(ReturnToSsoResponse::Ok).header("Location", url))
    }

    #[oai(
        path = "/sso/return",
        method = "post",
        operation_id = "return_to_sso_with_form_data"
    )]
    async fn api_return_to_sso_post(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        data: Form<ReturnToSsoFormData>,
        state: Query<Option<String>>,
    ) -> Result<Response<HtmlRedirectResponse>, WarpgateError> {
        let url = Box::pin(self.api_return_to_sso_get_common(
            req,
            session,
            ctx,
            data.code.as_ref(),
            data.state.as_ref().or(state.as_ref()),
        ))
        .await?
        .unwrap_or_else(|x| make_redirect_url(&x));

        html_redirect(&url)
    }

    async fn api_return_to_sso_get_common(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        code: Option<&String>,
        state: Option<&String>,
    ) -> Result<Result<String, String>, WarpgateError> {
        // pull services locally for convenience
        let services = ctx.services();
        let client_ip = get_client_ip_addr(req, services).await;
        let Some(context) = session.get::<SsoContext>(SSO_CONTEXT_SESSION_KEY) else {
            return Ok(Err("Not in an active SSO process".to_string()));
        };

        let Some(code) = code else {
            return Ok(Err(
                "No authorization code in the return URL request".to_string()
            ));
        };

        let Some(state) = state else {
            return Ok(Err(
                "No SSO state parameter in the return request".to_string()
            ));
        };

        if !context.request.verify_state(state) {
            return Ok(Err("Invalid SSO state parameter".to_string()));
        }
        // A state is good for one code exchange. A replayed return must not
        // reach the provider or a secret backend again
        session.remove(SSO_CONTEXT_SESSION_KEY);

        if context.test {
            let redirect = post_login_redirect(context.next_url.as_deref(), &context.return_origin);
            session.set(
                SSO_TEST_RESULT_SESSION_KEY,
                test_login(services, context, code).await,
            );
            return Ok(Ok(redirect));
        }

        let Some((provider_config, client)) =
            warpgate_core::sso_providers::client(services, &context.provider).await?
        else {
            return Ok(Err(format!("No provider matching {}", context.provider)));
        };
        if !provider_config.enabled {
            return Ok(Err(format!(
                "The provider {} is disabled",
                context.provider
            )));
        }

        let response = context
            .request
            .verify_code(&client, (*code).clone())
            .await
            .inspect_err(|e| {
                warn!("Failed to verify SSO code: {e:?}");
            })?;

        let (identity, bootstrap_error) =
            response.identity(provider_config.bootstrap_claim.as_deref());
        if let Some(error) = bootstrap_error
            && let Some(claim) = &provider_config.bootstrap_claim
        {
            warn!(
                "SSO login has no usable {claim} claim ({error:?}). It can only match bound SSO credentials"
            );
        }
        let login = identity.label().to_owned();
        info!("SSO login as {login}");
        let cred = AuthCredential::Sso {
            provider: provider_config.name.clone(),
            identity,
        };

        let username = services
            .config_provider
            .username_for_sso_credential(
                &cred,
                response.preferred_username.clone(),
                provider_config.clone(),
            )
            .await?;
        let Some(username) = username else {
            let session_id = session_id_for_request(req, &ctx).await?;
            emit_unknown_authentication_failed_event(
                session_id,
                client_ip,
                &login,
                &cred.readable_description(),
                "unknown user",
            );
            return Ok(Err(format!("No user matching {login}")));
        };

        let state_arc = match get_or_create_auth_state_for_request(req, &username, &ctx, None).await
        {
            Ok(state) => state,
            Err(e) => {
                if matches!(e, WarpgateError::IpAddrNotAllowed(..)) {
                    let session_id = session_id_for_request(req, &ctx).await?;
                    emit_unknown_authentication_failed_event(
                        session_id,
                        client_ip,
                        &username,
                        &cred.readable_description(),
                        "IP address not allowed",
                    );
                    return Ok(Err(
                        "Login denied: your IP address is not in the allowed range for this user"
                            .to_string(),
                    ));
                }
                if let WarpgateError::LoginRefused(refusal) = e {
                    return Ok(Err(format!("Login denied: {refusal}")));
                }
                return Err(e);
            }
        };

        let mut state = state_arc.lock().await;

        let outcome = submit_credential(
            &mut state,
            cred,
            ctx.services().config_provider.as_ref(),
            &ctx.services().login_protection,
        )
        .await;

        let Some(outcome) = unless_refused(outcome)?.filter(SubmitOutcome::is_valid) else {
            return Ok(Err(format!(
                "Failed to validate SSO credential for {username}"
            )));
        };

        // Stored before any remaining factor so back-channel logout and SLO
        // can find the session even when TOTP or an approval is still pending.
        session.set_sso_login_state(SsoLoginState {
            provider: context.provider,
            token: response.id_token.clone(),
            supports_single_logout: context.supports_single_logout,
            subject: Some(response.subject.clone()),
            sid: response.sid.clone(),
        });

        if let Ok(user_info) = outcome.into_accepted() {
            authorize_session(req, &ctx, user_info, &state).await?;
            state.emit_authenticated_event_once();
            if let Some(ip) = client_ip {
                let _ = services
                    .login_protection
                    .clear_failed_attempts(&ip, &username)
                    .await;
            }
        }
        drop(state);

        warpgate_core::resolve_and_map_sso_user(
            services.config_provider.as_ref(),
            &provider_config,
            &response,
        )
        .await?;

        Ok(Ok(post_login_redirect(
            context.next_url.as_deref(),
            &context.return_origin,
        )))
    }

    /// Result of the last test login in this session. Reading it removes it
    #[oai(
        path = "/sso/test-result",
        method = "get",
        operation_id = "take_sso_test_result"
    )]
    async fn api_take_sso_test_result(
        &self,
        session: &Session,
        ctx: AuthedSession,
    ) -> Result<GetSsoTestResultResponse, WarpgateError> {
        if !admin_permission_set(&ctx)
            .await?
            .contains(AdminPermission::SsoProvidersManage)
        {
            return Ok(GetSsoTestResultResponse::Forbidden);
        }
        let Some(result) = session.get::<SsoTestResult>(SSO_TEST_RESULT_SESSION_KEY) else {
            return Ok(GetSsoTestResultResponse::NotFound);
        };
        session.remove(SSO_TEST_RESULT_SESSION_KEY);
        Ok(GetSsoTestResultResponse::Ok(Json(result)))
    }

    // It being a form POST prevents target JS from snooping on the token in the SLO redirect URL
    #[oai(
        path = "/sso/logout/redirect",
        method = "post",
        operation_id = "sso_logout"
    )]
    async fn api_slo(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        session_middleware: Data<&Arc<Mutex<SessionStore>>>,
    ) -> Result<Response<HtmlRedirectResponse>, WarpgateError> {
        let home = "/@warpgate";

        if !is_request_from_session_host(&ctx, req).await {
            warn!("SSO logout refused for a request from another site");
            return html_redirect(home);
        }

        let Some(state) = session.get_sso_login_state() else {
            warn!("SSO logout requested for a session that did not log in via SSO");
            return html_redirect(home);
        };

        let return_url =
            construct_external_url(Some(req), &*ctx.services().config.lock().await, None).await?;
        debug!("Return URL: {}", &return_url);

        let Some((_, client)) =
            warpgate_core::sso_providers::client(ctx.services(), &state.provider).await?
        else {
            warn!(provider = %state.provider, "SSO logout requested for a provider that is no longer configured");
            return html_redirect(home);
        };

        let logout_url = client.logout(state.token, return_url).await?;

        logout(session, &mut *session_middleware.lock().await);

        html_redirect(logout_url.as_str())
    }

    #[oai(
        path = "/sso/kubernetes-configs",
        method = "get",
        operation_id = "get_sso_kubernetes_configs"
    )]
    async fn api_get_sso_kubernetes_configs(
        &self,
        ctx: AuthedSession,
    ) -> Result<GetSsoKubernetesConfigsResponse, WarpgateError> {
        if ctx.auth.as_full_user().is_none() {
            return Ok(GetSsoKubernetesConfigsResponse::Forbidden);
        }
        let providers = warpgate_core::sso_providers::list_enabled(&ctx.services().db).await?;
        let configs = providers
            .iter()
            .filter_map(|p| {
                let k = p.kubernetes.as_ref()?;
                let issuer_url = p.provider.issuer_url().ok()?;
                Some(SsoKubernetesConfigDescription {
                    name: p.name.clone(),
                    label: p.label().to_string(),
                    issuer_url,
                    client_id: k.client_id.clone(),
                    scopes: k.scopes_or_default(),
                    client_secret: k.client_secret.clone(),
                })
            })
            .collect();
        Ok(GetSsoKubernetesConfigsResponse::Ok(Json(configs)))
    }
}

#[cfg(test)]
mod tests {
    use super::{is_safe_redirect_target, make_redirect_url, post_login_redirect};

    #[test]
    fn error_redirect_is_site_relative_and_escaped() {
        assert_eq!(
            make_redirect_url("No user matching a&b@example.com"),
            "/@warpgate?login_error=No+user+matching+a%26b%40example.com"
        );
    }

    #[test]
    fn accepts_relative_paths() {
        assert!(is_safe_redirect_target("/@warpgate#/login"));
        assert!(is_safe_redirect_target("/foo/bar?x=1"));
    }

    #[test]
    fn rejects_anything_carrying_its_own_authority() {
        assert!(!is_safe_redirect_target("javascript:alert(1)"));
        assert!(!is_safe_redirect_target("data:text/html,<script>"));
        assert!(!is_safe_redirect_target("//evil.com"));
        assert!(!is_safe_redirect_target("/\\evil.com"));
        assert!(!is_safe_redirect_target("ftp://example.com"));
        // Absolute http(s) URLs are rejected too: the origin comes from the SSO
        // return URL, never from the caller.
        assert!(!is_safe_redirect_target("https://evil.com/path"));
        assert!(!is_safe_redirect_target("http://evil.com"));
    }

    #[test]
    fn redirect_is_resolved_against_the_return_origin() {
        assert_eq!(
            post_login_redirect(Some("/foo?x=1"), "https://gate.example:8888"),
            "https://gate.example:8888/foo?x=1"
        );
    }

    #[test]
    fn rejected_targets_fall_back_to_the_login_page_on_the_return_origin() {
        for next in [
            Some("https://evil.com/path"),
            Some("//evil.com"),
            Some("javascript:alert(1)"),
            None,
        ] {
            assert_eq!(
                post_login_redirect(next, "https://gate.example"),
                "https://gate.example/@warpgate#/login",
                "{next:?} must not leave the return origin"
            );
        }
    }
}
