use poem::Request;
use poem::session::Session;
use poem::web::Data;
use poem_openapi::param::{Path, Query};
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};
use warpgate_admin::api::admin_permission_set;
use warpgate_common::{AdminPermission, SsoReturnUrlDomainPreference, WarpgateError};
use warpgate_common_http::AuthenticatedRequestContext;
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::ext::{construct_external_url, sso_return_url};
use warpgate_sso::SsoLoginRequest;

use crate::common::host_is_subdomain_of_or_equal;

pub struct Api;

#[derive(Object)]
struct StartSsoResponseParams {
    url: String,
}

#[allow(clippy::large_enum_variant)]
#[derive(ApiResponse)]
enum StartSsoResponse {
    #[oai(status = 200)]
    Ok(Json<StartSsoResponseParams>),
    #[oai(status = 404)]
    NotFound,
    /// The request originates from a domain that has no cookie domain relationship
    /// with `external_host` while `return_url_domain` is `external_host`
    #[oai(status = 400)]
    IncompatibleSsoDomain,
    /// A test login needs the permission to manage SSO providers
    #[oai(status = 403)]
    Forbidden,
}

pub static SSO_CONTEXT_SESSION_KEY: &str = "sso_request";

#[derive(Debug, Serialize, Deserialize)]
pub struct SsoContext {
    pub provider: String,
    pub request: SsoLoginRequest,
    pub next_url: Option<String>,
    pub supports_single_logout: bool,
    /// Origin the identity provider will return the browser to, taken from the
    /// return URL rather than from the request, so it carries the same
    /// `return_domain_whitelist` validation. The post-login redirect is
    /// resolved against it.
    pub return_origin: String,
    /// Records the response in the session instead of logging in
    #[serde(default)]
    pub test: bool,
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/sso/providers/:name/start",
        method = "get",
        operation_id = "start_sso"
    )]
    #[allow(clippy::too_many_arguments)]
    async fn api_start_sso(
        &self,
        req: &Request,
        session: &Session,
        ctx: Data<&UnauthenticatedRequestContext>,
        name: Path<String>,
        next: Query<Option<String>>,
        test: Query<Option<bool>>,
        auth_ctx: Option<Data<&AuthenticatedRequestContext>>,
    ) -> Result<StartSsoResponse, WarpgateError> {
        let name = name.0;
        let test = test.0.unwrap_or(false);
        if test {
            let may_test = match auth_ctx {
                Some(auth_ctx) => admin_permission_set(&auth_ctx)
                    .await?
                    .contains(AdminPermission::SsoProvidersManage),
                None => false,
            };
            if !may_test {
                return Ok(StartSsoResponse::Forbidden);
            }
        }

        let Some((provider_config, client)) =
            warpgate_core::sso_providers::client(ctx.services(), &name).await?
        else {
            warn!(provider = %name, "SSO login requested for a provider that is not configured");
            return Ok(StartSsoResponse::NotFound);
        };
        if !provider_config.enabled && !test {
            warn!(provider = %name, "SSO login requested for a disabled provider");
            return Ok(StartSsoResponse::NotFound);
        }

        let config = ctx.services().config.lock().await;

        if matches!(
            provider_config.return_url_domain,
            SsoReturnUrlDomainPreference::ExternalHost
        ) && let (Some(request_host), Some(external_host)) =
            (ctx.trusted_hostname(req), config.external_host_name())
            && !host_is_subdomain_of_or_equal(&request_host, &external_host)
        {
            warn!(
                %request_host,
                %external_host,
                provider = %name,
                "SSO login refused: this provider returns to `external_host`, and the host the browser used is neither that host nor a subdomain of it. Point `external_host` at the hostname users open Warpgate on, or set `return_url_domain: host_header` on the provider."
            );
            return Ok(StartSsoResponse::IncompatibleSsoDomain);
        }

        let return_url = sso_return_url(req, &config, &provider_config).await?;
        debug!("Return URL: {return_url}");

        // The post-login redirect lands on the host the user started from, which
        // in `external_host` mode is not the return URL's host — the IdP callback
        // goes to the parent domain there and hands off via the shared cookie.
        // Built through `construct_external_url` so the authority is parsed
        // rather than interpolated from the raw `Host` header. No whitelist is
        // passed because this host has already been checked: `external_host` mode
        // by the `IncompatibleSsoDomain` guard above, `host_header` mode by the
        // return URL, which is this same host.
        let return_origin = construct_external_url(Some(req), &config, None)
            .await?
            .origin()
            .ascii_serialization();
        drop(config);

        let sso_req = client.start_login(return_url.to_string()).await?;

        let url = sso_req.auth_url().to_string();
        session.set(
            SSO_CONTEXT_SESSION_KEY,
            SsoContext {
                // The lookup ignores case on some databases, and credentials
                // and sessions are matched by the stored name
                provider: provider_config.name.clone(),
                request: sso_req,
                next_url: next.0.clone(),
                supports_single_logout: client.supports_single_logout().await?,
                return_origin,
                test,
            },
        );

        Ok(StartSsoResponse::Ok(Json(StartSsoResponseParams { url })))
    }
}
