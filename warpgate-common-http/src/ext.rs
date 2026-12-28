use poem::FromRequest;
use poem::http::HeaderName;
use poem::http::header::ACCEPT;
use poem::http::uri::Scheme;
use poem::web::Data;
use url::Url;
use warpgate_common::WarpgateError;

use crate::auth::UnauthenticatedRequestContext;

pub async fn construct_external_url(
    for_request: Option<&poem::Request>,
    config: &warpgate_common::WarpgateConfig,
    domain_whitelist: Option<&[String]>,
) -> Result<Url, WarpgateError> {
    let ctx = if let Some(for_request) = for_request {
        Some(
            Data::<&UnauthenticatedRequestContext>::from_request_without_body(for_request)
                .await
                .map_err(|e| WarpgateError::Other(Box::new(e)))?,
        )
    } else {
        None
    };

    let Some((Some(scheme), Some(host), port)) = (if let Some(for_request) = for_request {
        let ctx = ctx
            .as_ref()
            .ok_or_else(|| WarpgateError::InconsistentState("no ctx in request".into()))?;
        Some((
            Some(ctx.trusted_proto(for_request)),
            ctx.trusted_hostname(for_request),
            ctx.trusted_port(for_request),
        ))
    } else {
        config.external_host_name().map(|external_host| {
            (
                Some(Scheme::HTTPS),
                Some(external_host),
                config
                    .store
                    .http
                    .external_port
                    .or_else(|| Some(config.store.http.listen.port())),
            )
        })
    }) else {
        return Err(WarpgateError::ExternalHostUnknown);
    };

    if let Some(list) = domain_whitelist
        && !list.contains(&host)
    {
        return Err(WarpgateError::ExternalHostNotWhitelisted(
            host,
            list.to_vec(),
        ));
    }

    let mut url = format!("{scheme}://{host}");
    if let Some(port) = port {
        // can't `match` `Scheme`
        if scheme == Scheme::HTTP && port != 80 || scheme == Scheme::HTTPS && port != 443 {
            url = format!("{url}:{port}");
        }
    }
    Url::parse(&url).map_err(WarpgateError::UrlParse)
}

pub fn is_navigation_request(req: &poem::Request) -> bool {
    let headers = req.headers();
    let accepts_html = headers
        .get(ACCEPT)
        .and_then(|accept| accept.to_str().ok())
        .is_some_and(|accept| accept.contains("text/html"));
    let navigates = headers
        .get(HeaderName::from_static("sec-fetch-mode"))
        .is_none_or(|mode| mode == "navigate");
    accepts_html && navigates
}

#[cfg(test)]
mod tests {
    use warpgate_common::{Secret, WarpgateConfig, WarpgateConfigStore};

    use super::*;

    fn test_config(external_host: Option<&str>) -> WarpgateConfig {
        let mut config = WarpgateConfig {
            store: WarpgateConfigStore::default(),
        };
        config.store.external_host = external_host.map(str::to_owned);
        config.store.database_url = Secret::new("sqlite:ext-test".to_owned());
        config
    }

    #[tokio::test]
    async fn construct_external_url_uses_config_external_host_without_request() {
        let config = test_config(Some("config.example"));

        let url = construct_external_url(None, &config, None)
            .await
            .expect("external url");

        assert_eq!(url.as_str(), "https://config.example:8888/");
    }
}

/// The identity provider sends the browser back to this URL after a login
pub async fn sso_return_url(
    req: &poem::Request,
    config: &warpgate_common::WarpgateConfig,
    provider: &warpgate_common::SsoProviderConfig,
) -> Result<Url, WarpgateError> {
    let mut url = construct_external_url(
        match provider.return_url_domain {
            warpgate_common::SsoReturnUrlDomainPreference::ExternalHost => None,
            warpgate_common::SsoReturnUrlDomainPreference::HostHeader => Some(req),
        },
        config,
        provider.return_domain_whitelist.as_deref(),
    )
    .await?;
    url.set_path(&provider.return_url_prefix.return_path());
    Ok(url)
}
