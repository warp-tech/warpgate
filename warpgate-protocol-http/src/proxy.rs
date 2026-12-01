use std::fmt::Write;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{Context, Result};
use cookie::Cookie;
use data_encoding::BASE64;
use delegate::delegate;
use futures::{StreamExt, TryStreamExt};
use http::header::HeaderName;
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{HeaderValue, StatusCode, Uri};
use poem::session::Session;
use poem::web::Data;
use poem::web::websocket::WebSocket;
use poem::{Body, FromRequest, IntoResponse, Request, Response};
use tokio::sync::broadcast;
use tokio_tungstenite::{Connector, connect_async_tls_with_config, tungstenite};
use tracing::{Instrument, debug, error, warn};
use url::{Url, form_urlencoded};
use warpgate_common::helpers::websocket::pump_websocket;
use warpgate_common::http_headers::{
    X_FORWARDED_FOR, X_FORWARDED_HOST, X_FORWARDED_PROTO, may_forward_header,
};
use warpgate_common::{TargetHTTPOptions, WarpgateError, try_block};
use warpgate_common_http::logging::{get_client_ip, log_request_result};
use warpgate_common_http::{
    AuthenticatedRequestContext, SessionAuthorization, SessionKeepalive, SessionKeepaliveGuard,
    UpstreamBody, WARPGATE_AUTH_SCHEME, authorization_credential, buffer_response,
    passthrough_accept_encoding,
};
use warpgate_core::AdmittedTarget;
use warpgate_tls::{TlsMode, configure_tls_connector};
use warpgate_web::lookup_built_file;

use crate::client_cache::{HttpClientCache, build_client};
use crate::common::{SESSION_COOKIE_NAME, SessionExt};

/// Injecting the embedded UI needs the whole page in memory. A larger page is
/// passed through unmodified.
const MAX_EMBED_PAGE_BYTES: usize = 2 * 1024 * 1024;

static X_WARPGATE_USERNAME: HeaderName = HeaderName::from_static("x-warpgate-username");
static X_WARPGATE_AUTHENTICATION_TYPE: HeaderName =
    HeaderName::from_static("x-warpgate-authentication-type");

trait SomeResponse {
    fn status(&self) -> http::StatusCode;
    fn headers(&self) -> &http::HeaderMap;
}

impl SomeResponse for reqwest::Response {
    delegate! {
        to self {
            fn status(&self) -> http::StatusCode;
            fn headers(&self) -> &http::HeaderMap;
        }
    }
}

impl<B> SomeResponse for http::Response<B> {
    delegate! {
        to self {
            fn status(&self) -> http::StatusCode;
            fn headers(&self) -> &http::HeaderMap;
        }
    }
}

trait SomeRequestBuilder {
    fn header<K: Into<HeaderName>, V>(self, k: K, v: V) -> Self
    where
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>;

    /// Set a target-configured header, replacing values copied or generated earlier.
    fn set_header(self, k: HeaderName, v: HeaderValue) -> Self;
}

impl SomeRequestBuilder for reqwest::RequestBuilder {
    fn header<K: Into<HeaderName>, V>(self, k: K, v: V) -> Self
    where
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        self.header(k, v)
    }

    fn set_header(self, k: HeaderName, v: HeaderValue) -> Self {
        let mut headers = http::HeaderMap::new();
        headers.insert(k, v);
        self.headers(headers)
    }
}

impl SomeRequestBuilder for http::request::Builder {
    fn header<K: Into<HeaderName>, V>(self, k: K, v: V) -> Self
    where
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        self.header(k, v)
    }

    fn set_header(mut self, k: HeaderName, v: HeaderValue) -> Self {
        if let Some(headers) = self.headers_mut() {
            headers.insert(k, v);
        }
        self
    }
}

fn strip_warpgate_internal_query_params(pq: &PathAndQuery) -> Result<PathAndQuery> {
    let Some(query) = pq.query() else {
        return Ok(pq.clone());
    };
    // Keep the other segments verbatim: the query isn't necessarily form-encoded and
    // re-serialising it would rewrite bytes the upstream expects (e.g. `==` -> `=%3D`)
    let query = query
        .split('&')
        .filter(|segment| {
            !matches!(
                form_urlencoded::parse(segment.as_bytes()).next(),
                Some((key, _)) if key == "warpgate-target" || key == "warpgate-ticket"
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    let path = pq.path();
    let rebuilt = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    Ok(PathAndQuery::from_str(&rebuilt)?)
}

fn construct_uri(req: &Request, options: &TargetHTTPOptions, websocket: bool) -> Result<Uri> {
    let target_uri = Uri::try_from(options.url.clone())?;
    let source_uri = req.uri().clone();

    let authority = target_uri
        .authority()
        .context("No authority in the URL")?
        .to_string();

    let authority: Authority = authority.try_into()?;
    let path_and_query = strip_warpgate_internal_query_params(
        source_uri.path_and_query().context("No path in the URL")?,
    )?;
    let mut uri = http::uri::Builder::new()
        .authority(authority)
        .path_and_query(path_and_query);

    let scheme = match options.tls.mode {
        TlsMode::Disabled => &Scheme::HTTP,
        TlsMode::Preferred => target_uri.scheme().context("No scheme in the URL")?,
        TlsMode::Required => &Scheme::HTTPS,
    };
    uri = uri.scheme(scheme.clone());

    #[allow(clippy::unwrap_used)]
    if websocket {
        uri = uri.scheme(
            Scheme::from_str(if scheme == &Scheme::from_str("http").unwrap() {
                "ws"
            } else {
                "wss"
            })
            .unwrap(),
        );
    }

    Ok(uri.build()?)
}

fn copy_client_response<R: SomeResponse>(
    client_response: &R,
    server_response: &mut poem::Response,
) {
    let mut headers = client_response.headers().clone();
    for h in client_response.headers() {
        if !may_forward_header(h.0)
            && let http::header::Entry::Occupied(e) = headers.entry(h.0)
        {
            e.remove_entry();
        }
    }
    server_response.headers_mut().extend(headers);

    server_response.set_status(client_response.status());
}

fn rewrite_request<B: SomeRequestBuilder>(mut req: B, options: &TargetHTTPOptions) -> Result<B> {
    for (k, v) in &options.headers {
        req = req.set_header(HeaderName::try_from(k)?, HeaderValue::try_from(v)?);
    }
    Ok(req)
}

fn rewrite_response(
    resp: &mut Response,
    options: &TargetHTTPOptions,
    source_uri: &Uri,
) -> Result<()> {
    let target_uri = Uri::try_from(options.url.clone())?;
    let headers = resp.headers_mut();

    if let Some(value) = headers.get_mut(http::header::LOCATION) {
        let location = Url::parse(&source_uri.to_string())?.join(value.to_str()?)?;
        let redirect_uri = Uri::try_from(location.to_string())?;

        if redirect_uri.authority() == target_uri.authority() {
            let old_value = value.clone();
            *value = Uri::builder()
                .path_and_query(
                    redirect_uri
                        .path_and_query()
                        .context("No path in URL")?
                        .clone(),
                )
                .build()?
                .to_string()
                .parse()?;
            debug!("Rewrote a redirect from {:?} to {:?}", old_value, value);
        }
    }

    // Targets must not set the session cookie. An unparseable header could be
    // one, so it is dropped too.
    let cookies: Vec<_> = headers
        .get_all(http::header::SET_COOKIE)
        .iter()
        .filter(|value| {
            let keep = value
                .to_str()
                .ok()
                .and_then(|value| Cookie::parse(value).ok())
                .is_some_and(|cookie| cookie.name() != SESSION_COOKIE_NAME);
            if !keep {
                warn!(header=?value, "Dropped a response cookie");
            }
            keep
        })
        .cloned()
        .collect();
    headers.remove(http::header::SET_COOKIE);
    for value in cookies {
        headers.append(http::header::SET_COOKIE, value);
    }

    if let http::header::Entry::Occupied(mut entry) = headers.entry(http::header::SET_COOKIE) {
        for value in entry.iter_mut() {
            try_block!({
                let mut cookie = Cookie::parse(value.to_str()?)?;
                // Some apps clear a cookie by re-setting it with an expiration
                // in the past. We keep these as-is
                // https://github.com/warp-tech/warpgate/issues/2112
                if let Some(cookie::Expiration::DateTime(expires)) = cookie.expires()
                    && expires >= cookie::time::OffsetDateTime::now_utc()
                {
                    cookie.set_expires(cookie::Expiration::Session);
                }
                // the domain set by the target isn't going to match the actual host anyway
                // https://github.com/warp-tech/warpgate/issues/2048
                cookie.unset_domain();
                *value = cookie.to_string().parse()?;
            } catch (error: anyhow::Error) {
                warn!(?error, header=?value, "Failed to parse response cookie");
            });
        }
    }

    Ok(())
}

fn cookie_header_for_target(req: &Request) -> Result<Option<String>> {
    let mut cookies = Vec::new();

    for value in req.headers().get_all(http::header::COOKIE) {
        for cookie in Cookie::split_parse(value.to_str()?) {
            let cookie = cookie?;
            if cookie.name() != SESSION_COOKIE_NAME {
                cookies.push(cookie.stripped().to_string());
            }
        }
    }

    Ok((!cookies.is_empty()).then(|| cookies.join("; ")))
}

/// The client's `Authorization` header without a ticket presented with the
/// Warpgate scheme, which would let the target replay it against Warpgate.
fn authorization_header_for_target(req: &Request) -> Option<String> {
    let values: Vec<_> = req
        .headers()
        .get_all(http::header::AUTHORIZATION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter(|value| authorization_credential(value, WARPGATE_AUTH_SCHEME).is_none())
        .collect();
    (!values.is_empty()).then(|| values.join("; "))
}

fn copy_server_request<B: SomeRequestBuilder>(req: &Request, mut target: B) -> Result<B> {
    for k in req.headers().keys() {
        if !may_forward_header(k) {
            continue;
        }
        if k == http::header::COOKIE {
            if let Some(value) = cookie_header_for_target(req)? {
                target = target.header(k.clone(), value);
            }
            continue;
        }
        if k == http::header::AUTHORIZATION {
            if let Some(value) = authorization_header_for_target(req) {
                target = target.header(k.clone(), value);
            }
            continue;
        }
        target = target.header(
            k.clone(),
            req.headers()
                .get_all(k)
                .iter()
                .map(|v| v.to_str().map(|x| x.to_string()))
                .filter_map(|x| x.ok())
                .collect::<Vec<_>>()
                .join("; "),
        );
    }
    Ok(target)
}

fn target_accept_encoding(req: &Request) -> HeaderValue {
    let wants_html = req
        .headers()
        .get_all(http::header::ACCEPT)
        .iter()
        .any(|v| v.to_str().is_ok_and(|v| v.contains("text/html")));
    if wants_html {
        // we need a parseable body for manipulation
        return HeaderValue::from_static("identity");
    }
    passthrough_accept_encoding(req.headers())
}

fn inject_forwarding_headers<B: SomeRequestBuilder>(
    req: &Request,
    ctx: &AuthenticatedRequestContext,
    mut target: B,
) -> B {
    if let Some(host) = ctx.trusted_host_header(req) {
        target = target.header(X_FORWARDED_HOST.clone(), host);
    }
    target = target.header(X_FORWARDED_PROTO.clone(), ctx.trusted_proto(req).as_str());
    if let Some(ip) = ctx.trusted_client_ip(req) {
        target = target.header(X_FORWARDED_FOR.clone(), ip);
    }
    target
}

async fn inject_own_headers<B: SomeRequestBuilder>(req: &Request, mut target: B) -> Result<B> {
    let session = <&Session>::from_request_without_body(req).await?;
    if let Some(auth) = session.get_auth() {
        target = target.header(&X_WARPGATE_USERNAME, auth.username()).header(
            &X_WARPGATE_AUTHENTICATION_TYPE,
            match auth {
                SessionAuthorization::Ticket { .. } => "ticket",
                SessionAuthorization::User { .. } => "user",
            },
        );
    }
    target = target.header(http::header::ACCEPT_ENCODING, target_accept_encoding(req));
    Ok(target)
}

#[allow(clippy::too_many_arguments)]
pub async fn proxy_normal_request(
    req: &Request,
    ctx: &AuthenticatedRequestContext,
    body: Body,
    client_cache: &HttpClientCache,
    admitted: AdmittedTarget<TargetHTTPOptions>,
    mut close_rx: broadcast::Receiver<()>,
    keepalive_guard: Option<SessionKeepaliveGuard>,
) -> poem::Result<Response> {
    let options = admitted.specific_target().options().clone();
    let uri = construct_uri(req, &options, false)?;

    tracing::debug!("URI: {:?}", uri);

    let client = client_cache
        .get_or_build(&admitted.target().name, &options, || async {
            build_client(&options)
        })
        .await?;

    let (authorization_header, uri) = extract_basic_auth(uri)?;

    let mut client_request = client.request(req.method().into(), uri.to_string());

    client_request = copy_server_request(req, client_request)?;
    client_request = inject_forwarding_headers(req, ctx, client_request);
    client_request = inject_own_headers(req, client_request).await?;
    client_request = rewrite_request(client_request, &options)?;
    if let Some(authorization_header) = authorization_header {
        client_request = client_request.header(http::header::AUTHORIZATION, authorization_header);
    }

    if req.headers().contains_key(http::header::CONTENT_LENGTH)
        || req.headers().contains_key(http::header::TRANSFER_ENCODING)
    {
        client_request = client_request.body(reqwest::Body::wrap_stream(body.into_bytes_stream()));
    }

    let client_request = client_request.build().context("Could not build request")?;
    let client_response = tokio::select! {
        result = client.execute(client_request) => {
            result.map_err(poem::error::BadGateway)?
        }
        _ = close_rx.recv() => {
            return Err(poem::Error::from_status(StatusCode::GONE));
        }
    };
    let status = client_response.status();

    let mut response: Response = "".into();

    copy_client_response(&client_response, &mut response);

    // The embedded UI can go in if the response is a usable HTML page - we for example
    // don't want to embed into a 404 page or a JS file - and it has something to show:
    // the session menu, the login banner, or both. An encoded body can't be edited.
    let embed_ui = response.status() == StatusCode::OK
        && !response
            .headers()
            .contains_key(http::header::CONTENT_ENCODING)
        && response
            .content_type()
            .is_some_and(|content_type| content_type.starts_with("text/html"))
        && ctx
            .parameters()
            .await
            .map_or(true, |p| p.show_session_menu || p.banner_text().is_some());
    copy_client_body(
        client_response,
        &mut response,
        embed_ui,
        close_rx,
        keepalive_guard,
    )
    .await?;

    log_request_result(
        req.method(),
        req.original_uri(),
        get_client_ip(req, ctx.services()).await.as_deref(),
        status,
    );

    rewrite_response(&mut response, &options, &uri)?;
    Ok(response)
}

async fn copy_client_body(
    client_response: reqwest::Response,
    response: &mut Response,
    embed_ui: bool,
    close_rx: broadcast::Receiver<()>,
    keepalive_guard: Option<SessionKeepaliveGuard>,
) -> Result<()> {
    let body = if embed_ui {
        buffer_response(client_response, MAX_EMBED_PAGE_BYTES).await?
    } else {
        UpstreamBody::Streamed(client_response.bytes_stream().boxed())
    };
    let body = match body {
        UpstreamBody::Buffered(page) => return embed_ui_into_page(&page, response),
        UpstreamBody::Streamed(body) => body.map_err(std::io::Error::other),
    };
    let guarded = futures::stream::unfold(
        (body, close_rx, keepalive_guard),
        |(mut body, mut close_rx, keepalive_guard)| async move {
            tokio::select! {
                item = body.next() => item.map(|item| {
                    (item, (body, close_rx, keepalive_guard))
                }),
                _ = close_rx.recv() => None,
            }
        },
    );
    response.set_body(Body::from_bytes_stream(guarded));
    Ok(())
}

fn embed_ui_into_page(page: &[u8], response: &mut Response) -> Result<()> {
    let content = String::from_utf8_lossy(page);

    let script_manifest = lookup_built_file("src/embed/index.ts")?;

    let mut inject = format!(
        r#"<script type="module" src="/@warpgate/{}"></script>"#,
        script_manifest.file
    );
    for css_file in script_manifest.css.unwrap_or_default() {
        let _ = write!(
            &mut inject,
            r#"<link rel="stylesheet" href="/@warpgate/{css_file}" />"#
        );
    }

    let before = "</head>";
    let content = content.replacen(before, &format!("{inject}{before}"), 1);

    response.headers_mut().remove(http::header::CONTENT_LENGTH);
    response
        .headers_mut()
        .remove(http::header::CONTENT_ENCODING);
    response.headers_mut().remove(http::header::CONTENT_TYPE);
    response
        .headers_mut()
        .remove(http::header::TRANSFER_ENCODING);
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        "text/html; charset=utf-8".parse()?,
    );
    response.set_body(content);
    Ok(())
}

pub async fn proxy_websocket_request(
    req: &Request,
    ws: WebSocket,
    ctx: &AuthenticatedRequestContext,
    admitted: AdmittedTarget<TargetHTTPOptions>,
    close_rx: broadcast::Receiver<()>,
) -> poem::Result<impl IntoResponse> {
    let options = admitted.specific_target().options().clone();
    let uri = construct_uri(req, &options, true)?;
    proxy_ws_inner(req, ws, uri.clone(), ctx, options, close_rx)
        .await
        .map_err(|error| {
            tracing::error!(?uri, ?error, "WebSocket proxy failed");
            error
        })
}

/// Remove the username/password from the URL before using it for the Host header
fn extract_basic_auth(uri: Uri) -> anyhow::Result<(Option<HeaderValue>, Uri)> {
    let uri_authority = uri
        .authority()
        .ok_or(WarpgateError::NoHostInUrl)?
        .to_string();
    let parts = uri_authority.split('@').collect::<Vec<_>>();

    let host = parts.last().context("URL authority is empty")?;

    let uri = {
        let mut parts = uri.into_parts();
        parts.authority = Some(Authority::from_str(host)?);
        Uri::from_parts(parts)?
    };

    if parts.len() == 1 {
        return Ok((None, uri));
    }

    #[allow(clippy::indexing_slicing)] // checked
    let creds = parts[0];

    let auth_header = format!("Basic {}", BASE64.encode(creds.as_bytes()));

    let auth_value = HeaderValue::from_str(&auth_header)?;

    Ok((Some(auth_value), uri))
}

async fn proxy_ws_inner(
    req: &Request,
    ws: WebSocket,
    uri: Uri,
    ctx: &AuthenticatedRequestContext,
    options: TargetHTTPOptions,
    mut close_rx: broadcast::Receiver<()>,
) -> poem::Result<impl IntoResponse> {
    let keepalive_guard = Data::<&SessionKeepalive>::from_request_without_body(req)
        .await
        .ok()
        .map(|x| x.guard());

    let (authorization_header, uri) = extract_basic_auth(uri)?;
    let mut client_request = http::request::Builder::new()
        .uri(uri.clone())
        .header(http::header::CONNECTION, "Upgrade")
        .header(http::header::UPGRADE, "websocket")
        .header(http::header::SEC_WEBSOCKET_VERSION, "13")
        .header(
            http::header::SEC_WEBSOCKET_KEY,
            tungstenite::handshake::client::generate_key(),
        )
        // tungstenite requires an explicit Host header
        .header(
            http::header::HOST,
            uri.authority()
                .ok_or(WarpgateError::NoHostInUrl)
                .context("no authority in the URL")?
                .to_string(),
        );

    if let Some(authorization_header) = authorization_header {
        client_request = client_request.header(http::header::AUTHORIZATION, authorization_header);
    }

    client_request = copy_server_request(req, client_request)?;
    client_request = inject_forwarding_headers(req, ctx, client_request);
    client_request = inject_own_headers(req, client_request).await?;
    client_request = rewrite_request(client_request, &options)?;

    let tls_config = configure_tls_connector(!options.tls.verify, false, None)
        .await
        .map_err(poem::error::InternalServerError)?;
    let connector = Connector::Rustls(Arc::new(tls_config));

    let connect = connect_async_tls_with_config(
        client_request
            .body(())
            .map_err(poem::error::InternalServerError)?,
        None,
        true,
        Some(connector),
    );
    let (client, client_response) = tokio::select! {
        result = connect => result.map_err(poem::error::BadGateway)?,
        _ = close_rx.recv() => {
            return Err(poem::Error::from_status(StatusCode::GONE));
        }
    };

    tracing::info!("{:?} {:?} - WebSocket", client_response.status(), uri);

    // poem drives the upgraded stream after this handler has returned, so the
    // request span is carried over explicitly; the database log layer keeps
    // only events that fall under a session span.
    let span = tracing::Span::current();
    let mut response = ws
        .on_upgrade(|socket| {
            async move {
                let (client_sink, client_source) = client.split();
                let (server_sink, server_source) = socket.split();

                if let Err(error) = {
                    let mut server_to_client =
                        tokio::spawn(pump_websocket(server_source, client_sink, |msg| {
                            Box::pin(async {
                                tracing::debug!("Server: {:?}", msg);
                                anyhow::Ok(msg)
                            })
                        }));

                    let mut client_to_server =
                        tokio::spawn(pump_websocket(client_source, server_sink, |msg| {
                            Box::pin(async {
                                tracing::debug!("Client: {:?}", msg);
                                anyhow::Ok(msg)
                            })
                        }));

                    let (server_finished, pump_result): (
                        bool,
                        Option<Result<anyhow::Result<()>, tokio::task::JoinError>>,
                    ) = tokio::select! {
                        result = &mut server_to_client => {
                            (true, Some(result))
                        }
                        result = &mut client_to_server => {
                            (false, Some(result))
                        }
                        _ = close_rx.recv() => {
                            (false, None)
                        }
                    };

                    match pump_result {
                        Some(result) if server_finished => {
                            client_to_server.abort();
                            let _ = client_to_server.await;
                            result.context("server-to-client WebSocket pump task failed")??;
                        }
                        Some(result) => {
                            server_to_client.abort();
                            let _ = server_to_client.await;
                            result.context("client-to-server WebSocket pump task failed")??;
                        }
                        None => {
                            debug!("Closing WebSocket stream after HTTP session ended");
                            server_to_client.abort();
                            client_to_server.abort();
                            let _ = server_to_client.await;
                            let _ = client_to_server.await;
                        }
                    }
                    debug!("Closing Websocket stream");

                    Ok::<_, anyhow::Error>(())
                } {
                    error!(?error, "Websocket stream error");
                }

                drop(keepalive_guard);

                Ok::<_, anyhow::Error>(())
            }
            .instrument(span)
        })
        .into_response();

    copy_client_response(&client_response, &mut response);
    rewrite_response(&mut response, &options, &uri)?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use warpgate_common::http_headers::X_WARPGATE_TICKET;

    use super::*;

    fn forwarded_cookie_header(values: &[&str]) -> Option<String> {
        let mut request = Request::builder();
        for value in values {
            request = request.header(http::header::COOKIE, *value);
        }
        cookie_header_for_target(&request.finish()).unwrap()
    }

    #[test]
    fn accept_encoding_passes_through_except_for_pages() {
        let req = |accept: &str| {
            Request::builder()
                .header(http::header::ACCEPT, accept)
                .header(http::header::ACCEPT_ENCODING, "br, gzip")
                .finish()
        };
        assert_eq!(target_accept_encoding(&req("*/*")), "br, gzip");
        assert_eq!(
            target_accept_encoding(&req("text/html,application/xhtml+xml,*/*;q=0.8")),
            "identity"
        );
        assert_eq!(
            target_accept_encoding(&Request::builder().finish()),
            "identity"
        );
    }

    #[test]
    fn client_forwarding_headers_are_not_copied() {
        let req = Request::builder()
            .header(&X_FORWARDED_FOR, "203.0.113.10")
            .header(&X_FORWARDED_HOST, "evil.example")
            .header(&X_FORWARDED_PROTO, "https")
            .header(http::header::FORWARDED, "for=203.0.113.10")
            .header("x-real-ip", "203.0.113.10")
            .header("x-custom", "kept")
            .finish();
        let copied = copy_server_request(&req, http::Request::builder())
            .unwrap()
            .body(())
            .unwrap();
        let names: Vec<_> = copied.headers().keys().map(HeaderName::as_str).collect();
        assert_eq!(names, ["x-custom"]);
    }

    #[test]
    fn warpgate_ticket_is_not_copied_to_the_target() {
        let copied_authorization = |values: &[&str]| {
            let mut req = Request::builder().header(&X_WARPGATE_TICKET, "secret");
            for value in values {
                req = req.header(http::header::AUTHORIZATION, *value);
            }
            let copied = copy_server_request(&req.finish(), http::Request::builder())
                .unwrap()
                .body(())
                .unwrap();
            assert!(!copied.headers().contains_key(&X_WARPGATE_TICKET));
            copied
                .headers()
                .get(http::header::AUTHORIZATION)
                .map(|v| v.to_str().unwrap().to_owned())
        };
        assert_eq!(copied_authorization(&["Warpgate secret"]), None);
        assert_eq!(copied_authorization(&["warpgate secret"]), None);
        assert_eq!(
            copied_authorization(&["Warpgate secret", "Basic dXNlcjpwYXNz"]),
            Some("Basic dXNlcjpwYXNz".to_owned())
        );
        assert_eq!(
            copied_authorization(&["Bearer target-token"]),
            Some("Bearer target-token".to_owned())
        );
    }

    #[test]
    fn request_cookie_header_omits_only_warpgate_session() {
        assert_eq!(
            forwarded_cookie_header(&[
                "target-session=one; warpgate-http-session=secret",
                "warpgate-http-session-extra=two; Warpgate-Http-Session=three",
            ]),
            Some(
                "target-session=one; warpgate-http-session-extra=two; Warpgate-Http-Session=three"
                    .to_string()
            )
        );
    }

    #[test]
    fn request_cookie_header_is_reserialized() {
        assert_eq!(
            forwarded_cookie_header(&[
                " first = value ; warpgate-http-session=secret; token=abc== "
            ]),
            Some("first=value; token=abc==".to_string())
        );
    }

    #[test]
    fn request_cookie_header_is_omitted_without_target_cookies() {
        assert_eq!(
            forwarded_cookie_header(&["warpgate-http-session=secret"]),
            None
        );
    }

    #[tokio::test]
    async fn page_over_the_embed_limit_passes_through_unmodified() {
        let mut page = b"<html><head></head><body>".to_vec();
        page.resize(MAX_EMBED_PAGE_BYTES + 1, b'x');
        let chunks: Vec<_> = page
            .chunks(64 * 1024)
            .map(|chunk| Ok::<_, std::io::Error>(chunk.to_vec()))
            .collect();
        let upstream: reqwest::Response = http::Response::builder()
            .header(http::header::CONTENT_TYPE, "text/html")
            .body(reqwest::Body::wrap_stream(futures::stream::iter(chunks)))
            .unwrap()
            .into();

        let mut response: Response = "".into();
        copy_client_response(&upstream, &mut response);
        let (_close_tx, close_rx) = broadcast::channel(1);
        copy_client_body(upstream, &mut response, true, close_rx, None)
            .await
            .unwrap();

        assert_eq!(response.content_type(), Some("text/html"));
        assert_eq!(response.into_body().into_bytes().await.unwrap(), page);
    }

    fn make_options(url: &str) -> TargetHTTPOptions {
        TargetHTTPOptions {
            url: url.to_string(),
            tls: Default::default(),
            headers: Default::default(),
            external_host: None,
        }
    }

    #[tokio::test]
    async fn normal_http_request_sends_exactly_one_target_host() {
        use std::time::Duration;

        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .build()
            .unwrap();

        for configured_host in [
            None,
            Some(("Host", "backend.example.com")),
            Some(("host", "backend.example.com:8443")),
            Some(("hOsT", "Backend.Example.com:8443")),
        ] {
            tokio::time::timeout(Duration::from_secs(10), async {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let authority = listener.local_addr().unwrap().to_string();
                let mut options = make_options(&format!("http://{authority}"));
                if let Some((name, value)) = configured_host {
                    options.headers.insert(name.to_string(), value.to_string());
                }
                let source = Request::builder()
                    .uri("http://gateway.example:8888/resource?q=1".parse().unwrap())
                    .header(http::header::HOST, "gateway.example:8888")
                    .finish();
                let uri = construct_uri(&source, &options, false).unwrap();
                let (authorization, uri) = extract_basic_auth(uri).unwrap();
                assert!(authorization.is_none());
                let request = client.request(source.method().clone(), uri.to_string());
                let request = copy_server_request(&source, request).unwrap();
                let request = rewrite_request(request, &options).unwrap().build().unwrap();
                let hosts = request
                    .headers()
                    .get_all(http::header::HOST)
                    .iter()
                    .map(|value| value.to_str().unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(
                    hosts,
                    configured_host
                        .map(|(_, value)| value)
                        .into_iter()
                        .collect::<Vec<_>>()
                );

                let upstream = async {
                    let (stream, _) = listener.accept().await.unwrap();
                    let mut stream = BufReader::new(stream);
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    assert_eq!(line, "GET /resource?q=1 HTTP/1.1\r\n");
                    let mut hosts = Vec::new();
                    loop {
                        line.clear();
                        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                        if line == "\r\n" {
                            break;
                        }
                        let (name, value) = line.split_once(':').unwrap();
                        if name.eq_ignore_ascii_case("host") {
                            hosts.push(value.trim().to_string());
                        }
                    }
                    stream
                        .get_mut()
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .unwrap();
                    hosts
                };
                let (response, hosts) = tokio::join!(client.execute(request), upstream);
                assert_eq!(response.unwrap().status(), StatusCode::OK);
                let expected = configured_host.map_or(authority.as_str(), |(_, value)| value);
                assert_eq!(hosts, [expected]);
            })
            .await
            .expect("HTTP Host regression test timed out");
        }
    }

    #[test]
    fn rewrite_request_replaces_websocket_host() {
        let mut options = make_options("http://ingress.internal");
        options.headers = std::collections::HashMap::from([(
            "Host".to_string(),
            "backend.example.com".to_string(),
        )]);

        let request = rewrite_request(
            http::Request::builder().header(http::header::HOST, "ingress.internal"),
            &options,
        )
        .unwrap()
        .body(())
        .unwrap();

        let hosts = request
            .headers()
            .get_all(http::header::HOST)
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(hosts, ["backend.example.com"]);
    }

    #[test]
    fn rewrite_response_strips_cookie_domain() {
        let mut resp = poem::Response::builder()
            .header(
                http::header::SET_COOKIE,
                "lsws_uid=abc; HttpOnly; Secure; Path=/; Domain=100.0.0.1",
            )
            .body(());

        let options = make_options("https://100.0.0.1:7080");
        let source_uri = Uri::try_from("https://100.0.0.1:7080/login.php").unwrap();

        rewrite_response(&mut resp, &options, &source_uri).unwrap();

        let cookie_headers: Vec<_> = resp
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();

        assert_eq!(cookie_headers.len(), 1);
        let cookie = Cookie::parse(cookie_headers[0].as_str()).unwrap();
        assert_eq!(cookie.name(), "lsws_uid");
        assert_eq!(cookie.value(), "abc");
        assert_eq!(cookie.domain(), None);
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(cookie.http_only(), Some(true));
        assert_eq!(cookie.secure(), Some(true));
    }

    fn rewrite_cookie(set_cookie: &str) -> Cookie<'static> {
        let mut resp = poem::Response::builder()
            .header(http::header::SET_COOKIE, set_cookie)
            .body(());
        let options = make_options("https://100.0.0.1:7080");
        let source_uri = Uri::try_from("https://100.0.0.1:7080/index.php").unwrap();
        rewrite_response(&mut resp, &options, &source_uri).unwrap();
        let cookie_headers: Vec<_> = resp
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert_eq!(cookie_headers.len(), 1);
        Cookie::parse(cookie_headers[0].clone()).unwrap()
    }

    #[test]
    fn rewrite_response_drops_session_and_unparseable_cookies() {
        let mut resp = poem::Response::builder()
            .header(
                http::header::SET_COOKIE,
                format!("{SESSION_COOKIE_NAME}=planted; Path=/"),
            )
            .header(http::header::SET_COOKIE, "no-equals-sign")
            .header(http::header::SET_COOKIE, "app=1; Path=/")
            .body(());
        let options = make_options("https://100.0.0.1:7080");
        let source_uri = Uri::try_from("https://100.0.0.1:7080/").unwrap();
        rewrite_response(&mut resp, &options, &source_uri).unwrap();
        let cookies: Vec<_> = resp
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .collect();
        assert_eq!(cookies, ["app=1; Path=/"]);
    }

    #[test]
    fn rewrite_response_keeps_past_expiration() {
        // A past-dated deletion cookie would otherwise drop the live session
        // cookie and cause a login loop. https://github.com/warp-tech/warpgate/issues/2112
        let cookie =
            rewrite_cookie("lsws_uid=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(cookie.value(), "deleted");
        assert!(matches!(
            cookie.expires(),
            Some(cookie::Expiration::DateTime(_))
        ));
    }

    #[test]
    fn rewrite_response_removes_future_expiration() {
        // A genuine persistent cookie must keep the expiry the origin set.
        let cookie = rewrite_cookie("lsws_uid=abc; Path=/; Expires=Tue, 01 Jan 2999 00:00:00 GMT");
        assert_eq!(cookie.expires(), None);
    }

    fn strip(pq: &str) -> String {
        strip_warpgate_internal_query_params(&PathAndQuery::from_str(pq).unwrap())
            .unwrap()
            .to_string()
    }

    #[test]
    fn strip_reserved_query_params() {
        assert_eq!(strip("/"), "/");
        assert_eq!(strip("/?a=1&b=2"), "/?a=1&b=2");
        assert_eq!(strip("/?warpgate-target=es"), "/");
        assert_eq!(strip("/search?warpgate-target=es&q=x"), "/search?q=x");
        assert_eq!(strip("/?q=x&warpgate-ticket=abc"), "/?q=x");
        assert_eq!(strip("/?warpgate-target=a&warpgate-ticket=b"), "/");
        assert_eq!(strip("/?warpgate%2Dtarget=a&q=x"), "/?q=x");
    }

    #[test]
    fn strip_keeps_other_query_bytes() {
        assert_eq!(strip("/?eyJhIjoxfQ=="), "/?eyJhIjoxfQ==");
        assert_eq!(strip("/c?eyJ+/w==&warpgate-ticket=t"), "/c?eyJ+/w==");
        assert_eq!(strip("/?a=%20b&c=d+e"), "/?a=%20b&c=d+e");
        assert_eq!(strip("/?flag&x=1"), "/?flag&x=1");
        assert_eq!(strip("/?a=1&&b=2"), "/?a=1&&b=2");
    }
}
