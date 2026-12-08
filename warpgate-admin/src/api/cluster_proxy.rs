//! Cross-node proxy for node-owned resources.
//!
//! An in-progress recording's data, and a live session's handle, exist only on
//! the node that owns the connection. For these to be reachable from other
//! nodes, the requests are proxied between nodes.
//!
//! A URL handler on another node calls [`proxy_or_serve`] (or [`proxy_or_serve_websocket`])
//! after auth. If the resource is on another node, it forwards the request there,
//! otherwise it runs the local serve logic.
//!
//! Cross-node proxy requests are authenticated by the sending node's pinned TLS
//! client certificate (see `warpgate_common_http::cluster_tls`); the receiving
//! side then trusts the identity headers stamped here.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use futures::{StreamExt, TryStreamExt};
use poem::http::header::{CONNECTION, CONTENT_LENGTH, COOKIE, HOST, TRANSFER_ENCODING, UPGRADE};
use poem::http::{HeaderName, StatusCode};
use poem::web::websocket::WebSocket;
use poem::{Body, IntoResponse, Request, Response};
use poem_openapi::types::ParseFromJSON;
use serde::Serialize;
use tokio_tungstenite::{Connector, client_async_tls_with_config, tungstenite};
use warpgate_ca::CLUSTER_TLS_SNI_NAME;
use warpgate_common::helpers::websocket::pump_websocket;
use warpgate_common::http_headers::{is_forwarding_header, may_forward_header};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::logging::get_client_ip;
use warpgate_common_http::{
    AuthenticatedRequestContext, RequestAuthorization, X_WARPGATE_CLUSTER_CLIENT_IP,
    X_WARPGATE_CLUSTER_IDENTITY, X_WARPGATE_CLUSTER_IDENTITY_TOKEN, X_WARPGATE_CLUSTER_NODE,
    is_cluster_peer_request,
};
use warpgate_core::Services;
use warpgate_core::cluster::PeerConnection;
pub use warpgate_core::cluster::{Owner, RemoteNode};

/// Who a forwarded request acts as on the peer.
enum ForwardIdentity<'a> {
    /// An authenticated request: the peer runs it as this user and re-checks
    /// ownership of whatever the path names. Full browser sessions also forward
    /// their cookie so the peer restores verified factors from server storage.
    User(&'a RequestAuthorization),
    /// An in-progress, not-yet-authenticated login: there is no identity to
    /// stamp, and the session cookie is forwarded instead so the peer resolves
    /// the same session and reaches the auth state only it holds.
    PendingLogin,
}

impl ForwardIdentity<'_> {
    fn as_headers(&self) -> Vec<(HeaderName, String)> {
        match self {
            Self::User(auth) => request_authorization_as_forwarded_identity_headers(auth),
            Self::PendingLogin => vec![],
        }
    }

    const fn forwards_cookie(&self) -> bool {
        matches!(
            self,
            Self::PendingLogin
                | Self::User(RequestAuthorization::Session(
                    warpgate_common_http::SessionAuthorization::User { .. }
                ))
        )
    }
}

fn request_authorization_as_forwarded_identity_headers(
    auth: &RequestAuthorization,
) -> Vec<(HeaderName, String)> {
    let Some(user) = auth.as_full_user() else {
        return vec![];
    };
    let mut headers = vec![(
        X_WARPGATE_CLUSTER_IDENTITY.clone(),
        user.user_id().to_string(),
    )];
    if matches!(auth, RequestAuthorization::UserToken { .. }) {
        headers.push((X_WARPGATE_CLUSTER_IDENTITY_TOKEN.clone(), "1".into()));
    }
    headers
}

/// Serve a request with `serve_local`, or if the resource is owned by another
/// node, forward the request there instead.
pub async fn proxy_or_serve<F, Fut, B: Serialize, R: ReparseForwardedResponse>(
    ctx: &AuthenticatedRequestContext,
    req: &Request,
    owner: Owner,
    body: Option<&B>,
    serve_local: F,
) -> poem::Result<R>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = poem::Result<R>>,
{
    proxy_or_serve_as(
        ctx,
        ForwardIdentity::User(&ctx.auth),
        req,
        owner,
        body,
        serve_local,
    )
    .await
}

/// [`proxy_or_serve`] for a login step that has not authenticated yet: the peer
/// is reached as the browser session rather than as a user.
pub async fn proxy_or_serve_pending_login<F, Fut, B: Serialize, R: ReparseForwardedResponse>(
    ctx: &UnauthenticatedRequestContext,
    req: &Request,
    owner: Owner,
    body: Option<&B>,
    serve_local: F,
) -> poem::Result<R>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = poem::Result<R>>,
{
    proxy_or_serve_as(
        ctx,
        ForwardIdentity::PendingLogin,
        req,
        owner,
        body,
        serve_local,
    )
    .await
}

async fn proxy_or_serve_as<F, Fut, B: Serialize, R: ReparseForwardedResponse>(
    ctx: &UnauthenticatedRequestContext,
    identity: ForwardIdentity<'_>,
    req: &Request,
    owner: Owner,
    body: Option<&B>,
    serve_local: F,
) -> poem::Result<R>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = poem::Result<R>>,
{
    match owner {
        Owner::Remote(remote) => {
            let response = forward_http_inner(
                ctx.services(),
                req,
                &path_and_query(req),
                remote,
                identity,
                body.map(|b| serde_json::to_vec(&b))
                    .transpose()
                    .context("serializing body for forwarding")?,
            )
            .await?;

            Ok(R::reparse_forwarded_response(response).await?)
        }
        Owner::Local => serve_local().await,
    }
}

pub async fn proxy_or_serve_websocket<F, Fut>(
    ctx: &AuthenticatedRequestContext,
    req: &Request,
    ws: WebSocket,
    owner: Owner,
    serve_local: F,
) -> poem::Result<Response>
where
    F: FnOnce(WebSocket) -> Fut,
    Fut: Future<Output = poem::Result<Response>>,
{
    match owner {
        Owner::Remote(remote) => forward_websocket(ctx, req, ws, remote).await,
        Owner::Local => serve_local(ws).await,
    }
}

fn reject_second_hop(req: &Request) -> poem::Result<()> {
    if is_cluster_peer_request(req) {
        return Err(poem::Error::from_string(
            "Refusing to forward an already-forwarded cluster request",
            StatusCode::BAD_GATEWAY,
        ));
    }
    Ok(())
}

/// Connect to the first reachable resolved address.
async fn connect_any(
    addrs: &[SocketAddr],
) -> Result<tokio::net::TcpStream, Option<std::io::Error>> {
    let mut last_error = None;
    for addr in addrs {
        match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error)
}

/// Forwards `req` to `owner` as `identity`.
async fn forward_http_inner(
    services: &Services,
    req: &Request,
    path: &str,
    owner: RemoteNode,
    identity: ForwardIdentity<'_>,
    body: Option<Vec<u8>>,
) -> poem::Result<Response> {
    reject_second_hop(req)?;

    let mut headers = poem::http::HeaderMap::new();
    for (name, value) in req.headers() {
        if should_forward(name) || (identity.forwards_cookie() && name == COOKIE) {
            headers.insert(name.clone(), value.clone());
        }
    }

    let mut request = services
        .cluster
        .peer_request(&owner, req.method().clone(), path)
        .await?
        .headers(headers);
    for (name, value) in identity.as_headers() {
        request = request.header(name, value);
    }
    // The peer's TCP peer is this node, so pass on who the client really is.
    if let Some(client_ip) = get_client_ip(req, services).await {
        request = request.header(X_WARPGATE_CLUSTER_CLIENT_IP.clone(), client_ip);
    }
    if let Some(body) = body {
        request = request.body(body);
    }
    let response = request.send().await.map_err(poem::error::BadGateway)?;

    let mut builder = Response::builder().status(response.status());
    for (name, value) in response.headers() {
        if should_forward(name) {
            builder = builder.header(name, value);
        }
    }
    Ok(builder.body(Body::from_bytes_stream(
        response.bytes_stream().map_err(std::io::Error::other),
    )))
}

pub async fn forward_websocket(
    ctx: &AuthenticatedRequestContext,
    req: &Request,
    ws: WebSocket,
    owner: RemoteNode,
) -> poem::Result<Response> {
    reject_second_hop(req)?;
    let cluster = &ctx.services().cluster;
    let PeerConnection { tls, addrs, port } = cluster.peer_connection(&owner).await?;
    let host = format!("{CLUSTER_TLS_SNI_NAME}:{port}");
    let url = format!("wss://{host}{}", path_and_query(req));

    let mut builder = poem::http::Request::builder()
        .uri(&url)
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "websocket")
        .header(poem::http::header::SEC_WEBSOCKET_VERSION, "13")
        .header(
            poem::http::header::SEC_WEBSOCKET_KEY,
            tungstenite::handshake::client::generate_key(),
        )
        .header(HOST, host)
        .header(X_WARPGATE_CLUSTER_NODE.clone(), cluster.node_id.to_string());
    for (name, value) in request_authorization_as_forwarded_identity_headers(&ctx.auth) {
        builder = builder.header(name, value);
    }
    if ForwardIdentity::User(&ctx.auth).forwards_cookie()
        && let Some(cookie) = req.headers().get(COOKIE)
    {
        builder = builder.header(COOKIE, cookie);
    }
    let request = builder.body(()).map_err(poem::error::InternalServerError)?;

    let stream = connect_any(&addrs).await.map_err(|e| {
        poem::error::BadGateway(e.unwrap_or_else(|| std::io::Error::other("no peer address")))
    })?;

    let (peer, _) = client_async_tls_with_config(
        request,
        stream,
        None,
        Some(Connector::Rustls(Arc::new(tls))),
    )
    .await
    .map_err(poem::error::BadGateway)?;

    Ok(ws
        .on_upgrade(move |socket| async move {
            let (peer_sink, peer_source) = peer.split();
            let (client_sink, client_source) = socket.split();
            let identity = |msg| Box::pin(async move { anyhow::Ok(msg) });
            let mut to_client = tokio::spawn(pump_websocket(peer_source, client_sink, identity));
            let mut to_peer = tokio::spawn(pump_websocket(client_source, peer_sink, identity));
            tokio::select! {
                _ = &mut to_client => to_peer.abort(),
                _ = &mut to_peer => to_client.abort(),
            }
        })
        .into_response())
}

fn path_and_query(req: &Request) -> String {
    req.original_uri()
        .path_and_query()
        .map_or_default(|p| p.as_str().to_string())
}

/// Cluster-hop header filter: everything the general proxy deny-list blocks
/// (connection management plus any `x-warpgate-*` credential), plus message
/// framing — the body is re-streamed, so the original framing headers don't
/// apply — and the client's cookies: the peer hop is authorized by the node's
/// TLS identity alone. Forwarding headers pass through so the peer resolves
/// the same external host and scheme as this node would.
fn should_forward(name: &HeaderName) -> bool {
    (may_forward_header(name) || is_forwarding_header(name))
        && name != CONTENT_LENGTH
        && name != TRANSFER_ENCODING
        && name != COOKIE
}

pub trait ReparseForwardedResponse: Sized {
    fn reparse_forwarded_response(
        response: Response,
    ) -> impl Future<Output = poem::Result<Self>> + Send;
}

/// Parses a forwarded response body as a poem-openapi object, which have no
/// serde impls of their own.
pub async fn parse_forwarded_body<T: ParseFromJSON>(response: Response) -> poem::Result<T> {
    let bytes = response
        .into_body()
        .into_bytes()
        .await
        .map_err(poem::error::InternalServerError)?;
    let value = serde_json::from_slice(&bytes).map_err(poem::error::InternalServerError)?;
    T::parse_from_json(Some(value))
        .map_err(|e| poem::Error::from_string(e.into_message(), StatusCode::INTERNAL_SERVER_ERROR))
}

/// A peer response outside the endpoint's own set of outcomes, surfaced with the
/// peer's status and body rather than parsed as one of them.
pub async fn forwarded_error(response: Response) -> poem::Error {
    let status = response.status();
    let body = response.into_body().into_string().await.unwrap_or_default();
    poem::Error::from_string(body, status)
}

impl ReparseForwardedResponse for Response {
    async fn reparse_forwarded_response(response: Response) -> poem::Result<Self> {
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_common_http::auth::SessionAuthorization;
    use warpgate_common_http::{
        RequestAuthorization, X_WARPGATE_CLUSTER_IDENTITY, X_WARPGATE_CLUSTER_IDENTITY_TOKEN,
    };

    use super::request_authorization_as_forwarded_identity_headers as headers;

    #[test]
    fn only_browser_auth_forwards_server_session_evidence() {
        use super::ForwardIdentity;
        let session = RequestAuthorization::Session(SessionAuthorization::User {
            user_id: UserId(Uuid::nil()),
            username: "alice".into(),
            verified_credential_kinds: [warpgate_common::auth::CredentialKind::Totp]
                .into_iter()
                .collect(),
        });
        assert!(ForwardIdentity::User(&session).forwards_cookie());
        assert_eq!(headers(&session).len(), 1);
        let token = RequestAuthorization::UserToken {
            user_id: UserId(Uuid::nil()),
            username: "alice".into(),
        };
        assert!(!ForwardIdentity::User(&token).forwards_cookie());
        assert!(ForwardIdentity::PendingLogin.forwards_cookie());
        assert!(!super::should_forward(&poem::http::header::COOKIE));
        assert!(!super::should_forward(
            &poem::http::HeaderName::from_static("x-warpgate-verified-factors")
        ));
    }

    #[test]
    fn forwarded_identity_keeps_the_token_marker() {
        let names = |auth| -> Vec<_> { headers(&auth).into_iter().map(|(name, _)| name).collect() };

        let session = RequestAuthorization::Session(SessionAuthorization::User {
            user_id: UserId(Uuid::nil()),
            username: "alice".into(),
            verified_credential_kinds: Default::default(),
        });
        assert_eq!(names(session), [X_WARPGATE_CLUSTER_IDENTITY.clone()]);

        let token = RequestAuthorization::UserToken {
            user_id: UserId(Uuid::nil()),
            username: "alice".into(),
        };
        assert_eq!(
            names(token),
            [
                X_WARPGATE_CLUSTER_IDENTITY.clone(),
                X_WARPGATE_CLUSTER_IDENTITY_TOKEN.clone()
            ]
        );

        assert!(names(RequestAuthorization::AdminToken).is_empty());
    }
}
