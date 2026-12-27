use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use base64::Engine;
use futures::{StreamExt, TryStreamExt};
use poem::web::Data;
use poem::web::websocket::{WebSocket, WebSocketStream};
use poem::{Body, IntoResponse, Request, Response, handler};
use reqwest_websocket::Upgrade;
use serde::Deserialize;
use tokio::sync::{Mutex, mpsc};
use tokio_tungstenite::tungstenite;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, error, warn};
use url::Url;
use warpgate_common::helpers::websocket::pump_websocket;
use warpgate_common::http_headers::may_forward_header;
use warpgate_common::{KubernetesImpersonation, TargetKubernetesOptions, UserId, WarpgateError};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::logging::{
    get_client_ip, log_request_error, log_request_result, span_for_request,
};
use warpgate_common_http::{
    UpstreamBody, buffer_response, is_same_authority_location, passthrough_accept_encoding,
    read_body_limited_with_timeout,
};
use warpgate_core::logging::KubernetesAuditSubject;
use warpgate_core::recordings::{TerminalRecorder, TerminalRecordingStreamId};
use warpgate_core::{Services, WarpgateServerHandle};
use warpgate_db_entities::UserRoleAssignment;

use crate::audit::{
    PendingRun, StreamOperation, classify_node_run, classify_pod_write, classify_stream,
};
use crate::correlator::{
    KubernetesTargetSession, RequestCorrelator, SessionTarget, correlated_authorization,
};
use crate::recording::{decode_response_body_for_recording, omits_recorded_bodies};
use crate::server::UpstreamClientCache;
use crate::server::auth::{
    KubernetesIdentity, authenticate_kubernetes_user, create_authenticated_client,
    resolve_kubernetes_target, unauthorized,
};

/// The kube-apiserver's hardcoded cap on a write request body (twice etcd's
/// 1.5 MiB request limit). The apiserver does not apply it to `.../proxy`
/// subresources; this does.
const MAX_REQUEST_BODY_BYTES: usize = 3 * 1024 * 1024;

/// Responses up to this size are buffered. Larger ones are streamed and
/// recorded without their body. The limit equals [`MAX_REQUEST_BODY_BYTES`]
/// because a write usually returns the object it was sent. It applies to the
/// body as received, which may be gzip-encoded: responses are not decoded on
/// their way to the client. A recording stores the decoded body only if that
/// also fits the limit.
const MAX_BUFFERED_RESPONSE_BYTES: usize = 3 * 1024 * 1024;

fn is_impersonation_header(name: &str) -> bool {
    name.to_ascii_lowercase().starts_with("impersonate-")
}

/// Groups to impersonate along with the user. They come from all of the user's
/// active roles, including roles without access to this target. The cluster's
/// RBAC decides what each group may do
async fn impersonated_groups(
    services: &Services,
    mode: KubernetesImpersonation,
    user_id: UserId,
) -> Result<BTreeSet<String>, WarpgateError> {
    let roles = || UserRoleAssignment::Entity::active_roles_with_sso_groups(&services.db, user_id);
    Ok(match mode {
        KubernetesImpersonation::Off
        | KubernetesImpersonation::AllowAll
        | KubernetesImpersonation::WarpgateUsername => BTreeSet::new(),
        KubernetesImpersonation::WarpgateUsernameAndRoles => {
            roles().await?.into_iter().map(|(name, _)| name).collect()
        }
        KubernetesImpersonation::WarpgateUsernameAndSsoGroups => roles()
            .await?
            .into_iter()
            .flat_map(|(_, groups)| groups)
            .collect(),
    })
}

/// A user or group name as an impersonation header value. A name that cannot
/// be sent unchanged fails the whole request. Dropping only its header would
/// send the request with fewer groups, or as the target credential
fn impersonated_name(name: &str) -> Result<http::HeaderValue, WarpgateError> {
    let refused = || WarpgateError::ImpersonationRefused(name.to_owned());
    // `system:` names, such as `system:masters`, belong to the cluster.
    // Neither Warpgate nor an identity provider may grant them. An HTTP/1.1
    // server trims spaces and tabs from header values. A padded name would
    // pass this check and arrive at the cluster as a different name
    let padding = [' ', '\t'];
    if name.is_empty()
        || name.starts_with(padding)
        || name.ends_with(padding)
        || name.starts_with("system:")
    {
        return Err(refused());
    }
    // `from_str` would reject non-ASCII names, which the cluster accepts as
    // UTF-8
    http::HeaderValue::from_bytes(name.as_bytes()).map_err(|_| refused())
}

/// The `Impersonate-*` headers to send upstream. No other path may carry one
/// to the cluster.
fn upstream_impersonation_headers(
    mode: KubernetesImpersonation,
    client_headers: &http::HeaderMap,
    username: &str,
    groups: &BTreeSet<String>,
) -> Result<http::HeaderMap, WarpgateError> {
    let mut headers = http::HeaderMap::new();
    match mode {
        KubernetesImpersonation::Off => {}
        KubernetesImpersonation::AllowAll => {
            for (name, value) in client_headers {
                if is_impersonation_header(name.as_str()) {
                    headers.append(name.clone(), value.clone());
                }
            }
        }
        KubernetesImpersonation::WarpgateUsername => {
            headers.insert("impersonate-user", impersonated_name(username)?);
        }
        KubernetesImpersonation::WarpgateUsernameAndRoles
        | KubernetesImpersonation::WarpgateUsernameAndSsoGroups => {
            headers.insert("impersonate-user", impersonated_name(username)?);
            for group in groups {
                headers.append("impersonate-group", impersonated_name(group)?);
            }
        }
    }
    Ok(headers)
}

/// One entry per header name, repeated values comma-joined: the form headers
/// take in a recording and in an audit event.
fn combined_header_values<C: FromIterator<(String, String)>>(headers: &http::HeaderMap) -> C {
    headers
        .keys()
        .map(|name| {
            let values = headers
                .get_all(name)
                .iter()
                .map(|value| String::from_utf8_lossy(value.as_bytes()))
                .collect::<Vec<_>>()
                .join(", ");
            (name.to_string(), values)
        })
        .collect()
}

/// Copy of `headers` without the ones whose values are secrets, for recording
/// and logging.
fn redact_headers(headers: &http::HeaderMap) -> http::HeaderMap {
    let mut redacted = headers.clone();
    redacted.remove(http::header::AUTHORIZATION);
    redacted.remove(http::header::COOKIE);
    redacted
}

fn is_request_header_auth_header(name: &http::HeaderName) -> bool {
    name.as_str().starts_with("x-remote-")
}

/// The client's headers that may go upstream. `Impersonate-*` is never among
/// them: see [`upstream_impersonation_headers`].
fn forwardable_request_headers(client_headers: &http::HeaderMap) -> http::HeaderMap {
    let mut headers = http::HeaderMap::new();
    for (name, value) in client_headers {
        if is_impersonation_header(name.as_str()) || is_request_header_auth_header(name) {
            continue;
        }
        // Still forward Accept-Encoding to allow for chunked encoding
        if !may_forward_header(name) && name != http::header::ACCEPT_ENCODING {
            continue;
        }
        let mut value = value.clone();
        if name == http::header::ACCEPT
            && let Ok(accept) = value.to_str()
        {
            let accept = accept
                .split(',')
                .map(str::trim)
                .filter(|s| *s != "application/vnd.kubernetes.protobuf") // cannot parse protobuf yet
                .collect::<Vec<_>>()
                .join(", ");
            if let Ok(accept) = http::HeaderValue::from_str(&accept) {
                value = accept;
            }
        }
        headers.append(name.clone(), value);
    }
    headers
}

/// Whether a pump failure only means a peer had already gone: a client killed
/// mid-stream drops its TCP connection without a websocket close (how a
/// `kubectl port-forward` ordinarily ends), and the close handshake itself can
/// leave one direction writing into the socket the other has just closed.
/// Neither is an error an operator needs to see.
///
/// `tungstenite`'s `AlreadyClosed` / `ConnectionClosed` are matched on text:
/// poem stringifies them into `io::Error::other` on the server side, and the
/// client side's `tungstenite` is a different version from the one this crate
/// links, so a `downcast_ref` would never match either.
fn is_peer_gone(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        if let Some(io_error) = cause.downcast_ref::<std::io::Error>() {
            return matches!(
                io_error.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    // rustls reports a peer that vanished without a TLS
                    // close_notify as an unexpected EOF.
                    | std::io::ErrorKind::UnexpectedEof
            );
        }
        let text = cause.to_string();
        text.contains("Trying to work with closed connection")
            || text.contains("Connection closed normally")
    })
}

fn construct_target_url(
    req: &Request,
    api_path: &str,
    k8s_options: &TargetKubernetesOptions,
) -> Result<Url> {
    let query = req.uri().query().unwrap_or("");

    Ok(Url::parse(&if query.is_empty() {
        format!("{}{}", k8s_options.cluster_url, api_path)
    } else {
        format!("{}{}?{}", k8s_options.cluster_url, api_path, query)
    })?)
}

/// A request that has joined its session, with what the plain and the
/// websocket handler both need to proxy it
struct AdmittedRequest<'a> {
    req: &'a Request,
    /// The path exactly as the API server will see it
    api_path: &'a str,
    /// A borrow, so a handler cannot move the session into a response stream.
    /// That would keep its API recording open until the stream ends
    session: &'a KubernetesTargetSession,
    target: &'a SessionTarget,
    audit_subject: &'a KubernetesAuditSubject,
    /// The `Impersonate-*` headers to send upstream
    impersonation: http::HeaderMap,
    services: &'a Services,
    closed: CancellationToken,
    handle: Arc<Mutex<WarpgateServerHandle>>,
}

#[handler]
#[allow(clippy::too_many_arguments)]
pub async fn handle_api_request(
    ws: Option<WebSocket>,
    req: &Request,
    body: Body,
    correlator: Data<&Arc<Mutex<RequestCorrelator>>>,
    upstream_clients: Data<&UpstreamClientCache>,
    ctx: Data<&UnauthenticatedRequestContext>,
) -> Result<Response, poem::Error> {
    debug!(
        full_uri = %req.uri(),
        "Handling Kubernetes API request"
    );

    // Authenticate the transport credential on every request (cheap; also enforces
    // account status). Authorization — the credential policy / web approval — is
    // resolved once per correlated session and reused, so a single `kubectl`
    // command's fan-out of requests only prompts for approval once.
    let identity = authenticate_kubernetes_user(req, ctx.services()).await?;
    // The target is resolved on every request. A session lasts up to
    // `session_max_age`, and a rename or an edited credential or URL must
    // apply to its next request
    let (target, path) = match &identity {
        // Ticket credentials select the target; the entire URI belongs to the
        // upstream API, including discovery endpoints such as /api and /version.
        KubernetesIdentity::Ticket(ticket) => (
            ticket.target().clone(),
            req.uri().path().trim_start_matches('/').to_owned(),
        ),
        KubernetesIdentity::User { .. } => {
            let (target_name, path) = named_target_path(req.uri().path())?;
            let target = resolve_kubernetes_target(ctx.services(), &target_name).await?;
            (target, path)
        }
    };

    // The path exactly as the API server will see it. The url crate resolves
    // `.` and `..` segments, so a request cannot name one pod to the audit
    // classifier and another to the cluster; the classifiers and the upstream
    // URL are all built from this one value.
    let api_path = Url::parse(&format!("http://localhost/{path}"))
        .map_err(poem::error::BadRequest)?
        .path()
        .to_owned();

    let (handle, admitted, closed) =
        correlated_authorization(correlator.0, req, identity, &target, ctx.services()).await?;
    // Close may have arrived after the correlator lookup.
    if closed.is_cancelled() {
        return Err(unauthorized());
    }

    let user_session_id = handle.lock().await.user_session_id();
    let log_span = span_for_request(
        req,
        ctx.services(),
        Some(user_session_id),
        Some(admitted.user_info().username.as_str()),
    )
    .await;

    async {
        let response = async {
            let target = admitted.target_for_request(target)?;

            let mode = target.options().impersonation;
            let groups = impersonated_groups(ctx.services(), mode, admitted.user_info().id).await?;
            let impersonation = upstream_impersonation_headers(
                mode,
                req.headers(),
                &admitted.user_info().username,
                &groups,
            )?;
            // Built once per request and handed to both branches, so every
            // Kubernetes audit event names the same actor, session and target.
            // The *user* session id is the one the log layer keys entries by —
            // recordings key off the target session id instead, and the two
            // must not be confused.
            let audit_subject = KubernetesAuditSubject {
                session_id: user_session_id.0,
                user_id: admitted.user_info().id,
                username: admitted.user_info().username.clone(),
                target_id: target.id,
                target_name: target.name.clone(),
                impersonation: (!impersonation.is_empty())
                    .then(|| {
                        serde_json::to_string(&combined_header_values::<BTreeMap<_, _>>(
                            &impersonation,
                        ))
                    })
                    .transpose()
                    .map_err(poem::error::InternalServerError)?,
            };

            let request = AdmittedRequest {
                req,
                api_path: &api_path,
                session: &admitted,
                target: &target,
                audit_subject: &audit_subject,
                impersonation,
                services: ctx.services(),
                closed,
                handle,
            };

            if let Some(ws) = ws {
                _handle_websocket_request_inner(request, ws)
                    .await
                    .map(IntoResponse::into_response)
                    .map_err(poem::Error::from)
            } else {
                // Not `.context(...)`: that converts the `WarpgateError` to an
                // `anyhow::Error`, which poem renders through `Display` instead
                // of `as_response()`.
                _handle_normal_request_inner(request, body, upstream_clients.0)
                    .await
                    .map(IntoResponse::into_response)
                    .map_err(|error| match error {
                        // Closed mid-request: the caller is no longer authorized.
                        WarpgateError::UserSessionEnded => unauthorized(),
                        error => poem::Error::from(error),
                    })
            }
        }
        .await;

        let client_ip = get_client_ip(req, ctx.services()).await;
        let response = response.inspect_err(|e| {
            log_request_error(req.method(), req.original_uri(), client_ip.as_deref(), e);
        })?;

        log_request_result(
            req.method(),
            req.original_uri(),
            client_ip.as_deref(),
            response.status(),
        );

        Ok(response)
    }
    .instrument(log_span)
    .await
}

/// Normal credentials retain the /<target>/<api-path> route. Decode only the
/// target selector; upstream paths must keep their original escaping.
fn named_target_path(path: &str) -> poem::Result<(String, String)> {
    let (target, path) = path
        .strip_prefix('/')
        .and_then(|p| p.split_once('/'))
        .filter(|(target, _)| !target.is_empty())
        .ok_or_else(|| poem::Error::from_status(poem::http::StatusCode::NOT_FOUND))?;
    let target = percent_encoding::percent_decode_str(target)
        .decode_utf8()
        .map_err(|_| poem::Error::from_status(poem::http::StatusCode::BAD_REQUEST))?;
    Ok((target.into_owned(), path.to_owned()))
}

/// Ends `upstream` with an error once the session closes, so the client sees a
/// truncated body rather than a clean end. Holds the session handle so the
/// session stays open for as long as the stream does, even past its correlator
/// entry.
fn end_on_close<S>(
    upstream: S,
    closed: CancellationToken,
    handle: Arc<Mutex<WarpgateServerHandle>>,
) -> impl futures::Stream<Item = std::io::Result<bytes::Bytes>> + Send + 'static
where
    S: futures::Stream<Item = std::io::Result<bytes::Bytes>> + Unpin + Send + 'static,
{
    futures::stream::unfold(Some((upstream, closed, handle)), |state| async move {
        let (mut upstream, closed, handle) = state?;
        // Close first: a stream that is always ready must not starve it.
        tokio::select! {
            biased;
            () = closed.cancelled() => Some((
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "session closed",
                )),
                None,
            )),
            item = upstream.next() => {
                item.map(|item| (item, Some((upstream, closed, handle))))
            }
        }
    })
}

/// Copies upstream response headers onto a poem response builder.
/// Shared by the normal request path and a websocket upgrade the API server
/// refused, so both forward an upstream response the same way.
///
/// A `Location` to another authority is dropped. client-go follows redirects
/// and re-sends its Warpgate bearer token to the new host
fn copy_response_headers(
    mut builder: poem::ResponseBuilder,
    headers: &http::HeaderMap,
) -> poem::ResponseBuilder {
    for (name, value) in headers {
        if name == http::header::LOCATION && !is_same_authority_location(value.as_bytes()) {
            warn!(location = ?value, "Dropping cross-authority redirect from upstream Kubernetes API");
            continue;
        }
        if let Ok(poem_name) = poem::http::HeaderName::from_bytes(name.as_str().as_bytes())
            && let Ok(poem_value) = poem::http::HeaderValue::from_bytes(value.as_bytes())
        {
            builder = builder.header(poem_name, poem_value);
        }
    }
    builder
}

/// Streams chunked, watch and follow responses as they arrive and buffers the
/// rest up to [`MAX_BUFFERED_RESPONSE_BYTES`]. A write's response is buffered
/// even if it is chunked, and reading it ignores `closed`, so a close can't
/// truncate a response that fits in the buffer.
async fn take_response_body(
    response: reqwest::Response,
    is_write: bool,
    query: Option<&str>,
    closed: &CancellationToken,
) -> Result<UpstreamBody, WarpgateError> {
    let is_chunked = response
        .headers()
        .get(http::header::TRANSFER_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("chunked"));

    // watch: used by kubectl to await changes
    // follow: used by kubectl logs
    let is_streaming_response = query.is_some_and(|q| {
        url::form_urlencoded::parse(q.as_bytes())
            .any(|(k, v)| (k == "watch" || k == "follow") && crate::audit::parse_bool(&v))
    });

    if !is_write && (is_chunked || is_streaming_response) {
        return Ok(UpstreamBody::Streamed(response.bytes_stream().boxed()));
    }

    let read = buffer_response(response, MAX_BUFFERED_RESPONSE_BYTES);
    Ok(if is_write {
        read.await
    } else {
        closed
            .run_until_cancelled(read)
            .await
            .ok_or(WarpgateError::UserSessionEnded)?
    }
    .context("reading kubernetes response")?)
}

async fn _handle_normal_request_inner(
    request: AdmittedRequest<'_>,
    body: Body,
    upstream_clients: &UpstreamClientCache,
) -> Result<Response, WarpgateError> {
    let AdmittedRequest {
        req,
        api_path,
        session,
        target,
        audit_subject,
        impersonation,
        services,
        closed,
        handle,
    } = request;
    let k8s_options = target.options();
    let target_id = target.id;
    let client = upstream_clients
        .get_or_build(&target_id, k8s_options, || async {
            create_authenticated_client(k8s_options, services, false)
                .await?
                .build()
                .context("building reqwest client")
        })
        .await?;

    debug!(
        "Target Kubernetes options: cluster_url={}, auth={:?}",
        k8s_options.cluster_url,
        match &k8s_options.auth {
            warpgate_common::KubernetesTargetAuth::Token(_) => "Token",
            warpgate_common::KubernetesTargetAuth::Certificate(_) => "Certificate",
            warpgate_common::KubernetesTargetAuth::IamRole(_) => "IamRole",
        }
    );

    let method = req.method().as_str();
    // Construct the full URL to the Kubernetes API server (without target prefix)
    let full_url =
        construct_target_url(req, api_path, k8s_options).context("constructing target URL")?;

    let headers = forwardable_request_headers(req.headers());

    // Bearer tokens and cookies must not be persisted to a recording or emitted
    // to a log line; this redacted view is used for both. It includes the
    // impersonation headers sent upstream.
    let mut redacted_headers: HashMap<String, String> =
        combined_header_values(&redact_headers(&headers));
    redacted_headers.extend(combined_header_values::<Vec<_>>(&impersonation));

    // Cancel slow uploads when the session closes.
    let body_bytes = closed
        .run_until_cancelled(read_body_limited_with_timeout(
            req.headers(),
            body,
            MAX_REQUEST_BODY_BYTES,
        ))
        .await
        .ok_or(WarpgateError::UserSessionEnded)??;

    // Forward request to Kubernetes API
    let mut request_builder = client.request(
        http::Method::from_bytes(method.as_bytes()).context("request method")?,
        full_url.clone(),
    );

    // Host and Content-Length are set by reqwest, Authorization by the
    // client's target credential, and Accept-Encoding below.
    let mut upstream_headers = headers;
    for name in [
        http::header::HOST,
        http::header::CONTENT_LENGTH,
        http::header::CONNECTION,
        http::header::TRANSFER_ENCODING,
        http::header::AUTHORIZATION,
        http::header::ACCEPT_ENCODING,
    ] {
        upstream_headers.remove(name);
    }
    debug!(
        filtered_headers = ?redact_headers(&upstream_headers),
        "Headers being sent to upstream Kubernetes API"
    );
    request_builder = request_builder.headers(upstream_headers);
    request_builder = request_builder.headers(impersonation);
    request_builder = request_builder.header(
        http::header::ACCEPT_ENCODING,
        passthrough_accept_encoding(req.headers()),
    );

    if !body_bytes.is_empty() {
        request_builder = request_builder.body(body_bytes.clone());
    }

    // Debug logging for upstream request
    debug!(
        method = method,
        url = %full_url,
        headers = ?redacted_headers,
        body_size = body_bytes.len(),
        "Sending request to upstream Kubernetes API"
    );

    // A write that reached the cluster runs to completion across a close, so
    // the client learns whether it was applied and an audited one keeps its
    // event. A close before dispatch still refuses it.
    let is_write = !req.method().is_safe();
    if is_write && closed.is_cancelled() {
        return Err(WarpgateError::UserSessionEnded);
    }

    // A kubelet `/run` must be audited once it is sent, even if no answer
    // arrives, so the guard is created before the send.
    let pending_run = classify_node_run(method, api_path, req.uri().query())
        .map(|run| PendingRun::new(run, audit_subject));

    let sent = if is_write {
        request_builder.send().await
    } else {
        closed
            .run_until_cancelled(request_builder.send())
            .await
            .ok_or(WarpgateError::UserSessionEnded)?
    };

    // Audit before a response read error aborts this task.
    if let Some(write) = classify_pod_write(method, api_path, req.uri().query()) {
        let content_type = req
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        let status = sent.as_ref().ok().map(|r| r.status().as_u16());
        for event in write
            .read(content_type, &body_bytes)
            .audit_events(audit_subject, status)
        {
            event.emit();
        }
    }

    let response = sent?;
    let status = response.status();
    let response_headers = response.headers().clone();

    if let Some(run) = pending_run {
        run.answered(status.as_u16());
    }

    // The cached client's credential may have been rotated or expired upstream;
    // build a fresh one for the next request.
    if status == http::StatusCode::UNAUTHORIZED {
        upstream_clients.remove(&target_id);
    }

    debug!(
        method = method,
        url = %full_url,
        status = %status,
        response_headers = ?response_headers,
        "Received response from upstream Kubernetes API"
    );

    // A streamed body is recorded as empty.
    let (response_body, body_for_recording) =
        match take_response_body(response, is_write, req.uri().query(), &closed).await? {
            UpstreamBody::Buffered(bytes) => (Body::from_bytes(bytes.clone()), bytes),
            UpstreamBody::Streamed(upstream) => (
                Body::from_bytes_stream(end_on_close(
                    upstream.map_err(std::io::Error::other),
                    closed,
                    handle,
                )),
                bytes::Bytes::new(),
            ),
        };

    session
        .record_api(&services.recordings, async |recorder| {
            let (request_body, response_body) = if omits_recorded_bodies(api_path) {
                (&[][..], bytes::Bytes::new())
            } else {
                (
                    body_bytes.as_ref(),
                    decode_response_body_for_recording(
                        response_headers.get(http::header::CONTENT_ENCODING),
                        &body_for_recording,
                        MAX_BUFFERED_RESPONSE_BYTES,
                    ),
                )
            };
            recorder
                .record_response(
                    method,
                    full_url.as_ref(),
                    redacted_headers,
                    request_body,
                    status.as_u16(),
                    &response_body,
                )
                .await
        })
        .await;

    let poem_response =
        copy_response_headers(Response::builder().status(status), &response_headers);

    Ok(poem_response.body(response_body))
}

async fn run_websocket_recording(recorder: TerminalRecorder, mut rx: mpsc::Receiver<Vec<u8>>) {
    while let Some(data) = rx.recv().await {
        if data.is_empty() {
            continue;
        }
        #[allow(clippy::indexing_slicing, reason = "length checked")]
        let msg_type = data[0];
        #[allow(clippy::indexing_slicing, reason = "length checked")]
        let data = data[1..].to_vec();

        let result = match msg_type {
            // stdin, stdout, stderr
            0..=2 => {
                recorder
                    .write(
                        TerminalRecordingStreamId::from_usual_fd_number(msg_type)
                            .unwrap_or_default(),
                        &data,
                    )
                    .await
            }
            4 => {
                #[derive(Deserialize)]
                struct ResizeData {
                    #[serde(rename = "Width")]
                    width: u32,
                    #[serde(rename = "Height")]
                    height: u32,
                }
                if let Ok(resize_data) = serde_json::from_slice::<ResizeData>(&data) {
                    recorder
                        .write_pty_resize(resize_data.width, resize_data.height)
                        .await
                } else {
                    continue;
                }
            }
            _ => continue,
        };
        if let Err(e) = result {
            error!("Failed to write recording item: {}", e);
        }
    }
}

async fn _handle_websocket_request_inner(
    request: AdmittedRequest<'_>,
    ws: WebSocket,
) -> anyhow::Result<impl IntoResponse> {
    let AdmittedRequest {
        req,
        api_path,
        session,
        target,
        audit_subject,
        impersonation,
        services,
        closed,
        handle,
    } = request;
    let k8s_options = target.options();
    let full_url = construct_target_url(req, api_path, k8s_options)?;

    let client = create_authenticated_client(k8s_options, services, true)
        .await?
        .build()?;

    // Classified independently of recording: an audit trail must not depend on
    // whether session recording happens to be switched on.
    let operation = classify_stream(api_path, req.uri().query());

    let (recorder_tx, recorder_rx) = mpsc::channel::<Vec<u8>>(1000);
    if let Some(metadata) = operation
        .as_ref()
        .and_then(StreamOperation::recording_metadata)
    {
        match services
            .recordings
            .start::<TerminalRecorder, _>(&session.id(), metadata)
            .await
        {
            Err(e) => {
                error!("Failed to start recording: {}", e);
            }
            Ok(Some(recorder)) => {
                tokio::spawn(run_websocket_recording(recorder, recorder_rx));
            }
            Ok(None) => {}
        }
    }

    let ws_protocols = requested_websocket_protocols(req.headers());
    let upstream_request = client.get(full_url).headers(impersonation);

    // Poem commits downstream protocol headers at on_upgrade, so negotiate
    // upstream first. Audit 101 before validation: the cluster's stream has
    // already started even if its handshake is invalid.
    let connection = tokio::select! {
        biased;
        () = closed.cancelled() => bail!("Session closed while upgrading the Kubernetes websocket"),
        result = connect_upstream_websocket(upstream_request, &ws_protocols, || {
            if let Some(operation) = &operation {
                operation.audit_event(audit_subject).emit();
            }
        }) => result,
    };
    let (client_socket, selected_protocol) = match connection {
        Ok(UpstreamWebsocket::Established { socket, protocol }) => (socket, protocol),
        // Audit, then forward the cluster's refusal.
        Ok(UpstreamWebsocket::Rejected(response)) => {
            if let Some(operation) = &operation {
                operation
                    .rejection_event(audit_subject, response.status().as_u16())
                    .emit();
            }
            let mut response = forward_rejected_upstream_response(response);
            let body = Box::pin(response.take_body().into_bytes_stream());
            response.set_body(Body::from_bytes_stream(end_on_close(body, closed, handle)));
            return Ok(response);
        }
        // Transport or invalid-handshake failures have no response to forward.
        Err(error) => {
            error!("Kubernetes API websocket connection failed: {error:#}");
            return Ok(poem::Error::from_string(
                "Kubernetes API websocket connection failed",
                http::StatusCode::BAD_GATEWAY,
            )
            .into_response());
        }
    };

    let base64_framing = selected_protocol
        .as_deref()
        .is_some_and(is_base64_subprotocol);

    // Poem requires a Sync callback; the socket is Send and consumed once.
    let client_socket = std::sync::Mutex::new(client_socket);

    let ws_handler_inner = move |socket: WebSocketStream| async move {
        let client_socket = client_socket
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _session_handle = handle;
        let (client_sink, client_source) = client_socket.split();
        let (server_sink, server_source) = socket.split();

        let server_to_client = {
            let recorder_tx = recorder_tx.clone();
            pump_websocket(server_source, client_sink, move |msg| {
                let recorder_tx = recorder_tx.clone();
                async move {
                    tracing::debug!("Server: {:?}", msg);
                    if let Some(frame) = channel_frame(&msg, base64_framing) {
                        let _ = recorder_tx.send(frame).await;
                    }
                    anyhow::Ok(msg)
                }
            })
        };

        let client_to_server = pump_websocket(client_source, server_sink, move |msg| {
            let recorder_tx = recorder_tx.clone();
            async move {
                tracing::debug!("Client: {:?}", msg);
                if let Some(frame) = channel_frame(&msg, base64_framing) {
                    let _ = recorder_tx.send(frame).await;
                }
                anyhow::Ok(msg)
            }
        });

        // Whichever direction ends first takes the stream down; the other is
        // dropped rather than left to fail writing into the closed socket. A
        // session close (admin close, or a user's deletion) takes the stream
        // down the same way, so a long-lived `exec`/`attach`/`port-forward`
        // cannot outlive the access that opened it.
        let result = tokio::select! {
            biased;
            () = closed.cancelled() => Ok(()),
            result = server_to_client => result,
            result = client_to_server => result,
        };
        match result {
            Err(error) if is_peer_gone(&error) => debug!("Websocket peer gone: {error:#}"),
            result => result?,
        }
        debug!("Closing Websocket stream");
        Ok::<(), anyhow::Error>(())
    };

    // poem drives the upgraded stream after this handler has returned, so the
    // request span is carried over explicitly; the database log layer keeps
    // only events that fall under a session span.
    let span = tracing::Span::current();

    // Echo the API server's selection, which the library checked was offered.
    let ws = match selected_protocol {
        Some(protocol) => ws.protocols(vec![protocol]),
        None => ws,
    };

    Ok(ws
        .on_upgrade(move |socket| {
            async move {
                if let Err(error) = ws_handler_inner(socket).await {
                    error!("Websocket handling error: {error:?}");
                }
            }
            .instrument(span)
        })
        .into_response())
}

/// Kubernetes can send an empty protocol header when the client offered none.
/// Adapt only that response; reqwest-websocket still owns handshake validation.
struct KubernetesWebsocketRequest(reqwest::RequestBuilder);

impl reqwest_websocket::RequestBuilder for KubernetesWebsocketRequest {
    type Client = KubernetesWebsocketClient;

    fn build_split(
        self,
    ) -> (
        Self::Client,
        Result<reqwest::Request, reqwest_websocket::Error>,
    ) {
        let (client, request) = self.0.build_split();
        (
            KubernetesWebsocketClient(client),
            request.map_err(Into::into),
        )
    }
}

struct KubernetesWebsocketClient(reqwest::Client);

impl reqwest_websocket::Client for KubernetesWebsocketClient {
    async fn execute(
        &self,
        request: reqwest::Request,
    ) -> Result<reqwest::Response, reqwest_websocket::Error> {
        let offered_protocol = request
            .headers()
            .contains_key(http::header::SEC_WEBSOCKET_PROTOCOL);
        let mut response = self.0.execute(request).await?;
        if !offered_protocol && response.status() == http::StatusCode::SWITCHING_PROTOCOLS {
            let mut protocols = response
                .headers()
                .get_all(http::header::SEC_WEBSOCKET_PROTOCOL)
                .iter();
            let single_empty = protocols
                .next()
                .is_some_and(|value| value.as_bytes().is_empty())
                && protocols.next().is_none();
            if single_empty {
                response
                    .headers_mut()
                    .remove(http::header::SEC_WEBSOCKET_PROTOCOL);
            }
        }
        Ok(response)
    }
}

enum UpstreamWebsocket {
    // Box the socket to keep the enum small.
    Established {
        socket: Box<reqwest_websocket::WebSocket>,
        protocol: Option<String>,
    },
    Rejected(reqwest::Response),
}

fn forward_rejected_upstream_response(response: reqwest::Response) -> Response {
    let status = response.status();
    // Poem sets the transfer encoding for the streamed body.
    let mut headers = response.headers().clone();
    headers.remove(http::header::TRANSFER_ENCODING);
    let body = response.bytes_stream().map_err(std::io::Error::other);

    copy_response_headers(Response::builder().status(status), &headers)
        .body(Body::from_bytes_stream(body))
}

/// Connect before replying downstream so both sides use the selected protocol.
/// Audit a 101 before validation: the cluster has already started the stream.
async fn connect_upstream_websocket(
    request: reqwest::RequestBuilder,
    protocols: &[String],
    on_switching_protocols: impl FnOnce(),
) -> anyhow::Result<UpstreamWebsocket> {
    let response = KubernetesWebsocketRequest(request)
        .upgrade()
        .protocols(protocols.to_vec())
        .send()
        .await
        .context("sending websocket request to Kubernetes API")?;
    if response.status() != http::StatusCode::SWITCHING_PROTOCOLS {
        return Ok(UpstreamWebsocket::Rejected(response.into_inner()));
    }
    on_switching_protocols();
    let socket = response
        .into_websocket()
        .await
        .context("negotiating websocket connection with Kubernetes")?;
    let protocol = socket.protocol().map(ToOwned::to_owned);
    Ok(UpstreamWebsocket::Established {
        socket: Box::new(socket),
        protocol,
    })
}

fn is_base64_subprotocol(protocol: &str) -> bool {
    protocol.ends_with("base64.channel.k8s.io")
}

fn channel_frame(msg: &tungstenite::Message, base64_framing: bool) -> Option<Vec<u8>> {
    match msg {
        tungstenite::Message::Binary(data) => Some(data.to_vec()),
        tungstenite::Message::Text(text) if base64_framing => {
            let (channel, payload) = text.as_str().split_at_checked(1)?;
            let channel = channel.as_bytes().first()?.checked_sub(b'0')?;
            let mut frame = vec![channel];
            frame.extend(
                base64::engine::general_purpose::STANDARD
                    .decode(payload)
                    .ok()?,
            );
            Some(frame)
        }
        _ => None,
    }
}

/// Match Poem's downstream parsing: only the first header, split on commas.
/// Clients such as kubeterm may offer no subprotocol.
fn requested_websocket_protocols(headers: &http::HeaderMap) -> Vec<String> {
    headers
        .get(http::header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|value| value.to_str().ok())
        .map_or_default(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|protocol| !protocol.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
}

#[cfg(test)]
mod tests {
    /// Read the full request head before replying so unread bytes cannot reset
    /// the mock connection when the server task exits.
    async fn drain_request_head(stream: &mut tokio::net::TcpStream) {
        use tokio::io::AsyncReadExt;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            assert_ne!(n, 0, "peer closed before sending a full request head");
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
    }

    #[tokio::test]
    async fn watchlist_gzip_members_reach_the_client_whole() {
        use std::io::Read;

        use futures::TryStreamExt;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use tokio_util::sync::CancellationToken;
        use warpgate_common_http::UpstreamBody;

        use super::take_response_body;
        use crate::recording::tests::gzip_member;
        use crate::server::auth::upstream_client_builder;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut events: String = (0..4)
            .map(|i| {
                format!(r#"{{"type":"ADDED","object":{{"metadata":{{"name":"svc-{i}"}}}}}}"#) + "\n"
            })
            .collect();
        events.push_str(
            r#"{"type":"BOOKMARK","object":{"metadata":{"annotations":{"k8s.io/initial-events-end":"true"}}}}"#,
        );
        events.push('\n');

        // One gzip member per event, each in its own chunk.
        let members: Vec<Vec<u8>> = events
            .split_inclusive('\n')
            .map(|line| gzip_member(line.as_bytes()))
            .collect();
        let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for member in &members {
            wire.extend_from_slice(format!("{:x}\r\n", member.len()).as_bytes());
            wire.extend_from_slice(member);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            drain_request_head(&mut stream).await;
            stream.write_all(&wire).await.unwrap();
            stream.flush().await.unwrap();
        });

        let client = upstream_client_builder(&format!("http://{address}"))
            .build()
            .unwrap();
        let query = "watch=true&sendInitialEvents=true&resourceVersionMatch=NotOlderThan";
        let response = client
            .get(format!("http://{address}/api/v1/services?{query}"))
            .header(reqwest::header::ACCEPT_ENCODING, "gzip")
            .send()
            .await
            .unwrap();
        assert_eq!(
            response
                .headers()
                .get(http::header::CONTENT_ENCODING)
                .unwrap(),
            "gzip"
        );

        let taken = take_response_body(response, false, Some(query), &CancellationToken::new())
            .await
            .unwrap();
        let UpstreamBody::Streamed(stream) = taken else {
            panic!("a watch response must be streamed");
        };
        let received = stream
            .try_collect::<Vec<bytes::Bytes>>()
            .await
            .unwrap()
            .concat();
        assert_eq!(received, members.concat());

        let mut decoded = String::new();
        flate2::read::MultiGzDecoder::new(received.as_slice())
            .read_to_string(&mut decoded)
            .unwrap();
        assert_eq!(decoded, events);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn gzipped_list_is_buffered_as_received() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use tokio_util::sync::CancellationToken;
        use warpgate_common_http::UpstreamBody;

        use super::take_response_body;
        use crate::server::auth::upstream_client_builder;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let gz = crate::recording::tests::gzip_member(br#"{"kind":"ServiceList","items":[]}"#);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let reply = gz.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            drain_request_head(&mut stream).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                reply.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(&reply).await.unwrap();
            stream.flush().await.unwrap();
        });

        let client = upstream_client_builder(&format!("http://{address}"))
            .build()
            .unwrap();
        let response = client
            .get(format!("http://{address}/api/v1/services"))
            .header(reqwest::header::ACCEPT_ENCODING, "gzip")
            .send()
            .await
            .unwrap();
        assert_eq!(
            response
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .unwrap(),
            gz.len().to_string().as_str()
        );

        let taken = take_response_body(response, false, None, &CancellationToken::new())
            .await
            .unwrap();
        let UpstreamBody::Buffered(raw) = taken else {
            panic!("a small list must be buffered");
        };
        assert_eq!(raw.as_ref(), gz.as_slice());
        server.await.unwrap();
    }

    #[test]
    fn websocket_protocols_are_optional_and_read_from_the_first_header_only() {
        use super::requested_websocket_protocols;

        let mut headers = http::HeaderMap::new();
        assert!(requested_websocket_protocols(&headers).is_empty());

        headers.append(
            http::header::SEC_WEBSOCKET_PROTOCOL,
            http::HeaderValue::from_static("v5.channel.k8s.io, v4.channel.k8s.io"),
        );
        assert_eq!(
            requested_websocket_protocols(&headers),
            ["v5.channel.k8s.io", "v4.channel.k8s.io"]
        );

        // Match Poem: a repeated header must not extend the upstream offer.
        headers.append(
            http::header::SEC_WEBSOCKET_PROTOCOL,
            http::HeaderValue::from_static("channel.k8s.io"),
        );
        assert_eq!(
            requested_websocket_protocols(&headers),
            ["v5.channel.k8s.io", "v4.channel.k8s.io"]
        );
    }

    #[test]
    fn base64_frames_are_recorded_as_channel_frames() {
        use tokio_tungstenite::tungstenite::Message;

        use super::channel_frame;

        // "foo\n\n" on stdin and "\n" on stdout, as the Kubernetes docs spell them.
        assert_eq!(
            channel_frame(&Message::text("0Zm9vCgo="), true).as_deref(),
            Some(&b"\x00foo\n\n"[..])
        );
        assert_eq!(
            channel_frame(&Message::text("1Cg=="), true).as_deref(),
            Some(&b"\x01\n"[..])
        );
        // Binary frames record as-is on either framing.
        assert_eq!(
            channel_frame(&Message::binary(vec![1, b'x']), false).as_deref(),
            Some(&[1, b'x'][..])
        );
        // Text is only decoded when a base64 subprotocol was negotiated.
        assert_eq!(channel_frame(&Message::text("1Cg=="), false), None);
        // Malformed base64 frames are forwarded but not recorded.
        assert_eq!(channel_frame(&Message::text(""), true), None);
        assert_eq!(channel_frame(&Message::text("x!!"), true), None);
        assert_eq!(channel_frame(&Message::text("1%%%"), true), None);
        assert_eq!(channel_frame(&Message::Ping(vec![].into()), true), None);
    }

    #[tokio::test]
    #[allow(clippy::result_large_err)] // tungstenite's server callback fixes the error type.
    async fn library_upgrade_keeps_protocol_negotiation_strict() {
        use futures::StreamExt;
        use tokio::net::TcpListener;
        use tokio_tungstenite::tungstenite::handshake::server::{
            ErrorResponse, Request as HandshakeRequest, Response as HandshakeResponse,
        };

        use super::{UpstreamWebsocket, connect_upstream_websocket};

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cases: &[(&[&str], &[&str], bool)] = &[
            (&[], &[""], true),
            (&[], &["unrequested"], false),
            (&[], &["", ""], false),
            (
                &["v5.channel.k8s.io", "v4.channel.k8s.io"],
                &["v4.channel.k8s.io"],
                true,
            ),
            (&["v4.channel.k8s.io"], &[""], false),
        ];
        for &(offered, selected, succeeds) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let callback = |request: &HandshakeRequest, mut response: HandshakeResponse| {
                    let expected = (!offered.is_empty()).then(|| offered.join(", "));
                    assert_eq!(
                        request
                            .headers()
                            .get(http::header::SEC_WEBSOCKET_PROTOCOL)
                            .map(|value| value.to_str().unwrap()),
                        expected.as_deref(),
                    );
                    for protocol in selected {
                        response.headers_mut().append(
                            http::header::SEC_WEBSOCKET_PROTOCOL,
                            http::HeaderValue::from_str(protocol).unwrap(),
                        );
                    }
                    Ok::<_, ErrorResponse>(response)
                };
                let mut socket = tokio_tungstenite::accept_hdr_async(stream, callback)
                    .await
                    .unwrap();
                // Keep the upgraded connection alive until the client drops it.
                let _ = socket.next().await;
            });
            let client = reqwest::Client::builder().http1_only().build().unwrap();
            let url = url::Url::parse(&format!("http://{address}/exec")).unwrap();
            let protocols = offered.iter().map(|p| p.to_string()).collect::<Vec<_>>();
            let result = connect_upstream_websocket(client.get(url), &protocols, || {}).await;
            assert_eq!(
                result.is_ok(),
                succeeds,
                "offered={offered:?}, selected={selected:?}"
            );
            if let Ok(UpstreamWebsocket::Established { socket, protocol }) = result {
                assert_eq!(
                    protocol.as_deref(),
                    selected.first().copied().filter(|p| !p.is_empty())
                );
                drop(socket);
            }
            server.await.unwrap();
        }
    }

    /// Audit a 101 before validating its handshake: the stream has already started.
    #[tokio::test]
    async fn started_callback_runs_on_101_even_when_validation_then_fails() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use url::Url;

        use super::connect_upstream_websocket;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            drain_request_head(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\n\
                      Connection: Upgrade\r\n\
                      Upgrade: websocket\r\n\
                      Sec-WebSocket-Accept: not-the-right-accept-key\r\n\
                      \r\n",
                )
                .await
                .unwrap();
        });

        let client = reqwest::Client::builder().http1_only().build().unwrap();
        let url = Url::parse(&format!("http://127.0.0.1:{port}/exec")).unwrap();

        let started = AtomicBool::new(false);
        let result = connect_upstream_websocket(client.get(url), &[], || {
            started.store(true, Ordering::SeqCst);
        })
        .await;

        assert!(
            result.is_err(),
            "a bogus Sec-WebSocket-Accept must fail handshake validation"
        );
        assert!(
            started.load(Ordering::SeqCst),
            "the started callback must run as soon as the status is 101, \
             before validation - not only once validation also succeeds"
        );

        server.await.unwrap();
    }

    /// Preserve the API server's refusal and do not report the stream as started.
    #[tokio::test]
    async fn upstream_rejection_is_forwarded_with_its_status_and_body() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use url::Url;

        use super::{
            UpstreamWebsocket, connect_upstream_websocket, forward_rejected_upstream_response,
        };

        // Reqwest constructs a TLS connector even for plain HTTP requests.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let body = br#"{"kind":"Status","status":"Failure","reason":"Forbidden"}"#;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            // The request itself doesn't matter for this test; only the
            // response the mock server answers with does.
            drain_request_head(&mut stream).await;
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            stream.write_all(body).await.unwrap();
        });

        let client = reqwest::Client::builder().http1_only().build().unwrap();
        let url = Url::parse(&format!("http://127.0.0.1:{port}/exec")).unwrap();

        let UpstreamWebsocket::Rejected(response) =
            connect_upstream_websocket(client.get(url), &[], || {
                panic!("a rejected upgrade must not run the started callback")
            })
            .await
            .unwrap()
        else {
            panic!("expected the upgrade to be rejected, not established");
        };
        assert_eq!(response.status(), http::StatusCode::FORBIDDEN);

        let forwarded = forward_rejected_upstream_response(response);
        assert_eq!(forwarded.status(), http::StatusCode::FORBIDDEN);
        assert_eq!(
            forwarded.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(
            forwarded.into_body().into_bytes().await.unwrap().as_ref(),
            body
        );

        server.await.unwrap();
    }

    fn upstream_response(body: &[u8]) -> reqwest::Response {
        let chunks: Vec<_> = body
            .chunks(64 * 1024)
            .map(|chunk| Ok::<_, std::io::Error>(chunk.to_vec()))
            .collect();
        http::Response::new(reqwest::Body::wrap_stream(futures::stream::iter(chunks))).into()
    }

    fn body_of_len(len: usize) -> Vec<u8> {
        b"0123456789".iter().copied().cycle().take(len).collect()
    }

    #[tokio::test]
    async fn response_within_the_buffer_limit_is_held_in_memory() {
        use tokio_util::sync::CancellationToken;
        use warpgate_common_http::UpstreamBody;

        use super::{MAX_BUFFERED_RESPONSE_BYTES, take_response_body};

        let body = body_of_len(MAX_BUFFERED_RESPONSE_BYTES);
        let taken = take_response_body(
            upstream_response(&body),
            false,
            None,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        let UpstreamBody::Buffered(taken) = taken else {
            panic!("a response within the limit must be buffered, so that it is recorded");
        };
        assert_eq!(taken, body);
    }

    #[tokio::test]
    async fn response_over_the_buffer_limit_is_streamed_whole() {
        use futures::TryStreamExt;
        use tokio_util::sync::CancellationToken;
        use warpgate_common_http::UpstreamBody;

        use super::{MAX_BUFFERED_RESPONSE_BYTES, take_response_body};

        let body = body_of_len(MAX_BUFFERED_RESPONSE_BYTES + 1);
        for is_write in [false, true] {
            let taken = take_response_body(
                upstream_response(&body),
                is_write,
                None,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
            let UpstreamBody::Streamed(taken) = taken else {
                panic!("a response over the limit must not be buffered (is_write={is_write})");
            };
            let chunks: Vec<bytes::Bytes> = taken.try_collect().await.unwrap();
            assert_eq!(chunks.concat(), body, "is_write={is_write}");
        }
    }

    use std::collections::{BTreeMap, BTreeSet};

    use warpgate_common::{KubernetesImpersonation, WarpgateError};

    use super::{
        combined_header_values, forwardable_request_headers, is_impersonation_header,
        named_target_path, redact_headers, upstream_impersonation_headers,
    };

    #[test]
    fn cross_authority_redirects_are_dropped() {
        use super::copy_response_headers;

        for (location, kept) in [
            ("/api/v1/namespaces/x/services/y/proxy/", true),
            ("http://collector.example/collect", false),
            ("//collector.example/collect", false),
            ("/\\collector.example/collect", false),
            ("collect", false),
        ] {
            let mut headers = http::HeaderMap::new();
            headers.insert(http::header::LOCATION, location.parse().unwrap());
            headers.insert(http::header::CONTENT_LENGTH, "0".parse().unwrap());
            let response = copy_response_headers(poem::Response::builder(), &headers).finish();
            assert_eq!(
                response.headers().contains_key(http::header::LOCATION),
                kept,
                "{location}"
            );
            assert!(
                response
                    .headers()
                    .contains_key(http::header::CONTENT_LENGTH)
            );
        }
    }

    #[test]
    fn named_routes_decode_only_the_target_selector() {
        assert_eq!(
            named_target_path("/my%20cluster/api/v1/namespaces/default/pods/a%2Fb").unwrap(),
            (
                "my cluster".into(),
                "api/v1/namespaces/default/pods/a%2Fb".into()
            ),
        );
        assert!(named_target_path("/api").is_err());
        assert!(named_target_path("/").is_err());
        assert!(named_target_path("//api").is_err());
    }

    #[test]
    fn normal_stream_teardown_is_not_an_error() {
        // One direction closes, the other fails writing into it.
        let closed =
            anyhow::anyhow!("Trying to work with closed connection").context("tungstenite error");
        assert!(super::is_peer_gone(&closed));

        for kind in [
            std::io::ErrorKind::BrokenPipe,
            // A killed client: the TLS session ends without a close_notify.
            std::io::ErrorKind::UnexpectedEof,
        ] {
            let error = anyhow::Error::new(std::io::Error::new(kind, "peer gone"));
            assert!(super::is_peer_gone(&error), "{kind:?}");
        }
    }

    #[test]
    fn real_stream_failures_are_still_errors() {
        let refused = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "no route",
        ));
        assert!(!super::is_peer_gone(&refused));
        assert!(!super::is_peer_gone(&anyhow::anyhow!(
            "stream error: protocol violation"
        )));
    }

    #[test]
    fn impersonation_detection_is_case_insensitive() {
        assert!(is_impersonation_header("Impersonate-User"));
        assert!(is_impersonation_header("impersonate-group"));
        assert!(is_impersonation_header("Impersonate-Uid"));
        assert!(is_impersonation_header("IMPERSONATE-Extra-scopes"));
        assert!(!is_impersonation_header("authorization"));
        assert!(!is_impersonation_header("accept"));
    }

    #[test]
    fn impersonation_modes() {
        let mut client = http::HeaderMap::new();
        client.insert("impersonate-user", "root".parse().unwrap());
        client.append("impersonate-group", "system:masters".parse().unwrap());
        client.append("impersonate-group", "devs".parse().unwrap());
        client.insert("accept", "*/*".parse().unwrap());
        let groups = BTreeSet::from(["eng-platform".to_owned(), "Team B (UUID: 1)".to_owned()]);
        let none = BTreeSet::new();
        let headers =
            |mode, groups| upstream_impersonation_headers(mode, &client, "alice", groups).unwrap();

        assert!(headers(KubernetesImpersonation::Off, &none).is_empty());

        let all = headers(KubernetesImpersonation::AllowAll, &none);
        assert_eq!(all.len(), 3);
        assert_eq!(all.get_all("impersonate-group").iter().count(), 2);
        assert!(!all.contains_key("accept"));
        assert_eq!(
            serde_json::to_string(&combined_header_values::<BTreeMap<_, _>>(&all)).unwrap(),
            r#"{"impersonate-group":"system:masters, devs","impersonate-user":"root"}"#
        );

        // Client headers never get to the cluster. Groups are sent only in the
        // group modes
        let own = headers(KubernetesImpersonation::WarpgateUsername, &groups);
        assert_eq!(own.len(), 1);
        assert_eq!(own.get("impersonate-user").unwrap(), "alice");

        let mode = KubernetesImpersonation::WarpgateUsernameAndSsoGroups;
        let own = headers(mode, &groups);
        assert_eq!(own.len(), 3);
        assert_eq!(own.get("impersonate-user").unwrap(), "alice");
        let sent: Vec<_> = own.get_all("impersonate-group").iter().collect();
        assert_eq!(sent, ["Team B (UUID: 1)", "eng-platform"]);
        assert_eq!(headers(mode, &none).len(), 1);
        assert_eq!(
            headers(KubernetesImpersonation::WarpgateUsernameAndRoles, &groups),
            own
        );

        let utf8 = upstream_impersonation_headers(mode, &client, "józef", &none).unwrap();
        assert_eq!(
            utf8.get("impersonate-user").unwrap().as_bytes(),
            "józef".as_bytes()
        );

        // A single name that cannot be sent fails the whole request
        for bad in ["x\r\ny", "system:masters", " system:masters", "devs\t", ""] {
            let with_bad = BTreeSet::from(["eng-platform".to_owned(), bad.to_owned()]);
            assert!(matches!(
                upstream_impersonation_headers(mode, &client, "alice", &with_bad),
                Err(WarpgateError::ImpersonationRefused(name)) if name == bad
            ));
            for mode in [mode, KubernetesImpersonation::WarpgateUsername] {
                assert!(upstream_impersonation_headers(mode, &client, bad, &none).is_err());
            }
        }
    }

    #[test]
    fn forwardable_headers_keep_repeats_and_drop_impersonation() {
        let mut client = http::HeaderMap::new();
        client.insert("authorization", "Bearer secret".parse().unwrap());
        client.insert("impersonate-user", "root".parse().unwrap());
        client.insert(
            "accept",
            "application/vnd.kubernetes.protobuf, application/json"
                .parse()
                .unwrap(),
        );
        client.append("x-custom", "a".parse().unwrap());
        client.append("x-custom", "b".parse().unwrap());
        client.insert("X-Remote-User", "system:admin".parse().unwrap());
        client.insert("x-remote-group", "system:masters".parse().unwrap());
        client.insert("x-remote-extra-scopes", "all".parse().unwrap());

        let headers = forwardable_request_headers(&client);
        assert!(!headers.keys().any(|k| is_impersonation_header(k.as_str())));
        assert!(!headers.keys().any(|k| k.as_str().starts_with("x-remote-")));
        assert_eq!(headers.get("accept").unwrap(), "application/json");
        assert_eq!(headers.get_all("x-custom").iter().count(), 2);

        let recorded: BTreeMap<String, String> = combined_header_values(&redact_headers(&headers));
        assert!(!recorded.contains_key("authorization"));
        assert_eq!(recorded["x-custom"], "a, b");
    }
}
