use bytes::BytesMut;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::net::UnixDatagram;
use tracing::{Subscriber, error};
use tracing_subscriber::Layer;
use tracing_subscriber::registry::LookupSpan;
use warpgate_common::WarpgateConfig;

use super::layer::ValuesLogLayer;

static SKIP_KEY: &str = "is_socket_logging_error";

pub async fn make_socket_logger_layer<S>(config: &WarpgateConfig) -> impl Layer<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    let mut socket = None;
    let socket_address = config.store.log.send_to.clone();
    if socket_address.is_some() {
        socket = UnixDatagram::unbound()
            .map_err(|error| {
                println!("Failed to create the log forwarding UDP socket: {error}");
            })
            .ok();
    }

    let (tx, mut rx) = tokio::sync::mpsc::channel(1024);

    let got_socket = socket.is_some();

    let layer = ValuesLogLayer::new(move |mut values, target| {
        if !got_socket || values.contains_key(&SKIP_KEY) {
            return;
        }
        debug_assert!(
            !values.contains_key("target"),
            "log event/span field `target` collides with tracing log target; use `target_name` instead"
        );
        values.insert("target", target);
        #[allow(
            clippy::unwrap_used,
            reason = "Rfc3339 formatting of valid OffsetDateTime does not fail"
        )]
        values.insert(
            "timestamp",
            OffsetDateTime::now_local()
                .unwrap_or_else(|_| OffsetDateTime::now_utc())
                .format(&Rfc3339)
                .unwrap(),
        );
        let _ = tx.try_send(values);
    });

    if !got_socket {
        return layer;
    }

    tokio::spawn(async move {
        while let Some(values) = rx.recv().await {
            let Some(ref socket) = socket else { return };
            let Some(ref socket_address) = socket_address else {
                return;
            };

            let Ok(serialized) = serde_json::to_vec(&values) else {
                eprintln!("Failed to serialize log entry {values:?}");
                continue;
            };

            let buffer = BytesMut::from(&serialized[..]);
            if let Err(error) = socket.send_to(buffer.as_ref(), socket_address).await {
                error!(%error, is_socket_logging_error=true, "Failed to forward log entry");
            }
        }
    });

    layer
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use tokio::net::UnixDatagram;
    use tracing::info_span;
    use tracing_subscriber::layer::SubscriberExt;
    use uuid::Uuid;
    use warpgate_common::auth::ApprovalKind;
    use warpgate_common::{LogConfig, UserId, UserSessionId, WarpgateConfig, WarpgateConfigStore};

    use super::*;
    use crate::logging::AuditEvent;

    async fn recv_json(receiver: &UnixDatagram) -> HashMap<String, String> {
        let mut buf = [0u8; 8192];
        let n = tokio::time::timeout(Duration::from_secs(5), receiver.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let slice = buf.get(..n).unwrap();
        serde_json::from_slice(slice).unwrap()
    }

    fn socket_config(path: &std::path::Path) -> WarpgateConfig {
        WarpgateConfig {
            store: WarpgateConfigStore {
                log: LogConfig {
                    send_to: Some(path.to_string_lossy().into_owned()),
                    ..Default::default()
                },
                ..Default::default()
            },
        }
    }

    #[tokio::test]
    async fn forwarded_audit_events_preserve_target_name() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("warpgate-audit.sock");
        let receiver = UnixDatagram::bind(&socket_path).unwrap();

        let layer = make_socket_logger_layer(&socket_config(&socket_path)).await;
        let subscriber = tracing_subscriber::registry().with(layer);

        let user_id = UserId(Uuid::new_v4());
        let actor_id = UserId(Uuid::new_v4());
        let session_id = UserSessionId(Uuid::new_v4());

        tracing::subscriber::with_default(subscriber, || {
            AuditEvent::TicketCreated {
                ticket_id: Uuid::new_v4(),
                user_id,
                username: "alice".into(),
                target: "prod-ssh".into(),
                actor_user_id: actor_id,
            }
            .emit();

            AuditEvent::SessionApprovalResolved {
                session_id,
                client_ip: "127.0.0.1".into(),
                user_id,
                username: "alice".into(),
                protocol: "ssh".into(),
                target_name: "prod-db".into(),
                kind: ApprovalKind::Admin,
                resolved_by: "admin".into(),
                resolved_by_user_id: actor_id,
                approved: true,
            }
            .emit();
        });

        let first = recv_json(&receiver).await;
        assert_eq!(first.get("target").map(String::as_str), Some("audit"));
        assert_eq!(
            first.get("_type").map(String::as_str),
            Some("TicketCreated1")
        );
        assert_eq!(
            first.get("target_name").map(String::as_str),
            Some("prod-ssh")
        );

        let second = recv_json(&receiver).await;
        assert_eq!(second.get("target").map(String::as_str), Some("audit"));
        assert_eq!(
            second.get("_type").map(String::as_str),
            Some("SessionApprovalResolved1")
        );
        assert_eq!(
            second.get("target_name").map(String::as_str),
            Some("prod-db")
        );
    }

    #[tokio::test]
    async fn forwarded_span_events_preserve_target_name() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("warpgate-span.sock");
        let receiver = UnixDatagram::bind(&socket_path).unwrap();

        let layer = make_socket_logger_layer(&socket_config(&socket_path)).await;
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            let span = info_span!("", target_name = "my-http-target");
            let _entered = span.enter();
            tracing::info!("Proxied request");
        });

        let payload = recv_json(&receiver).await;
        assert!(
            payload
                .get("target")
                .is_some_and(|t| t.starts_with("warpgate_core::")),
            "expected tracing log target, got {payload:?}"
        );
        assert_eq!(
            payload.get("target_name").map(String::as_str),
            Some("my-http-target")
        );
    }
}
