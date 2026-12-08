use bytes::BytesMut;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::net::UnixDatagram;
use tracing::{Subscriber, error};
use tracing_subscriber::Layer;
use tracing_subscriber::registry::LookupSpan;
use warpgate_common::WarpgateConfig;

use super::exclusions::is_excluded_user;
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
        // Same actor as the database log: inside a session `username` is the
        // session's user, outside it is the subject of the event
        let actor = values
            .get("session_username")
            .or_else(|| values.get("session").and_then(|_| values.get("username")));
        if actor.is_some_and(|name| is_excluded_user(name)) {
            return;
        }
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
