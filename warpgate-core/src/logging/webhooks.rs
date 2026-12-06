//! Local audit delivery is best effort. A lost HTTP response can cause duplicates;
//! receivers can deduplicate retries using the stable event_id.
use std::sync::OnceLock;
use std::time::Duration;

use data_encoding::HEXLOWER;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Client, StatusCode};
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use serde::Serialize;
use sha2::Sha256;
use time::OffsetDateTime;
use tokio::sync::mpsc::{self, Receiver, Sender};
use tracing::warn;
use uuid::Uuid;
use warpgate_db_entities::AuditWebhook;

use super::values::{SerializedRecordValues, SerializedRecordValuesInner};

const CAPACITY: usize = 256;
const ATTEMPTS: usize = 3;
const BACKOFF: Duration = Duration::from_millis(250);
const TIMEOUT: Duration = Duration::from_secs(10);
static SENDER: OnceLock<Sender<Event>> = OnceLock::new();

#[derive(Serialize)]
struct Event {
    #[serde(rename = "event_id")]
    id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    timestamp: OffsetDateTime,
    target: &'static str,
    #[serde(flatten)]
    fields: SerializedRecordValuesInner,
}

/// No serialization, IO, blocking send or retry waits on the tracing path.
fn try_enqueue(sender: &Sender<Event>, values: &SerializedRecordValues, target: &str) {
    if target != "audit" {
        return;
    }
    let event = Event {
        id: Uuid::new_v4(),
        timestamp: OffsetDateTime::now_utc(),
        target: "audit",
        fields: (**values).clone(),
    };
    if sender.try_send(event).is_err() {
        // Explicit non-audit target prevents recursive enqueue, even inside a span.
        warn!(target: "warpgate_core::logging::webhooks", "Audit webhook queue unavailable; dropping event");
    }
}

pub(super) fn enqueue(values: &SerializedRecordValues, target: &str) {
    if let Some(sender) = SENDER.get() {
        try_enqueue(sender, values, target);
    }
}

fn client() -> Result<Client, reqwest::Error> {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TIMEOUT)
        .build()
}

pub(super) fn install(database: DatabaseConnection) {
    let (sender, receiver) = mpsc::channel(CAPACITY);
    let Ok(client) = client() else {
        warn!("Could not initialize audit webhook HTTP client");
        return;
    };
    if SENDER.set(sender).is_ok() {
        tokio::spawn(run(receiver, database, client));
    }
}

async fn run(mut receiver: Receiver<Event>, database: DatabaseConnection, client: Client) {
    // One worker bounds both active requests and retained event/settings snapshots.
    while let Some(event) = receiver.recv().await {
        let Ok(destinations) = AuditWebhook::Entity::find()
            .filter(AuditWebhook::Column::Enabled.eq(true))
            .all(&database)
            .await
        else {
            warn!("Could not read audit webhook destinations; dropping event");
            continue;
        };
        let Ok(body) = serde_json::to_vec(&event) else {
            warn!("Could not serialize audit webhook event; dropping event");
            continue;
        };
        let event_type = event.fields.get("_type").map_or("", String::as_str);
        for destination in destinations {
            if destination.accepts_event(event_type) {
                deliver(&client, &destination, &body).await;
            }
        }
    }
}

fn signature(secret: &[u8], body: &[u8]) -> Option<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
    mac.update(body);
    Some(format!(
        "sha256={}",
        HEXLOWER.encode(&mac.finalize().into_bytes())
    ))
}

fn retryable(status: StatusCode) -> bool {
    status.is_server_error()
        || status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
}

async fn deliver(client: &Client, destination: &AuditWebhook::Model, body: &[u8]) {
    // Sign the exact serialized bytes, once for all attempts to this destination.
    let signature = destination
        .secret
        .as_ref()
        .and_then(|secret| signature(secret.as_bytes(), body));
    for attempt in 0..ATTEMPTS {
        let mut request = client
            .post(&destination.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_vec());
        if let Some(signature) = &signature {
            request = request.header("X-Warpgate-Signature", signature);
        }
        let retry = match request.send().await {
            Ok(response) if response.status().is_success() => return,
            Ok(response) => retryable(response.status()),
            Err(error) => !error.is_builder() && !error.is_redirect(),
        };
        if !retry || attempt + 1 == ATTEMPTS {
            break;
        }
        tokio::time::sleep(BACKOFF * (1 << attempt)).await;
    }
    // Never print URL, secret or reqwest errors (which may contain URL).
    warn!(destination_id = %destination.id, "Audit webhook delivery failed");
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use anyhow::Result;
    use poem::listener::{Acceptor, Listener};
    use time::format_description::well_known::Rfc3339;
    use tracing_subscriber::prelude::*;

    use super::*;
    use crate::logging::layer::ValuesLogLayer;

    fn destination(url: String, secret: Option<&str>) -> AuditWebhook::Model {
        AuditWebhook::Model {
            id: Uuid::new_v4(),
            url,
            secret: secret.map(str::to_owned),
            enabled: true,
            events: AuditWebhook::EventTypes::default(),
        }
    }

    #[test]
    fn known_hmac_vector_and_filters() {
        assert_eq!(
            signature(&[0x0b; 20], b"Hi There").as_deref(),
            Some("sha256=b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
        let mut destination = destination(String::new(), None);
        assert!(destination.accepts_event("UserAuthenticated1"));
        destination.events.0.push("UserAuthenticated1".into());
        assert!(destination.accepts_event("UserAuthenticated1"));
        assert!(!destination.accepts_event("UserAuthenticated"));
        destination.enabled = false;
        assert!(!destination.accepts_event("UserAuthenticated1"));
    }

    #[test]
    fn tracing_preserves_audit_and_spans_and_drops_on_full_queue() -> Result<()> {
        let (sender, mut receiver) = mpsc::channel(1);
        let subscriber =
            tracing_subscriber::registry().with(ValuesLogLayer::new(move |values, target| {
                try_enqueue(&sender, &values, &target);
            }));
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(target: "warpgate_common", "session", client_ip = "127.0.0.1", session_username = "actor", related_users = "ids");
            let _guard = span.enter();
            tracing::info!(target: "warpgate_common", "ordinary");
            tracing::info!(target: "audit", _type = "UserAuthenticated1", username = "subject", "authenticated");
            tracing::info!(target: "audit", _type = "TargetSessionStarted1", "dropped");
        });
        let event = receiver.try_recv()?;
        for (key, value) in [
            ("_type", "UserAuthenticated1"),
            ("message", "authenticated"),
            ("client_ip", "127.0.0.1"),
            ("session_username", "actor"),
            ("username", "subject"),
            ("related_users", "ids"),
        ] {
            assert_eq!(event.fields.get(key).map(String::as_str), Some(value));
        }
        assert!(receiver.try_recv().is_err());
        let json = serde_json::to_value(&event)?;
        assert_eq!(json["target"], "audit");
        assert_eq!(json["event_id"], event.id.to_string());
        assert_eq!(json["timestamp"], event.timestamp.format(&Rfc3339)?);
        Ok(())
    }

    #[tokio::test]
    async fn http_signatures_retry_backoff_limits_and_redirects() -> Result<()> {
        let scenarios: &[&[u16]] = &[&[503, 429, 200], &[408, 500, 503], &[400], &[302]];
        for &statuses in scenarios {
            let acceptor = poem::listener::TcpListener::bind("127.0.0.1:0")
                .into_acceptor()
                .await?;
            let addresses = acceptor.local_addr();
            let address = addresses[0].0.as_socket_addr().unwrap();
            let url = format!("http://{address}/");
            let count = statuses.len();
            let statuses = Mutex::new(statuses.iter().copied());
            let (sender, mut requests) = mpsc::channel(8);
            let app = poem::endpoint::make(move |mut request: poem::Request| {
                let status = statuses.lock().unwrap().next().unwrap_or(200);
                let sender = sender.clone();
                async move {
                    let headers = request.headers().clone();
                    let body = request.take_body().into_vec().await.unwrap();
                    let received = (tokio::time::Instant::now(), headers, body);
                    sender.send(received).await.unwrap();
                    poem::Response::builder()
                        .status(StatusCode::from_u16(status).unwrap())
                        .header("Location", "/redirected")
                        .body("")
                }
            });
            let server = tokio::spawn(poem::Server::new_with_acceptor(acceptor).run(app));
            let secret = Uuid::new_v4().to_string();
            let destination = destination(url, Some(&secret));
            let body = br#"{"event_id":"stable","message":"hello"}"#;
            let client = client()?;
            let delivery = deliver(&client, &destination, body);
            tokio::time::timeout(Duration::from_secs(3), delivery).await?;
            assert_eq!(requests.len(), count);
            let mut previous = None;
            for attempt in 0..count {
                let (time, headers, received) = requests.try_recv()?;
                assert_eq!(received, body);
                assert_eq!(headers["content-type"], "application/json");
                assert_eq!(
                    headers["x-warpgate-signature"],
                    signature(secret.as_bytes(), body).unwrap()
                );
                if let Some(previous) = previous {
                    assert!(time.duration_since(previous) >= BACKOFF * (1 << (attempt - 1)));
                }
                previous = Some(time);
            }
            #[cfg(feature = "sqlite")]
            if count == 1 {
                use sea_orm::{ActiveModelTrait, Set};
                let database = crate::resources::tests::db().await;
                let model: AuditWebhook::ActiveModel = destination.clone().into();
                model.insert(&database).await?;
                let (sender, events) = mpsc::channel(2);
                let worker = tokio::spawn(run(events, database.clone(), client.clone()));
                try_enqueue(&sender, &SerializedRecordValues::new(), "audit");
                // HTTP receipt proves the worker has read the first DB snapshot.
                tokio::time::timeout(Duration::from_secs(2), requests.recv())
                    .await?
                    .unwrap();
                let mut model: AuditWebhook::ActiveModel = destination.into();
                model.enabled = Set(false);
                model.update(&database).await?;
                try_enqueue(&sender, &SerializedRecordValues::new(), "audit");
                drop(sender);
                tokio::time::timeout(Duration::from_secs(2), worker).await??;
                assert!(requests.is_empty());
            }
            server.abort();
        }
        Ok(())
    }
}
