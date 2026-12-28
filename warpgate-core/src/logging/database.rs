use std::sync::LazyLock;

use sea_orm::query::JsonValue;
use sea_orm::{ActiveModelTrait, DatabaseConnection, DbErr, EntityTrait};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tracing::{Subscriber, debug, error};
use tracing_subscriber::Layer;
use tracing_subscriber::registry::LookupSpan;
use uuid::Uuid;
pub use warpgate_common::helpers::logging::format_related_ids;
use warpgate_db_entities::LogEntry;

use super::layer::ValuesLogLayer;
use super::values::SerializedRecordValues;
use crate::db::is_unique_violation;

/// Entries per `INSERT`. Each one binds 10 parameters, so this stays well under
/// the limit of 32766 per statement in SQLite and 65535 in PostgreSQL and MySQL,
/// and keeps SQLite's write lock short for everything else that needs it.
const MAX_BATCH_ENTRIES: usize = 500;

/// Approximate size of an `INSERT`. MySQL rejects packets larger than
/// `max_allowed_packet`: 64 MiB by default, but 16 MiB in MariaDB and 4 MiB in
/// MySQL 5.7. An entry above this goes into a batch of its own.
const MAX_BATCH_BYTES: usize = 1024 * 1024;

/// Entries wait here until [`install_database_logger`] or
/// [`flush_database_logger`] stores them. An audit entry is never dropped.
// ponytail: unbounded, so it grows while the database is slower than the
// logging; bound it and count the drops if that ever shows up
struct Queue {
    sender: UnboundedSender<LogEntry::ActiveModel>,
    receiver: Mutex<UnboundedReceiver<LogEntry::ActiveModel>>,
}

static QUEUE: LazyLock<Queue> = LazyLock::new(|| {
    let (sender, receiver) = unbounded_channel();
    Queue {
        sender,
        receiver: Mutex::new(receiver),
    }
});

pub fn make_database_logger_layer<S>() -> impl Layer<S>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    ValuesLogLayer::new(|values, target| {
        if let Some(entry) = values_to_log_entry_data(values, target) {
            let _ = QUEUE.sender.send(entry);
        }
    })
}

pub fn install_database_logger(database: DatabaseConnection) {
    tokio::spawn(async move {
        let mut receiver = QUEUE.receiver.lock().await;
        let mut entries = Vec::new();
        // Waits for the first entry only, then takes what is already queued
        while receiver.recv_many(&mut entries, MAX_BATCH_ENTRIES).await > 0 {
            for error in store_entries(&database, std::mem::take(&mut entries)).await {
                error!(?error, "Failed to store log entry");
            }
        }
    });
}

/// Stores the entries logged so far, for a command that exits without running
/// [`install_database_logger`].
pub async fn flush_database_logger(database: &DatabaseConnection) -> Result<(), DbErr> {
    // The logger task holds the lock for good and stores the entries itself
    let Ok(mut receiver) = QUEUE.receiver.try_lock() else {
        return Ok(());
    };
    while !receiver.is_empty() {
        let mut entries = Vec::new();
        receiver.recv_many(&mut entries, MAX_BATCH_ENTRIES).await;
        if let Some(error) = store_entries(database, entries).await.into_iter().next() {
            return Err(error);
        }
    }
    Ok(())
}

/// Stores the entries in order, at most [`MAX_BATCH_BYTES`] at a time. Returns
/// an error for each entry that could not be stored.
async fn store_entries(
    database: &DatabaseConnection,
    mut entries: Vec<LogEntry::ActiveModel>,
) -> Vec<DbErr> {
    let mut errors = Vec::new();
    while !entries.is_empty() {
        let mut size = 0;
        let count = entries
            .iter()
            .take_while(|entry| {
                size += approximate_size(entry);
                size <= MAX_BATCH_BYTES
            })
            .count()
            .max(1);
        let rest = entries.split_off(count);
        errors.extend(store_batch(database, entries).await);
        entries = rest;
    }
    errors
}

async fn store_batch(
    database: &DatabaseConnection,
    entries: Vec<LogEntry::ActiveModel>,
) -> Vec<DbErr> {
    let batch = LogEntry::Entity::insert_many(entries.iter().cloned());
    let Err(error) = batch.exec_without_returning(database).await else {
        return Vec::new();
    };
    debug!(
        ?error,
        "Failed to store a batch of log entries, storing them one by one"
    );

    // One bad entry fails the whole batch, so store them one by one
    let mut errors = Vec::new();
    for entry in entries {
        match entry.insert(database).await {
            Ok(_) => {}
            // The batch was committed, but the connection broke before we knew.
            // IDs are generated before queueing, so this is the same entry.
            Err(error) if is_unique_violation(&error) => {}
            Err(error) => errors.push(error),
        }
    }
    errors
}

/// Counts only the fields that have no practical limit on their length
fn approximate_size(entry: &LogEntry::ActiveModel) -> usize {
    let text = entry.text.try_as_ref().map_or(0, String::len);
    let values = entry
        .values
        .try_as_ref()
        .and_then(JsonValue::as_object)
        .into_iter()
        .flatten()
        .map(|(key, value)| key.len() + value.as_str().map_or(0, str::len))
        .sum::<usize>();
    text + values
}

fn values_to_log_entry_data(
    mut values: SerializedRecordValues,
    target: String,
) -> Option<LogEntry::ActiveModel> {
    use sea_orm::ActiveValue::Set;

    let session_id = (*values)
        .remove("session")
        .and_then(|x| Uuid::parse_str(&x).ok());

    // include audit events even if they don't have a session ID
    if session_id.is_none() && target != "audit" {
        return None;
    }

    // In a session, username field = session user
    // outside it's the subject and session_username is the actor
    let username = (*values).remove("session_username").or_else(|| {
        (*values)
            .get("username")
            .cloned()
            .filter(|_| session_id.is_some())
    });
    let related_users = (*values).remove("related_users");
    let related_access_roles = (*values).remove("related_access_roles");
    let related_admin_roles = (*values).remove("related_admin_roles");
    let message = (*values).remove("message").unwrap_or_default();

    Some(LogEntry::ActiveModel {
        id: Set(Uuid::new_v4()),
        text: Set(message),
        target: Set(target),
        values: Set(values
            .into_values()
            .into_iter()
            .map(|(k, v)| (k, JsonValue::from(v)))
            .collect()),
        session_id: Set(session_id),
        username: Set(username),
        related_users: Set(related_users),
        related_access_roles: Set(related_access_roles),
        related_admin_roles: Set(related_admin_roles),
        timestamp: Set(OffsetDateTime::now_utc()),
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::sea_query::Expr;
    use sea_orm::{ConnectionTrait, EntityTrait, PaginatorTrait, QueryOrder};

    use super::*;
    use crate::resources::tests::db;

    fn entry(message: String) -> LogEntry::ActiveModel {
        let mut values = SerializedRecordValues::new();
        values.insert("message", message);
        values_to_log_entry_data(values, "audit".into()).unwrap()
    }

    /// The stored messages, in the order they were inserted
    async fn stored(db: &DatabaseConnection) -> Vec<String> {
        LogEntry::Entity::find()
            .order_by_asc(Expr::cust("rowid"))
            .all(db)
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.text)
            .collect()
    }

    #[tokio::test]
    async fn flush_stores_every_queued_entry() {
        let db = db().await;
        for _ in 0..2000 {
            QUEUE.sender.send(entry("event".into())).unwrap();
        }
        flush_database_logger(&db).await.unwrap();
        assert_eq!(LogEntry::Entity::find().count(&db).await.unwrap(), 2000);
    }

    #[tokio::test]
    async fn stores_batches_in_order() {
        let db = db().await;
        // Ends up split by size: only three of these fit into one batch
        let padding = "x".repeat(MAX_BATCH_BYTES / 4);
        let messages = (0..10)
            .map(|i| format!("{i} {padding}"))
            .chain((10..MAX_BATCH_ENTRIES).map(|i| i.to_string()))
            .chain(["y".repeat(MAX_BATCH_BYTES + 1), "last".into()])
            .collect::<Vec<_>>();

        let entries = messages.iter().cloned().map(entry).collect();
        assert!(store_entries(&db, entries).await.is_empty());
        assert!(stored(&db).await == messages);
    }

    #[tokio::test]
    async fn a_bad_entry_does_not_affect_the_rest_of_its_batch() {
        let db = db().await;
        db.execute_unprepared(
            "CREATE TRIGGER reject BEFORE INSERT ON log WHEN NEW.text = 'bad'
             BEGIN SELECT RAISE(ABORT, 'rejected'); END",
        )
        .await
        .unwrap();

        let entries = ["a", "bad", "b", "c"].map(|x| entry(x.into())).to_vec();
        assert_eq!(store_entries(&db, entries).await.len(), 1);
        assert_eq!(stored(&db).await, ["a", "b", "c"]);
    }

    #[tokio::test]
    async fn an_already_committed_batch_is_not_stored_twice() {
        let db = db().await;
        let entries = ["a", "b", "c"].map(|x| entry(x.into())).to_vec();
        assert!(store_entries(&db, entries[..2].to_vec()).await.is_empty());
        assert!(store_entries(&db, entries).await.is_empty());
        assert_eq!(stored(&db).await, ["a", "b", "c"]);
    }
}
