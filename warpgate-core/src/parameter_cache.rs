use std::time::Duration;

use futures::future::BoxFuture;
use sea_orm::{DatabaseConnection, DbErr};
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::warn;
use warpgate_common::WarpgateError;

const REFRESH_INTERVAL: Duration = Duration::from_secs(5);

type Load<T> =
    Box<dyn for<'a> Fn(&'a DatabaseConnection) -> BoxFuture<'a, Result<T, DbErr>> + Send + Sync>;

pub struct CachedParameter<T> {
    db: DatabaseConnection,
    load: Load<T>,
    interval: Duration,
    // held during the query
    last: Mutex<Option<(Instant, Result<T, DbErr>)>>,
}

impl<T: Clone> CachedParameter<T> {
    pub fn new(
        db: DatabaseConnection,
        load: impl for<'a> Fn(&'a DatabaseConnection) -> BoxFuture<'a, Result<T, DbErr>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self::every(REFRESH_INTERVAL, db, load)
    }

    pub(crate) fn every(
        interval: Duration,
        db: DatabaseConnection,
        load: impl for<'a> Fn(&'a DatabaseConnection) -> BoxFuture<'a, Result<T, DbErr>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            db,
            load: Box::new(load),
            interval,
            last: Mutex::new(None),
        }
    }

    pub async fn get(&self) -> Result<T, WarpgateError> {
        let mut last = self.last.lock().await;
        if let Some((read_at, value)) = &*last
            && read_at.elapsed() < self.interval
        {
            return Ok(value.clone()?);
        }
        let value = (self.load)(&self.db).await;
        if let Err(error) = &value {
            warn!(%error, "Failed to read the parameters");
        }
        *last = Some((Instant::now(), value.clone()));
        Ok(value?)
    }

    /// Makes the next [`Self::get`] read the DB. A read in progress finishes first
    pub async fn invalidate(&self) {
        *self.last.lock().await = None;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn reads_at_most_once_per_interval_and_keeps_a_failure_for_it() {
        let loads = Arc::new(AtomicUsize::new(0));
        let failing = Arc::new(AtomicBool::new(true));
        let interval = Duration::from_millis(200);
        let cached = CachedParameter::every(interval, DatabaseConnection::default(), {
            let (loads, failing) = (loads.clone(), failing.clone());
            move |_| {
                loads.fetch_add(1, Ordering::Relaxed);
                let failing = failing.load(Ordering::Relaxed);
                Box::pin(async move {
                    if failing {
                        Err(DbErr::Custom("unreachable".into()))
                    } else {
                        Ok(1)
                    }
                })
            }
        });

        assert!(cached.get().await.is_err());
        failing.store(false, Ordering::Relaxed);
        assert!(cached.get().await.is_err());
        assert_eq!(loads.load(Ordering::Relaxed), 1);

        tokio::time::sleep(interval).await;
        assert_eq!(cached.get().await.unwrap(), 1);
        assert_eq!(cached.get().await.unwrap(), 1);
        assert_eq!(loads.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn an_invalidated_value_is_read_again_within_the_interval() {
        let value = Arc::new(AtomicUsize::new(1));
        let cached = CachedParameter::new(DatabaseConnection::default(), {
            let value = value.clone();
            move |_| {
                let value = value.load(Ordering::Relaxed);
                Box::pin(async move { Ok(value) })
            }
        });

        assert_eq!(cached.get().await.unwrap(), 1);
        value.store(2, Ordering::Relaxed);
        assert_eq!(cached.get().await.unwrap(), 1);
        cached.invalidate().await;
        assert_eq!(cached.get().await.unwrap(), 2);
    }
}
