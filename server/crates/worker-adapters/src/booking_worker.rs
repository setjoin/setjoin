//! Gateway `WorkerPool` adapter over `setjoin_calendar::worker::booking_expiry`.
pub use setjoin_calendar::worker::booking_expiry::INTERVAL;
use setjoin_calendar::worker::booking_expiry::{
    BookingExpiryRunner, BookingExpiryStore, BoxFuture,
};
use setjoin_pg::WorkerPool;
use std::{future::Future, sync::Arc};

struct GatewayBookingExpiryStore(WorkerPool);

impl BookingExpiryStore for GatewayBookingExpiryStore {
    fn expire_due(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            if let Err(err) = tx.query(setjoin_calendar::EXPIRE_DUE, &[]).await {
                let _ = tx.rollback().await;
                return Err(err.message);
            }
            tx.commit().await.map_err(|e| e.message)?;
            Ok(())
        })
    }
}

pub struct BookingExpiry {
    runner: BookingExpiryRunner,
}

impl BookingExpiry {
    pub fn new(pool: WorkerPool) -> Self {
        Self {
            runner: BookingExpiryRunner::new(Arc::new(GatewayBookingExpiryStore(pool))),
        }
    }

    pub async fn tick(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.runner.tick().await.map_err(Into::into)
    }

    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        self.runner.run_until(stop).await
    }
}
