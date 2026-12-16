//! `booking-expiry` worker logic (#684): every ten minutes, expire overdue bookings.
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const NAME: &str = "booking-expiry";
pub const INTERVAL: Duration = Duration::from_secs(600);

pub trait BookingExpiryStore: Send + Sync {
    fn expire_due(&self) -> BoxFuture<'_, Result<(), String>>;
}

pub struct BookingExpiryRunner {
    store: Arc<dyn BookingExpiryStore>,
}

impl BookingExpiryRunner {
    pub fn new(store: Arc<dyn BookingExpiryStore>) -> Self {
        Self { store }
    }

    pub async fn tick(&self) -> Result<(), String> {
        self.store.expire_due().await
    }

    pub async fn sweep(&self) {
        if self.tick().await.is_err() {
            eprintln!("booking sweeper: booking_expire_due failed");
        }
    }

    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + INTERVAL, INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tokio::pin!(stop);
        loop {
            tokio::select! {biased; _ = &mut stop => return, _ = ticks.tick() => {}}
            tokio::select! {biased; _ = &mut stop => return, _ = self.sweep() => {}}
        }
    }
}
