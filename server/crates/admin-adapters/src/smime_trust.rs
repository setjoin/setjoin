//! Thin gateway adapter for `smime-trust-listener`; cache state machine lives
//! in `setjoin_mail_security::worker::smime_trust`.

use setjoin_mail_security::smime::trust::TrustCache;
use setjoin_mail_security::worker::smime_trust::SmimeTrustController;
use setjoin_pg::workers::DirectListener;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

pub use setjoin_mail_security::worker::smime_trust::{CHANNEL, NAME};

pub struct SmimeTrustListener {
    controller: SmimeTrustController,
    direct_dsn: String,
}

impl SmimeTrustListener {
    pub fn new(cache: Arc<TrustCache>, direct_dsn: String) -> Self {
        Self {
            controller: SmimeTrustController::new(cache),
            direct_dsn,
        }
    }

    pub fn listening(&self) -> bool {
        self.controller.listening()
    }

    pub fn on_notification(&self) {
        self.controller.on_notification();
    }

    async fn listen(&self) {
        let mut backoff = Duration::from_secs(1);
        loop {
            let connection = tokio::time::timeout(
                Duration::from_secs(2),
                DirectListener::connect(&self.direct_dsn, CHANNEL),
            )
            .await;
            let mut listener = match connection {
                Ok(Ok(listener)) => listener,
                _ => {
                    eprintln!("smime trust listener: direct LISTEN unavailable; retrying");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
            backoff = Duration::from_secs(1);
            self.controller.on_connected();
            while listener.recv().await.is_some() {
                self.controller.on_notification();
            }
            self.controller.on_disconnected();
            let _ = listener.close().await;
            tokio::time::sleep(backoff).await;
        }
    }

    pub async fn run_until(self: Arc<Self>, shutdown: impl Future<Output = ()>) {
        tokio::pin!(shutdown);
        tokio::select! {
            _ = &mut shutdown => {}
            _ = self.listen() => {}
        }
        self.controller.on_disconnected();
    }

    pub async fn run_with_hub(
        self: Arc<Self>,
        hub: setjoin_pg::ListenHub,
        shutdown: impl Future<Output = ()>,
    ) {
        tokio::pin!(shutdown);
        let Ok(mut sub) = hub.subscribe(CHANNEL).await else {
            shutdown.await;
            return;
        };
        self.controller.on_connected();
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                event = sub.recv() => {
                    match event {
                        Some(_) => self.controller.on_notification(),
                        None => break,
                    }
                }
            }
        }
        self.controller.on_disconnected();
    }
}
