//! Direct database helpers (`LISTEN/NOTIFY` and revocation rows) for workers.

use futures_util::future::poll_fn;
use std::{
    sync::{Arc, RwLock},
    task::Poll,
};
use tokio::sync::mpsc;
use tokio_postgres::{AsyncMessage, Client, NoTls, Notification};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Debug)]
pub struct SessionRevocation {
    pub user_id: i64,
    pub scope: String,
    pub jti: String,
    pub family: String,
    pub not_before_nanos: i128,
    pub expires_at_nanos: Option<i128>,
}

/// A LISTEN subscription on an explicitly supplied direct PostgreSQL DSN.
pub struct DirectListener {
    client: Option<Client>,
    notifications: mpsc::UnboundedReceiver<Notification>,
    driver: Option<tokio::task::JoinHandle<Result<(), tokio_postgres::Error>>>,
}

// A single nonblocking poll and its terminal state change are indivisible to
// consumers of state. Never hold the state lock across an await.
struct DisconnectGuard<S, F: FnOnce(&mut S)> {
    state: Arc<RwLock<S>>,
    on_disconnect: Option<F>,
}

impl<S, F: FnOnce(&mut S)> DisconnectGuard<S, F> {
    fn poll<T, E>(
        &mut self,
        poll: impl FnOnce() -> Poll<Option<Result<T, E>>>,
    ) -> Poll<Option<Result<T, E>>> {
        let mut state = self.state.write().unwrap();
        let result = poll();
        if matches!(result, Poll::Ready(None | Some(Err(_)))) {
            if let Some(disconnect) = self.on_disconnect.take() {
                disconnect(&mut state);
            }
        }
        result
    }
}

impl<S, F: FnOnce(&mut S)> Drop for DisconnectGuard<S, F> {
    fn drop(&mut self) {
        if let Some(disconnect) = self.on_disconnect.take() {
            disconnect(&mut self.state.write().unwrap());
        }
    }
}

impl DirectListener {
    /// Validate a listener's direct DSN at startup before spawning its reconnect loop.
    pub fn validate_dsn(dsn: &str) -> Result<(), tokio_postgres::Error> {
        dsn.parse::<tokio_postgres::Config>().map(|_| ())
    }

    pub async fn connect(direct_dsn: &str, channel: &str) -> Result<Self, Error> {
        Self::connect_guarded(direct_dsn, channel, Arc::new(RwLock::new(())), |_| {}).await
    }

    /// Poll the driver under the consumer's state lock. EOF/error invalidates
    /// that state before unlocking. Cancellation also invalidates it on drop.
    pub async fn connect_guarded<S: Send + Sync + 'static>(
        direct_dsn: &str,
        channel: &str,
        state: Arc<RwLock<S>>,
        on_disconnect: impl FnOnce(&mut S) + Send + 'static,
    ) -> Result<Self, Error> {
        if !crate::listen_hub::valid_channel(channel) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid notification channel",
            )
            .into());
        }
        let config = crate::pool::connection_config(direct_dsn)?;
        let (client, mut connection) = config.connect(NoTls).await?;
        let (send, notifications) = mpsc::unbounded_channel();
        let disconnect = DisconnectGuard {
            state,
            on_disconnect: Some(on_disconnect),
        };
        let driver = tokio::spawn(async move {
            let mut disconnect = disconnect;
            loop {
                match poll_fn(|cx| disconnect.poll(|| connection.poll_message(cx))).await {
                    Some(Ok(AsyncMessage::Notification(notification))) => {
                        let _ = send.send(notification);
                    }
                    Some(Ok(_)) => {}
                    Some(Err(error)) => break Err(error),
                    None => break Ok(()),
                }
            }
        });
        let listener = Self {
            client: Some(client),
            notifications,
            driver: Some(driver),
        };
        listener.listen(channel).await?;
        Ok(listener)
    }

    /// Add a trusted dispatcher channel on this same direct connection.
    pub async fn listen(&self, channel: &str) -> Result<(), Error> {
        self.channel_command("LISTEN", channel).await
    }

    pub async fn unlisten(&self, channel: &str) -> Result<(), Error> {
        self.channel_command("UNLISTEN", channel).await
    }

    async fn channel_command(&self, command: &str, channel: &str) -> Result<(), Error> {
        if !crate::listen_hub::valid_channel(channel) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid notification channel",
            )
            .into());
        }
        self.client
            .as_ref()
            .expect("live listener")
            .batch_execute(&format!("{command} \"{channel}\""))
            .await?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Option<Notification> {
        self.notifications.recv().await
    }

    pub async fn close(mut self) -> Result<(), Error> {
        drop(self.client.take());
        // Keep the handle in self so Drop can abort a cancelled close.
        let driver = self.driver.as_mut().ok_or("missing listener driver")?;
        driver.await??;
        Ok(())
    }
}

impl Drop for DirectListener {
    fn drop(&mut self) {
        if let Some(driver) = self.driver.take() {
            driver.abort();
        }
    }
}

#[cfg(test)]
mod disconnect_tests {
    use super::*;

    #[tokio::test]
    async fn cancelling_close_aborts_the_pending_driver() {
        use futures_util::FutureExt;

        let (mut stalled, wait) = tokio::sync::oneshot::channel::<()>();
        let driver = tokio::spawn(async move {
            let _ = wait.await;
            Ok(())
        });
        let listener = DirectListener {
            client: None,
            notifications: mpsc::unbounded_channel().1,
            driver: Some(driver),
        };
        assert!(listener.close().now_or_never().is_none());
        tokio::time::timeout(std::time::Duration::from_secs(2), stalled.closed())
            .await
            .expect("cancelled close detached the listener driver");
    }

    #[test]
    fn terminal_poll_excludes_publishers_until_invalidation() {
        for terminal in [None, Some(Err::<(), _>("lost"))] {
            let live = Arc::new(RwLock::new(true));
            let mut driver = DisconnectGuard {
                state: live.clone(),
                on_disconnect: Some(|state: &mut bool| *state = false),
            };
            let result = driver.poll(|| {
                assert!(live.try_write().is_err());
                Poll::Ready(terminal)
            });
            assert_eq!(result, Poll::Ready(terminal));
            assert!(!*live.read().unwrap());
        }
    }
}
