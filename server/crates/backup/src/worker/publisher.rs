use setjoin_pg::{workers::DirectListener, WorkerPool, WorkerSessionLock};
use std::{future::Future, time::Duration};
use tokio_util::sync::CancellationToken;

const KEY: &str = "setjoin:backup:publisher";
const LOST: &str = "backup publisher lock connection lost";

pub(super) struct DirectDsn(String);

impl DirectDsn {
    pub(super) fn new(direct: &str, worker: &str) -> Result<Self, String> {
        if direct.trim().is_empty() || direct.trim() == worker.trim() {
            return Err("backup requires DB_DIRECT_DSN distinct from DB_WORKER_DSN".into());
        }
        // try_session_lock opens its own socket from the DSN. It does not
        // inherit socket defaults from pooled connections.
        let dsn = if direct.starts_with("postgres://") || direct.starts_with("postgresql://") {
            let separator = if direct.contains('?') { '&' } else { '?' };
            format!("{direct}{separator}keepalives=1&keepalives_idle=30")
        } else {
            format!("{direct} keepalives=1 keepalives_idle=30")
        };
        DirectListener::validate_dsn(&dsn).map_err(|_| "invalid backup DB_DIRECT_DSN")?;
        Ok(Self(dsn))
    }

    pub(super) async fn listen(&self) -> Result<DirectListener, String> {
        DirectListener::connect(&self.0, "backup_run")
            .await
            .map_err(|e| e.to_string())
    }

    pub(super) async fn acquire(&self) -> Result<Publisher<WorkerSessionLock>, String> {
        // Only use the dedicated-connection API on this direct DSN. No
        // checkout or worker query ever runs through this handle.
        let direct = WorkerPool::from_dsn(&self.0, 1).map_err(|e| e.to_string())?;
        loop {
            if let Some(session) = direct.try_session_lock(KEY).await? {
                return Ok(Publisher::new(session));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

pub(super) trait Session: Clone + Send + Sync + 'static {
    fn probe(&self) -> impl Future<Output = Result<(), String>> + Send;
    fn connection_lost(&self) -> impl Future<Output = ()> + Send;
}

impl Session for WorkerSessionLock {
    fn probe(&self) -> impl Future<Output = Result<(), String>> + Send {
        self.ensure_connected()
    }

    fn connection_lost(&self) -> impl Future<Output = ()> + Send {
        WorkerSessionLock::connection_lost(self)
    }
}

#[derive(Clone)]
pub(super) struct Publisher<S> {
    pub(super) session: S,
    failed: CancellationToken,
}

impl<S: Session> Publisher<S> {
    pub(super) fn new(session: S) -> Self {
        Self {
            session,
            failed: CancellationToken::new(),
        }
    }

    pub(super) async fn run_locked(
        &self,
        stop: impl Future<Output = ()>,
        work: impl Future<Output = ()>,
    ) -> Result<(), String> {
        tokio::select! {
            biased;
            _ = stop => Ok(()),
            _ = self.session.connection_lost() => Err(LOST.into()),
            _ = self.failed.cancelled() => Err(LOST.into()),
            _ = work => Err("backup publisher stopped unexpectedly".into()),
        }
    }

    pub(super) async fn ensure_connected(&self) -> Result<(), String> {
        // A failed probe is fatal even if the run or replica logs and
        // consumes the error before the connection driver reports EOF.
        tokio::select! {
            biased;
            _ = self.failed.cancelled() => return Err(LOST.into()),
            _ = self.session.connection_lost() => {}
            result = tokio::time::timeout(Duration::from_secs(10), self.session.probe()) => {
                if matches!(result, Ok(Ok(()))) && !self.failed.is_cancelled() {
                    return Ok(());
                }
            }
        }
        self.failed.cancel();
        Err(LOST.into())
    }
}

#[cfg(test)]
mod tests {
    use super::DirectDsn;

    #[test]
    fn publisher_requires_direct_dsn_and_forces_keepalives() -> Result<(), String> {
        let worker = "host=worker";
        for invalid in ["", "  ", worker, " host=worker ", "bad_option=1"] {
            assert!(DirectDsn::new(invalid, worker).is_err());
        }
        for (direct, expected) in [
            (
                "host=direct keepalives=0",
                "host=direct keepalives=0 keepalives=1 keepalives_idle=30",
            ),
            (
                "postgres://direct/db",
                "postgres://direct/db?keepalives=1&keepalives_idle=30",
            ),
            (
                "postgresql://direct/db?sslmode=disable",
                "postgresql://direct/db?sslmode=disable&keepalives=1&keepalives_idle=30",
            ),
        ] {
            assert_eq!(DirectDsn::new(direct, worker)?.0, expected);
        }
        Ok(())
    }
}
