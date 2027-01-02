//! One queue attempt. Network I/O is cancellable. A database checkpoint
//! always runs to completion or its worker-pool deadline before shutdown.
use super::{Disposition, Failure, Item, Reply, Session, Statements};
use setjoin_pg::Type;
use std::{future::Future, time::Duration};
use tokio::{
    sync::watch,
    time::{interval_at, Instant, Interval, MissedTickBehavior},
};

const RENEW: Duration = Duration::from_secs(60);

pub(super) struct Lease<'a> {
    item: &'a Item,
    db: &'a Statements,
    shutdown: watch::Receiver<bool>,
    heartbeat: Interval,
    pub position: i32,
}

fn interrupted() -> Failure {
    Failure {
        disposition: Disposition::Interrupted,
        ..Failure::from("outbound delivery interrupted".to_owned())
    }
}

impl<'a> Lease<'a> {
    pub fn new(item: &'a Item, db: &'a Statements, shutdown: watch::Receiver<bool>) -> Self {
        let mut heartbeat = interval_at(Instant::now() + RENEW, RENEW);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self {
            item,
            db,
            shutdown,
            heartbeat,
            position: 0,
        }
    }

    async fn progress(&self, action: &str, host: Option<&str>) -> Result<(), Failure> {
        let position = (action != "renew").then_some(self.position);
        let rows = self
            .db
            .query(
                "SELECT public.smtp_outbound_progress($1,$2,$3,$4,$5,$6,$7)",
                &[
                    (&self.item.id, Type::INT8),
                    (&self.item.mailbox, Type::INT8),
                    (&self.item.attempt, Type::INT4),
                    (&self.item.version, Type::TEXT),
                    (&action, Type::TEXT),
                    (&position, Type::INT4),
                    (&host, Type::TEXT),
                ],
            )
            .await
            .map_err(|_| interrupted())?;
        match rows.as_slice() {
            [row] if row.try_get::<_, bool>(0).ok() == Some(true) => Ok(()),
            _ => Err(interrupted()),
        }
    }

    pub async fn release(&self) {
        let result = self
            .db
            .query(
                "SELECT public.smtp_outbound_recover($1,$2,$3,$4)",
                &[
                    (&self.item.id, Type::INT8),
                    (&self.item.mailbox, Type::INT8),
                    (&self.item.attempt, Type::INT4),
                    (&self.item.version, Type::TEXT),
                ],
            )
            .await;
        if !matches!(result.as_deref(), Ok([row]) if row.try_get::<_, i32>(0).ok() == Some(1)) {
            eprintln!(
                "outbound-mail: queue id={} release unconfirmed, leaving recovery to the worker",
                self.item.id
            );
        }
    }

    pub async fn io<F: Future>(&mut self, operation: F) -> Result<F::Output, Failure> {
        tokio::pin!(operation);
        loop {
            if *self.shutdown.borrow() {
                return Err(interrupted());
            }
            tokio::select! {
                biased;
                _ = self.shutdown.changed() => return Err(interrupted()),
                _ = self.heartbeat.tick() => self.progress("renew", None).await?,
                value = &mut operation => return Ok(value),
            }
        }
    }

    pub async fn send(
        &mut self,
        session: &mut Session,
        host: &str,
        to: &str,
        raw: &[u8],
    ) -> Result<Reply, Failure> {
        let item = self.item;
        let body = self
            .io(session.envelope(&item.from, to, raw, item.requires_binarymime))
            .await?
            .map_err(|mut e| {
                e.tls = session.tls;
                e
            })?;
        if *self.shutdown.borrow() {
            return Err(interrupted());
        }
        self.progress("begin", None).await?;
        if *self.shutdown.borrow() {
            // Shutdown arrived while the transition committed. No transfer
            // has been polled yet, so the body is provably unsent.
            self.progress("unsent", None).await?;
            return Err(interrupted());
        }
        let result = self.io(session.transfer(body)).await?.map_err(|mut e| {
            e.tls = session.tls;
            e
        });
        match &result {
            Ok(_) => self.progress("accepted", Some(host)).await?,
            Err(e) if e.disposition == Disposition::Retry => self.progress("refused", None).await?,
            // A canceled transfer, lost final response or failed checkpoint
            // leaves the marker in place. No other MX may receive this body.
            Err(_) => {}
        }
        result
    }
}
