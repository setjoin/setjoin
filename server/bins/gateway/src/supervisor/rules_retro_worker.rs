//! WorkQueue consumer for historical mail rule sweeps.

use std::time::Duration;

use setjoin_pg::{ListenEvent, Type, WorkerPool};
use setjoin_workqueue::{
    BackoffPolicy, ClaimSpec, WorkHeartbeatGuard, WorkItem, WorkQueueError, WORK_WAKEUP_CHANNEL,
};

use super::TaskCtx;

const KIND: &str = "rules.retro_chunk";
const CHUNK_LIMIT: i32 = 200;
const LEASE_SECS: i32 = 60;
const CHUNK_TIMEOUT: Duration = Duration::from_secs(20);
const POLL_INTERVAL: Duration = Duration::from_secs(5);

pub struct RulesRetroWorker;

impl RulesRetroWorker {
    pub async fn drain_once(&self, ctx: &TaskCtx) -> Result<bool, WorkQueueError> {
        if ctx.cancel.is_cancelled() {
            return Ok(false);
        }
        let queue = &ctx.work_queue;
        let worker_id = &ctx.node_id;
        let spec = ClaimSpec::new(worker_id.as_str(), vec![KIND.to_owned()])
            .with_batch(1)
            .with_lease_secs(LEASE_SECS);
        let Some(item) = queue.claim(&spec).await?.into_iter().next() else {
            return Ok(false);
        };
        let safe_lease = ctx.safe_leases.track_work(item.id, item.claim_generation);
        let result = {
            let _heartbeat = WorkHeartbeatGuard::spawn(
                queue.clone(),
                item.id,
                item.claim_generation,
                worker_id.clone(),
                LEASE_SECS,
            );
            execute_chunk(&ctx.pool, &item, worker_id).await
        };
        let settlement = match result {
            Ok(()) => Ok(()),
            Err(error) => {
                let code = error.sqlstate.as_deref().unwrap_or("unavailable");
                let reason = format!("rules retro chunk execution failed ({code})");
                let permanent = matches!(code, "22P02" | "22003" | "BZ120")
                    || error.hint.as_deref() == Some(r#"{"type":"invalid_rules_retro_chunk"}"#);
                if permanent {
                    queue
                        .dead_letter(item.id, item.claim_generation, worker_id, &reason)
                        .await
                        .map(|_| ())
                } else {
                    queue
                        .fail_transient(
                            item.id,
                            item.claim_generation,
                            worker_id,
                            &reason,
                            BackoffPolicy::default().jittered_delay(item.attempts),
                        )
                        .await
                        .map(|_| ())
                }
            }
        };
        safe_lease.disarm();
        settlement.map(|()| true)
    }

    pub async fn run(self, ctx: TaskCtx) -> Result<(), String> {
        let mut wake = match &ctx.listen_hub {
            Some(hub) => hub.subscribe(WORK_WAKEUP_CHANNEL).await.ok(),
            None => None,
        };
        let mut poll = tokio::time::interval(POLL_INTERVAL);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        while !ctx.cancel.is_cancelled() {
            let drained = tokio::select! {
                biased;
                _ = ctx.abort_inflight.cancelled() => return Ok(()),
                result = self.drain_once(&ctx) => result,
            };
            match drained {
                Ok(true) => continue,
                Ok(false) => {}
                Err(_) => eprintln!("rules-retro-worker: queue operation failed"),
            }

            tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => break,
                _ = poll.tick() => {}
                event = async {
                    match wake.as_mut() {
                        Some(sub) => sub.recv().await,
                        None => std::future::pending::<Option<ListenEvent>>().await,
                    }
                } => {
                    if event.is_none() {
                        wake = None;
                    }
                }
            }
        }
        Ok(())
    }
}

async fn execute_chunk(
    pool: &WorkerPool,
    item: &WorkItem,
    worker_id: &str,
) -> Result<(), setjoin_pg::StatementFailure> {
    let mut tx = pool
        .begin_read_committed_write_bounded(CHUNK_TIMEOUT)
        .await?;
    let generation = i64::from(item.claim_generation);
    if let Err(error) = tx
        .query(
            "SELECT public.rules_retro_execute_chunk($1, $2, $3, $4)",
            &[
                (&item.id, Type::INT8),
                (&generation, Type::INT8),
                (&worker_id, Type::TEXT),
                (&CHUNK_LIMIT, Type::INT4),
            ],
        )
        .await
    {
        let _ = tx.rollback().await;
        return Err(error);
    }
    tx.commit().await
}
