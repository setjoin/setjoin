//! Recover uploads committed before promotion and verify reactivated blobs
//! after a potentially late delete on an unversioned bucket (#551, #683).

use std::{future::Future, time::Duration};

use serde::Deserialize;
use serde_json::Value;

use crate::{
    gc::is_bare_sha256,
    retention::{
        BlobPromotePayload, BLOB_STAGING_PREFIX, WORK_KIND_PROMOTE_RECOVER,
        WORK_KIND_PROMOTE_VERIFY,
    },
    store::ObjectStore,
};

#[derive(Debug, PartialEq, Eq)]
pub enum PromotionFailure {
    Invalid(String),
    Transient(String),
}

/// Bound to one claimed item. Each read must return a committed boolean or
/// an error. Settlement uses the original worker, item and claim generation.
pub trait PromotionStore: Send + Sync {
    type Error;

    /// Check the lease-loss flag between steps and wake pending I/O on loss
    /// or shutdown. After acknowledged completion only shutdown applies.
    fn stopped(&self) -> bool;
    fn cancelled(&self) -> impl Future<Output = ()> + Send;

    /// False means the blob is absent or currently purging.
    fn active_blob(&self, sha256: &str) -> impl Future<Output = Result<bool, Self::Error>> + Send;
    fn fail(
        &mut self,
        failure: PromotionFailure,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
    /// Return true and stop lease renewal only on acknowledged completion.
    fn complete(&mut self) -> impl Future<Output = Result<bool, Self::Error>> + Send;
    /// Check both pending and leased jobs of either kind for this exact key.
    fn staging_needed(&self, key: &str) -> impl Future<Output = Result<bool, Self::Error>> + Send;
}

fn decode(kind: &str, payload: &Value) -> Result<BlobPromotePayload, String> {
    if !matches!(kind, WORK_KIND_PROMOTE_RECOVER | WORK_KIND_PROMOTE_VERIFY) {
        return Err("unexpected blob promotion job kind".into());
    }
    if !payload.is_object() {
        return Err(format!("invalid {kind} payload: expected object"));
    }
    let job = BlobPromotePayload::deserialize(payload)
        .map_err(|err| format!("invalid {kind} payload: {err}"))?;
    // Match both V293 enqueue paths. A prefix alone admits path components
    // that an HTTP client could normalize outside the staging namespace.
    let staged = job
        .staging_key
        .strip_prefix(BLOB_STAGING_PREFIX)
        .is_some_and(|suffix| {
            (16..=64).contains(&suffix.len())
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
    if !is_bare_sha256(&job.sha256) || !staged {
        return Err("invalid sha256 or staging_key prefix in blob.promote payload".into());
    }
    Ok(job)
}

/// Drop pending reads and object operations on cancellation. A settlement
/// already sent to the queue must instead run to its fenced result.
async fn while_running<F: Future>(
    claim: &impl PromotionStore,
    start: impl FnOnce() -> F,
) -> Option<F::Output> {
    if claim.stopped() {
        return None;
    }
    tokio::select! {
        biased;
        _ = claim.cancelled() => None,
        result = async { start().await } => Some(result),
    }
}

async fn fail<S: PromotionStore>(claim: &mut S, failure: PromotionFailure) -> Result<(), S::Error> {
    if !claim.stopped() {
        claim.fail(failure).await?;
    }
    Ok(())
}

/// Both durable job kinds use HEAD before server-side copy, including on
/// redelivery after an ambiguous copy or completion. Never buffer the object.
pub async fn recover<S: PromotionStore>(
    claim: &mut S,
    objects: &dyn ObjectStore,
    kind: &str,
    payload: &Value,
    delete_timeout: Duration,
) -> Result<(), S::Error> {
    let job = match decode(kind, payload) {
        Ok(job) => job,
        Err(reason) => return fail(claim, PromotionFailure::Invalid(reason)).await,
    };
    let sha = job.sha256.as_str();
    let stage = job.staging_key.as_str();
    let Some(active) = while_running(claim, || claim.active_blob(sha)).await else {
        return Ok(());
    };
    if active? {
        let Some(head) = while_running(claim, || objects.object_exists(sha)).await else {
            return Ok(());
        };
        let result = match head {
            Ok(true) => Ok(()),
            Ok(false) => {
                let Some(copy) = while_running(claim, || objects.promote_object(stage, sha)).await
                else {
                    return Ok(());
                };
                copy.map_err(|err| format!("{kind} promote {stage} -> {sha} failed: {err}"))
            }
            Err(err) => Err(format!("{kind} HEAD {sha} failed: {err}")),
        };
        if let Err(reason) = result {
            return fail(claim, PromotionFailure::Transient(reason)).await;
        }
    }

    // Inactive jobs also share staging with a possible delayed verification.
    if claim.stopped() || !claim.complete().await? {
        return Ok(());
    }
    let Some(needed) = while_running(claim, || claim.staging_needed(stage)).await else {
        return Ok(());
    };
    if !needed? {
        // The item is already complete. GC retries abandoned staging later.
        let _ = while_running(claim, || objects.delete_blob_checked(stage, delete_timeout)).await;
    }
    Ok(())
}
