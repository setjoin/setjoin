//! V293 and sql/reducers/blob_gc.sql define the two durable jobs and their keys.
//! #683 requires a committed, fenced completion and an unambiguous sibling
//! check on *both* branches before deleting the only remaining staged bytes.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    task::Poll,
    time::Duration,
};

use serde_json::{json, Value};
use setjoin_blobs::{
    promotion::{recover, PromotionFailure, PromotionStore},
    store::{BlobDeleteOutcome, BoxFuture, ObjectStore},
};
use tokio_util::sync::CancellationToken;

const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const STAGE: &str = "tmp/blob-upload/0123456789abcdef0123456789abcdef";
const RECOVER: &str = "blob.promote_recover";
const VERIFY: &str = "blob.promote_verify";
const TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Active,
    Head,
    Copy,
    Complete,
    Siblings,
    Delete,
    Retry,
    DeadLetter,
}
use Step::*;

#[derive(Default)]
struct Peer {
    calls: Mutex<Vec<Step>>,
    stage: Option<String>,
    canonical: AtomicBool,
    head_error: Option<&'static str>,
    copy_error: Option<&'static str>,
    delete_error: bool,
    lost: AtomicBool,
    wake: CancellationToken,
    shutdown: CancellationToken,
    lose_after: Option<Step>,
    stop_after: Option<Step>,
    pending: Option<Step>,
    resume: CancellationToken,
}

impl Peer {
    fn key(&self) -> &str {
        self.stage.as_deref().unwrap_or(STAGE)
    }

    fn payload(&self) -> Value {
        json!({"sha256": HASH, "staging_key": self.key()})
    }

    async fn enter(&self, op: Step) {
        self.calls.lock().unwrap().push(op);
        if self.pending == Some(op) {
            self.resume.cancelled().await;
        }
        if self.lose_after == Some(op) {
            // Exercise the guard's atomic flag before the token wakes.
            self.lost.store(true, Ordering::Release);
        }
        if self.stop_after == Some(op) {
            self.shutdown.cancel();
        }
    }

    fn assert_calls(&self, expected: &[Step]) {
        assert_eq!(*self.calls.lock().unwrap(), expected);
    }
}

impl ObjectStore for Peer {
    fn object_exists<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            assert_eq!(key, HASH);
            self.enter(Head).await;
            if let Some(err) = self.head_error {
                return Err(err.into());
            }
            Ok(self.canonical.load(Ordering::Acquire))
        })
    }

    fn promote_object<'a>(
        &'a self,
        from: &'a str,
        to: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            assert_eq!((from, to), (self.key(), HASH));
            self.enter(Copy).await;
            if let Some(err) = self.copy_error {
                return Err(err.into());
            }
            assert!(!self.canonical.swap(true, Ordering::AcqRel));
            Ok(())
        })
    }

    fn delete_blob_checked<'a>(
        &'a self,
        key: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<BlobDeleteOutcome, String>> {
        Box::pin(async move {
            assert_eq!((key, timeout), (self.key(), TIMEOUT));
            self.enter(Delete).await;
            if self.delete_error {
                return Err("storage offline".into());
            }
            Ok(BlobDeleteOutcome::Deleted)
        })
    }

    fn remove<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
        panic!("staging cleanup must use version-aware deletion")
    }
}

struct Claim<'a> {
    peer: &'a Peer,
    active: Result<bool, &'static str>,
    completion: Result<bool, &'static str>,
    siblings: Result<bool, &'static str>,
    failed: Result<(), &'static str>,
    failure: Option<PromotionFailure>,
    armed: bool,
}

impl<'a> Claim<'a> {
    fn new(peer: &'a Peer) -> Self {
        Self {
            peer,
            active: Ok(true),
            completion: Ok(true),
            siblings: Ok(false),
            failed: Ok(()),
            failure: None,
            armed: true,
        }
    }

    async fn run(&mut self, kind: &str) -> Result<(), &'static str> {
        let peer = self.peer;
        recover(self, peer, kind, &peer.payload(), TIMEOUT).await
    }
}

impl PromotionStore for Claim<'_> {
    type Error = &'static str;

    fn stopped(&self) -> bool {
        self.peer.shutdown.is_cancelled() || (self.armed && self.peer.lost.load(Ordering::Acquire))
    }

    async fn cancelled(&self) {
        tokio::select! {
            _ = self.peer.wake.cancelled(), if self.armed => {}
            _ = self.peer.shutdown.cancelled() => {}
        }
    }

    async fn active_blob(&self, key: &str) -> Result<bool, Self::Error> {
        assert_eq!(key, HASH);
        self.peer.enter(Active).await;
        self.active
    }

    async fn fail(&mut self, failure: PromotionFailure) -> Result<(), Self::Error> {
        self.peer
            .enter(match &failure {
                PromotionFailure::Invalid(_) => DeadLetter,
                PromotionFailure::Transient(_) => Retry,
            })
            .await;
        assert!(self.failure.replace(failure).is_none());
        self.failed
    }

    async fn complete(&mut self) -> Result<bool, Self::Error> {
        assert!(self.armed);
        self.peer.enter(Complete).await;
        if self.completion == Ok(true) {
            self.armed = false;
            // A tick against a completed row must not suppress cleanup.
            self.peer.wake.cancel();
        }
        self.completion
    }

    async fn staging_needed(&self, key: &str) -> Result<bool, Self::Error> {
        assert!(!self.armed);
        assert_eq!(key, self.peer.key());
        self.peer.enter(Siblings).await;
        self.siblings
    }
}

#[tokio::test]
async fn both_jobs_restore_missing_bytes_then_delete_only_the_confirmed_staging_key() {
    for kind in [RECOVER, VERIFY] {
        for len in [16, 32, 64] {
            let peer = Peer {
                stage: Some(format!("tmp/blob-upload/{}", "f".repeat(len))),
                ..Peer::default()
            };
            Claim::new(&peer).run(kind).await.unwrap();
            peer.assert_calls(&[Active, Head, Copy, Complete, Siblings, Delete]);
            assert!(peer.canonical.load(Ordering::Acquire));
        }
    }
}

#[tokio::test]
async fn ambiguous_completion_after_copy_and_redelivery_never_copy_twice() {
    let peer = Peer::default();
    let mut first = Claim::new(&peer);
    first.completion = Err("commit unknown");
    assert_eq!(first.run(RECOVER).await, Err("commit unknown"));
    peer.assert_calls(&[Active, Head, Copy, Complete]);

    let mut next = Claim::new(&peer);
    next.siblings = Ok(true);
    next.run(RECOVER).await.unwrap();
    peer.assert_calls(&[
        Active, Head, Copy, Complete, Active, Head, Complete, Siblings,
    ]);
}

#[tokio::test]
async fn absent_or_purging_skips_s3_recovery_but_requires_the_same_cleanup_proofs() {
    for active in [false, true] {
        for siblings in [Ok(false), Ok(true), Err("sibling commit unknown")] {
            let peer = Peer {
                canonical: AtomicBool::new(true),
                ..Peer::default()
            };
            let mut claim = Claim::new(&peer);
            claim.active = Ok(active);
            claim.siblings = siblings;
            assert_eq!(claim.run(VERIFY).await, siblings.map(|_| ()));
            let mut expected = vec![Active];
            if active {
                expected.push(Head);
            }
            expected.extend([Complete, Siblings]);
            if siblings == Ok(false) {
                expected.push(Delete);
            }
            peer.assert_calls(&expected);
        }
    }
}

#[tokio::test]
async fn unreadable_blob_state_never_becomes_inactive() {
    let peer = Peer::default();
    let mut claim = Claim::new(&peer);
    claim.active = Err("blob read failed");
    assert_eq!(claim.run(RECOVER).await, Err("blob read failed"));
    peer.assert_calls(&[Active]);
}

#[tokio::test]
async fn rejected_generation_or_failed_completion_cannot_start_either_cleanup_path() {
    for active in [false, true] {
        for completion in [Ok(false), Err("queue unavailable")] {
            let peer = Peer::default();
            let mut claim = Claim::new(&peer);
            claim.active = Ok(active);
            claim.completion = completion;
            assert_eq!(claim.run(RECOVER).await, completion.map(|_| ()));
            if active {
                peer.assert_calls(&[Active, Head, Copy, Complete]);
            } else {
                peer.assert_calls(&[Active, Complete]);
            }
        }
    }
}

#[tokio::test]
async fn unsupported_head_cannot_complete_recovery_or_discard_staging() {
    struct NoHead;
    impl ObjectStore for NoHead {
        fn remove<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
            panic!("staging is still required")
        }
    }

    let peer = Peer::default();
    let mut claim = Claim::new(&peer);
    recover(&mut claim, &NoHead, RECOVER, &peer.payload(), TIMEOUT)
        .await
        .unwrap();
    peer.assert_calls(&[Active, Retry]);
    assert!(matches!(
        claim.failure,
        Some(PromotionFailure::Transient(_))
    ));
}

#[tokio::test]
async fn storage_failures_retain_bytes_and_use_the_original_durable_retry_reasons() {
    for (kind, head_error, copy_error) in [
        (RECOVER, Some("timeout"), None),
        (VERIFY, None, Some("quota exceeded")),
        (RECOVER, None, Some("disk full")),
    ] {
        for failed in [Ok(()), Err("retry commit failed")] {
            let peer = Peer {
                head_error,
                copy_error,
                ..Peer::default()
            };
            let mut claim = Claim::new(&peer);
            claim.failed = failed;
            assert_eq!(claim.run(kind).await, failed);
            let expected = if let Some(error) = head_error {
                peer.assert_calls(&[Active, Head, Retry]);
                format!("{kind} HEAD {HASH} failed: {error}")
            } else {
                peer.assert_calls(&[Active, Head, Copy, Retry]);
                format!(
                    "{kind} promote {STAGE} -> {HASH} failed: {}",
                    copy_error.unwrap()
                )
            };
            assert_eq!(claim.failure, Some(PromotionFailure::Transient(expected)));
        }
    }
}

#[tokio::test]
async fn unrelated_job_kinds_cannot_promote_or_release_valid_staging() {
    for kind in ["", "blob.worm_arm", "blob.promote_verify.extra"] {
        let peer = Peer::default();
        let mut claim = Claim::new(&peer);
        assert_eq!(claim.run(kind).await, Ok(()));
        assert!(matches!(claim.failure, Some(PromotionFailure::Invalid(_))));
        peer.assert_calls(&[DeadLetter]);
    }
}

#[tokio::test]
async fn malformed_payloads_are_dead_lettered_before_any_blob_or_object_io() {
    for payload in [
        Value::Null,
        json!([HASH, STAGE]),
        json!({"sha256": HASH}),
        json!({"sha256": HASH, "staging_key": 42}),
        json!({"sha256": &HASH[..63], "staging_key": STAGE}),
        json!({"sha256": HASH.to_uppercase(), "staging_key": STAGE}),
        json!({"sha256": "g".repeat(64), "staging_key": STAGE}),
        json!({"sha256": format!("blobs/{HASH}"), "staging_key": STAGE}),
        json!({"sha256": HASH, "staging_key": HASH}),
        json!({"sha256": HASH, "staging_key": format!("tmp/upload/{HASH}")}),
        json!({"sha256": HASH, "staging_key": format!("tmp/blob-upload/../../{HASH}")}),
        json!({"sha256": HASH, "staging_key": "tmp/blob-upload/"}),
        json!({"sha256": HASH, "staging_key": "tmp/blob-upload/0123456789abcde"}),
        json!({"sha256": HASH, "staging_key": "tmp/blob-upload/0123456789abcdeg"}),
        json!({"sha256": HASH, "staging_key": format!("tmp/blob-upload/{HASH}0")}),
    ] {
        for failed in [Ok(()), Err("dead letter failed")] {
            let peer = Peer::default();
            let mut claim = Claim::new(&peer);
            claim.failed = failed;
            assert_eq!(
                recover(&mut claim, &peer, VERIFY, &payload, TIMEOUT).await,
                failed
            );
            assert!(matches!(claim.failure, Some(PromotionFailure::Invalid(_))));
            peer.assert_calls(&[DeadLetter]);
        }
    }
}

#[tokio::test]
async fn failed_cleanup_leaves_the_completed_job_to_the_abandoned_staging_sweep() {
    let peer = Peer {
        delete_error: true,
        ..Peer::default()
    };
    Claim::new(&peer).run(RECOVER).await.unwrap();
    peer.assert_calls(&[Active, Head, Copy, Complete, Siblings, Delete]);
}

#[tokio::test]
async fn observed_lease_loss_fences_every_next_step_including_retry_and_completion() {
    for (lose_after, active, head_error, copy_error, expected) in [
        (None, true, None, None, vec![]),
        (Some(Active), false, None, None, vec![Active]),
        (Some(Active), true, None, None, vec![Active]),
        (Some(Head), true, None, None, vec![Active, Head]),
        (Some(Head), true, Some("timeout"), None, vec![Active, Head]),
        (Some(Copy), true, None, None, vec![Active, Head, Copy]),
        (
            Some(Copy),
            true,
            None,
            Some("full"),
            vec![Active, Head, Copy],
        ),
    ] {
        let peer = Peer {
            lost: AtomicBool::new(lose_after.is_none()),
            lose_after,
            head_error,
            copy_error,
            ..Peer::default()
        };
        let mut claim = Claim::new(&peer);
        claim.active = Ok(active);
        claim.run(RECOVER).await.unwrap();
        peer.assert_calls(&expected);
    }

    let peer = Peer {
        lost: AtomicBool::new(true),
        ..Peer::default()
    };
    let mut claim = Claim::new(&peer);
    recover(&mut claim, &peer, RECOVER, &Value::Null, TIMEOUT)
        .await
        .unwrap();
    peer.assert_calls(&[]);
}

#[tokio::test]
async fn heartbeat_wakes_pending_io_without_a_settlement_or_any_further_effect() {
    for (step, expected) in [
        (Active, vec![Active]),
        (Head, vec![Active, Head]),
        (Copy, vec![Active, Head, Copy]),
    ] {
        let peer = Peer {
            pending: Some(step),
            ..Peer::default()
        };
        let mut claim = Claim::new(&peer);
        let mut run = std::pin::pin!(claim.run(VERIFY));
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        peer.assert_calls(&expected);
        peer.lost.store(true, Ordering::Release);
        peer.wake.cancel();
        assert_eq!(futures_util::poll!(run.as_mut()), Poll::Ready(Ok(())));
        peer.assert_calls(&expected);
    }
}

#[tokio::test]
async fn a_late_heartbeat_during_settlement_cannot_discard_the_fenced_result() {
    for completion in [Ok(true), Ok(false), Err("commit unknown")] {
        let peer = Peer {
            pending: Some(Complete),
            ..Peer::default()
        };
        let mut claim = Claim::new(&peer);
        claim.completion = completion;
        let mut run = std::pin::pin!(claim.run(VERIFY));
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        peer.assert_calls(&[Active, Head, Copy, Complete]);

        peer.lost.store(true, Ordering::Release);
        peer.wake.cancel();
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        peer.resume.cancel();
        assert_eq!(
            futures_util::poll!(run.as_mut()),
            Poll::Ready(completion.map(|_| ()))
        );
        if completion == Ok(true) {
            peer.assert_calls(&[Active, Head, Copy, Complete, Siblings, Delete]);
        } else {
            peer.assert_calls(&[Active, Head, Copy, Complete]);
        }
    }
}

#[tokio::test]
async fn supervisor_cancellation_still_stops_cleanup_after_the_heartbeat_is_disarmed() {
    for step in [Complete, Siblings] {
        let peer = Peer {
            stop_after: Some(step),
            ..Peer::default()
        };
        Claim::new(&peer).run(VERIFY).await.unwrap();
        if step == Complete {
            peer.assert_calls(&[Active, Head, Copy, Complete]);
        } else {
            peer.assert_calls(&[Active, Head, Copy, Complete, Siblings]);
        }
    }
}
