//! Exchange mailbox admission and assessment artifact deletion.
//! Only the assessment worker drains already-authorized work globally, even
//! with the feature toggle off. It has no authority over mailbox items.
use crate::blob_store::{ObjectStore, S3Store};
use serde::{Deserialize, Serialize};
use setjoin_mailboxes::exchange_artifact::{ReceiptSigner, ReceiptSubject, SignedReceipt};
use setjoin_pg::{Type, WorkerPool};
use sha2::{Digest, Sha256};
use std::{future::Future, sync::Arc, time::Duration};
pub const NAME: &str = "exchange-assessment-deletion";
pub const INTERVAL: Duration = Duration::from_secs(60);
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Artifact {
    id: i64,
    run_id: i64,
    object_key: String,
    sha256: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Subject<'a> {
    request_id: i64,
    project_id: i64,
    scope: &'a str,
    artifacts: &'a [Artifact],
}

impl Subject<'_> {
    async fn remove(
        &self,
        signer: &ReceiptSigner,
        store: &dyn ObjectStore,
        installation: &str,
        tenant: i64,
    ) -> Option<(String, SignedReceipt)> {
        let raw = serde_json::to_vec(self).ok()?;
        let sha = format!("{:x}", Sha256::digest(&raw));
        let now = jiff::Timestamp::now()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        let Ok(receipt) = signer.sign(
            ReceiptSubject {
                kind: "deletion",
                sha256: &sha,
                installation,
                tenant,
                project: self.project_id,
                disposition: "backup_expiry_pending",
            },
            &now,
        ) else {
            eprintln!(
                "exchange deletion: receipt signing failed request={}",
                self.request_id
            );
            return None;
        };
        for artifact in self.artifacts {
            if store.remove(&artifact.object_key).await.is_err() {
                eprintln!(
                    "exchange deletion: object removal failed request={} artifact={}",
                    self.request_id, artifact.id
                );
                return None;
            }
        }
        Some((sha, receipt))
    }
}

pub struct DeletionWorker<S = S3Store> {
    pool: WorkerPool,
    store: Arc<S>,
    signer: Arc<ReceiptSigner>,
}
impl<S: ObjectStore> DeletionWorker<S> {
    pub fn new(pool: WorkerPool, store: Arc<S>, signer: Arc<ReceiptSigner>) -> Self {
        Self {
            pool,
            store,
            signer,
        }
    }
    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        let mut ticks = tokio::time::interval(INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(stop);
        loop {
            tokio::select! {biased;_= &mut stop=>return,_=ticks.tick()=>{}}
            tokio::select! {biased;_= &mut stop=>return,_=self.tick()=>{}}
        }
    }
    /// One externally observable sweep. Failed items remain requested for retry.
    pub async fn tick(&self) {
        let mut tx = match self.pool.begin_repeatable_read_only().await {
            Ok(tx) => tx,
            Err(e) => {
                eprintln!("exchange deletion: worker connection failed: {}", e.message);
                return;
            }
        };
        let rows=match tx.query("SELECT d.id,d.project_id,p.domain_id,d.run_id,d.scope,u.installation_id::text, COALESCE(jsonb_agg(jsonb_build_object('id',a.id,'runId',a.run_id,'objectKey',a.object_key,'sha256',a.sha256) ORDER BY a.id) FILTER (WHERE a.id IS NOT NULL),'[]'::jsonb)::text FROM exchange_assessment_deletion_requests d JOIN exchange_assessment_projects p ON p.id=d.project_id CROSS JOIN public.installation_identity_read() u LEFT JOIN exchange_assessment_runs r ON r.project_id=d.project_id LEFT JOIN exchange_assessment_artifacts a ON a.run_id=r.id AND ((d.scope='artifact' AND a.id=d.artifact_id) OR (d.scope='run' AND a.run_id=d.run_id) OR d.scope='project') WHERE d.state='requested' GROUP BY d.id,d.project_id,p.domain_id,d.run_id,d.scope,u.installation_id ORDER BY d.id LIMIT 20",&[]).await{Ok(r)=>r,Err(e)=>{let _=tx.rollback().await;eprintln!("exchange deletion: list failed: {}",e.message);return;}};
        if let Err(e) = tx.commit().await {
            eprintln!("exchange deletion: list commit failed: {}", e.message);
            return;
        }
        for row in rows {
            let decoded = (|| {
                Some((
                    row.try_get::<_, i64>(0).ok()?,
                    row.try_get::<_, i64>(1).ok()?,
                    row.try_get::<_, i64>(2).ok()?,
                    row.try_get::<_, String>(4).ok()?,
                    row.try_get::<_, String>(5).ok()?,
                    serde_json::from_str::<Vec<Artifact>>(&row.try_get::<_, String>(6).ok()?)
                        .ok()?,
                ))
            })();
            let Some((request, project, domain, scope, installation, artifacts)) = decoded else {
                eprintln!("exchange deletion: invalid work row");
                continue;
            };
            let subject = Subject {
                request_id: request,
                project_id: project,
                scope: &scope,
                artifacts: &artifacts,
            };
            let Some((sha, receipt)) = subject
                .remove(&self.signer, self.store.as_ref(), &installation, domain)
                .await
            else {
                continue;
            };
            let algorithm = receipt.algorithm.as_str();
            match self.pool.begin_read_write().await {
                Ok(mut tx) => {
                    let res = tx
                        .query(
                            "SELECT exchange_assessment_delete_finalize($1,$2,$3::text::jsonb,$4,$5,$6)",
                            &[
                                (&request, Type::INT8),
                                (&sha, Type::TEXT),
                                (&receipt.bytes, Type::TEXT),
                                (&algorithm, Type::TEXT),
                                (&receipt.key_id, Type::TEXT),
                                (&receipt.signature, Type::BYTEA),
                            ],
                        )
                        .await;
                    match res {
                        Ok(_) => {
                            if let Err(e) = tx.commit().await {
                                eprintln!(
                                    "exchange deletion: finalize commit failed request={request}: {}",
                                    e.message
                                );
                            }
                        }
                        Err(e) => {
                            let _ = tx.rollback().await;
                            eprintln!(
                                "exchange deletion: finalize failed request={request}: {}",
                                e.message
                            );
                        }
                    }
                }
                Err(e) => eprintln!(
                    "exchange deletion: finalize connect failed request={request}: {}",
                    e.message
                ),
            }
        }
    }
}

/// EX13-20 mailbox preflight. Resolve authority independently of the request.
/// Supply live, owner-labelled snapshots and recheck them in the reducer
/// transaction before applying a mutation or charging a submission.
pub mod mailbox {
    use crate::ews_dispatch::MailboxScope;
    use setjoin_contracts::ids::MessageId;
    use setjoin_mailboxes::recoverable_items::{
        Event, Item, Outcome, Policy, Protections, PurgeDenial,
    };
    use setjoin_mailboxes::send_quota_window::{
        MailboxOperation, MailboxQuota, MailboxQuotaError, QuotaTier, RecipientTracking,
        TrackingEvent,
    };
    use setjoin_mailboxes::send_recipient_quota::MAX_LIMITS;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Error {
        InvalidScope,
        PurgeLocked,
        Quota(MailboxQuotaError),
        InvalidRecipient,
        InvalidTransition,
    }

    fn check_scope(authorized: MailboxScope, owner: MailboxScope) -> Result<(), Error> {
        if authorized.tenant_id <= 0 || authorized != owner {
            return Err(Error::InvalidScope);
        }
        Ok(())
    }

    #[derive(Clone, Copy, Eq, PartialEq)]
    pub struct Message {
        pub scope: MailboxScope,
        pub id: MessageId,
    }

    #[derive(Clone, Copy)]
    pub struct RecoverableItem {
        pub message: Message,
        pub item: Item,
        pub policy: Policy,
        /// Include Delete-Protected Version as immutable_version. Supply None
        /// if any protection lookup is incomplete.
        pub protections: Option<Protections>,
    }

    #[derive(Clone, Copy)]
    pub enum Purge {
        Explicit,
        Sweep,
    }

    /// A held item stays in place. Never turn the domain's preservation
    /// destination into permission to move a protected item into Purges.
    pub fn plan_purge(
        authorized: MailboxScope,
        requested: MessageId,
        live: RecoverableItem,
        purge: Purge,
        now: i64,
    ) -> Result<Outcome, Error> {
        check_scope(authorized, live.message.scope)?;
        if requested != live.message.id {
            return Err(Error::InvalidScope);
        }
        let protections = live.protections.ok_or(Error::PurgeLocked)?;
        let event = match purge {
            Purge::Explicit => Event::Purge,
            Purge::Sweep => Event::Sweep,
        };
        match live
            .item
            .transition_with_protections(event, live.policy, protections, now)
        {
            Ok(outcome) => Ok(outcome),
            Err(denied) => match denied.reason {
                PurgeDenial::Protected(_) => Err(Error::PurgeLocked),
                PurgeDenial::SingleItemRecovery => Ok(Outcome::Retain(denied.retained)),
            },
        }
    }

    /// Primary mailbox policy and usage from the same storage row, in bytes.
    #[derive(Clone, Copy)]
    pub struct QuotaSnapshot {
        pub scope: MailboxScope,
        pub issue_warning_quota: i64,
        pub prohibit_send_quota: i64,
        pub prohibit_send_receive_quota: i64,
        pub used_bytes: i64,
    }

    impl QuotaSnapshot {
        pub fn evaluate(
            self,
            authorized: MailboxScope,
            operation: MailboxOperation,
            added_bytes: i64,
        ) -> Result<QuotaTier, Error> {
            check_scope(authorized, self.scope)?;
            MailboxQuota::new(
                self.issue_warning_quota,
                self.prohibit_send_quota,
                self.prohibit_send_receive_quota,
            )
            .and_then(|quota| quota.evaluate(operation, self.used_bytes, added_bytes))
            .map_err(Error::Quota)
        }
    }

    /// One attempt for a resolved envelope. Keep ordinals, never addresses.
    pub struct MessageTracking {
        message: Message,
        recipients: Vec<RecipientTracking>,
    }

    impl MessageTracking {
        /// Start tracking only after the sent copy passes storage admission.
        pub fn submit(
            authorized: MailboxScope,
            message: Message,
            recipient_count: u32,
            quota: QuotaSnapshot,
            sent_copy_bytes: i64,
        ) -> Result<(QuotaTier, Self), Error> {
            check_scope(authorized, message.scope)?;
            let tier = quota.evaluate(authorized, MailboxOperation::UserSend, sent_copy_bytes)?;
            let count = usize::try_from(recipient_count).map_err(|_| Error::InvalidRecipient)?;
            if !(1..=MAX_LIMITS.max_recipients_per_message).contains(&count) {
                return Err(Error::InvalidRecipient);
            }
            let recipients = (0..recipient_count)
                .map(|index| RecipientTracking::submitted(message.id, index))
                .collect();
            Ok((
                tier,
                Self {
                    message,
                    recipients,
                },
            ))
        }

        fn index(
            &self,
            authorized: MailboxScope,
            message: Message,
            recipient: u32,
        ) -> Result<usize, Error> {
            check_scope(authorized, self.message.scope)?;
            if message != self.message {
                return Err(Error::InvalidScope);
            }
            usize::try_from(recipient).map_err(|_| Error::InvalidRecipient)
        }

        pub fn advance(
            &mut self,
            authorized: MailboxScope,
            message: Message,
            recipient: u32,
            event: TrackingEvent,
        ) -> Result<(), Error> {
            let index = self.index(authorized, message, recipient)?;
            let record = self
                .recipients
                .get_mut(index)
                .ok_or(Error::InvalidRecipient)?;
            if !record.advance(event) {
                return Err(Error::InvalidTransition);
            }
            Ok(())
        }

        pub fn status(
            &self,
            authorized: MailboxScope,
            message: Message,
            recipient: u32,
        ) -> Result<TrackingEvent, Error> {
            let index = self.index(authorized, message, recipient)?;
            self.recipients
                .get(index)
                .map(RecipientTracking::status)
                .ok_or(Error::InvalidRecipient)
        }
    }
}

#[cfg(test)]
mod mailbox_tests {
    use super::mailbox::{
        plan_purge, Error, Message, MessageTracking, Purge, QuotaSnapshot, RecoverableItem,
    };
    use crate::ews_dispatch::MailboxScope;
    use setjoin_contracts::ids::{MailboxId, MessageId};
    use setjoin_mailboxes::recoverable_items::{Folder, Hold, Item, Outcome, Policy, Protections};
    use setjoin_mailboxes::send_quota_window::{
        MailboxOperation::{InboundDelivery, UserSend},
        MailboxQuotaError::{
            InvalidThresholdOrder, NegativeSize, ReceiveProhibited, SendProhibited, UsageOverflow,
        },
        QuotaTier::{IssueWarning, Normal, ProhibitSend, ProhibitSendReceive},
        TrackingEvent::{Deferred, Delivered, Expanded, Failed, Journaled, Submitted},
    };

    fn message() -> Result<Message, Error> {
        Ok(Message {
            scope: MailboxScope {
                tenant_id: 3,
                mailbox: MailboxId::new(7).map_err(|_| Error::InvalidScope)?,
            },
            id: MessageId::new(42).map_err(|_| Error::InvalidScope)?,
        })
    }

    fn deleted(message: Message) -> RecoverableItem {
        RecoverableItem {
            message,
            item: Item::soft_delete(100),
            policy: Policy {
                single_item_recovery: true,
                retention_seconds: 10,
                hold: Hold::None,
            },
            protections: Some(Protections::default()),
        }
    }

    fn quota(scope: MailboxScope) -> QuotaSnapshot {
        QuotaSnapshot {
            scope,
            issue_warning_quota: 10,
            prohibit_send_quota: 20,
            prohibit_send_receive_quota: 30,
            used_bytes: 9,
        }
    }

    #[test]
    fn any_protection_blocks_moves_to_purges_and_permanent_deletion() -> Result<(), Error> {
        let msg = message()?;
        let mut live = deleted(msg);
        for mask in 1..16 {
            live.protections = Some(Protections {
                legal_hold: mask & 1 != 0,
                in_place_hold: mask & 2 != 0,
                immutable_version: mask & 4 != 0,
                litigation_hold: mask & 8 != 0,
            });
            for folder in [Folder::Deletions, Folder::Purges, Folder::Versions] {
                live.item.folder = folder;
                for (kind, now) in [
                    (Purge::Explicit, 109),
                    (Purge::Explicit, 110),
                    (Purge::Sweep, 110),
                ] {
                    assert_eq!(
                        plan_purge(msg.scope, msg.id, live, kind, now),
                        Err(Error::PurgeLocked)
                    );
                }
            }
        }
        live = deleted(msg);
        for hold in [Hold::Discovery, Hold::Litigation] {
            live.policy.hold = hold;
            assert_eq!(
                plan_purge(msg.scope, msg.id, live, Purge::Explicit, 110),
                Err(Error::PurgeLocked)
            );
        }
        live.policy.hold = Hold::None;
        live.protections = None;
        assert_eq!(
            plan_purge(msg.scope, msg.id, live, Purge::Explicit, 110),
            Err(Error::PurgeLocked)
        );
        Ok(())
    }

    #[test]
    fn clear_item_keeps_original_recovery_deadline() -> Result<(), Error> {
        let msg = message()?;
        let live = deleted(msg);
        let hidden = Item {
            folder: Folder::Purges,
            ..live.item
        };
        assert_eq!(
            plan_purge(msg.scope, msg.id, live, Purge::Explicit, 109)?,
            Outcome::Retain(hidden)
        );
        let live = RecoverableItem {
            item: hidden,
            ..live
        };
        assert_eq!(
            plan_purge(msg.scope, msg.id, live, Purge::Sweep, 109)?,
            Outcome::Retain(hidden)
        );
        assert_eq!(
            plan_purge(msg.scope, msg.id, live, Purge::Sweep, 110)?,
            Outcome::PermanentlyDelete
        );
        Ok(())
    }

    #[test]
    fn projected_byte_boundaries_enforce_send_and_receive_independently() -> Result<(), Error> {
        let msg = message()?;
        let scope = msg.scope;
        let limits = quota(scope);
        for (added, send, receive) in [
            (0, Ok(Normal), Ok(Normal)),
            (1, Ok(IssueWarning), Ok(IssueWarning)),
            (10, Ok(IssueWarning), Ok(IssueWarning)),
            (
                11,
                Err(Error::Quota(SendProhibited(ProhibitSend))),
                Ok(ProhibitSend),
            ),
            (
                20,
                Err(Error::Quota(SendProhibited(ProhibitSend))),
                Ok(ProhibitSend),
            ),
            (
                21,
                Err(Error::Quota(SendProhibited(ProhibitSendReceive))),
                Err(Error::Quota(ReceiveProhibited)),
            ),
        ] {
            assert_eq!(
                MessageTracking::submit(scope, msg, 1, limits, added).map(|(tier, _)| tier),
                send
            );
            assert_eq!(limits.evaluate(scope, InboundDelivery, added), receive);
        }
        let tied = QuotaSnapshot {
            issue_warning_quota: 20,
            prohibit_send_receive_quota: 20,
            ..limits
        };
        assert_eq!(
            tied.evaluate(scope, UserSend, 11),
            Err(Error::Quota(SendProhibited(ProhibitSendReceive)))
        );
        Ok(())
    }

    #[test]
    fn rejects_inverted_thresholds_and_invalid_arithmetic() -> Result<(), Error> {
        let scope = message()?.scope;
        let limits = quota(scope);
        for inverted in [
            QuotaSnapshot {
                issue_warning_quota: 21,
                ..limits
            },
            QuotaSnapshot {
                prohibit_send_receive_quota: 19,
                ..limits
            },
        ] {
            assert_eq!(
                inverted.evaluate(scope, UserSend, 0),
                Err(Error::Quota(InvalidThresholdOrder))
            );
        }
        assert_eq!(
            limits.evaluate(scope, UserSend, -1),
            Err(Error::Quota(NegativeSize))
        );
        assert_eq!(
            limits.evaluate(scope, InboundDelivery, i64::MAX),
            Err(Error::Quota(UsageOverflow))
        );
        Ok(())
    }

    #[test]
    fn events_are_ordered_and_terminal_per_recipient() -> Result<(), Error> {
        let msg = message()?;
        let scope = msg.scope;
        for count in [0, u32::MAX] {
            assert!(matches!(
                MessageTracking::submit(scope, msg, count, quota(scope), 0),
                Err(Error::InvalidRecipient)
            ));
        }
        let (_, mut log) = MessageTracking::submit(scope, msg, 4, quota(scope), 1)?;
        assert_eq!(
            log.advance(scope, msg, 4, Expanded),
            Err(Error::InvalidRecipient)
        );
        let outcomes = [(0, Delivered), (1, Deferred), (2, Failed), (3, Journaled)];
        for (recipient, terminal) in outcomes {
            assert_eq!(
                log.advance(scope, msg, recipient, terminal),
                Err(Error::InvalidTransition)
            );
            assert_eq!(log.status(scope, msg, recipient)?, Submitted);
            log.advance(scope, msg, recipient, Expanded)?;
            assert_eq!(
                log.advance(scope, msg, recipient, Expanded),
                Err(Error::InvalidTransition)
            );
            log.advance(scope, msg, recipient, terminal)?;
            assert_eq!(
                log.advance(scope, msg, recipient, Delivered),
                Err(Error::InvalidTransition)
            );
        }
        for (recipient, terminal) in outcomes {
            assert_eq!(log.status(scope, msg, recipient)?, terminal);
        }
        Ok(())
    }

    #[test]
    fn mismatched_scope_cannot_probe_policy_or_read_or_change_tracking() -> Result<(), Error> {
        let msg = message()?;
        let scope = msg.scope;
        let (_, mut log) = MessageTracking::submit(scope, msg, 1, quota(scope), 0)?;
        let invalid = MailboxScope {
            tenant_id: 0,
            ..scope
        };
        assert_eq!(
            quota(invalid).evaluate(invalid, UserSend, 0),
            Err(Error::InvalidScope)
        );
        for other in [
            MailboxScope {
                tenant_id: 4,
                ..scope
            },
            MailboxScope {
                mailbox: MailboxId::new(8).map_err(|_| Error::InvalidScope)?,
                ..scope
            },
        ] {
            let foreign = Message {
                scope: other,
                ..msg
            };
            let mut live = deleted(foreign);
            live.protections = None;
            assert_eq!(
                plan_purge(scope, msg.id, live, Purge::Explicit, 110),
                Err(Error::InvalidScope)
            );
            assert_eq!(
                quota(other).evaluate(scope, UserSend, -1),
                Err(Error::InvalidScope)
            );
            assert!(matches!(
                MessageTracking::submit(scope, foreign, 1, quota(scope), 0),
                Err(Error::InvalidScope)
            ));
            assert!(matches!(
                MessageTracking::submit(scope, msg, 1, quota(other), 0),
                Err(Error::InvalidScope)
            ));
            for (caller, target) in [(scope, foreign), (other, msg), (other, foreign)] {
                assert_eq!(log.status(caller, target, 0), Err(Error::InvalidScope));
                assert_eq!(
                    log.advance(caller, target, 0, Expanded),
                    Err(Error::InvalidScope)
                );
                assert_eq!(
                    log.status(caller, target, u32::MAX),
                    Err(Error::InvalidScope)
                );
            }
        }
        let different = Message {
            id: MessageId::new(43).map_err(|_| Error::InvalidScope)?,
            ..msg
        };
        assert_eq!(
            plan_purge(scope, msg.id, deleted(different), Purge::Explicit, 110),
            Err(Error::InvalidScope)
        );
        assert_eq!(
            log.advance(scope, different, 0, Expanded),
            Err(Error::InvalidScope)
        );
        assert_eq!(log.status(scope, msg, 0)?, Submitted);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::Ed25519KeyPair;

    struct Store {
        attempts: std::sync::Mutex<Vec<String>>,
        fail_at: usize,
    }

    impl ObjectStore for Store {
        fn remove<'a>(
            &'a self,
            key: &'a str,
        ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async move {
                let mut attempts = self.attempts.lock().unwrap();
                attempts.push(key.to_owned());
                if attempts.len() == self.fail_at {
                    return Err("removal failed".into());
                }
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn deletion_signs_before_removal_and_withholds_evidence_until_retry_succeeds() {
        use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
        use setjoin_config_secret::artifact_signing::{PublicKey, SigningAlgorithm};
        use setjoin_mailboxes::exchange_artifact::verify_receipt;

        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[7; 32]).unwrap();
        let signer = ReceiptSigner::from_pkcs8(key.to_pkcs8v1().unwrap().as_ref(), "k1").unwrap();
        let store = Store {
            attempts: Default::default(),
            fail_at: 2,
        };
        let artifacts = [(7, "one"), (8, "two")].map(|(id, name)| Artifact {
            id,
            run_id: 6,
            object_key: name.into(),
            sha256: "a".repeat(64),
        });
        let request = Subject {
            request_id: 3,
            project_id: 5,
            scope: "run",
            artifacts: &artifacts,
        };

        assert!(request.remove(&signer, &store, "", 4).await.is_none());
        assert!(store.attempts.lock().unwrap().is_empty());
        assert!(request.remove(&signer, &store, "test", 4).await.is_none());
        assert_eq!(*store.attempts.lock().unwrap(), ["one", "two"]);
        let (sha, receipt) = request.remove(&signer, &store, "test", 4).await.unwrap();
        assert_eq!(
            *store.attempts.lock().unwrap(),
            ["one", "two", "one", "two"]
        );
        let digest = "a".repeat(64);
        let expected = format!(
            r#"{{"requestId":3,"projectId":5,"scope":"run","artifacts":[{{"id":7,"runId":6,"objectKey":"one","sha256":"{digest}"}},{{"id":8,"runId":6,"objectKey":"two","sha256":"{digest}"}}]}}"#
        );
        assert_eq!(sha, format!("{:x}", Sha256::digest(expected.as_bytes())));
        assert_eq!(receipt.algorithm, SigningAlgorithm::MlDsa65);
        assert_eq!(receipt.signature.len(), 3309);
        let pin = PublicKey::new(SigningAlgorithm::MlDsa65, key.public_key().as_ref()).unwrap();
        let subject = ReceiptSubject {
            kind: "deletion",
            sha256: &sha,
            installation: "test",
            tenant: 4,
            project: 5,
            disposition: "backup_expiry_pending",
        };
        let raw: serde_json::Value = serde_json::from_str(&receipt.bytes).unwrap();
        let issued = raw["claims"]["issuedAt"].as_str().unwrap();
        verify_receipt(receipt.bytes.as_bytes(), &pin, "k1", subject, issued).unwrap();
    }

    #[tokio::test]
    async fn deletion_worker_tick_fails_closed_on_unreachable_pool() -> Result<(), String> {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "key generation failed")?;
        let signer =
            Arc::new(ReceiptSigner::from_pkcs8(pkcs8.as_ref(), "k1").map_err(|e| e.to_string())?);
        let store = Arc::new(S3Store::new("http://127.0.0.1:1", "bkt", "ak", "sk")?);
        let pool = WorkerPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1)
            .map_err(|_| "invalid test pool configuration")?;
        DeletionWorker::new(pool, store, signer).tick().await;
        Ok(())
    }
}
