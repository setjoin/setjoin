//! Restartable admin batches over a freshly measured, decoded PST inventory (#1569).
//! The job owns the original source pin and BadItemLimit across all attempts.
//! Only committed destination receipts can settle an import or a duplicate.
#![forbid(unsafe_code)]

use setjoin_authz::{principals::TxFactory, Authorized};
use setjoin_mailboxes::{
    import_export::{reach, Reach},
    mailboxes::domain_of,
    pst_import_manifest::{
        Counts, Error as ManifestError, Header, ItemState, MailboxMessage, Manifest, ResumeAction,
        SourceItem,
    },
    USERS_CREATE,
};
use sha2::{Digest as _, Sha256};
use std::future::Future;

pub const MAX_BATCH_SIZE: usize = 50;

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub dry_run: bool,
    pub batch_size: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            dry_run: true,
            batch_size: MAX_BATCH_SIZE,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BadItemLimit(pub u32);

/// Storage key is (tenant, mailbox, job). The current actor is for authority
/// and audit, never a separate replay namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub job_id: i64,
    pub actor_id: i64,
}

/// Keep the latest head in trusted storage independent of checkpoint bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Head {
    pub source_manifest_sha256: [u8; 32],
    pub bad_item_limit: BadItemLimit,
    pub checkpoint_sha256: [u8; 32],
    pub settled: u64,
}

#[derive(Clone)]
pub struct Checkpoint {
    pub head: Head,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidBatchSize,
    SourceMismatch,
    InvalidProgress,
    InvalidReceipt,
    BadItemLimitExceeded {
        quarantined: u64,
        limit: BadItemLimit,
    },
    Manifest(ManifestError),
    StaleHead,
    Unavailable,
}

impl From<ManifestError> for Error {
    fn from(error: ManifestError) -> Self {
        Self::Manifest(error)
    }
}

fn source_pin(source: &Manifest) -> Result<[u8; 32], Error> {
    if source
        .items()
        .values()
        .any(|row| row.state != ItemState::Pending)
    {
        return Err(Error::SourceMismatch);
    }
    Ok(source.digest()?)
}

impl Checkpoint {
    /// Provision once from the approved all-pending inventory. A missing job
    /// on resume must fail closed, even if the caller has a fresh inventory.
    pub fn initial(source: &Manifest, bad_item_limit: BadItemLimit) -> Result<Self, Error> {
        let pin = source_pin(source)?;
        Ok(Self {
            head: Head {
                source_manifest_sha256: pin,
                bad_item_limit,
                checkpoint_sha256: pin,
                settled: 0,
            },
            bytes: source.canonical_bytes()?,
        })
    }

    fn restore(&self, source: &Manifest) -> Result<(Manifest, Counts), Error> {
        if source_pin(source)? != self.head.source_manifest_sha256 {
            return Err(Error::SourceMismatch);
        }
        let ledger = Manifest::restore(source.header(), &self.bytes, self.head.checkpoint_sha256)?;
        let rows = ledger.items();
        if rows.len() != source.items().len()
            || rows
                .iter()
                .zip(source.items())
                .any(|((key, row), (original_key, original))| {
                    key != original_key || row.source != original.source
                })
        {
            return Err(Error::SourceMismatch);
        }
        let counts = ledger.reconcile_counts()?;
        if counts.pending.checked_add(self.head.settled) != Some(rows.len() as u64) {
            return Err(Error::InvalidProgress);
        }
        check_limit(counts.quarantined_corrupt, self.head.bad_item_limit)?;
        Ok((ledger, counts))
    }
}

pub enum Decoded {
    Message(Vec<u8>),
    /// Only a confirmed item-level decoding fault. I/O and integrity failures
    /// must return an error and leave the item pending.
    Corrupt {
        reason_code: String,
        detail: String,
    },
}

/// Bind all operations to the same authorized job. Serialize writers and
/// recheck live mailbox authority and the expected head at each mutation.
/// Return an error on missing state, incomplete reads or uncertain commits.
pub trait Backend {
    fn load(&mut self, scope: Scope) -> impl Future<Output = Result<Checkpoint, Error>> + Send;

    /// Return at most one receipt per requested digest (lowest committed ID),
    /// including deliveries committed before an interrupted checkpoint save.
    fn committed(
        &mut self,
        scope: Scope,
        digests: &[[u8; 32]],
    ) -> impl Future<Output = Result<Vec<MailboxMessage>, Error>> + Send;

    /// Read from the measured archive. Never mutate the job during decoding.
    fn decode(
        &mut self,
        scope: Scope,
        key: &str,
        item: &SourceItem,
    ) -> impl Future<Output = Result<Decoded, Error>> + Send;

    /// Atomically deduplicate by tenant, mailbox and content digest. Return
    /// the confirmed receipt even if the previous attempt lost its reply.
    fn import_once(
        &mut self,
        scope: Scope,
        expected: Head,
        key: &str,
        item: &SourceItem,
        bytes: Vec<u8>,
    ) -> impl Future<Output = Result<MailboxMessage, Error>> + Send;

    /// Atomically replace the checkpoint and trusted head only if the
    /// current head equals expected. Reject stale writers with Error::StaleHead.
    fn save(
        &mut self,
        scope: Scope,
        expected: Head,
        next: Checkpoint,
    ) -> impl Future<Output = Result<(), Error>> + Send;
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Preview {
    pub imports: usize,
    pub duplicates: usize,
    pub corrupt: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Report {
    pub head: Head,
    /// Cumulative durable counts. Preview never advances these.
    pub counts: Counts,
    pub preview: Option<Preview>,
}

fn check_limit(quarantined: u64, limit: BadItemLimit) -> Result<(), Error> {
    if quarantined > u64::from(limit.0) {
        return Err(Error::BadItemLimitExceeded { quarantined, limit });
    }
    Ok(())
}

fn actor_tenant(
    header: &Header,
    actor_domain: Option<i64>,
    admin_scope: Option<i64>,
) -> Result<i64, Error> {
    let tenant = actor_domain.ok_or(Error::Forbidden)?;
    if tenant != header.tenant_id || admin_scope.is_some_and(|domain| domain != tenant) {
        return Err(Error::Forbidden);
    }
    Ok(tenant)
}

/// Require the same signed admin and live users.create grant as mailbox import.
/// Supply the complete, independently remeasured inventory on every call.
pub async fn run_batch(
    factory: &TxFactory,
    auth: &Authorized,
    client_ip: &str,
    job_id: i64,
    source: &Manifest,
    options: Options,
    backend: &mut impl Backend,
) -> Result<Report, Error> {
    let user = factory
        .mint_user_from_authorized(auth, client_ip)
        .await
        .map_err(|_| Error::Forbidden)?;
    let proof =
        if auth.context().signed_admin() && !user.is_guest() && user.impersonator().is_none() {
            factory
                .mint_admin_from_authorized(auth, client_ip)
                .await
                .ok()
                .and_then(|admin| admin.require_any_permission(&USERS_CREATE).ok())
        } else {
            None
        };
    let Some(proof) = proof else {
        if let Some(operation) = crate::jmap::random() {
            let _ = setjoin_mailboxes::console_denied(
                factory,
                &user,
                "pst_import",
                &USERS_CREATE.join("|"),
                operation,
            )
            .await;
        }
        return Err(Error::Forbidden);
    };
    if proof.actor() != user.user() || proof.generation() != user.generation() || job_id <= 0 {
        return Err(Error::Forbidden);
    }
    let header = source.header();
    let tenant_id = actor_tenant(header, user.domain_id(), proof.enforced_domain_scope())?;
    let mailbox = header.target_mailbox_id;
    let domain = domain_of(factory, &proof, mailbox)
        .await
        .map_err(|_| Error::Unavailable)?;
    if domain != Some(tenant_id)
        || reach(factory, &proof, tenant_id, mailbox)
            .await
            .map_err(|_| Error::Unavailable)?
            != Reach::Allowed
    {
        return Err(Error::Forbidden);
    }
    let scope = Scope {
        tenant_id,
        mailbox_id: mailbox,
        actor_id: proof.actor().get(),
        job_id,
    };
    process(scope, source, options, backend).await
}

async fn import_item(
    backend: &mut impl Backend,
    scope: Scope,
    report: &mut Report,
    key: &str,
    item: &SourceItem,
) -> Result<Option<ItemState>, Error> {
    let bytes = match backend.decode(scope, key, item).await? {
        Decoded::Message(bytes) => bytes,
        Decoded::Corrupt {
            reason_code,
            detail,
        } => {
            if let Some(preview) = &mut report.preview {
                preview.corrupt += 1;
            }
            // Validate even preview quarantine evidence through record_outcome.
            return Ok(Some(ItemState::QuarantinedCorrupt {
                reason_code,
                detail,
            }));
        }
    };
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    if bytes.len() as u64 != item.size_bytes || digest != item.content_sha256 {
        return Err(Error::SourceMismatch);
    }
    if let Some(preview) = &mut report.preview {
        preview.imports += 1;
        return Ok(None);
    }
    let receipt = backend
        .import_once(scope, report.head, key, item, bytes)
        .await?;
    if receipt.tenant_id != scope.tenant_id
        || receipt.mailbox_id != scope.mailbox_id
        || receipt.content_sha256 != digest
        || receipt.dest_message_id <= 0
    {
        return Err(Error::InvalidReceipt);
    }
    Ok(Some(ItemState::Imported {
        dest_message_id: receipt.dest_message_id,
    }))
}

async fn process(
    scope: Scope,
    source: &Manifest,
    options: Options,
    backend: &mut impl Backend,
) -> Result<Report, Error> {
    if !(1..=MAX_BATCH_SIZE).contains(&options.batch_size) {
        return Err(Error::InvalidBatchSize);
    }
    let header = source.header();
    if scope.tenant_id != header.tenant_id || scope.mailbox_id != header.target_mailbox_id {
        return Err(Error::Forbidden);
    }
    let saved = backend.load(scope).await?;
    let (mut ledger, counts) = saved.restore(source)?;
    let head = saved.head;
    drop(saved);
    let mut report = Report {
        head,
        counts,
        preview: options.dry_run.then(Preview::default),
    };
    if counts.pending == 0 {
        return Ok(report);
    }

    let digests: Vec<_> = ledger
        .items()
        .values()
        .filter(|row| row.state == ItemState::Pending)
        .take(options.batch_size)
        .map(|row| row.source.content_sha256)
        .collect();
    let existing = backend.committed(scope, &digests).await?;
    if existing.len() > digests.len()
        || existing.iter().any(|message| {
            message.tenant_id != scope.tenant_id
                || message.mailbox_id != scope.mailbox_id
                || !digests.contains(&message.content_sha256)
        })
    {
        return Err(Error::InvalidReceipt);
    }
    let plan = ledger.plan_resume(header, &existing)?;
    let mut quarantined = counts.quarantined_corrupt;
    // Deferred peers need a confirmed receipt or quarantine before replanning.
    for (key, action) in plan.into_iter().take(options.batch_size) {
        let state = match action {
            ResumeAction::Defer => continue,
            ResumeAction::SkipDuplicate {
                existing_dest_message_id,
            } => {
                if let Some(preview) = &mut report.preview {
                    preview.duplicates += 1;
                    continue;
                }
                ItemState::SkippedDuplicate {
                    existing_dest_message_id,
                }
            }
            ResumeAction::Import => {
                let row = source.items().get(&key).ok_or(Error::SourceMismatch)?;
                let Some(outcome) =
                    import_item(backend, scope, &mut report, &key, &row.source).await?
                else {
                    continue;
                };
                outcome
            }
        };
        if matches!(state, ItemState::QuarantinedCorrupt { .. }) {
            quarantined = quarantined.checked_add(1).ok_or(Error::InvalidProgress)?;
        }
        ledger.record_outcome(&key, state)?;
        if quarantined > u64::from(head.bad_item_limit.0) {
            // Persist the offending key and reason before returning the hold.
            break;
        }
    }

    if !options.dry_run {
        report.counts = ledger.reconcile_counts()?;
        let settled = (ledger.items().len() as u64)
            .checked_sub(report.counts.pending)
            .ok_or(Error::InvalidProgress)?;
        if settled <= head.settled {
            return Err(Error::InvalidProgress);
        }
        let bytes = ledger.canonical_bytes()?;
        report.head = Head {
            settled,
            checkpoint_sha256: Sha256::digest(&bytes).into(),
            ..head
        };
        backend
            .save(
                scope,
                head,
                Checkpoint {
                    head: report.head,
                    bytes,
                },
            )
            .await?;
    }
    check_limit(quarantined, head.bad_item_limit)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        mailbox_id: 11,
        actor_id: 29,
        job_id: 1,
    };
    const HEADER: Header = Header {
        tenant_id: SCOPE.tenant_id,
        target_mailbox_id: SCOPE.mailbox_id,
        source_archive_sha256: [3; 32],
        source_size_bytes: 8192,
        format_version: 23,
    };
    const APPLY: Options = Options {
        dry_run: false,
        batch_size: MAX_BATCH_SIZE,
    };
    const ONE: Options = Options {
        batch_size: 1,
        ..APPLY
    };

    fn item(key: &str, content: &str) -> (String, SourceItem) {
        (
            key.into(),
            SourceItem {
                content_sha256: Sha256::digest(content.as_bytes()).into(),
                size_bytes: content.len() as u64,
                folder_path: "Inbox".into(),
            },
        )
    }

    fn inventory() -> Result<Manifest, Error> {
        Ok(Manifest::new(
            HEADER,
            3,
            [item("a", "a"), item("b", "b"), item("c", "c")],
        )?)
    }

    struct Memory {
        saved: Checkpoint,
        messages: Vec<MailboxMessage>,
        corrupt: Vec<&'static str>,
        decoded: Vec<String>,
        saves: usize,
        fail_save: bool,
    }

    impl Memory {
        fn new(source: &Manifest) -> Result<Self, Error> {
            Ok(Self {
                saved: Checkpoint::initial(source, BadItemLimit::default())?,
                messages: Vec::new(),
                corrupt: Vec::new(),
                decoded: Vec::new(),
                saves: 0,
                fail_save: false,
            })
        }
    }

    impl Backend for Memory {
        async fn load(&mut self, scope: Scope) -> Result<Checkpoint, Error> {
            assert_eq!(scope, SCOPE);
            Ok(self.saved.clone())
        }

        async fn committed(
            &mut self,
            scope: Scope,
            digests: &[[u8; 32]],
        ) -> Result<Vec<MailboxMessage>, Error> {
            assert_eq!(scope, SCOPE);
            assert!(digests.len() <= MAX_BATCH_SIZE);
            Ok(self
                .messages
                .iter()
                .filter(|row| digests.contains(&row.content_sha256))
                .copied()
                .collect())
        }

        async fn decode(
            &mut self,
            scope: Scope,
            key: &str,
            _: &SourceItem,
        ) -> Result<Decoded, Error> {
            assert_eq!(scope, SCOPE);
            self.decoded.push(key.into());
            if self.corrupt.contains(&key) {
                Ok(Decoded::Corrupt {
                    reason_code: "BAD_CRC".into(),
                    detail: "block".into(),
                })
            } else {
                Ok(Decoded::Message(key.as_bytes().to_vec()))
            }
        }

        async fn import_once(
            &mut self,
            scope: Scope,
            expected: Head,
            key: &str,
            item: &SourceItem,
            bytes: Vec<u8>,
        ) -> Result<MailboxMessage, Error> {
            assert_eq!(scope, SCOPE);
            assert_eq!(expected, self.saved.head);
            assert_eq!(bytes, key.as_bytes());
            // Detect even an attempted second delivery.
            assert!(!self
                .messages
                .iter()
                .any(|row| row.content_sha256 == item.content_sha256));
            let message = MailboxMessage {
                tenant_id: scope.tenant_id,
                mailbox_id: scope.mailbox_id,
                content_sha256: item.content_sha256,
                dest_message_id: 100 + self.messages.len() as i64,
            };
            self.messages.push(message);
            Ok(message)
        }

        async fn save(
            &mut self,
            scope: Scope,
            expected: Head,
            next: Checkpoint,
        ) -> Result<(), Error> {
            assert_eq!(scope, SCOPE);
            if self.saved.head != expected {
                return Err(Error::StaleHead);
            }
            if self.fail_save {
                return Err(Error::Unavailable);
            }
            assert!(next.head.settled > expected.settled);
            assert_eq!(
                next.head.source_manifest_sha256,
                expected.source_manifest_sha256
            );
            assert_eq!(next.head.bad_item_limit, expected.bad_item_limit);
            self.saved = next;
            self.saves += 1;
            Ok(())
        }
    }

    #[tokio::test]
    async fn dry_run_then_clean_import_and_completed_replay() -> Result<(), Error> {
        let source = inventory()?;
        let mut store = Memory::new(&source)?;
        let initial = store.saved.head;
        let preview = process(SCOPE, &source, Options::default(), &mut store).await?;
        assert_eq!(
            preview.preview,
            Some(Preview {
                imports: 3,
                ..Preview::default()
            })
        );
        assert_eq!(preview.counts.pending, 3);
        assert_eq!(preview.head, initial);
        assert!(store.messages.is_empty());
        assert_eq!(store.saves, 0);

        let done = process(SCOPE, &source, APPLY, &mut store).await?;
        assert_eq!(
            done.counts,
            Counts {
                imported: 3,
                ..Counts::default()
            }
        );
        assert_eq!(done.head.settled, 3);
        assert_eq!(done.head.source_manifest_sha256, source.digest()?);
        assert_ne!(done.head.checkpoint_sha256, initial.checkpoint_sha256);
        assert_eq!(process(SCOPE, &source, APPLY, &mut store).await?, done);
        assert_eq!(store.messages.len(), 3);
        assert_eq!(store.saves, 1);
        Ok(())
    }

    #[tokio::test]
    async fn lost_checkpoint_recovers_committed_receipt_and_deferred_peer() -> Result<(), Error> {
        let source = Manifest::new(
            HEADER,
            4,
            [
                item("a", "a"),
                item("b", "b"),
                item("c", "c"),
                item("d", "c"),
            ],
        )?;
        let mut store = Memory::new(&source)?;
        let first = process(SCOPE, &source, ONE, &mut store).await?;
        assert_eq!(first.head.settled, 1);
        store.fail_save = true;
        assert_eq!(
            process(SCOPE, &source, ONE, &mut store).await,
            Err(Error::Unavailable)
        );
        assert_eq!(store.saved.head, first.head);
        assert_eq!(store.messages.len(), 2);
        store.fail_save = false;
        let resumed = process(SCOPE, &source, APPLY, &mut store).await?;
        assert_eq!(resumed.head.settled, 3);
        assert_eq!(resumed.counts.pending, 1);
        let done = process(SCOPE, &source, APPLY, &mut store).await?;
        assert_eq!(
            done.counts,
            Counts {
                imported: 2,
                skipped_duplicate: 2,
                ..Counts::default()
            }
        );
        assert_eq!(done.head.settled, 4);
        assert_eq!(store.decoded, ["a", "b", "c"]);
        assert_eq!(store.messages.len(), 3);
        Ok(())
    }

    #[tokio::test]
    async fn rejects_changed_archive_inventory_checkpoint_and_progress() -> Result<(), Error> {
        let source = inventory()?;
        let mut store = Memory::new(&source)?;
        let first = process(SCOPE, &source, ONE, &mut store).await?;
        let changed = Manifest::new(
            Header {
                source_archive_sha256: [8; 32],
                ..HEADER
            },
            3,
            [item("a", "a"), item("b", "b"), item("c", "c")],
        )?;
        let (key, mut moved) = item("a", "a");
        moved.folder_path = "Sent".into();
        let relocated = Manifest::new(HEADER, 3, [(key, moved), item("b", "b"), item("c", "c")])?;
        for altered in [&changed, &relocated] {
            assert_eq!(
                process(SCOPE, altered, APPLY, &mut store).await,
                Err(Error::SourceMismatch)
            );
        }
        store.saved.head.settled = 0;
        assert_eq!(
            process(SCOPE, &source, APPLY, &mut store).await,
            Err(Error::InvalidProgress)
        );
        store.saved.head = first.head;
        store.saved.bytes.push(b' ');
        assert_eq!(
            process(SCOPE, &source, APPLY, &mut store).await,
            Err(Error::Manifest(ManifestError::DigestMismatch))
        );
        assert_eq!(store.decoded, ["a"]);
        assert_eq!(store.saves, 1);
        Ok(())
    }

    #[tokio::test]
    async fn decoded_content_must_match_the_pinned_item() -> Result<(), Error> {
        let source = Manifest::new(HEADER, 1, [item("a", "x")])?;
        let mut store = Memory::new(&source)?;
        assert_eq!(
            process(SCOPE, &source, APPLY, &mut store).await,
            Err(Error::SourceMismatch)
        );
        assert!(store.messages.is_empty());
        assert_eq!(store.saves, 0);
        Ok(())
    }

    #[tokio::test]
    async fn bad_item_ceiling_is_cumulative_and_blocks_replay() -> Result<(), Error> {
        let source = inventory()?;
        let mut store = Memory::new(&source)?;
        store.corrupt = vec!["a", "b"];
        assert_eq!(
            process(SCOPE, &source, Options::default(), &mut store).await,
            Err(Error::BadItemLimitExceeded {
                quarantined: 1,
                limit: BadItemLimit(0)
            })
        );
        assert_eq!(store.saves, 0);
        assert!(store.messages.is_empty());

        store.saved = Checkpoint::initial(&source, BadItemLimit(1))?;
        let first = process(SCOPE, &source, ONE, &mut store).await?;
        assert_eq!(first.counts.quarantined_corrupt, 1);
        assert_eq!(first.counts.pending, 2);
        for _ in 0..2 {
            assert_eq!(
                process(SCOPE, &source, APPLY, &mut store).await,
                Err(Error::BadItemLimitExceeded {
                    quarantined: 2,
                    limit: BadItemLimit(1)
                })
            );
        }
        let saved = &store.saved;
        let ledger = Manifest::restore(&HEADER, &saved.bytes, saved.head.checkpoint_sha256)?;
        assert_eq!(
            ledger.reconcile_counts()?,
            Counts {
                quarantined_corrupt: 2,
                pending: 1,
                ..Counts::default()
            }
        );
        assert!(matches!(ledger.items().get("b").map(|row| &row.state),
            Some(ItemState::QuarantinedCorrupt { reason_code, detail }) if reason_code == "BAD_CRC" && detail == "block"));
        assert_eq!(store.decoded, ["a", "a", "b"]);
        assert!(store.messages.is_empty());
        assert_eq!(store.saves, 2);
        Ok(())
    }

    #[tokio::test]
    async fn rejects_foreign_actor_scope_mailbox_and_receipts() -> Result<(), Error> {
        for (actor, restriction) in [(Some(8), None), (Some(7), Some(8)), (None, None)] {
            assert_eq!(
                actor_tenant(&HEADER, actor, restriction),
                Err(Error::Forbidden)
            );
        }
        assert_eq!(actor_tenant(&HEADER, Some(7), Some(7))?, 7);
        let source = inventory()?;
        let mut store = Memory::new(&source)?;
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                mailbox_id: 12,
                ..SCOPE
            },
        ] {
            assert_eq!(
                process(scope, &source, APPLY, &mut store).await,
                Err(Error::Forbidden)
            );
        }
        store.messages.push(MailboxMessage {
            tenant_id: 8,
            mailbox_id: SCOPE.mailbox_id,
            content_sha256: item("a", "a").1.content_sha256,
            dest_message_id: 100,
        });
        assert_eq!(
            process(SCOPE, &source, APPLY, &mut store).await,
            Err(Error::InvalidReceipt)
        );
        assert!(store.decoded.is_empty());
        assert_eq!(store.saves, 0);
        Ok(())
    }

    #[tokio::test]
    async fn batch_bounds_reject_invalid_sizes_and_limit_work() -> Result<(), Error> {
        let source = inventory()?;
        let mut store = Memory::new(&source)?;
        for batch_size in [0, MAX_BATCH_SIZE + 1, usize::MAX] {
            assert_eq!(
                process(
                    SCOPE,
                    &source,
                    Options {
                        batch_size,
                        ..APPLY
                    },
                    &mut store
                )
                .await,
                Err(Error::InvalidBatchSize)
            );
        }
        assert!(store.decoded.is_empty());
        assert_eq!(store.saves, 0);
        let first = process(SCOPE, &source, ONE, &mut store).await?;
        assert_eq!(first.counts.pending, 2);
        assert_eq!(store.decoded, ["a"]);
        assert_eq!(store.messages.len(), 1);
        Ok(())
    }
}
