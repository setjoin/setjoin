//! Restartable admin batches over a freshly measured, decoded PST inventory (#1569).
//! The job owns the original source pin and BadItemLimit across all attempts.
//! Only committed destination receipts can settle an import or a duplicate.
#![forbid(unsafe_code)]

use setjoin_authz::{
    principals::{AdminPermissionProof, TxFactory},
    Authorized,
};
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
use std::{collections::HashSet, future::Future};

pub const MAX_BATCH_SIZE: usize = 50;
pub const MAX_ITEM_BYTES: u64 = 50 * 1024 * 1024;
pub use setjoin_mailboxes::pst_import_manifest::MAX_CHECKPOINT_BYTES;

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
    InvalidItemSize,
    CheckpointTooLarge,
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
        match error {
            ManifestError::CheckpointTooLarge => Self::CheckpointTooLarge,
            _ => Self::Manifest(error),
        }
    }
}

fn check_checkpoint_size(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > MAX_CHECKPOINT_BYTES {
        return Err(Error::CheckpointTooLarge);
    }
    Ok(())
}

fn check_source(source: &Manifest) -> Result<(), Error> {
    // Match the mailbox batch guard even for jobs provisioned with missing pins.
    if source.header().source_archive_sha256 == [0; 32] {
        return Err(Error::SourceMismatch);
    }
    for row in source.items().values() {
        if row.state != ItemState::Pending || row.source.content_sha256 == [0; 32] {
            return Err(Error::SourceMismatch);
        }
        if !(1..=MAX_ITEM_BYTES).contains(&row.source.size_bytes) {
            return Err(Error::InvalidItemSize);
        }
    }
    Ok(())
}

impl Checkpoint {
    /// Provision once from the approved all-pending inventory. A missing job
    /// on resume must fail closed, even if the caller has a fresh inventory.
    pub fn initial(source: &Manifest, bad_item_limit: BadItemLimit) -> Result<Self, Error> {
        check_source(source)?;
        let bytes = source.checkpoint_bytes(bad_item_limit.0)?;
        let pin = Sha256::digest(&bytes).into();
        Ok(Self {
            head: Head {
                source_manifest_sha256: pin,
                bad_item_limit,
                checkpoint_sha256: pin,
                settled: 0,
            },
            bytes,
        })
    }

    fn restore(&self, source: &Manifest) -> Result<(Manifest, Counts), Error> {
        check_checkpoint_size(&self.bytes)?;
        check_source(source)?;
        let bytes = source.canonical_bytes()?;
        check_checkpoint_size(&bytes)?;
        let pin: [u8; 32] = Sha256::digest(bytes).into();
        if pin != self.head.source_manifest_sha256 {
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
        if counts.pending != 0 {
            ledger.checkpoint_bytes(self.head.bad_item_limit.0)?;
        }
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

/// `run_batch` always supplies the sealed AdminPermissionProof. Bind every
/// operation to that proof and the same authorized job. Serialize writers and
/// recheck live mailbox authority and the expected head at each mutation.
/// Return an error on missing state, incomplete reads or uncertain commits.
pub trait Backend<P = AdminPermissionProof> {
    /// Bound reads by MAX_CHECKPOINT_BYTES before buffering the checkpoint.
    fn load(
        &mut self,
        proof: &P,
        scope: Scope,
    ) -> impl Future<Output = Result<Checkpoint, Error>> + Send;

    /// Return at most one receipt per requested digest (lowest committed ID),
    /// including deliveries committed before an interrupted checkpoint save.
    fn committed(
        &mut self,
        proof: &P,
        scope: Scope,
        digests: &[[u8; 32]],
    ) -> impl Future<Output = Result<Vec<MailboxMessage>, Error>> + Send;

    /// Limit output to item.size_bytes while decoding the measured archive.
    /// Never mutate the job during decoding.
    fn decode(
        &mut self,
        proof: &P,
        scope: Scope,
        key: &str,
        item: &SourceItem,
    ) -> impl Future<Output = Result<Decoded, Error>> + Send;

    /// Atomically deduplicate by tenant, mailbox and content digest. Return
    /// the confirmed receipt even if the previous attempt lost its reply.
    fn import_once(
        &mut self,
        proof: &P,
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
        proof: &P,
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

#[derive(Clone, Copy)]
struct BatchActor {
    actor_id: i64,
    domain_id: Option<i64>,
    signed_admin: bool,
    guest: bool,
    impersonated: bool,
}

/// Check the target before the HTTP host opens a job and again after it
/// measures the archive. Unrestricted proofs must retain the global reach check.
pub async fn mailbox_reach(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    scope: Scope,
) -> Result<Reach, Error> {
    check_reach(
        factory,
        proof,
        scope,
        proof.enforced_domain_scope().unwrap_or(0),
    )
    .await
}

async fn check_reach(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    scope: Scope,
    scope_id: i64,
) -> Result<Reach, Error> {
    if proof.actor().get() != scope.actor_id
        || proof
            .enforced_domain_scope()
            .is_some_and(|id| id != scope.tenant_id)
        || domain_of(factory, proof, scope.mailbox_id)
            .await
            .map_err(|_| Error::Unavailable)?
            != Some(scope.tenant_id)
    {
        return Err(Error::Forbidden);
    }
    reach(factory, proof, scope_id, scope.mailbox_id)
        .await
        .map_err(|_| Error::Unavailable)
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
    backend: &mut impl Backend<AdminPermissionProof>,
) -> Result<Report, Error> {
    if job_id <= 0 {
        return Err(Error::Forbidden);
    }
    let user = factory
        .mint_user_from_authorized(auth, client_ip)
        .await
        .map_err(|_| Error::Forbidden)?;
    let actor = BatchActor {
        actor_id: user.user().get(),
        domain_id: user.domain_id(),
        signed_admin: auth.context().signed_admin(),
        guest: user.is_guest(),
        impersonated: user.impersonator().is_some(),
    };
    let grant = async |required: &[&str]| {
        let admin = factory
            .mint_admin_from_authorized(auth, client_ip)
            .await
            .ok()?;
        let proof = admin.require_any_permission(required).ok()?;
        if proof.actor() != user.user() || proof.generation() != user.generation() {
            return None;
        }
        let restriction = proof.enforced_domain_scope();
        Some((proof, restriction))
    };
    let check_mailbox = async |proof: &AdminPermissionProof, scope: Scope, scope_id: i64| {
        check_reach(factory, proof, scope, scope_id).await
    };
    let result = run_batch_with(
        actor,
        grant,
        check_mailbox,
        job_id,
        source,
        options,
        backend,
    )
    .await;
    if result == Err(Error::Forbidden) {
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
    }
    result
}

// Keep the live lookups injectable only inside this module. The public entry
// point fixes P to the sealed proof minted for this actor and generation.
async fn run_batch_with<P>(
    actor: BatchActor,
    grant: impl AsyncFnOnce(&[&str]) -> Option<(P, Option<i64>)>,
    check_mailbox: impl AsyncFnOnce(&P, Scope, i64) -> Result<Reach, Error>,
    job_id: i64,
    source: &Manifest,
    options: Options,
    backend: &mut impl Backend<P>,
) -> Result<Report, Error> {
    if !actor.signed_admin || actor.guest || actor.impersonated {
        return Err(Error::Forbidden);
    }
    let (proof, restriction) = grant(&USERS_CREATE).await.ok_or(Error::Forbidden)?;
    let header = source.header();
    let scope = Scope {
        tenant_id: actor_tenant(header, actor.domain_id, restriction)?,
        mailbox_id: header.target_mailbox_id,
        actor_id: actor.actor_id,
        job_id,
    };
    let scope_id = restriction.unwrap_or(0);
    if check_mailbox(&proof, scope, scope_id).await? != Reach::Allowed {
        return Err(Error::Forbidden);
    }
    process(&proof, scope, source, options, backend).await
}

async fn import_item<P>(
    backend: &mut impl Backend<P>,
    proof: &P,
    scope: Scope,
    report: &mut Report,
    key: &str,
    item: &SourceItem,
) -> Result<Option<ItemState>, Error> {
    let bytes = match backend.decode(proof, scope, key, item).await? {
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
    let size = bytes.len() as u64;
    if !(1..=MAX_ITEM_BYTES).contains(&size) {
        return Err(Error::InvalidItemSize);
    }
    if size != item.size_bytes {
        return Err(Error::SourceMismatch);
    }
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    if digest != item.content_sha256 {
        return Err(Error::SourceMismatch);
    }
    if let Some(preview) = &mut report.preview {
        preview.imports += 1;
        return Ok(None);
    }
    let receipt = backend
        .import_once(proof, scope, report.head, key, item, bytes)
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

async fn process<P>(
    proof: &P,
    scope: Scope,
    source: &Manifest,
    options: Options,
    backend: &mut impl Backend<P>,
) -> Result<Report, Error> {
    if !(1..=MAX_BATCH_SIZE).contains(&options.batch_size) {
        return Err(Error::InvalidBatchSize);
    }
    let header = source.header();
    if scope.tenant_id != header.tenant_id || scope.mailbox_id != header.target_mailbox_id {
        return Err(Error::Forbidden);
    }
    let saved = backend.load(proof, scope).await?;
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

    let mut requested = HashSet::new();
    let digests: Vec<_> = ledger
        .items()
        .values()
        .filter(|row| row.state == ItemState::Pending)
        .take(options.batch_size)
        .map(|row| row.source.content_sha256)
        .filter(|digest| requested.insert(*digest))
        .collect();
    let existing = backend.committed(proof, scope, &digests).await?;
    // Consume each requested digest once. A repeated receipt is invalid even
    // if other requested digests have no corresponding delivery.
    if existing.len() > digests.len()
        || existing.iter().any(|message| {
            message.tenant_id != scope.tenant_id
                || message.mailbox_id != scope.mailbox_id
                || !requested.remove(&message.content_sha256)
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
                    import_item(backend, proof, scope, &mut report, &key, &row.source).await?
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
        let bytes = ledger.checkpoint_bytes(head.bad_item_limit.0)?;
        report.head = Head {
            settled,
            checkpoint_sha256: Sha256::digest(&bytes).into(),
            ..head
        };
        backend
            .save(
                proof,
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
    use setjoin_mailboxes::pst_import_manifest::{MAX_DETAIL_BYTES, MAX_REASON_BYTES};

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        mailbox_id: 11,
        actor_id: 29,
        job_id: 1,
    };
    const ADMIN: BatchActor = BatchActor {
        actor_id: SCOPE.actor_id,
        domain_id: Some(SCOPE.tenant_id),
        signed_admin: true,
        guest: false,
        impersonated: false,
    };

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct TestProof(i64);

    const PROOF: TestProof = TestProof(SCOPE.actor_id);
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
        evidence: (String, String),
        decoded: Vec<String>,
        decoded_size: Option<usize>,
        damaged: Option<&'static str>,
        loads: usize,
        lookups: usize,
        saves: usize,
        fail_save: bool,
    }

    impl Memory {
        fn new(source: &Manifest) -> Result<Self, Error> {
            Ok(Self::resume(Checkpoint::initial(
                source,
                BadItemLimit::default(),
            )?))
        }

        fn resume(saved: Checkpoint) -> Self {
            Self {
                saved,
                messages: Vec::new(),
                corrupt: Vec::new(),
                evidence: ("BAD_CRC".into(), "block".into()),
                decoded: Vec::new(),
                decoded_size: None,
                damaged: None,
                loads: 0,
                lookups: 0,
                saves: 0,
                fail_save: false,
            }
        }
    }

    impl Backend<TestProof> for Memory {
        async fn load(&mut self, proof: &TestProof, scope: Scope) -> Result<Checkpoint, Error> {
            assert_eq!(*proof, PROOF);
            assert_eq!(scope, SCOPE);
            self.loads += 1;
            Ok(self.saved.clone())
        }

        async fn committed(
            &mut self,
            proof: &TestProof,
            scope: Scope,
            digests: &[[u8; 32]],
        ) -> Result<Vec<MailboxMessage>, Error> {
            assert_eq!(*proof, PROOF);
            assert_eq!(scope, SCOPE);
            assert!(digests.len() <= MAX_BATCH_SIZE);
            assert_eq!(digests.iter().collect::<HashSet<_>>().len(), digests.len());
            self.lookups += 1;
            Ok(self
                .messages
                .iter()
                .filter(|row| digests.contains(&row.content_sha256))
                .copied()
                .collect())
        }

        async fn decode(
            &mut self,
            proof: &TestProof,
            scope: Scope,
            key: &str,
            _: &SourceItem,
        ) -> Result<Decoded, Error> {
            assert_eq!(*proof, PROOF);
            assert_eq!(scope, SCOPE);
            self.decoded.push(key.into());
            if let Some(size) = self.decoded_size {
                Ok(Decoded::Message(vec![0; size]))
            } else if self.damaged == Some(key) {
                let mut bytes = key.as_bytes().to_vec();
                bytes[0] ^= 1;
                Ok(Decoded::Message(bytes))
            } else if self.corrupt.contains(&key) {
                Ok(Decoded::Corrupt {
                    reason_code: self.evidence.0.clone(),
                    detail: self.evidence.1.clone(),
                })
            } else {
                Ok(Decoded::Message(key.as_bytes().to_vec()))
            }
        }

        async fn import_once(
            &mut self,
            proof: &TestProof,
            scope: Scope,
            expected: Head,
            key: &str,
            item: &SourceItem,
            bytes: Vec<u8>,
        ) -> Result<MailboxMessage, Error> {
            assert_eq!(*proof, PROOF);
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
                dest_message_id: i64::MAX - self.messages.len() as i64,
            };
            self.messages.push(message);
            Ok(message)
        }

        async fn save(
            &mut self,
            proof: &TestProof,
            scope: Scope,
            expected: Head,
            next: Checkpoint,
        ) -> Result<(), Error> {
            assert_eq!(*proof, PROOF);
            assert_eq!(scope, SCOPE);
            assert!(next.bytes.len() <= MAX_CHECKPOINT_BYTES);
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
    async fn run_batch_denies_before_loading_the_job() -> Result<(), Error> {
        let source = inventory()?;
        let mut store = Memory::new(&source)?;
        let unsigned = BatchActor {
            signed_admin: false,
            ..ADMIN
        };
        let guest = BatchActor {
            guest: true,
            ..ADMIN
        };
        let impersonated = BatchActor {
            impersonated: true,
            ..ADMIN
        };
        for (actor, granted, restriction, reach) in [
            (unsigned, true, None, Reach::Allowed),
            (guest, true, None, Reach::Allowed),
            (impersonated, true, None, Reach::Allowed),
            (ADMIN, false, None, Reach::Allowed),
            (ADMIN, true, Some(8), Reach::Allowed),
            (ADMIN, true, None, Reach::OutOfScope),
            (ADMIN, true, Some(7), Reach::NotFound),
        ] {
            let grant = async |required: &[&str]| {
                assert!(actor.signed_admin && !actor.guest && !actor.impersonated);
                assert_eq!(required, ["users.create"]);
                granted.then_some((PROOF, restriction))
            };
            let check = async |proof: &TestProof, scope: Scope, _: i64| {
                assert_eq!(*proof, PROOF);
                assert_eq!(scope, SCOPE);
                assert!(granted && restriction != Some(8));
                Ok(reach)
            };
            assert_eq!(
                run_batch_with(
                    actor,
                    grant,
                    check,
                    SCOPE.job_id,
                    &source,
                    APPLY,
                    &mut store
                )
                .await,
                Err(Error::Forbidden)
            );
        }
        assert_eq!(store.loads, 0);
        assert!(store.messages.is_empty());
        assert_eq!(store.saves, 0);
        Ok(())
    }

    #[tokio::test]
    async fn run_batch_keeps_reach_scope_separate_from_tenant() -> Result<(), Error> {
        let source = inventory()?;
        for (restriction, expected) in [(None, 0), (Some(SCOPE.tenant_id), SCOPE.tenant_id)] {
            let mut store = Memory::new(&source)?;
            let grant = async |_: &[&str]| Some((PROOF, restriction));
            let check = async |_: &TestProof, scope: Scope, scope_id: i64| {
                assert_eq!(scope, SCOPE);
                assert_eq!(scope_id, expected);
                Ok(Reach::Allowed)
            };
            let report =
                run_batch_with(ADMIN, grant, check, SCOPE.job_id, &source, ONE, &mut store).await?;
            assert_eq!(report.counts.imported, 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn invalid_declared_sizes_fail_before_decode() -> Result<(), Error> {
        let mut store = Memory::new(&inventory()?)?;
        for size_bytes in [0, MAX_ITEM_BYTES + 1, u64::MAX] {
            let (key, mut row) = item("a", "a");
            row.size_bytes = size_bytes;
            let source = Manifest::new(HEADER, 1, [(key, row)])?;
            assert!(matches!(
                Checkpoint::initial(&source, BadItemLimit(0)),
                Err(Error::InvalidItemSize)
            ));
            // A job provisioned before the size check must also fail on resume.
            let pin = source.digest()?;
            store.saved.head.source_manifest_sha256 = pin;
            store.saved.head.checkpoint_sha256 = pin;
            store.saved.bytes = source.canonical_bytes()?;
            assert_eq!(
                process(&PROOF, SCOPE, &source, APPLY, &mut store).await,
                Err(Error::InvalidItemSize)
            );
        }
        assert!(store.decoded.is_empty());
        assert!(store.messages.is_empty());
        assert_eq!(store.saves, 0);
        Ok(())
    }

    #[tokio::test]
    async fn invalid_decoded_sizes_fail_before_delivery() -> Result<(), Error> {
        let source = inventory()?;
        let mut store = Memory::new(&source)?;
        for size in [0, MAX_ITEM_BYTES as usize + 1] {
            store.decoded_size = Some(size);
            assert_eq!(
                process(&PROOF, SCOPE, &source, APPLY, &mut store).await,
                Err(Error::InvalidItemSize)
            );
        }
        assert!(store.messages.is_empty());
        assert_eq!(store.saves, 0);
        Ok(())
    }

    #[tokio::test]
    async fn oversized_checkpoint_fails_before_restore_or_save() -> Result<(), Error> {
        let source = inventory()?;
        let mut store = Memory::new(&source)?;
        store.saved.bytes.resize(MAX_CHECKPOINT_BYTES + 1, 0);
        assert_eq!(
            process(&PROOF, SCOPE, &source, APPLY, &mut store).await,
            Err(Error::CheckpointTooLarge)
        );
        assert!(store.decoded.is_empty());
        assert_eq!(store.saves, 0);
        drop(store);

        // Pre-reservation jobs could occupy every byte with pending records.
        // Even a clean delivery would leave no room for its receipt.
        let (key, mut row) = item("a", "a");
        let small = Manifest::new(HEADER, 1, [(key.clone(), row.clone())])?;
        let padding = MAX_CHECKPOINT_BYTES - small.canonical_bytes()?.len();
        row.folder_path.push_str(&"x".repeat(padding));
        let source = Manifest::new(HEADER, 1, [(key, row)])?;
        assert!(matches!(
            Checkpoint::initial(&source, BadItemLimit(0)),
            Err(Error::CheckpointTooLarge)
        ));
        let bytes = source.canonical_bytes()?;
        assert_eq!(bytes.len(), MAX_CHECKPOINT_BYTES);
        let pin = Sha256::digest(&bytes).into();
        let head = Head {
            source_manifest_sha256: pin,
            bad_item_limit: BadItemLimit(0),
            checkpoint_sha256: pin,
            settled: 0,
        };
        let mut store = Memory::resume(Checkpoint { head, bytes });
        let grant = async |_: &[&str]| Some((PROOF, None));
        let check = async |_: &TestProof, _: Scope, _: i64| Ok(Reach::Allowed);
        assert_eq!(
            run_batch_with(
                ADMIN,
                grant,
                check,
                SCOPE.job_id,
                &source,
                APPLY,
                &mut store
            )
            .await,
            Err(Error::CheckpointTooLarge)
        );
        assert_eq!(store.lookups, 0);
        assert!(store.decoded.is_empty());
        assert!(store.messages.is_empty());
        assert_eq!(store.saves, 0);
        assert_eq!(store.saved.head, head);
        Ok(())
    }

    #[tokio::test]
    async fn exact_limit_fits_escaped_quarantine_and_widest_receipt() -> Result<(), Error> {
        let reason_code = "\\".repeat(MAX_REASON_BYTES);
        let detail = "\"".repeat(MAX_DETAIL_BYTES);
        let inventory = |padding| {
            let (key, mut row) = item("a", "a");
            row.folder_path.push_str(&"x".repeat(padding));
            Manifest::new(HEADER, 2, [(key, row), item("b", "b")])
        };
        // Measure the actual terminal wire format independently of admission.
        let mut terminal = inventory(0)?;
        terminal.record_outcome(
            "a",
            ItemState::SkippedDuplicate {
                existing_dest_message_id: i64::MAX,
            },
        )?;
        terminal.record_outcome(
            "b",
            ItemState::QuarantinedCorrupt {
                reason_code: reason_code.clone(),
                detail: detail.clone(),
            },
        )?;
        let padding = MAX_CHECKPOINT_BYTES - terminal.canonical_bytes()?.len();
        assert!(matches!(
            Checkpoint::initial(&inventory(padding + 1)?, BadItemLimit(0)),
            Err(Error::CheckpointTooLarge)
        ));
        let source = inventory(padding)?;
        let mut store = Memory::new(&source)?;
        store.messages.push(MailboxMessage {
            tenant_id: SCOPE.tenant_id,
            mailbox_id: SCOPE.mailbox_id,
            content_sha256: item("a", "a").1.content_sha256,
            dest_message_id: i64::MAX,
        });
        let first = process(&PROOF, SCOPE, &source, ONE, &mut store).await?;
        assert_eq!(first.counts.skipped_duplicate, 1);
        assert_eq!(first.counts.pending, 1);
        assert!(store.decoded.is_empty());
        assert_eq!(store.saves, 1);

        // A separate legacy job allowed one bad item. Its original inventory
        // cannot reserve two quarantines, but one key is already settled.
        assert!(matches!(
            Checkpoint::initial(&source, BadItemLimit(1)),
            Err(Error::CheckpointTooLarge)
        ));
        let mut legacy = Memory::resume(Checkpoint {
            head: Head {
                bad_item_limit: BadItemLimit(1),
                ..first.head
            },
            bytes: store.saved.bytes.clone(),
        });
        legacy.messages = store.messages.clone();
        legacy.corrupt.push("b");
        legacy.evidence = (reason_code.clone(), detail.clone());
        let done = process(&PROOF, SCOPE, &source, APPLY, &mut legacy).await?;
        assert_eq!(
            done.counts,
            Counts {
                skipped_duplicate: 1,
                quarantined_corrupt: 1,
                ..Counts::default()
            }
        );
        assert_eq!(legacy.saved.bytes.len(), MAX_CHECKPOINT_BYTES);
        assert_eq!(
            process(&PROOF, SCOPE, &source, APPLY, &mut legacy).await?,
            done
        );
        assert_eq!(legacy.decoded, ["b"]);
        assert_eq!(legacy.messages.len(), 1);
        assert_eq!(legacy.saves, 1);
        drop(legacy);

        store.corrupt.push("b");
        store.evidence = (reason_code, detail);
        for _ in 0..2 {
            assert_eq!(
                process(&PROOF, SCOPE, &source, APPLY, &mut store).await,
                Err(Error::BadItemLimitExceeded {
                    quarantined: 1,
                    limit: BadItemLimit(0)
                })
            );
        }
        assert_eq!(store.saved.bytes.len(), MAX_CHECKPOINT_BYTES);
        assert_eq!(store.decoded, ["b"]);
        assert_eq!(store.messages.len(), 1);
        assert_eq!(store.saves, 2);
        Ok(())
    }

    #[tokio::test]
    async fn duplicate_receipts_cannot_stand_in_for_distinct_digests() -> Result<(), Error> {
        let source = Manifest::new(HEADER, 3, [item("a", "a"), item("b", "a"), item("c", "c")])?;
        let mut store = Memory::new(&source)?;
        for dest_message_id in [100, 101] {
            store.messages.push(MailboxMessage {
                tenant_id: SCOPE.tenant_id,
                mailbox_id: SCOPE.mailbox_id,
                content_sha256: item("a", "a").1.content_sha256,
                dest_message_id,
            });
        }
        assert_eq!(
            process(&PROOF, SCOPE, &source, APPLY, &mut store).await,
            Err(Error::InvalidReceipt)
        );
        assert!(store.decoded.is_empty());
        assert_eq!(store.saves, 0);
        Ok(())
    }

    #[tokio::test]
    async fn dry_run_then_clean_import_and_completed_replay() -> Result<(), Error> {
        let source = inventory()?;
        let mut store = Memory::new(&source)?;
        let initial = store.saved.head;
        let preview = process(&PROOF, SCOPE, &source, Options::default(), &mut store).await?;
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

        let done = process(&PROOF, SCOPE, &source, APPLY, &mut store).await?;
        assert_eq!(
            done.counts,
            Counts {
                imported: 3,
                ..Counts::default()
            }
        );
        assert_eq!(done.head.settled, 3);
        assert_eq!(store.messages[0].dest_message_id, i64::MAX);
        assert_eq!(done.head.source_manifest_sha256, source.digest()?);
        assert_ne!(done.head.checkpoint_sha256, initial.checkpoint_sha256);
        assert_eq!(
            process(&PROOF, SCOPE, &source, APPLY, &mut store).await?,
            done
        );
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
        let first = process(&PROOF, SCOPE, &source, ONE, &mut store).await?;
        assert_eq!(first.head.settled, 1);
        store.fail_save = true;
        assert_eq!(
            process(&PROOF, SCOPE, &source, ONE, &mut store).await,
            Err(Error::Unavailable)
        );
        assert_eq!(store.saved.head, first.head);
        assert_eq!(store.messages.len(), 2);
        store.fail_save = false;
        let resumed = process(&PROOF, SCOPE, &source, APPLY, &mut store).await?;
        assert_eq!(resumed.head.settled, 3);
        assert_eq!(resumed.counts.pending, 1);
        let done = process(&PROOF, SCOPE, &source, APPLY, &mut store).await?;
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
    async fn missing_checksums_block_initial_and_preexisting_jobs() -> Result<(), Error> {
        let missing_archive = Header {
            source_archive_sha256: [0; 32],
            ..HEADER
        };
        let (key, mut missing_item) = item("a", "a");
        missing_item.content_sha256 = [0; 32];
        for source in [
            Manifest::new(missing_archive, 1, [item("a", "a")])?,
            Manifest::new(HEADER, 1, [(key, missing_item)])?,
        ] {
            assert!(matches!(
                Checkpoint::initial(&source, BadItemLimit(1)),
                Err(Error::SourceMismatch)
            ));
            let pin = source.digest()?;
            let head = Head {
                source_manifest_sha256: pin,
                checkpoint_sha256: pin,
                bad_item_limit: BadItemLimit(1),
                settled: 0,
            };
            let mut store = Memory::resume(Checkpoint {
                head,
                bytes: source.canonical_bytes()?,
            });
            assert_eq!(
                process(&PROOF, SCOPE, &source, APPLY, &mut store).await,
                Err(Error::SourceMismatch)
            );
            assert_eq!(store.lookups, 0);
            assert!(store.decoded.is_empty());
            assert!(store.messages.is_empty());
            assert_eq!(store.saves, 0);
            assert_eq!(store.saved.head, head);
        }
        Ok(())
    }

    #[tokio::test]
    async fn checksum_interruption_resumes_from_durable_receipts_once() -> Result<(), Error> {
        let source = Manifest::new(
            HEADER,
            5,
            [
                item("a", "a"),
                item("b", "b"),
                item("c", "b"),
                item("d", "d"),
                item("e", "e"),
            ],
        )?;
        let mut store = Memory::resume(Checkpoint::initial(&source, BadItemLimit(1))?);
        let first = process(&PROOF, SCOPE, &source, ONE, &mut store).await?;
        assert_eq!(
            first.counts,
            Counts {
                imported: 1,
                pending: 4,
                ..Counts::default()
            }
        );
        let saved = store.saved.bytes.clone();
        // The delivery of b commits, c is deferred and d fails its digest
        // despite having the correct length. No quarantine budget is spent.
        store.damaged = Some("d");
        assert_eq!(
            process(&PROOF, SCOPE, &source, APPLY, &mut store).await,
            Err(Error::SourceMismatch)
        );
        assert_eq!(store.saved.head, first.head);
        assert_eq!(store.saved.bytes, saved);
        assert_eq!(store.saves, 1);
        assert_eq!(store.decoded, ["a", "b", "d"]);
        assert_eq!(store.messages.len(), 2);
        let delivered = store.messages[1];
        assert_eq!(
            delivered.content_sha256,
            source.items()["b"].source.content_sha256
        );

        // Only the checkpoint and committed mailbox rows survive the restart.
        let mut restarted = Memory::resume(store.saved);
        restarted.messages = store.messages;
        restarted.corrupt.push("e");
        let done = process(&PROOF, SCOPE, &source, APPLY, &mut restarted).await?;
        assert_eq!(
            done.counts,
            Counts {
                imported: 2,
                skipped_duplicate: 2,
                quarantined_corrupt: 1,
                pending: 0,
            }
        );
        assert_eq!(done.head.settled, 5);
        assert_eq!(
            done.head.source_manifest_sha256,
            first.head.source_manifest_sha256
        );
        assert_eq!(done.head, restarted.saved.head);
        let (ledger, counts) = restarted.saved.restore(&source)?;
        assert_eq!(counts, done.counts);
        for key in ["b", "c"] {
            assert_eq!(
                ledger.items()[key].state,
                ItemState::SkippedDuplicate {
                    existing_dest_message_id: delivered.dest_message_id,
                }
            );
        }
        assert_eq!(
            process(&PROOF, SCOPE, &source, APPLY, &mut restarted).await?,
            done
        );
        assert_eq!(restarted.decoded, ["d", "e"]);
        assert_eq!(restarted.messages.len(), 3);
        assert_eq!(restarted.lookups, 1);
        assert_eq!(restarted.saves, 1);
        Ok(())
    }

    #[tokio::test]
    async fn rejects_changed_archive_inventory_checkpoint_and_progress() -> Result<(), Error> {
        let source = inventory()?;
        let mut store = Memory::new(&source)?;
        let first = process(&PROOF, SCOPE, &source, ONE, &mut store).await?;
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
                process(&PROOF, SCOPE, altered, APPLY, &mut store).await,
                Err(Error::SourceMismatch)
            );
        }
        store.saved.head.settled = 0;
        assert_eq!(
            process(&PROOF, SCOPE, &source, APPLY, &mut store).await,
            Err(Error::InvalidProgress)
        );
        store.saved.head = first.head;
        store.saved.bytes.push(b' ');
        assert_eq!(
            process(&PROOF, SCOPE, &source, APPLY, &mut store).await,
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
            process(&PROOF, SCOPE, &source, APPLY, &mut store).await,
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
            process(&PROOF, SCOPE, &source, Options::default(), &mut store).await,
            Err(Error::BadItemLimitExceeded {
                quarantined: 1,
                limit: BadItemLimit(0)
            })
        );
        assert_eq!(store.saves, 0);
        assert!(store.messages.is_empty());

        store.saved = Checkpoint::initial(&source, BadItemLimit(1))?;
        let first = process(&PROOF, SCOPE, &source, ONE, &mut store).await?;
        assert_eq!(first.counts.quarantined_corrupt, 1);
        assert_eq!(first.counts.pending, 2);
        for _ in 0..2 {
            assert_eq!(
                process(&PROOF, SCOPE, &source, APPLY, &mut store).await,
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
                process(&PROOF, scope, &source, APPLY, &mut store).await,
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
            process(&PROOF, SCOPE, &source, APPLY, &mut store).await,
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
                    &PROOF,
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
        let first = process(&PROOF, SCOPE, &source, ONE, &mut store).await?;
        assert_eq!(first.counts.pending, 2);
        assert_eq!(store.decoded, ["a"]);
        assert_eq!(store.messages.len(), 1);
        Ok(())
    }
}
