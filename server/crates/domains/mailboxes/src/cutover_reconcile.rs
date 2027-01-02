//! Offline Journey 7 reconciliation for one controlled mailbox (#1531).
//! Supply independently measured, complete inventories, trusted approvers and
//! the current durable fence version. No persistence, routing or authority changes.
#![forbid(unsafe_code)]

use crate::write_fence::{
    FenceCheckpoint, FenceError, FenceScope, FenceVersion, JournalRecord, MailboxFence, Protocol,
    Sha256Digest, SignedCutover, TargetWrite,
};
use serde::Serialize;
use setjoin_contracts::go_time::parse_rfc3339_jiff;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_MESSAGES: usize = 10_000;
pub const MAX_ATTACHMENTS: usize = 128;
pub const MAX_ATTEMPTS: usize = 4096;
pub const MAX_PAGE_ITEMS: usize = 256;
pub const MAX_ID_BYTES: usize = 512;
pub const MAX_CATEGORIES: usize = 128;

pub type DeliveryId = [u8; 16];

/// One logical delivery after identity and folder mapping. Use canonical
/// Message-ID, envelope identities and flags, and MIME order for attachments.
/// Preserve repeated parts. The slice length is the measured attachment count.
#[derive(Clone, Copy, Eq, PartialEq, Serialize)]
pub struct Message<'a> {
    pub scope: FenceScope,
    pub delivery_id: DeliveryId,
    pub message_id: &'a str,
    pub sender: &'a str,
    pub recipient: &'a str,
    pub folder_id: i64,
    pub flags: u32,
    pub content_sha256: Sha256Digest,
    pub attachments: &'a [Sha256Digest],
}

/// A local page ordinal starts at one. The opaque provider cursor is compared
/// by digest only. Each page lists exactly the deliveries it introduces.
#[derive(Clone, Copy, Eq, PartialEq, Serialize)]
pub struct Page<'a> {
    pub scope: FenceScope,
    pub fence_epoch: u64,
    pub sequence: u64,
    pub cursor_sha256: Sha256Digest,
    pub deliveries: &'a [DeliveryId],
    pub last: bool,
}

/// Durable effects observed after one attempt, even when its reply was lost.
#[derive(Clone, Copy, Serialize)]
pub struct Attempt<'a> {
    pub page: Page<'a>,
    pub checkpoint: u64,
    pub inserted: usize,
    pub acknowledged: bool,
}

pub struct Evidence<'a> {
    pub source: &'a [Message<'a>],
    pub attempts: &'a [Attempt<'a>],
    pub saved: FenceCheckpoint,
    pub signed: SignedCutover<'a>,
    pub ledger: &'a [JournalRecord],
    /// Independently captured SMTP acceptances in journal order.
    pub delta: &'a [Message<'a>],
    pub destination: &'a [Message<'a>],
}

/// Measure the restored source again under the frozen target fence.
pub struct Rollback<'a> {
    pub version: FenceVersion,
    pub source: &'a [Message<'a>],
    pub now_unix: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Report {
    pub pre_cutover: usize,
    pub post_cutover: usize,
    pub rollback_permitted: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Limit,
    Scope,
    InvalidMessage,
    ZeroDigest,
    DuplicateDelivery,
    DuplicateMessageId,
    Missing,
    Unexpected,
    MessageMismatch,
    Epoch,
    InvalidPage,
    InvalidReplay,
    IncompleteTrace,
    CheckpointMismatch,
    LedgerMismatch,
    Fence(FenceError),
    Encoding,
}

fn digest(value: &impl Serialize) -> Result<Sha256Digest, Error> {
    let mut hash = Sha256::new();
    serde_json::to_writer(&mut hash, value).map_err(|_| Error::Encoding)?;
    Ok(hash.finalize().into())
}

fn validate_scope(scope: FenceScope) -> Result<(), Error> {
    if scope.tenant_id <= 0 || scope.mailbox_id <= 0 || scope.run_id <= 0 || scope.holder_id <= 0 {
        return Err(Error::Scope);
    }
    Ok(())
}

impl Message<'_> {
    fn validate(&self, scope: FenceScope) -> Result<(), Error> {
        if self.scope != scope {
            return Err(Error::Scope);
        }
        if self.attachments.len() > MAX_ATTACHMENTS {
            return Err(Error::Limit);
        }
        if self.delivery_id == [0; 16] || self.folder_id <= 0 {
            return Err(Error::InvalidMessage);
        }
        for id in [self.message_id, self.sender, self.recipient] {
            if id.len() > MAX_ID_BYTES {
                return Err(Error::Limit);
            }
            if id.is_empty() || id.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(Error::InvalidMessage);
            }
        }
        if self.content_sha256 == [0; 32] || self.attachments.contains(&[0; 32]) {
            return Err(Error::ZeroDigest);
        }
        Ok(())
    }

    /// Use as the SMTP create's TargetWrite.after. Retain the compact JSON
    /// tuple `("setjoin.exchange.delivery/v1", message)` in field declaration
    /// order and the content and parts it references for the rollback window.
    pub fn image_sha256(&self) -> Result<Sha256Digest, Error> {
        validate_scope(self.scope)?;
        self.validate(self.scope)?;
        digest(&("setjoin.exchange.delivery/v1", self))
    }
}

type Inventory<'a> = BTreeMap<DeliveryId, &'a Message<'a>>;

fn inventory<'a>(
    scope: FenceScope,
    messages: impl Iterator<Item = &'a Message<'a>>,
) -> Result<Inventory<'a>, Error> {
    let mut by_delivery = BTreeMap::new();
    let mut headers = BTreeSet::new();
    for message in messages {
        if by_delivery.len() >= MAX_MESSAGES {
            return Err(Error::Limit);
        }
        message.validate(scope)?;
        if by_delivery.insert(message.delivery_id, message).is_some() {
            return Err(Error::DuplicateDelivery);
        }
        if !headers.insert(message.message_id) {
            return Err(Error::DuplicateMessageId);
        }
    }
    Ok(by_delivery)
}

fn compare(
    scope: FenceScope,
    expected: &Inventory<'_>,
    actual: &[Message<'_>],
) -> Result<(), Error> {
    let measured = inventory(scope, actual.iter())?;
    for (id, message) in expected {
        let found = measured.get(id).ok_or(Error::Missing)?;
        if found != message {
            return Err(Error::MessageMismatch);
        }
    }
    if measured.len() != expected.len() {
        return Err(Error::Unexpected);
    }
    Ok(())
}

fn verify_trace(
    scope: FenceScope,
    epoch: u64,
    source: &Inventory<'_>,
    attempts: &[Attempt<'_>],
) -> Result<(), Error> {
    if attempts.len() > MAX_ATTEMPTS {
        return Err(Error::Limit);
    }
    let mut committed = BTreeMap::<Sha256Digest, &Page<'_>>::new();
    let mut seen = BTreeSet::new();
    let mut head = 0_u64;
    let mut pending: Option<&Page<'_>> = None;
    let mut complete = false;
    for attempt in attempts {
        let page = &attempt.page;
        if page.scope != scope {
            return Err(Error::Scope);
        }
        if page.fence_epoch != epoch {
            return Err(Error::Epoch);
        }
        if page.deliveries.len() > MAX_PAGE_ITEMS {
            return Err(Error::Limit);
        }
        if page.cursor_sha256 == [0; 32] {
            return Err(Error::ZeroDigest);
        }
        if pending.is_some_and(|prior| prior != page) {
            return Err(Error::InvalidReplay);
        }
        pending = (!attempt.acknowledged).then_some(page);

        if let Some(previous) = committed.get(&page.cursor_sha256) {
            // Replaying an older page must leave the current head intact.
            if *previous != page || attempt.inserted != 0 || attempt.checkpoint != head {
                return Err(Error::InvalidReplay);
            }
            continue;
        }
        if complete || head.checked_add(1) != Some(page.sequence) {
            return Err(Error::InvalidPage);
        }
        if !attempt.acknowledged && attempt.checkpoint == head && attempt.inserted == 0 {
            // Interrupted before the atomic commit. Only this page can retry.
            continue;
        }
        if attempt.checkpoint != page.sequence || attempt.inserted != page.deliveries.len() {
            return Err(Error::InvalidPage);
        }
        for id in page.deliveries {
            if !source.contains_key(id) || !seen.insert(*id) {
                return Err(Error::InvalidPage);
            }
        }
        committed.insert(page.cursor_sha256, page);
        head = page.sequence;
        complete = page.last;
    }
    if pending.is_some() || !complete || seen.len() != source.len() {
        return Err(Error::IncompleteTrace);
    }
    Ok(())
}

/// Compute SignedCutover.evidence_sha256 before binding it to the frozen
/// mailbox. Source row order is immaterial. Attempt order is part of the proof.
pub fn source_checkpoint(
    scope: FenceScope,
    frozen_epoch: u64,
    source: &[Message<'_>],
    attempts: &[Attempt<'_>],
) -> Result<Sha256Digest, Error> {
    validate_scope(scope)?;
    if source.len() > MAX_MESSAGES {
        return Err(Error::Limit);
    }
    if frozen_epoch == 0 {
        return Err(Error::Epoch);
    }
    let source = inventory(scope, source.iter())?;
    verify_trace(scope, frozen_epoch, &source, attempts)?;
    let ordered: Vec<_> = source.values().collect();
    digest(&(
        "setjoin.exchange.source/v1",
        scope,
        frozen_epoch,
        ordered,
        attempts,
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CreateImageMismatch {
    ZeroObjectId,
    MissingAfter,
    ZeroAfter,
    ObjectId,
    After,
    ObjectIdAndAfter,
}

// A PostgreSQL locator and row digest cannot substitute for either logical
// field. Keep the diagnostic free of identifiers and message contents.
fn check_create_image(
    write: &TargetWrite,
    delivery_id: DeliveryId,
    logical_image: Sha256Digest,
) -> Result<(), CreateImageMismatch> {
    use CreateImageMismatch::*;
    if write.object_id == [0; 16] {
        return Err(ZeroObjectId);
    }
    let after = write.after.ok_or(MissingAfter)?;
    if after == [0; 32] {
        return Err(ZeroAfter);
    }
    match (write.object_id == delivery_id, after == logical_image) {
        (true, true) => Ok(()),
        (false, true) => Err(ObjectId),
        (true, false) => Err(After),
        (false, false) => Err(ObjectIdAndAfter),
    }
}

/// Verify the entire cutover at an independently pinned version. Requesting
/// rollback additionally requires a lossless restored source and an admissible
/// inverse plan. A successful report grants no live write permission.
pub fn verify(
    expected: FenceVersion,
    evidence: &Evidence<'_>,
    rollback: Option<Rollback<'_>>,
) -> Result<Report, Error> {
    let saved = evidence.saved;
    if saved.scope != expected.scope {
        return Err(Error::Scope);
    }
    if saved.fence_epoch != expected.fence_epoch || saved.rolled_back_at_unix.is_some() {
        return Err(Error::Epoch);
    }
    if evidence
        .source
        .len()
        .checked_add(evidence.delta.len())
        .is_none_or(|n| n > MAX_MESSAGES)
        || evidence.destination.len() > MAX_MESSAGES
        || evidence.ledger.len() > MAX_MESSAGES
        || rollback
            .as_ref()
            .is_some_and(|proof| proof.source.len() > MAX_MESSAGES)
    {
        return Err(Error::Limit);
    }
    // Cutover and, optionally, target freeze each invalidate the prior epoch.
    let edges = if saved.frozen_at_unix.is_some() { 2 } else { 1 };
    let frozen_epoch = expected
        .fence_epoch
        .checked_sub(edges)
        .ok_or(Error::Epoch)?;
    let checkpoint = source_checkpoint(
        expected.scope,
        frozen_epoch,
        evidence.source,
        evidence.attempts,
    )?;
    if checkpoint != evidence.signed.evidence_sha256 {
        return Err(Error::CheckpointMismatch);
    }
    if evidence.ledger.len() != evidence.delta.len() {
        return Err(Error::LedgerMismatch);
    }
    // Restore checks both signatures, transition order, head and every link.
    let fence = MailboxFence::restore(saved, expected, Some(evidence.signed), evidence.ledger)
        .map_err(Error::Fence)?;
    let messages = inventory(expected.scope, evidence.source.iter().chain(evidence.delta))?;
    for (record, message) in evidence.ledger.iter().zip(evidence.delta) {
        let write = &record.write;
        if write.protocol != Protocol::Smtp || write.before.is_some() {
            return Err(Error::LedgerMismatch);
        }
        check_create_image(write, message.delivery_id, message.image_sha256()?)
            .map_err(|_| Error::LedgerMismatch)?;
    }
    compare(expected.scope, &messages, evidence.destination)?;
    let rollback_permitted = rollback.is_some();
    if let Some(proof) = rollback {
        if proof.version != expected {
            return Err(Error::CheckpointMismatch);
        }
        compare(expected.scope, &messages, proof.source)?;
        let head = saved.head.ok_or(Error::LedgerMismatch)?;
        fence
            .rollback_plan(expected, head, proof.now_unix, true, MAX_MESSAGES)
            .map_err(Error::Fence)?;
    }
    Ok(Report {
        pre_cutover: evidence.source.len(),
        post_cutover: evidence.delta.len(),
        rollback_permitted,
    })
}

/// Pin this sample independently of either set of T08 observations. The
/// checkpoint identifies the frozen v1 inventory and copy trace only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrozenSample {
    pub scope: FenceScope,
    pub frozen_epoch: u64,
    pub source_checkpoint: Sha256Digest,
}

/// Unsigned supplemental observations for one pre-cutover delivery.
/// A missing field means unmeasured, including on older inventories.
/// Only `Some(&[])` records a measured empty category set.
#[derive(Clone, Copy)]
pub struct DeliveryFields<'a> {
    pub sample: FrozenSample,
    pub delivery_id: DeliveryId,
    pub sent_at: Option<&'a str>,
    pub received_at: Option<&'a str>,
    pub categories: Option<&'a [&'a str]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FieldComparison {
    Equal,
    Different,
    UnverifiedSource,
    UnverifiedDestination,
    UnverifiedBoth,
}

impl FieldComparison {
    fn between<T, U: Eq>(
        source: Option<T>,
        destination: Option<T>,
        normalize: impl Fn(T) -> Result<U, Error>,
    ) -> Result<Self, Error> {
        // Validate each observation even if the opposite field is absent.
        let source = source.map(&normalize).transpose()?;
        let destination = destination.map(normalize).transpose()?;
        Ok(match (source, destination) {
            (None, None) => Self::UnverifiedBoth,
            (None, Some(_)) => Self::UnverifiedSource,
            (Some(_), None) => Self::UnverifiedDestination,
            (Some(a), Some(b)) if a == b => Self::Equal,
            (Some(_), Some(_)) => Self::Different,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliveryComparison {
    pub delivery_id: DeliveryId,
    pub sent_at: FieldComparison,
    pub received_at: FieldComparison,
    pub categories: FieldComparison,
}

fn instant(raw: &str) -> Result<i128, Error> {
    // YYYY-MM-DDTHH:MM:SS.fffffffff+HH:MM is the longest admitted form.
    if raw.len() > 35 {
        return Err(Error::Limit);
    }
    let (civil, _, timestamp) = parse_rfc3339_jiff(raw).ok_or(Error::InvalidMessage)?;
    if civil.year() == 0 || raw.ends_with("-00:00") {
        return Err(Error::InvalidMessage);
    }
    Ok(timestamp.as_nanosecond())
}

fn category_set<'a>(values: &[&'a str]) -> Result<BTreeSet<&'a str>, Error> {
    if values.len() > MAX_CATEGORIES {
        return Err(Error::Limit);
    }
    let mut set = BTreeSet::new();
    for &value in values {
        if value.len() > MAX_ID_BYTES {
            return Err(Error::Limit);
        }
        if value.trim().is_empty() || value.chars().any(char::is_control) || !set.insert(value) {
            return Err(Error::InvalidMessage);
        }
    }
    Ok(set)
}

/// Offline T08 diagnostic in delivery-ID order, including deliveries absent
/// from both observation sets. Compare strict RFC 3339 instants at nanosecond
/// precision with a known offset. Categories are unordered, unique, nonblank
/// UTF-8 labels compared byte-for-byte, preserving case and whitespace.
/// These fields are outside the v1 signatures. This grants no approval and
/// does not replace `verify` or its independent destination and recovery checks.
pub fn compare_delivery_fields(
    sample: FrozenSample,
    source: &[Message<'_>],
    attempts: &[Attempt<'_>],
    source_fields: &[DeliveryFields<'_>],
    destination_fields: &[DeliveryFields<'_>],
) -> Result<Vec<DeliveryComparison>, Error> {
    if source_fields.len() > MAX_MESSAGES || destination_fields.len() > MAX_MESSAGES {
        return Err(Error::Limit);
    }
    let checkpoint = source_checkpoint(sample.scope, sample.frozen_epoch, source, attempts)?;
    if checkpoint != sample.source_checkpoint {
        return Err(Error::CheckpointMismatch);
    }
    let mut by_delivery: BTreeMap<_, _> = source
        .iter()
        .map(|message| (message.delivery_id, [None; 2]))
        .collect();
    for (side, rows) in [source_fields, destination_fields].into_iter().enumerate() {
        for row in rows {
            if row.sample.scope != sample.scope {
                return Err(Error::Scope);
            }
            if row.sample.frozen_epoch != sample.frozen_epoch {
                return Err(Error::Epoch);
            }
            if row.sample.source_checkpoint != checkpoint {
                return Err(Error::CheckpointMismatch);
            }
            let pair = by_delivery
                .get_mut(&row.delivery_id)
                .ok_or(Error::Unexpected)?;
            if pair[side].replace(row).is_some() {
                return Err(Error::DuplicateDelivery);
            }
        }
    }

    let mut comparisons = Vec::with_capacity(by_delivery.len());
    for (delivery_id, [source, destination]) in by_delivery {
        comparisons.push(DeliveryComparison {
            delivery_id,
            sent_at: FieldComparison::between(
                source.and_then(|row| row.sent_at),
                destination.and_then(|row| row.sent_at),
                instant,
            )?,
            received_at: FieldComparison::between(
                source.and_then(|row| row.received_at),
                destination.and_then(|row| row.received_at),
                instant,
            )?,
            categories: FieldComparison::between(
                source.and_then(|row| row.categories),
                destination.and_then(|row| row.categories),
                category_set,
            )?,
        });
    }
    Ok(comparisons)
}

#[cfg(test)]
mod tests;
