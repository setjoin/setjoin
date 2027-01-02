//! EX13-21 (#1569) preflight for an owner-backed PST job. Supply a fresh, independently
//! measured all-pending inventory and the latest trusted head on every attempt. Provision
//! once with both digests set to the original manifest digest and zero settled keys.
//!
//! Serialize writers. Recheck live reach, binding and the expected head atomically with
//! persistence of the canonical checkpoint and its new head, including a blocked result.
//! No delivery, checkpoint write, authorization grant or quarantine retry happens here.
#![forbid(unsafe_code)]

use crate::import_export::Reach;
use crate::pst_header::{parse_header, MAX_HEADER_BYTES};
use crate::pst_import_manifest::{
    Counts, ItemState, MailboxMessage, Manifest, ResumeAction, MAX_CHECKPOINT_BYTES,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_authz::Authorized;
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    io::{self, Read},
};

// Match the Stage B admin adapter without a reverse dependency.
const MAX_BATCH_SIZE: usize = 50;
const MAX_ITEM_BYTES: u64 = 50 * 1024 * 1024;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub owner_id: ActorId,
    /// Mailbox generation, independent of the importing admin's session.
    pub generation: Generation,
    pub job_id: i64,
}

/// Server-side observation of the target and the actor whose reach was checked.
pub struct Live {
    pub binding: Binding,
    pub actor_id: ActorId,
    pub actor_generation: Generation,
    pub reach: Reach,
}

/// Stored separately from the checkpoint bytes. Never take this from a request.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Head {
    pub binding: Binding,
    /// SHA-256 of the canonical inventory, including the measured archive SHA-256.
    pub source_manifest_sha256: [u8; 32],
    pub checkpoint_sha256: [u8; 32],
    pub settled: u64,
    pub bad_item_limit: u32,
}

impl fmt::Debug for Head {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Head")
            .field("settled", &self.settled)
            .finish_non_exhaustive()
    }
}

/// Proposed save against the exact head observed before processing.
/// Supply one confirmed receipt per distinct newly delivered or matched digest.
pub struct Batch<'a> {
    pub expected: Head,
    pub manifest: &'a Manifest,
    pub counts: Counts,
    pub receipts: &'a [MailboxMessage],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Pending,
    Complete,
    /// Persist the first excess corrupt key and reason, then stop, even on restart.
    BadItemLimitExceeded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Validated {
    pub head: Head,
    pub counts: Counts,
    pub status: Status,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    StaleHead,
    SourceMismatch,
    InvalidCheckpoint,
    InvalidProgress,
    InvalidReceipt,
    BadItemLimitExceeded,
}

struct Actor {
    direct: bool,
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    restriction: Option<i64>,
}

impl Actor {
    fn check(&self, live: &Live, binding: Binding) -> Result<(), Error> {
        if !self.direct
            || self.user != self.admin
            || self.user != (live.actor_id, live.actor_generation)
            || live.actor_generation.0 == 0
            || self.domain != Some(binding.tenant_id)
            || self.restriction.is_some_and(|id| id != binding.tenant_id)
            || live.reach != Reach::Allowed
            || live.binding != binding
            || binding.tenant_id <= 0
            || binding.job_id <= 0
            || binding.generation.0 == 0
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
}

/// Use fresh principals from the same signed session and the live users.create reach check.
pub struct Access<'a> {
    pub auth: &'a Authorized,
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub live: Live,
}

/// Pass None to validate a restart without advancing. A save must strictly advance.
/// Stream the same immutable archive from byte zero on a blocking worker. Bound the
/// saved checkpoint before buffering it.
pub fn validate_batch(
    access: Access<'_>,
    head: Head,
    source: &Manifest,
    archive: impl Read,
    saved: &[u8],
    batch: Option<Batch<'_>>,
) -> Result<Validated, Error> {
    let proof = access
        .admin
        .require_any_permission(&crate::USERS_CREATE)
        .map_err(|_| Error::Forbidden)?;
    let ctx = access.auth.context();
    let user = access.user;
    Actor {
        direct: ctx.signed_admin()
            && ctx.user_id() == user.user().get()
            && !ctx.is_guest()
            && ctx.actor_id().is_none()
            && !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        user: (user.user(), user.generation()),
        admin: (proof.actor(), proof.generation()),
        domain: user.domain_id(),
        restriction: proof.enforced_domain_scope(),
    }
    .check(&access.live, head.binding)?;
    validate(head, source, archive, saved, batch)
}

fn source_digest(manifest: &Manifest) -> Result<[u8; 32], Error> {
    let bytes = manifest
        .canonical_bytes()
        .map_err(|_| Error::InvalidCheckpoint)?;
    if bytes.len() > MAX_CHECKPOINT_BYTES {
        return Err(Error::InvalidCheckpoint);
    }
    Ok(Sha256::digest(bytes).into())
}

fn validate(
    head: Head,
    source: &Manifest,
    archive: impl Read,
    saved: &[u8],
    batch: Option<Batch<'_>>,
) -> Result<Validated, Error> {
    let header = source.header();
    if header.tenant_id != head.binding.tenant_id
        || header.target_mailbox_id != head.binding.mailbox_id.get()
    {
        return Err(Error::Forbidden);
    }
    if batch.as_ref().is_some_and(|b| b.expected != head) {
        return Err(Error::StaleHead);
    }
    if header.source_archive_sha256 == [0; 32]
        || source.items().values().any(|row| {
            row.state != ItemState::Pending
                || row.source.content_sha256 == [0; 32]
                || !(1..=MAX_ITEM_BYTES).contains(&row.source.size_bytes)
        })
        || source_digest(source)? != head.source_manifest_sha256
    {
        return Err(Error::SourceMismatch);
    }
    if saved.len() > MAX_CHECKPOINT_BYTES {
        return Err(Error::InvalidCheckpoint);
    }
    // One extra byte distinguishes a longer replacement from the pinned prefix.
    let limit = header
        .source_size_bytes
        .checked_add(1)
        .ok_or(Error::SourceMismatch)?;
    let mut archive = archive.take(limit);
    // Even ANSI archives must contain two root pages beyond the header.
    // A matching archive digest alone cannot establish a valid PST header.
    let mut prefix = [0; MAX_HEADER_BYTES];
    archive
        .read_exact(&mut prefix)
        .map_err(|_| Error::SourceMismatch)?;
    let parsed =
        parse_header(&prefix, header.source_size_bytes).map_err(|_| Error::SourceMismatch)?;
    if parsed.version != header.format_version {
        return Err(Error::SourceMismatch);
    }
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    let size = MAX_HEADER_BYTES as u64
        + io::copy(&mut archive, &mut hasher).map_err(|_| Error::SourceMismatch)?;
    let actual: [u8; 32] = hasher.finalize().into();
    if size != header.source_size_bytes || actual != header.source_archive_sha256 {
        return Err(Error::SourceMismatch);
    }

    let previous = Manifest::restore(header, saved, head.checkpoint_sha256)
        .map_err(|_| Error::InvalidCheckpoint)?;
    check_inventory(source, &previous)?;
    let counts = previous
        .reconcile_counts()
        .map_err(|_| Error::InvalidCheckpoint)?;
    let total = source.items().len() as u64;
    if head.settled.checked_add(counts.pending) != Some(total)
        || counts.quarantined_corrupt > u64::from(head.bad_item_limit) + 1
    {
        return Err(Error::InvalidProgress);
    }
    previous
        .checkpoint_bytes(head.bad_item_limit)
        .map_err(|_| Error::InvalidCheckpoint)?;
    let Some(batch) = batch else {
        return Ok(report(head, counts));
    };
    if counts.quarantined_corrupt > u64::from(head.bad_item_limit) {
        return Err(Error::BadItemLimitExceeded);
    }
    check_inventory(source, batch.manifest)?;
    let next = batch
        .manifest
        .reconcile_counts()
        .map_err(|_| Error::InvalidCheckpoint)?;
    if next != batch.counts || next.pending >= counts.pending {
        return Err(Error::InvalidProgress);
    }
    check_changes(&previous, &batch, counts.quarantined_corrupt)?;
    let bytes = batch
        .manifest
        .checkpoint_bytes(head.bad_item_limit)
        .map_err(|_| Error::InvalidCheckpoint)?;
    let head = Head {
        checkpoint_sha256: Sha256::digest(bytes).into(),
        settled: total
            .checked_sub(next.pending)
            .ok_or(Error::InvalidProgress)?,
        ..head
    };
    Ok(report(head, next))
}

fn report(head: Head, counts: Counts) -> Validated {
    let status = if counts.quarantined_corrupt > u64::from(head.bad_item_limit) {
        Status::BadItemLimitExceeded
    } else if counts.pending == 0 {
        Status::Complete
    } else {
        Status::Pending
    };
    Validated {
        head,
        counts,
        status,
    }
}

fn check_inventory(source: &Manifest, ledger: &Manifest) -> Result<(), Error> {
    if ledger.header() != source.header()
        || ledger.items().len() != source.items().len()
        || ledger
            .items()
            .iter()
            .zip(source.items())
            .any(|((k, row), (key, original))| k != key || row.source != original.source)
    {
        return Err(Error::SourceMismatch);
    }
    Ok(())
}

// Both maps have already been checked against the same ordered inventory.
// Settled is a count, never a cursor that could skip deferred pending peers.
fn check_changes(previous: &Manifest, batch: &Batch<'_>, mut corrupt: u64) -> Result<(), Error> {
    if batch.receipts.len() > MAX_BATCH_SIZE {
        return Err(Error::InvalidReceipt);
    }
    let mut receipts = HashMap::new();
    let mut destinations = HashMap::new();
    for receipt in batch.receipts {
        if receipt.tenant_id != previous.header().tenant_id
            || receipt.mailbox_id != previous.header().target_mailbox_id
            || receipt.dest_message_id <= 0
            || destinations
                .insert(receipt.dest_message_id, receipt.content_sha256)
                .is_some()
            || receipts
                .insert(receipt.content_sha256, (receipt.dest_message_id, false))
                .is_some()
        {
            return Err(Error::InvalidReceipt);
        }
    }

    // Only duplicate receipts were available at planning time. Including a new
    // delivery here would turn its own import into a skip and unblock deferred peers.
    let duplicates: HashSet<_> = previous
        .items()
        .values()
        .zip(batch.manifest.items().values())
        .filter(|(old, _)| old.state == ItemState::Pending)
        .take(MAX_BATCH_SIZE)
        .filter(|(_, new)| matches!(new.state, ItemState::SkippedDuplicate { .. }))
        .map(|(_, new)| new.source.content_sha256)
        .collect();
    let existing: Vec<_> = batch
        .receipts
        .iter()
        .filter(|r| duplicates.contains(&r.content_sha256))
        .copied()
        .collect();
    let plan = previous
        .plan_resume(previous.header(), &existing)
        .map_err(|error| match error {
            crate::pst_import_manifest::Error::InvalidDestination => Error::InvalidReceipt,
            _ => Error::InvalidCheckpoint,
        })?;
    let mut pending = 0;
    let mut stopped = false;
    for ((key, old), new) in previous.items().iter().zip(batch.manifest.items().values()) {
        if old.state != ItemState::Pending {
            if old.state != new.state {
                return Err(Error::InvalidProgress);
            }
            // A later batch cannot reuse a settled destination for different contents.
            if let ItemState::Imported {
                dest_message_id: id,
            }
            | ItemState::SkippedDuplicate {
                existing_dest_message_id: id,
            } = old.state
            {
                if destinations
                    .get(&id)
                    .is_some_and(|d| *d != old.source.content_sha256)
                {
                    return Err(Error::InvalidReceipt);
                }
            }
            continue;
        }
        pending += 1;
        let action = plan.get(key).ok_or(Error::InvalidProgress)?;
        if new.state == ItemState::Pending {
            // A deferred duplicate may stay pending while a later unrelated key advances.
            stopped |= *action != ResumeAction::Defer;
            continue;
        }
        if stopped || pending > MAX_BATCH_SIZE || corrupt > u64::from(batch.expected.bad_item_limit)
        {
            return Err(Error::InvalidProgress);
        }
        let id = match (action, &new.state) {
            (ResumeAction::Import, ItemState::QuarantinedCorrupt { .. }) => {
                corrupt = corrupt.checked_add(1).ok_or(Error::InvalidProgress)?;
                continue;
            }
            (ResumeAction::Import, ItemState::Imported { dest_message_id }) => *dest_message_id,
            (
                ResumeAction::SkipDuplicate {
                    existing_dest_message_id: prior,
                },
                ItemState::SkippedDuplicate {
                    existing_dest_message_id,
                },
            ) if prior == existing_dest_message_id => *prior,
            (_, ItemState::SkippedDuplicate { .. }) => return Err(Error::InvalidReceipt),
            _ => return Err(Error::InvalidProgress),
        };
        let (confirmed, used) = receipts
            .get_mut(&new.source.content_sha256)
            .ok_or(Error::InvalidReceipt)?;
        if *confirmed != id {
            return Err(Error::InvalidReceipt);
        }
        *used = true;
    }
    if receipts.values().any(|(_, used)| !used) {
        return Err(Error::InvalidReceipt);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pst_import_manifest::{Header, SourceItem};

    fn archive() -> &'static [u8] {
        static BYTES: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
            let mut bytes = vec![0; 65_536];
            bytes[..512].copy_from_slice(&crate::pst_header::fixtures::ansi());
            bytes
        });
        &BYTES
    }

    const HEADER: Header = Header {
        tenant_id: 7,
        target_mailbox_id: 11,
        // Independent SHA-256 of the ANSI fixture padded to its logical EOF.
        source_archive_sha256: [
            0x67, 0x2c, 0x02, 0xc9, 0xd0, 0xe7, 0x81, 0x8e, 0x8e, 0x0c, 0x44, 0x09, 0x31, 0x2c,
            0x9b, 0xa2, 0x30, 0xd3, 0x1e, 0x1b, 0xcb, 0xe1, 0x27, 0x84, 0x08, 0x1b, 0xd2, 0xcd,
            0xf7, 0x04, 0x19, 0x6a,
        ],
        source_size_bytes: 65_536,
        format_version: 14,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: HEADER.tenant_id,
            mailbox_id: MailboxId::new(HEADER.target_mailbox_id).unwrap(),
            owner_id: ActorId::new(19).unwrap(),
            generation: Generation(5),
            job_id: 13,
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            actor_id: ActorId::new(29).unwrap(),
            actor_generation: Generation(2),
            reach: Reach::Allowed,
        }
    }

    fn admin() -> Actor {
        let user = (live().actor_id, live().actor_generation);
        Actor {
            direct: true,
            user,
            admin: user,
            domain: Some(HEADER.tenant_id),
            restriction: Some(HEADER.tenant_id),
        }
    }

    fn inventory(header: Header, ids: &[u8], size_bytes: u64) -> Manifest {
        let rows = ids.iter().enumerate().map(|(index, &id)| {
            (
                format!("{index:02}"),
                SourceItem {
                    content_sha256: [id; 32],
                    size_bytes,
                    folder_path: "Inbox".into(),
                },
            )
        });
        Manifest::new(header, ids.len() as u64, rows).unwrap()
    }

    fn source() -> Manifest {
        inventory(HEADER, &[1, 2, 3], 42)
    }

    fn head(source: &Manifest) -> Head {
        let pin = source.digest().unwrap();
        Head {
            binding: binding(),
            source_manifest_sha256: pin,
            checkpoint_sha256: pin,
            settled: 0,
            bad_item_limit: 1,
        }
    }

    fn bytes(ledger: &Manifest) -> Vec<u8> {
        ledger.canonical_bytes().unwrap()
    }

    fn corrupt(reason: &str) -> ItemState {
        ItemState::QuarantinedCorrupt {
            reason_code: reason.into(),
            detail: "node".into(),
        }
    }

    fn receipt(id: u8) -> MailboxMessage {
        MailboxMessage {
            tenant_id: HEADER.tenant_id,
            mailbox_id: HEADER.target_mailbox_id,
            dest_message_id: i64::from(id),
            content_sha256: [id; 32],
        }
    }

    fn proposal<'a>(
        expected: Head,
        manifest: &'a Manifest,
        receipts: &'a [MailboxMessage],
    ) -> Batch<'a> {
        Batch {
            expected,
            manifest,
            counts: manifest.reconcile_counts().unwrap(),
            receipts,
        }
    }

    fn apply(source: &Manifest, old: &Manifest, batch: Batch<'_>) -> Result<Validated, Error> {
        validate(batch.expected, source, archive(), &bytes(old), Some(batch))
    }

    #[test]
    fn direct_admin_reach_is_bound_to_actor_session_and_tenant() {
        let actor = admin();
        assert_eq!(actor.check(&live(), binding()), Ok(()));
        assert_eq!(
            Actor {
                restriction: None,
                ..admin()
            }
            .check(&live(), binding()),
            Ok(())
        );
        for denied in [
            Actor {
                direct: false,
                ..admin()
            },
            Actor {
                domain: None,
                ..admin()
            },
            Actor {
                domain: Some(8),
                restriction: None,
                ..admin()
            },
            Actor {
                restriction: Some(8),
                ..admin()
            },
            Actor {
                admin: (binding().owner_id, actor.user.1),
                ..admin()
            },
            Actor {
                admin: (actor.user.0, Generation(3)),
                ..admin()
            },
        ] {
            assert_eq!(denied.check(&live(), binding()), Err(Error::Forbidden));
        }
        for denied in [
            Live {
                reach: Reach::NotFound,
                ..live()
            },
            Live {
                reach: Reach::OutOfScope,
                ..live()
            },
            Live {
                actor_id: binding().owner_id,
                ..live()
            },
            Live {
                actor_generation: Generation(3),
                ..live()
            },
        ] {
            assert_eq!(actor.check(&denied, binding()), Err(Error::Forbidden));
        }
        let zero = (actor.user.0, Generation(0));
        assert_eq!(
            Actor {
                user: zero,
                admin: zero,
                ..admin()
            }
            .check(
                &Live {
                    actor_generation: Generation(0),
                    ..live()
                },
                binding()
            ),
            Err(Error::Forbidden)
        );
    }

    #[test]
    fn target_cannot_be_rebound_or_have_nonpositive_ids() {
        for changed in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                mailbox_id: MailboxId::new(12).unwrap(),
                ..binding()
            },
            Binding {
                owner_id: live().actor_id,
                ..binding()
            },
            Binding {
                generation: Generation(6),
                ..binding()
            },
            Binding {
                job_id: 14,
                ..binding()
            },
        ] {
            assert_eq!(admin().check(&live(), changed), Err(Error::Forbidden));
        }
        for id in [0, -1, i64::MIN] {
            assert!(ActorId::new(id).is_err() && MailboxId::new(id).is_err());
            for invalid in [
                Binding {
                    tenant_id: id,
                    ..binding()
                },
                Binding {
                    job_id: id,
                    ..binding()
                },
                Binding {
                    generation: Generation(0),
                    ..binding()
                },
            ] {
                let actor = Actor {
                    domain: Some(invalid.tenant_id),
                    restriction: None,
                    ..admin()
                };
                assert_eq!(
                    actor.check(
                        &Live {
                            binding: invalid,
                            ..live()
                        },
                        invalid
                    ),
                    Err(Error::Forbidden)
                );
            }
        }
    }

    #[test]
    fn source_pin_covers_archive_length_contents_and_complete_inventory() {
        let original = source();
        let saved = bytes(&original);
        let h = head(&original);
        let mut changed = archive().to_vec();
        changed[65_535] ^= 1;
        let mut longer = archive().to_vec();
        longer.push(0);
        for input in [&archive()[..65_535], &changed[..], &longer[..]] {
            assert_eq!(
                validate(h, &original, input, &saved, None),
                Err(Error::SourceMismatch)
            );
        }
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("read failed"))
            }
        }
        assert_eq!(
            validate(h, &original, Broken, &saved, None),
            Err(Error::SourceMismatch)
        );
        let interrupted = (&archive()[..1024]).chain(Broken);
        assert_eq!(
            validate(h, &original, interrupted, &saved, None),
            Err(Error::SourceMismatch)
        );
        let replacement = Header {
            source_archive_sha256: Sha256::digest(&changed).into(),
            ..HEADER
        };
        let replacement = inventory(replacement, &[1, 2, 3], 42);
        assert_eq!(
            validate(h, &replacement, &changed[..], &saved, None),
            Err(Error::SourceMismatch)
        );
        for altered in [
            inventory(HEADER, &[1, 2], 42),
            inventory(HEADER, &[1, 2, 4], 42),
            inventory(HEADER, &[1, 2, 3], 43),
            inventory(
                Header {
                    format_version: 36,
                    ..HEADER
                },
                &[1, 2, 3],
                42,
            ),
        ] {
            assert_eq!(
                validate(h, &altered, archive(), &saved, None),
                Err(Error::SourceMismatch)
            );
            assert_eq!(
                apply(&original, &original, proposal(h, &altered, &[])),
                Err(Error::SourceMismatch)
            );
        }
        for header in [
            Header {
                tenant_id: 8,
                ..HEADER
            },
            Header {
                target_mailbox_id: 12,
                ..HEADER
            },
        ] {
            let foreign = inventory(header, &[1], 1);
            assert_eq!(
                validate(head(&foreign), &foreign, archive(), &saved, None),
                Err(Error::Forbidden)
            );
        }
    }

    #[test]
    fn matching_checksums_cannot_resume_a_malformed_or_misidentified_archive() {
        let mut bad_magic = archive().to_vec();
        bad_magic[0] ^= 1;
        let mut bad_crc = archive().to_vec();
        bad_crc[4] ^= 1;
        for (input, format_version) in [
            (&bad_magic[..], 14),
            (&bad_crc[..], 14),
            (&archive()[..511], 14),
            (&archive()[..65_535], 14),
            (archive(), 23),
        ] {
            // Model an older job whose pins and partial checkpoint agree with
            // the supplied bytes, even though the PST header is invalid.
            let header = Header {
                source_archive_sha256: Sha256::digest(input).into(),
                source_size_bytes: input.len() as u64,
                format_version,
                ..HEADER
            };
            let original = inventory(header, &[1, 2], 42);
            let mut partial = inventory(header, &[1, 2], 42);
            partial
                .record_outcome("00", ItemState::Imported { dest_message_id: 1 })
                .unwrap();
            let saved = bytes(&partial);
            let resumed = Head {
                checkpoint_sha256: partial.digest().unwrap(),
                settled: 1,
                ..head(&original)
            };
            assert_eq!(
                validate(resumed, &original, input, &saved, None),
                Err(Error::SourceMismatch)
            );
        }
    }

    #[test]
    fn invalid_sources_fail_even_with_matching_pins() {
        let mut settled = source();
        settled.record_outcome("00", corrupt("CRC")).unwrap();
        for invalid in [
            settled,
            inventory(HEADER, &[1], 0),
            inventory(HEADER, &[1], MAX_ITEM_BYTES + 1),
            inventory(HEADER, &[0], 1),
            inventory(
                Header {
                    source_archive_sha256: [0; 32],
                    ..HEADER
                },
                &[1],
                1,
            ),
            inventory(
                Header {
                    source_size_bytes: u64::MAX,
                    ..HEADER
                },
                &[1],
                1,
            ),
        ] {
            assert_eq!(
                validate(head(&invalid), &invalid, archive(), &bytes(&invalid), None),
                Err(Error::SourceMismatch)
            );
        }
        let empty = inventory(HEADER, &[], 1);
        assert_eq!(
            validate(head(&empty), &empty, archive(), &bytes(&empty), None)
                .unwrap()
                .status,
            Status::Complete
        );
    }

    #[test]
    fn insufficient_capacity_blocks_admission_but_settled_legacy_rows_keep_their_pin() {
        // An all-corrupt job could not finish under this limit. A pre-existing
        // checkpoint with one pending key still has room for any remaining outcome.
        let original = inventory(HEADER, &[1; 8_000], 1);
        let h = Head {
            bad_item_limit: u32::MAX,
            ..head(&original)
        };
        let saved = bytes(&original);
        assert!(saved.len() < MAX_CHECKPOINT_BYTES);
        assert_eq!(
            validate(h, &original, archive(), &saved, None),
            Err(Error::InvalidCheckpoint)
        );
        let mut legacy = Manifest::restore(&HEADER, &saved, h.checkpoint_sha256).unwrap();
        let receipt = MailboxMessage {
            dest_message_id: i64::MAX,
            ..receipt(1)
        };
        legacy
            .record_outcome(
                "00",
                ItemState::Imported {
                    dest_message_id: i64::MAX,
                },
            )
            .unwrap();
        assert_eq!(
            validate(
                h,
                &original,
                archive(),
                &saved,
                Some(proposal(h, &legacy, &[receipt]))
            ),
            Err(Error::InvalidCheckpoint)
        );
        let duplicate = ItemState::SkippedDuplicate {
            existing_dest_message_id: i64::MAX,
        };
        for i in 1..7_999 {
            legacy
                .record_outcome(&format!("{i:02}"), duplicate.clone())
                .unwrap();
        }
        let saved = bytes(&legacy);
        let resumed = Head {
            checkpoint_sha256: legacy.digest().unwrap(),
            settled: 7_999,
            ..h
        };
        assert_eq!(
            validate(resumed, &original, archive(), &saved, None)
                .unwrap()
                .status,
            Status::Pending
        );
        legacy.record_outcome("7999", duplicate).unwrap();
        let done = validate(
            resumed,
            &original,
            archive(),
            &saved,
            Some(proposal(resumed, &legacy, &[receipt])),
        )
        .unwrap();
        assert_eq!(done.status, Status::Complete);
        assert_eq!(done.head.source_manifest_sha256, h.source_manifest_sha256);
        assert_eq!(done.counts.imported, 1);
        assert_eq!(done.counts.skipped_duplicate, 7_999);
        assert_eq!(
            validate(done.head, &original, archive(), &bytes(&legacy), None),
            Ok(done)
        );
    }

    #[test]
    fn rewound_archive_resumes_a_folder_hierarchy_across_partial_checkpoints() {
        use std::io::{Cursor, Seek};

        // Only the header is parsed. The caller supplies the decoded rows separately.
        let archive = archive();
        let mut stream = Cursor::new(archive);
        let mut prefix = [0; MAX_HEADER_BYTES];
        stream.read_exact(&mut prefix).unwrap();
        let file_len = archive.len() as u64;
        let parsed = parse_header(&prefix, file_len).unwrap();
        let header = Header {
            source_size_bytes: file_len,
            source_archive_sha256: Sha256::digest(archive).into(),
            format_version: parsed.version,
            ..HEADER
        };
        let decoded = |total: u8| {
            let rows = (1..=total).rev().map(|n| {
                let id = if n == 2 { 1 } else { n };
                let month = u16::from(n) - 1;
                let year = 2010 + month / 12;
                let folder_path = format!(r"归档\{year}/{:02}/Reports", month % 12 + 1);
                (
                    format!("nid:{n:03}"),
                    SourceItem {
                        content_sha256: [id; 32],
                        size_bytes: 42,
                        folder_path,
                    },
                )
            });
            Manifest::new(header, u64::from(total), rows).unwrap()
        };
        let source = decoded(201);
        let mut saved = bytes(&source);
        let mut h = head(&source);
        assert_eq!(
            validate(h, &source, &mut stream, &saved, None),
            Err(Error::SourceMismatch)
        );

        // Key 002 must wait for 001 to commit. The first 49 settlements therefore
        // leave a hole before key 050, and the second batch has 49 new messages.
        for (first, last, pending) in [
            (1, 50, 152),
            (51, 99, 102),
            (100, 149, 52),
            (150, 199, 2),
            (200, 201, 0),
        ] {
            let mut next = Manifest::restore(&header, &saved, h.checkpoint_sha256).unwrap();
            let mut receipts = Vec::new();
            if first == 51 {
                let deferred = &next.items()["nid:002"];
                assert_eq!(deferred.state, ItemState::Pending);
                assert_eq!(deferred.source.folder_path, r"归档\2010/02/Reports");
                stream.rewind().unwrap();
                assert_eq!(
                    validate(h, &decoded(200), &mut stream, &saved, None),
                    Err(Error::SourceMismatch)
                );
                stream.rewind().unwrap();
                let partial = &saved[..saved.len() - 1];
                assert_eq!(
                    validate(h, &source, &mut stream, partial, None),
                    Err(Error::InvalidCheckpoint)
                );
                next.record_outcome(
                    "nid:002",
                    ItemState::SkippedDuplicate {
                        existing_dest_message_id: 1,
                    },
                )
                .unwrap();
                receipts.push(receipt(1));
            }
            for id in (first..=last).filter(|&id| id != 2) {
                let state = ItemState::Imported {
                    dest_message_id: i64::from(id),
                };
                next.record_outcome(&format!("nid:{id:03}"), state).unwrap();
                receipts.push(receipt(id));
            }
            stream.rewind().unwrap();
            let batch = proposal(h, &next, &receipts);
            let result = validate(h, &source, &mut stream, &saved, Some(batch)).unwrap();
            assert_eq!(result.counts.imported, u64::from(last) - 1);
            assert_eq!(result.counts.skipped_duplicate, u64::from(last > 50));
            assert_eq!(result.counts.pending, pending);
            assert_eq!(result.head.settled, 201 - pending);
            let status = if pending == 0 {
                Status::Complete
            } else {
                Status::Pending
            };
            assert_eq!(result.status, status);
            saved = bytes(&next);
            h = result.head;
            stream.rewind().unwrap();
            assert_eq!(validate(h, &source, &mut stream, &saved, None), Ok(result));
            assert_eq!(stream.position(), file_len);
        }
    }

    #[test]
    fn restart_counts_import_duplicate_and_corruption_once_even_with_deferred_peers() {
        let original = inventory(HEADER, &[1, 1, 3], MAX_ITEM_BYTES);
        let h = head(&original);
        let mut next = inventory(HEADER, &[1, 1, 3], MAX_ITEM_BYTES);
        next.record_outcome("00", ItemState::Imported { dest_message_id: 1 })
            .unwrap();
        next.record_outcome("02", corrupt("CRC")).unwrap();
        let first = apply(&original, &original, proposal(h, &next, &[receipt(1)])).unwrap();
        assert_eq!(first.status, Status::Pending);
        assert_eq!(first.head.settled, 2);
        assert_eq!(first.head.source_manifest_sha256, h.source_manifest_sha256);
        assert_ne!(first.head.checkpoint_sha256, h.checkpoint_sha256);
        let saved = bytes(&next);
        assert_eq!(
            validate(first.head, &original, archive(), &saved, None),
            Ok(first)
        );
        assert_eq!(
            validate(first.head, &original, archive(), &bytes(&original), None),
            Err(Error::InvalidCheckpoint)
        );
        next.record_outcome(
            "01",
            ItemState::SkippedDuplicate {
                existing_dest_message_id: 1,
            },
        )
        .unwrap();
        let done = validate(
            first.head,
            &original,
            archive(),
            &saved,
            Some(proposal(first.head, &next, &[receipt(1)])),
        )
        .unwrap();
        assert_eq!(done.status, Status::Complete);
        assert_eq!(done.head.settled, 3);
        assert_eq!(
            done.counts,
            Counts {
                imported: 1,
                skipped_duplicate: 1,
                quarantined_corrupt: 1,
                pending: 0
            }
        );
        assert_eq!(
            apply(&original, &next, proposal(done.head, &next, &[])),
            Err(Error::InvalidProgress)
        );
    }

    #[test]
    fn duplicate_requires_the_lowest_confirmed_destination_across_restarts() {
        let original = inventory(HEADER, &[1, 1], 1);
        let mut next = inventory(HEADER, &[1, 1], 1);
        let skip = |id| ItemState::SkippedDuplicate {
            existing_dest_message_id: id,
        };
        next.record_outcome("00", skip(1)).unwrap();
        let h = head(&original);
        assert_eq!(
            apply(&original, &original, proposal(h, &next, &[])),
            Err(Error::InvalidReceipt)
        );
        let first = apply(&original, &original, proposal(h, &next, &[receipt(1)])).unwrap();
        let saved = bytes(&next);
        next.record_outcome("01", skip(2)).unwrap();
        let higher = MailboxMessage {
            dest_message_id: 2,
            ..receipt(1)
        };
        assert_eq!(
            validate(
                first.head,
                &original,
                archive(),
                &saved,
                Some(proposal(first.head, &next, &[higher]))
            ),
            Err(Error::InvalidReceipt)
        );
    }

    #[test]
    fn first_excess_is_saved_and_blocks_further_work_including_after_restart() {
        let original = source();
        let h = Head {
            bad_item_limit: 0,
            ..head(&original)
        };
        let mut next = source();
        next.record_outcome("00", corrupt("CRC")).unwrap();
        let held = apply(&original, &original, proposal(h, &next, &[])).unwrap();
        assert_eq!(held.status, Status::BadItemLimitExceeded);
        assert_eq!(held.counts.quarantined_corrupt, 1);
        let saved = bytes(&next);
        assert_eq!(
            validate(held.head, &original, archive(), &saved, None),
            Ok(held)
        );
        next.record_outcome("01", corrupt("CRC")).unwrap();
        assert_eq!(
            apply(&original, &original, proposal(h, &next, &[])),
            Err(Error::InvalidProgress)
        );
        assert_eq!(
            validate(
                held.head,
                &original,
                archive(),
                &saved,
                Some(proposal(held.head, &next, &[]))
            ),
            Err(Error::BadItemLimitExceeded)
        );
    }

    #[test]
    fn advancing_counts_cannot_hide_a_replaced_quarantine_or_terminal_destination() {
        let original = source();
        let h = head(&original);
        let mut old = source();
        old.record_outcome("00", corrupt("CRC")).unwrap();
        old.record_outcome("01", ItemState::Imported { dest_message_id: 2 })
            .unwrap();
        let current = apply(&original, &original, proposal(h, &old, &[receipt(2)]))
            .unwrap()
            .head;
        for (a, b) in [
            (corrupt("OTHER"), ItemState::Imported { dest_message_id: 2 }),
            (corrupt("CRC"), ItemState::Imported { dest_message_id: 9 }),
            (ItemState::Imported { dest_message_id: 1 }, corrupt("CRC")),
        ] {
            let mut changed = source();
            changed.record_outcome("00", a).unwrap();
            changed.record_outcome("01", b).unwrap();
            changed
                .record_outcome("02", ItemState::Imported { dest_message_id: 3 })
                .unwrap();
            assert_eq!(
                apply(&original, &old, proposal(current, &changed, &[receipt(3)])),
                Err(Error::InvalidProgress)
            );
        }
        let mut forged = proposal(h, &old, &[]);
        forged.counts.quarantined_corrupt = 0;
        forged.counts.imported += 1;
        assert_eq!(
            apply(&original, &original, forged),
            Err(Error::InvalidProgress)
        );
    }

    #[test]
    fn stale_heads_tampering_and_counter_overflow_fail_closed() {
        let source = source();
        let h = head(&source);
        let saved = bytes(&source);
        for stale in [
            Head {
                binding: Binding {
                    generation: Generation(6),
                    ..binding()
                },
                ..h
            },
            Head {
                bad_item_limit: 2,
                ..h
            },
            Head { settled: 1, ..h },
            Head {
                checkpoint_sha256: [1; 32],
                ..h
            },
            Head {
                source_manifest_sha256: [2; 32],
                ..h
            },
        ] {
            assert_eq!(
                validate(
                    h,
                    &source,
                    archive(),
                    &saved,
                    Some(proposal(stale, &source, &[]))
                ),
                Err(Error::StaleHead)
            );
        }
        for settled in [1, u64::MAX] {
            assert_eq!(
                validate(Head { settled, ..h }, &source, archive(), &saved, None),
                Err(Error::InvalidProgress)
            );
        }
        assert_eq!(
            validate(h, &source, archive(), &saved[1..], None),
            Err(Error::InvalidCheckpoint)
        );
        assert_eq!(
            validate(
                h,
                &source,
                archive(),
                &vec![0; MAX_CHECKPOINT_BYTES + 1],
                None
            ),
            Err(Error::InvalidCheckpoint)
        );
        let different = inventory(HEADER, &[2, 1, 3], 42);
        let forged = Head {
            checkpoint_sha256: different.digest().unwrap(),
            ..h
        };
        assert_eq!(
            validate(forged, &source, archive(), &bytes(&different), None),
            Err(Error::SourceMismatch)
        );
        assert_eq!(format!("{h:?}"), "Head { settled: 0, .. }");
    }

    #[test]
    fn receipts_must_be_unique_confirmed_in_scope_and_consumed() {
        let original = source();
        let h = head(&original);
        let mut next = source();
        next.record_outcome("00", ItemState::Imported { dest_message_id: 1 })
            .unwrap();
        let r = receipt(1);
        for invalid in [
            vec![],
            vec![MailboxMessage { tenant_id: 8, ..r }],
            vec![MailboxMessage {
                mailbox_id: 12,
                ..r
            }],
            vec![MailboxMessage {
                dest_message_id: 0,
                ..r
            }],
            vec![MailboxMessage {
                dest_message_id: 2,
                ..r
            }],
            vec![MailboxMessage {
                content_sha256: [2; 32],
                ..r
            }],
            vec![r, r],
            vec![r, receipt(2)],
        ] {
            assert_eq!(
                apply(&original, &original, proposal(h, &next, &invalid)),
                Err(Error::InvalidReceipt)
            );
        }
    }

    #[test]
    fn restart_rejects_rollback_and_destination_reuse_for_different_content() {
        let original = source();
        let mut next = source();
        next.record_outcome("00", ItemState::Imported { dest_message_id: 1 })
            .unwrap();
        let first = apply(
            &original,
            &original,
            proposal(head(&original), &next, &[receipt(1)]),
        )
        .unwrap();
        let saved = bytes(&next);
        assert_eq!(
            apply(&original, &next, proposal(first.head, &original, &[])),
            Err(Error::InvalidProgress)
        );
        next.record_outcome("01", ItemState::Imported { dest_message_id: 1 })
            .unwrap();
        let reused = MailboxMessage {
            dest_message_id: 1,
            ..receipt(2)
        };
        let mut skipped = Manifest::restore(&HEADER, &saved, first.head.checkpoint_sha256).unwrap();
        skipped
            .record_outcome(
                "01",
                ItemState::SkippedDuplicate {
                    existing_dest_message_id: 1,
                },
            )
            .unwrap();
        let legacy = Head {
            checkpoint_sha256: skipped.digest().unwrap(),
            settled: 2,
            ..first.head
        };
        assert_eq!(
            validate(legacy, &original, archive(), &bytes(&skipped), None),
            Err(Error::InvalidCheckpoint)
        );
        assert_eq!(
            validate(
                first.head,
                &original,
                archive(),
                &saved,
                Some(proposal(first.head, &skipped, &[reused]))
            ),
            Err(Error::InvalidReceipt)
        );
        assert_eq!(
            validate(
                first.head,
                &original,
                archive(),
                &saved,
                Some(proposal(first.head, &next, &[reused]))
            ),
            Err(Error::InvalidReceipt)
        );
    }

    #[test]
    fn cannot_jump_over_a_pending_key_or_cross_the_batch_boundary() {
        let ids: Vec<_> = (1..=51).collect();
        let original = inventory(HEADER, &ids, 1);
        let h = Head {
            bad_item_limit: u32::MAX,
            ..head(&original)
        };
        let mut next = inventory(HEADER, &ids, 1);
        next.record_outcome("01", corrupt("CRC")).unwrap();
        assert_eq!(
            apply(&original, &original, proposal(h, &next, &[])),
            Err(Error::InvalidProgress)
        );
        for i in (0..50).filter(|&i| i != 1) {
            next.record_outcome(&format!("{i:02}"), corrupt("CRC"))
                .unwrap();
        }
        let ok = apply(&original, &original, proposal(h, &next, &[])).unwrap();
        assert_eq!(ok.head.settled, 50);
        assert_eq!(ok.counts.pending, 1);
        next.record_outcome("50", corrupt("CRC")).unwrap();
        assert_eq!(
            apply(&original, &original, proposal(h, &next, &[])),
            Err(Error::InvalidProgress)
        );
    }
}
