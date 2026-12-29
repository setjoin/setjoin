//! Detached manifest for one mailbox archive snapshot. Resolve ownership,
//! content metadata and effective holds independently of the export. Store
//! the final chain digest separately in authenticated audit storage.
//!
//! This guard never authorizes deletion. A purge proposal still requires
//! separate write authority and an atomic recheck of retention and holds.
#![forbid(unsafe_code)]

pub mod policy;

pub use crate::archive_stub_resolver::Mailbox;
pub use crate::custodian_bundle::ItemDigest;
pub use crate::ediscovery_export_manifest::{MAX_EXPORT_BYTES, MAX_ITEMS, MAX_ITEM_BYTES};
pub use crate::mailbox_audit_query::MAX_WINDOW_US;
pub use crate::mrm_retention_tags::Holds;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::HashSet;

/// Half-open UTC Unix microsecond interval.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ExportScope {
    pub mailbox: Mailbox,
    pub start_us: i64,
    pub end_us: i64,
    pub purge_on_export: bool,
}

#[derive(Clone, Copy)]
pub struct ArchiveItem<'a> {
    pub mailbox: Mailbox,
    pub archived_at_us: i64,
    /// Trusted archive record and exact bytes delivered for that record.
    pub content: ItemDigest,
    pub bytes: &'a [u8],
    /// Includes all applicable mailbox and item protections. None means
    /// incomplete coverage, even if no individual hold was observed.
    pub holds: Option<Holds>,
}

/// Trusted metadata for one complete message, including MIME attachments.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Record {
    pub mailbox: Mailbox,
    /// Original retention start for archive planning, archive time for export.
    pub timestamp_us: i64,
    pub content: ItemDigest,
    pub holds: Option<Holds>,
}

impl ArchiveItem<'_> {
    fn record(&self) -> Record {
        Record {
            mailbox: self.mailbox,
            timestamp_us: self.archived_at_us,
            content: self.content,
            holds: self.holds,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Manifest {
    pub scope: ExportScope,
    pub item_count: u64,
    pub total_bytes: u64,
    pub chain_sha256: Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidWindow,
    InvalidCount,
    InvalidItem,
    InvalidOrder,
    SizeLimit,
    IncompleteHolds,
    HoldActive,
    IntegrityMismatch,
    AllocationFailed,
}

pub struct ExportGuard {
    scope: ExportScope,
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Error> {
    if guest
        || impersonator.is_some()
        || agent_grant.is_some()
        || user != admin
        || user.1 == Generation(0)
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}

impl ExportGuard {
    /// Admit one build or verification using principals from the same live request.
    pub fn new(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        scope: ExportScope,
        now_us: i64,
    ) -> Result<Self, Error> {
        require_direct_user(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        Self::admit(
            user.domain_id(),
            |required| admin.require_global_permission(required).is_ok(),
            scope,
            now_us,
        )
    }

    fn admit(
        tenant: Option<i64>,
        has_global: impl FnOnce(&[&str]) -> bool,
        scope: ExportScope,
        now_us: i64,
    ) -> Result<Self, Error> {
        if !has_global(&["audit.export"]) {
            return Err(Error::Forbidden);
        }
        scope.validate(tenant, now_us)?;
        Ok(Self { scope })
    }

    /// Supply the complete selection in ascending (archive time, item ID) order.
    /// Preflight all metadata and logical sizes before hashing even one object.
    pub fn build(self, items: &[ArchiveItem<'_>]) -> Result<Manifest, Error> {
        let scope = self.scope;
        let total_bytes = self.check_batch(items)?;
        let item_count = u64::try_from(items.len()).map_err(|_| Error::InvalidCount)?;
        let chain_sha256 = self.chain(items, item_count, total_bytes)?;
        Ok(Manifest {
            scope,
            item_count,
            total_bytes,
            chain_sha256,
        })
    }

    fn check_batch(&self, items: &[ArchiveItem<'_>]) -> Result<u64, Error> {
        let total = self.scope.check_records(items, ArchiveItem::record)?;
        if items
            .iter()
            .any(|item| u64::try_from(item.bytes.len()) != Ok(item.content.byte_count))
        {
            return Err(Error::IntegrityMismatch);
        }
        Ok(total)
    }

    // V1 uses big-endian 64-bit integers, one byte per boolean and raw
    // 32-byte digests. Each ordered link commits to its entire prefix.
    fn chain(
        &self,
        items: &[ArchiveItem<'_>],
        item_count: u64,
        total_bytes: u64,
    ) -> Result<Digest, Error> {
        let scope = self.scope;
        let mut link = Sha256::new()
            .chain_update(b"setjoin/compliance/archive-export/header/v1\0")
            .chain_update(scope.mailbox.tenant_id.to_be_bytes())
            .chain_update(scope.mailbox.mailbox_id.to_be_bytes())
            .chain_update(scope.start_us.to_be_bytes())
            .chain_update(scope.end_us.to_be_bytes())
            .chain_update([u8::from(scope.purge_on_export)])
            .chain_update(item_count.to_be_bytes())
            .chain_update(total_bytes.to_be_bytes())
            .finalize();
        for item in items {
            let holds = item.holds.ok_or(Error::IncompleteHolds)?;
            let content = item.content;
            let actual = CtOutput::<Sha256>::new(Sha256::digest(item.bytes));
            if actual != ct(content.sha256) {
                return Err(Error::IntegrityMismatch);
            }
            link = Sha256::new()
                .chain_update(b"setjoin/compliance/archive-export/item/v1\0")
                .chain_update(link)
                .chain_update(content.item_id.to_be_bytes())
                .chain_update(item.archived_at_us.to_be_bytes())
                .chain_update(content.byte_count.to_be_bytes())
                .chain_update(content.sha256.0)
                .chain_update([
                    u8::from(holds.litigation),
                    u8::from(holds.in_place),
                    u8::from(holds.retention_lock),
                ])
                .finalize();
        }
        Ok(Digest(link.into()))
    }

    /// Replay the full batch against an independently authenticated pin.
    pub fn verify(
        self,
        items: &[ArchiveItem<'_>],
        manifest: &Manifest,
        pin: Digest,
    ) -> Result<(), Error> {
        if self.scope != manifest.scope
            || ct(pin) == ct(Digest([0; 32]))
            || ct(manifest.chain_sha256) != ct(pin)
        {
            return Err(Error::IntegrityMismatch);
        }
        let actual = self.build(items)?;
        if actual.item_count != manifest.item_count
            || actual.total_bytes != manifest.total_bytes
            || ct(actual.chain_sha256) != ct(pin)
        {
            return Err(Error::IntegrityMismatch);
        }
        Ok(())
    }
}

impl ExportScope {
    fn check_records<T>(self, items: &[T], record: impl Fn(&T) -> Record) -> Result<u64, Error> {
        if !(1..=MAX_ITEMS).contains(&items.len()) {
            return Err(Error::InvalidCount);
        }
        let mut seen = HashSet::new();
        seen.try_reserve(items.len())
            .map_err(|_| Error::AllocationFailed)?;
        let mut previous = None;
        let mut total_bytes = 0;
        for item in items.iter().map(record) {
            if item.mailbox != self.mailbox {
                return Err(Error::Forbidden);
            }
            let id = item.content.item_id;
            if id <= 0 || !seen.insert(id) {
                return Err(Error::InvalidItem);
            }
            let key = (item.timestamp_us, id);
            if !(self.start_us..self.end_us).contains(&item.timestamp_us)
                || previous.is_some_and(|last| last >= key)
            {
                return Err(Error::InvalidOrder);
            }
            previous = Some(key);
            let holds = item.holds.ok_or(Error::IncompleteHolds)?;
            if self.purge_on_export && (holds.litigation || holds.in_place || holds.retention_lock)
            {
                return Err(Error::HoldActive);
            }
            total_bytes = add_bytes(total_bytes, item.content.byte_count)?;
        }
        Ok(total_bytes)
    }

    fn validate(self, tenant: Option<i64>, now_us: i64) -> Result<(), Error> {
        if self.mailbox.tenant_id <= 0
            || tenant != Some(self.mailbox.tenant_id)
            || self.mailbox.mailbox_id <= 0
        {
            return Err(Error::Forbidden);
        }
        if now_us < 0
            || self.start_us < 0
            || self.end_us > now_us
            || !self
                .end_us
                .checked_sub(self.start_us)
                .is_some_and(|width| (1..=MAX_WINDOW_US).contains(&width))
        {
            return Err(Error::InvalidWindow);
        }
        Ok(())
    }
}

fn ct(digest: Digest) -> CtOutput<Sha256> {
    CtOutput::new(digest.0.into())
}

fn add_bytes(total: u64, size: u64) -> Result<u64, Error> {
    total
        .checked_add(size)
        .filter(|sum| (1..=MAX_ITEM_BYTES).contains(&size) && *sum <= MAX_EXPORT_BYTES)
        .ok_or(Error::SizeLimit)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAILBOX: Mailbox = Mailbox {
        tenant_id: 7,
        mailbox_id: 19,
    };
    const SCOPE: ExportScope = ExportScope {
        mailbox: MAILBOX,
        start_us: 0,
        end_us: 30,
        purge_on_export: false,
    };
    const CLEAR: Holds = Holds {
        litigation: false,
        in_place: false,
        retention_lock: false,
    };

    fn items() -> [ArchiveItem<'static>; 2] {
        let first = ArchiveItem {
            mailbox: MAILBOX,
            archived_at_us: 0,
            content: ItemDigest::from_bytes(41, b"abc"),
            bytes: b"abc",
            holds: Some(CLEAR),
        };
        let last = ArchiveItem {
            archived_at_us: 29,
            content: ItemDigest::from_bytes(42, b"xyz"),
            bytes: b"xyz",
            holds: Some(Holds {
                litigation: true,
                ..CLEAR
            }),
            ..first
        };
        [first, last]
    }

    fn admit(scope: ExportScope, now: i64) -> Result<ExportGuard, Error> {
        ExportGuard::admit(Some(7), |required| required == ["audit.export"], scope, now)
    }

    fn guard() -> ExportGuard {
        admit(SCOPE, 30).unwrap()
    }

    fn reject(rows: &[ArchiveItem<'_>], expected: Error) {
        let manifest = guard().build(&items()).unwrap();
        assert_eq!(guard().build(rows).err(), Some(expected));
        assert_eq!(
            guard().verify(rows, &manifest, manifest.chain_sha256),
            Err(expected)
        );
    }

    #[test]
    fn direct_same_actor_and_generation_with_global_audit_export_only() {
        let actor = ActorId::new(11).unwrap();
        let session = (actor, Generation(2));
        let other = (ActorId::new(12).unwrap(), Generation(2));
        let stale = (actor, Generation(1));
        assert_eq!(
            require_direct_user(session, session, false, None, None),
            Ok(())
        );
        let zero = (actor, Generation(0));
        assert_eq!(
            require_direct_user(zero, zero, false, None, None),
            Err(Error::Forbidden)
        );
        for (admin, guest, impersonator, grant) in [
            (session, true, None, None),
            (session, false, Some(actor), None),
            (session, false, None, Some("")),
            (other, false, None, None),
            (stale, false, None, None),
        ] {
            assert_eq!(
                require_direct_user(session, admin, guest, impersonator, grant),
                Err(Error::Forbidden)
            );
        }
        for permission in [
            "compliance.read",
            "compliance.write",
            "audit.read",
            "mail.export",
            "",
        ] {
            let denied = ExportGuard::admit(Some(7), |p| p.contains(&permission), SCOPE, 30);
            assert_eq!(denied.err(), Some(Error::Forbidden));
        }
    }

    #[test]
    fn tenant_and_mailbox_must_match_every_record() {
        for tenant in [None, Some(0), Some(8)] {
            assert_eq!(
                ExportGuard::admit(tenant, |_| true, SCOPE, 30).err(),
                Some(Error::Forbidden)
            );
        }
        for (tenant_id, mailbox_id) in [(0, 19), (7, 0), (8, 19), (7, 20)] {
            let mailbox = Mailbox {
                tenant_id,
                mailbox_id,
            };
            if tenant_id == 0 || mailbox_id == 0 {
                let scope = ExportScope { mailbox, ..SCOPE };
                assert_eq!(
                    ExportGuard::admit(Some(tenant_id), |_| true, scope, 30).err(),
                    Some(Error::Forbidden)
                );
            }
            let [first, last] = items();
            reject(&[first, ArchiveItem { mailbox, ..last }], Error::Forbidden);
        }
    }

    #[test]
    fn half_open_monotonic_utc_bounds_and_unique_items() {
        for (start_us, end_us, now) in [
            (0, 30, -1),
            (-1, 30, 30),
            (0, -1, 30),
            (1, 1, 30),
            (2, 1, 30),
            (0, 31, 30),
            (0, MAX_WINDOW_US + 1, i64::MAX),
            (i64::MIN, i64::MAX, i64::MAX),
        ] {
            let scope = ExportScope {
                start_us,
                end_us,
                ..SCOPE
            };
            assert_eq!(admit(scope, now).err(), Some(Error::InvalidWindow));
        }
        let widest = ExportScope {
            end_us: MAX_WINDOW_US,
            ..SCOPE
        };
        assert!(admit(widest, MAX_WINDOW_US).is_ok());
        let [first, last] = items();
        for archived_at_us in [-1, 30, i64::MAX] {
            reject(
                &[
                    first,
                    ArchiveItem {
                        archived_at_us,
                        ..last
                    },
                ],
                Error::InvalidOrder,
            );
        }
        reject(&[last, first], Error::InvalidOrder);
        let tied = ArchiveItem {
            archived_at_us: 0,
            ..last
        };
        assert!(guard().build(&[first, tied]).is_ok());
        reject(&[tied, first], Error::InvalidOrder);
        for item_id in [-1, 0, 41] {
            let content = ItemDigest {
                item_id,
                ..last.content
            };
            reject(
                &[first, ArchiveItem { content, ..last }],
                Error::InvalidItem,
            );
        }
    }

    #[test]
    fn any_hold_vetoes_purge_and_unknown_coverage_fails_closed() {
        let purge = || {
            admit(
                ExportScope {
                    purge_on_export: true,
                    ..SCOPE
                },
                30,
            )
            .unwrap()
        };
        let [first, last] = items();
        let missing = [
            first,
            ArchiveItem {
                holds: None,
                ..last
            },
        ];
        reject(&missing, Error::IncompleteHolds);
        assert_eq!(purge().build(&missing).err(), Some(Error::IncompleteHolds));
        let clear = [
            first,
            ArchiveItem {
                holds: Some(CLEAR),
                ..last
            },
        ];
        let manifest = purge().build(&clear).unwrap();
        assert!(purge()
            .verify(&clear, &manifest, manifest.chain_sha256)
            .is_ok());
        let copy = guard().build(&clear).unwrap();
        let relabelled = Manifest {
            scope: manifest.scope,
            ..copy
        };
        assert_eq!(
            purge().verify(&clear, &relabelled, copy.chain_sha256),
            Err(Error::IntegrityMismatch)
        );
        for holds in [
            Holds {
                litigation: true,
                ..CLEAR
            },
            Holds {
                in_place: true,
                ..CLEAR
            },
            Holds {
                retention_lock: true,
                ..CLEAR
            },
        ] {
            let held = [
                first,
                ArchiveItem {
                    holds: Some(holds),
                    ..last
                },
            ];
            assert!(guard().build(&held).is_ok());
            assert_eq!(purge().build(&held).err(), Some(Error::HoldActive));
            assert_eq!(
                purge().verify(&held, &manifest, manifest.chain_sha256),
                Err(Error::HoldActive)
            );
        }
    }

    #[test]
    fn count_size_and_checked_aggregate_limits() {
        reject(&[], Error::InvalidCount);
        let [first, last] = items();
        let mut rows = Vec::new();
        rows.try_reserve_exact(MAX_ITEMS + 1).unwrap();
        for id in 1..=MAX_ITEMS {
            let content = ItemDigest::from_bytes(i64::try_from(id).unwrap(), first.bytes);
            rows.push(ArchiveItem { content, ..first });
        }
        assert!(guard().build(&rows).is_ok());
        rows.push(last);
        reject(&rows, Error::InvalidCount);
        for byte_count in [0, MAX_ITEM_BYTES + 1, u64::MAX] {
            let content = ItemDigest {
                byte_count,
                ..last.content
            };
            reject(&[first, ArchiveItem { content, ..last }], Error::SizeLimit);
        }
        assert_eq!(
            add_bytes(MAX_EXPORT_BYTES - MAX_ITEM_BYTES, MAX_ITEM_BYTES),
            Ok(MAX_EXPORT_BYTES)
        );
        assert_eq!(add_bytes(MAX_EXPORT_BYTES, 1), Err(Error::SizeLimit));
        assert_eq!(add_bytes(u64::MAX, 1), Err(Error::SizeLimit));
    }

    #[test]
    fn aliased_objects_spend_the_full_budget_before_hashing() {
        let mut bytes = Vec::new();
        let size = 2 * 1024 * 1024;
        bytes.try_reserve_exact(size).unwrap();
        bytes.resize(size, 0);
        let byte_count = u64::try_from(size).unwrap();
        let count = usize::try_from(MAX_EXPORT_BYTES / byte_count).unwrap();
        let mut rows = Vec::new();
        rows.try_reserve_exact(count + 1).unwrap();
        let [first, _] = items();
        // An invalid digest would fail first if the guard read content early.
        for item_id in 1..=i64::try_from(count + 1).unwrap() {
            rows.push(ArchiveItem {
                content: ItemDigest {
                    item_id,
                    byte_count,
                    sha256: Digest([0; 32]),
                },
                bytes: &bytes,
                ..first
            });
        }
        reject(&rows, Error::SizeLimit);
        rows.pop();
        assert_eq!(guard().check_batch(&rows), Ok(MAX_EXPORT_BYTES));
    }

    #[test]
    fn independent_sha256_vector_and_detached_pin() {
        // Node crypto SHA-256 over the V1 header and two binary links.
        let pin =
            Digest::from_hex("470a38e88de785899eb6c30a375ec8f7924a0f051774cf1b594dddda319b3b9a")
                .unwrap();
        let rows = items();
        let manifest = guard().build(&rows).unwrap();
        assert_eq!((manifest.item_count, manifest.total_bytes), (2, 6));
        assert_eq!(manifest.chain_sha256, pin);
        assert_eq!(guard().verify(&rows, &manifest, pin), Ok(()));
        for i in 0..32 {
            let mut changed = pin;
            changed.0[i] ^= 1;
            let altered = Manifest {
                chain_sha256: changed,
                ..manifest
            };
            assert_eq!(
                guard().verify(&rows, &altered, pin),
                Err(Error::IntegrityMismatch)
            );
            assert_eq!(
                guard().verify(&rows, &manifest, changed),
                Err(Error::IntegrityMismatch)
            );
        }
        let prefix = guard().build(&rows[..1]).unwrap();
        assert_eq!(
            guard().verify(&rows[..1], &prefix, pin),
            Err(Error::IntegrityMismatch)
        );
        for changed in [
            Manifest {
                total_bytes: 5,
                ..manifest
            },
            Manifest {
                item_count: 1,
                ..manifest
            },
        ] {
            assert_eq!(
                guard().verify(&rows, &changed, pin),
                Err(Error::IntegrityMismatch)
            );
        }
    }

    #[test]
    fn content_and_relabelled_metadata_cannot_bypass_the_pin() {
        let [first, last] = items();
        let manifest = guard().build(&items()).unwrap();
        let pin = manifest.chain_sha256;
        for bytes in [b"abd".as_slice(), b"ab", b""] {
            reject(
                &[ArchiveItem { bytes, ..first }, last],
                Error::IntegrityMismatch,
            );
        }
        let mut changed = first;
        changed.content.sha256.0[31] ^= 1;
        reject(&[changed, last], Error::IntegrityMismatch);

        // Each modified collection is self-consistent and still admissible.
        let replacement = ArchiveItem {
            bytes: b"abd",
            content: ItemDigest::from_bytes(41, b"abd"),
            ..first
        };
        for rows in [
            [replacement, last],
            [
                ArchiveItem {
                    archived_at_us: 1,
                    ..first
                },
                last,
            ],
            [
                first,
                ArchiveItem {
                    holds: Some(CLEAR),
                    ..last
                },
            ],
        ] {
            let error = guard().verify(&rows, &manifest, pin).unwrap_err();
            assert_eq!(format!("{error:?}"), "IntegrityMismatch");
        }
        let scope = ExportScope {
            end_us: 31,
            ..SCOPE
        };
        let altered = Manifest { scope, ..manifest };
        assert_eq!(
            admit(scope, 31).unwrap().verify(&items(), &altered, pin),
            Err(Error::IntegrityMismatch)
        );
    }
}
