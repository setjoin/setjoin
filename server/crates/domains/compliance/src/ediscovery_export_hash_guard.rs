//! Integrity preflight for one approved eDiscovery delivery. Retain the guard
//! under the job lock, including on denial. Restore durable fences with observe.
//! The caller authenticates the seal independently, checks case/search access
//! and commits the mandatory audit before release of the same immutable bytes.
//! This does no I/O and does not replace the route's mail.export authorization.
//! Only aggregate results and fieldless errors are suitable for diagnostics.
#![forbid(unsafe_code)]

use crate::discovery_scope_cap::{Location, MAX_MAILBOXES};
use crate::ediscovery_bundle_verify::{MAX_CHUNKS, MAX_CHUNK_BYTES};
use crate::ediscovery_export_manifest::{
    ExportManifest, ExportObject, MAX_EXPORT_BYTES, MAX_ITEMS, MAX_ITEM_BYTES,
};
use crate::ediscovery_hold::HoldManager;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::{BTreeSet, HashSet};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const EXPORT: &str = "audit.export";

// Audit column of admin-identity's private roles::PERM_CLASSES. The parity
// test covers shared reads as well as exclusive grants. mail.export has no
// DengBao class and cannot authorize a custody check.
const AUDIT_PERMISSIONS: &[&str] = &[
    "users.read",
    "compliance.read",
    "audit.read",
    EXPORT,
    "mam.read",
    "exchange.assessment.read",
    "exchange.assessment.attest",
    "exchange.assessment.audit",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub case_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

/// Trusted custody record for the full approved selection, including duplicates.
/// Never take these values from the archive or its embedded manifest.
#[derive(Clone, Copy)]
pub struct Seal {
    pub binding: Binding,
    pub item_count: u64,
    pub manifest_sha256: Digest,
    pub archive_sha256: Digest,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_items: u64,
    pub max_bytes: u64,
}

impl Policy {
    pub const MAX: Self = Self {
        max_items: MAX_ITEMS as u64,
        max_bytes: MAX_EXPORT_BYTES,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_items).contains(&self.max_items)
            || !(1..=ceiling.max_bytes).contains(&self.max_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
}

/// Fresh server evidence for this job. Supply fences even if resolving the
/// policy, grants or tenant hold registry fails. The export restriction
/// legal_hold is independent of the collection holds proving item provenance.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub state: State,
    pub sealed: bool,
    pub complete: bool,
    pub policy: Option<Policy>,
    pub granted_mailboxes: Option<&'a [Location]>,
    pub holds: Option<&'a HoldManager>,
}

/// Supply the exact archive in order and the primary objects independently
/// extracted from it. Chunk boundaries do not affect the archive SHA-256.
#[derive(Clone, Copy)]
pub struct Export<'a> {
    pub binding: Binding,
    pub manifest: &'a ExportManifest,
    pub objects: &'a [ExportObject<'a>],
    pub chunks: &'a [&'a [u8]],
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Admission {
    pub items: u64,
    pub logical_bytes: u64,
    pub archive_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Quarantined,
    Forbidden,
    InvalidTime,
    InvalidPolicy,
    Unsealed,
    Incomplete,
    InvalidManifest,
    InvalidDigest,
    ItemLimit,
    ByteLimit,
    AllocationFailed,
}

fn require_direct_user(
    binding: Binding,
    domain: Option<i64>,
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent: Option<&str>,
) -> Result<(), Denial> {
    if domain != Some(binding.tenant_id)
        || user != (binding.actor_id, binding.generation)
        || user != admin
        || user.1 == Generation(0)
        || guest
        || impersonator.is_some()
        || agent.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_exporter(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denial> {
    let expected = "audit";
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || classes.is_none()
        || classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
        || permissions.len() > AUDIT_PERMISSIONS.len()
        || !permissions.contains(EXPORT)
        || permissions
            .iter()
            .any(|p| !AUDIT_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    // Global-only even for the matching domain. An unrelated unrestricted
    // role must never widen an OU-confined export grant.
    if admin_scope.is_some() || !global_any(&[EXPORT]) {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn pin(digest: Digest) -> CtOutput<Sha256> {
    CtOutput::new(digest.0.into())
}

pub struct ExportHashGuard {
    seal: Seal,
    ceiling: Policy,
    last_now: i64,
    legal_hold: bool,
    immutable: bool,
    locked: bool,
    revoked: bool,
}

impl ExportHashGuard {
    pub fn new(seal: Seal, ceiling: Policy) -> Result<Self, Denial> {
        let binding = seal.binding;
        if binding.tenant_id <= 0 || binding.case_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(Policy::MAX)?;
        if !(1..=ceiling.max_items).contains(&seal.item_count) {
            return Err(Denial::ItemLimit);
        }
        let zero = pin(Digest([0; 32]));
        if (pin(seal.manifest_sha256) == zero) | (pin(seal.archive_sha256) == zero) {
            return Err(Denial::InvalidDigest);
        }
        Ok(Self {
            seal,
            ceiling,
            last_now: 0,
            legal_hold: false,
            immutable: false,
            locked: false,
            revoked: false,
        })
    }

    /// A matching observation always records every terminal fence. Subsequent
    /// observations can strengthen the denial even after a revocation.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.seal.binding {
            return Err(Denial::BindingMismatch);
        }
        self.legal_hold |= live.legal_hold;
        self.immutable |= live.immutable;
        self.locked |= live.locked;
        self.revoked |= live.state == State::Revoked;
        if self.legal_hold {
            return Err(Denial::LegalHold);
        }
        if self.immutable {
            return Err(Denial::Immutable);
        }
        if self.locked {
            return Err(Denial::Locked);
        }
        if self.revoked {
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        export: Export<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.check_with(live, export, now, |binding| {
            require_direct_user(
                binding,
                user.domain_id(),
                (user.user(), user.generation()),
                (admin.actor(), admin.generation()),
                user.is_guest(),
                user.impersonator(),
                user.agent_grant_id(),
            )?;
            require_exporter(
                binding.tenant_id,
                admin.enforced_domain_scope(),
                admin.role_group_ids().len(),
                admin.is_unconfined(),
                admin.sod_enforced().then(|| admin.active_sod_classes()),
                admin.permissions(),
                |wanted| admin.global_any(wanted),
            )
        })
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        export: Export<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Admission, Denial> {
        // A stale request cannot suppress matching live evidence or learn
        // the terminal status of a different binding.
        let matches = export.binding == self.seal.binding;
        let observed = self.observe(live);
        if !matches {
            return Err(Denial::BindingMismatch);
        }
        observed?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        authorize(self.seal.binding)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        if !live.sealed {
            return Err(Denial::Unsealed);
        }
        if !live.complete {
            return Err(Denial::Incomplete);
        }
        let result = export.verify(self.seal, live, policy)?;
        self.last_now = now;
        Ok(result)
    }
}

fn add_bytes(total: u64, size: u64, ceiling: u64) -> Result<u64, Denial> {
    total
        .checked_add(size)
        .filter(|&n| n <= ceiling)
        .ok_or(Denial::ByteLimit)
}

impl Export<'_> {
    fn verify(self, seal: Seal, live: Live<'_>, policy: Policy) -> Result<Admission, Denial> {
        let entries = &self.manifest.entries;
        let items = u64::try_from(entries.len()).map_err(|_| Denial::ItemLimit)?;
        if !(1..=policy.max_items).contains(&items) || seal.item_count > policy.max_items {
            return Err(Denial::ItemLimit);
        }
        if items != seal.item_count
            || self.objects.is_empty()
            || self
                .objects
                .len()
                .checked_add(self.manifest.duplicates.len())
                != Some(entries.len())
        {
            return Err(Denial::Incomplete);
        }
        let presented = self.manifest.manifest_digest;
        if pin(presented) == pin(Digest([0; 32])) {
            return Err(Denial::InvalidDigest);
        }
        // Preflight both billing dimensions before lookup or hashing, even
        // for duplicates and repeated references to the same byte slice.
        let logical_bytes = entries.iter().try_fold(0, |total, entry| {
            if entry.binding.scope.case_id != self.binding.case_id {
                return Err(Denial::BindingMismatch);
            }
            if entry.content.byte_count > MAX_ITEM_BYTES {
                return Err(Denial::ByteLimit);
            }
            add_bytes(total, entry.content.byte_count, policy.max_bytes)
        })?;
        if logical_bytes == 0 || !(1..=MAX_CHUNKS).contains(&self.chunks.len()) {
            return Err(Denial::ByteLimit);
        }
        let archive_bytes = self.chunks.iter().try_fold(0, |total, chunk| {
            let size = u64::try_from(chunk.len()).map_err(|_| Denial::ByteLimit)?;
            if !(1..=MAX_CHUNK_BYTES).contains(&size) {
                return Err(Denial::ByteLimit);
            }
            add_bytes(total, size, policy.max_bytes)
        })?;

        self.check_scope(live.granted_mailboxes.ok_or(Denial::Forbidden)?)?;

        // Let the canonical V1 verifier recompute the *presented* digest,
        // provenance, duplicate links and extracted content. Neither trusted
        // pin enters its ordinary equality checks.
        self.manifest
            .verify(
                presented,
                live.holds.ok_or(Denial::Incomplete)?,
                self.objects,
            )
            .map_err(|_| Denial::InvalidManifest)?;
        let mut archive = Sha256::new();
        for chunk in self.chunks {
            archive.update(chunk);
        }
        let actual = CtOutput::<Sha256>::new(archive.finalize());
        // Evaluate both comparisons. The trusted pins are nonzero by construction.
        if (pin(presented) != pin(seal.manifest_sha256)) | (actual != pin(seal.archive_sha256)) {
            return Err(Denial::InvalidDigest);
        }
        Ok(Admission {
            items,
            logical_bytes,
            archive_bytes,
        })
    }

    fn check_scope(self, grants: &[Location]) -> Result<(), Denial> {
        if grants.is_empty() || grants.len() > MAX_MAILBOXES {
            return Err(Denial::Forbidden);
        }
        let mut allowed = HashSet::new();
        allowed
            .try_reserve(grants.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for grant in grants {
            if grant.tenant_id != self.binding.tenant_id
                || grant.mailbox_id <= 0
                || !allowed.insert(grant.mailbox_id)
            {
                return Err(Denial::Forbidden);
            }
        }
        // Several sources may share one mailbox. Exact coverage is valid.
        if self
            .manifest
            .entries
            .iter()
            .any(|e| !allowed.contains(&e.binding.scope.mailbox_id))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custodian_bundle::HoldSnapshot;
    use crate::ediscovery_export_manifest::ExportItem;
    use crate::ediscovery_hold::{HoldBinding, HoldScope};
    use Denial::*;

    const LIMIT: Policy = Policy {
        max_items: 2,
        max_bytes: 6,
    };
    const LOCATION: Location = Location {
        tenant_id: 7,
        mailbox_id: 13,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            case_id: 9_007_199_254_740_993,
            actor_id: ActorId::new(11).unwrap(),
            generation: Generation(3),
        }
    }

    struct Fixture {
        holds: HoldManager,
        manifest: ExportManifest,
        objects: [ExportObject<'static>; 1],
    }

    impl Fixture {
        fn new() -> Self {
            let hold = HoldBinding {
                hold_id: 31,
                scope: HoldScope {
                    case_id: binding().case_id,
                    custodian_id: 12,
                    mailbox_id: LOCATION.mailbox_id,
                    search_id: Some(14),
                },
                placed_at_unix_seconds: 0,
            };
            let mut holds = HoldManager::default();
            holds.place(hold).unwrap();
            let item = ExportItem {
                binding: hold,
                snapshot: HoldSnapshot {
                    case_id: hold.scope.case_id,
                    custodian_id: hold.scope.custodian_id,
                    hold_epoch: 1,
                    max_indexable_bytes: 64,
                },
                item_id: 1,
                bytes: b"abc",
            };
            let manifest =
                ExportManifest::build(&holds, &[item, ExportItem { item_id: 2, ..item }]).unwrap();
            Self {
                holds,
                manifest,
                objects: [ExportObject {
                    bytes: item.bytes,
                    sha256: Digest(Sha256::digest(item.bytes).into()),
                }],
            }
        }

        fn seal(&self) -> Seal {
            Seal {
                binding: binding(),
                item_count: 2,
                manifest_sha256: self.manifest.manifest_digest,
                // SHA-256 of the entire archive "abcdef".
                archive_sha256: Digest::from_hex(
                    "bef57ec7f53a6d40beb640a780a639c83bc29ac8a9816f1fc6c5c6dcd93c4721",
                )
                .unwrap(),
            }
        }

        fn guard(&self) -> ExportHashGuard {
            ExportHashGuard::new(self.seal(), LIMIT).unwrap()
        }

        fn live(&self) -> Live<'_> {
            Live {
                binding: binding(),
                state: State::Active,
                legal_hold: false,
                immutable: false,
                locked: false,
                sealed: true,
                complete: true,
                policy: Some(LIMIT),
                granted_mailboxes: Some(&[LOCATION]),
                holds: Some(&self.holds),
            }
        }

        fn export(&self) -> Export<'_> {
            Export {
                binding: binding(),
                manifest: &self.manifest,
                objects: &self.objects,
                chunks: &[b"ab", b"cdef"],
            }
        }
    }

    fn check(
        guard: &mut ExportHashGuard,
        live: Live<'_>,
        export: Export<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        guard.check_with(live, export, now, |b| {
            assert!(b == binding());
            Ok(())
        })
    }

    #[test]
    fn audit_permissions_match_canonical_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let audit: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"audit\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(audit, AUDIT_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn requires_enforced_single_audit_class_and_unrestricted_export_grant() {
        let audit = BTreeSet::from(["audit".to_owned()]);
        let grants = BTreeSet::from([EXPORT.to_owned(), "compliance.read".into()]);
        let global = |wanted: &[&str]| wanted == ["audit.export"];
        assert_eq!(
            require_exporter(7, None, 2, true, Some(&audit), &grants, global),
            Ok(())
        );
        for classes in [
            None,
            Some(&BTreeSet::new()),
            Some(&BTreeSet::from(["audit.extra".into()])),
            Some(&BTreeSet::from(["security".into()])),
            Some(&BTreeSet::from(["audit".into(), "security".into()])),
        ] {
            assert_eq!(
                require_exporter(7, None, 1, true, classes, &grants, global),
                Err(Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "audit.export.more",
            "mail.export",
            "compliance.write",
            "*",
        ] {
            let invalid = BTreeSet::from([EXPORT.to_owned(), extra.into()]);
            assert_eq!(
                require_exporter(7, None, 1, true, Some(&audit), &invalid, global),
                Err(Forbidden)
            );
        }
        let read = BTreeSet::from(["audit.read".to_owned()]);
        assert_eq!(
            require_exporter(7, None, 1, true, Some(&audit), &read, global),
            Err(Forbidden)
        );
        for (scope, roles, unconfined, has_global) in [
            (Some(8), 1, true, true),
            (Some(7), 1, true, true),
            (None, 0, true, true),
            (None, 1, false, true),
            (None, 2, true, false),
        ] {
            assert_eq!(
                require_exporter(7, scope, roles, unconfined, Some(&audit), &grants, |_| {
                    has_global
                }),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn binds_direct_session_to_sealed_tenant_actor_and_generation() {
        let b = binding();
        let user = (b.actor_id, b.generation);
        let other = (ActorId::new(12).unwrap(), b.generation);
        let stale = (b.actor_id, Generation(4));
        assert_eq!(
            require_direct_user(b, Some(7), user, user, false, None, None),
            Ok(())
        );
        for (domain, actor, admin, guest, impersonator, agent) in [
            (None, user, user, false, None, None),
            (Some(8), user, user, false, None, None),
            (Some(7), other, other, false, None, None),
            (Some(7), stale, stale, false, None, None),
            (Some(7), user, other, false, None, None),
            (Some(7), user, stale, false, None, None),
            (Some(7), user, user, true, None, None),
            (Some(7), user, user, false, Some(other.0), None),
            (Some(7), user, user, false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(b, domain, actor, admin, guest, impersonator, agent),
                Err(Forbidden)
            );
        }
        let f = Fixture::new();
        for binding in [
            Binding { tenant_id: 0, ..b },
            Binding { case_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                ExportHashGuard::new(
                    Seal {
                        binding,
                        ..f.seal()
                    },
                    LIMIT
                ),
                Err(BindingMismatch)
            ));
        }
    }

    #[test]
    fn mismatches_neither_learn_nor_set_fences_but_stale_requests_cannot_discard_them() {
        let f = Fixture::new();
        let b = binding();
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding {
                case_id: b.case_id - 1,
                ..b
            },
            Binding {
                actor_id: ActorId::new(12).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let mut guard = f.guard();
            let mismatch = Live {
                binding: foreign,
                legal_hold: true,
                ..f.live()
            };
            assert_eq!(guard.observe(mismatch), Err(BindingMismatch));
            assert_eq!(guard.observe(f.live()), Ok(()));
            let stale = Export {
                binding: foreign,
                ..f.export()
            };
            let locked = Live {
                locked: true,
                ..f.live()
            };
            assert_eq!(check(&mut guard, locked, stale, -1), Err(BindingMismatch));
            assert_eq!(guard.observe(mismatch), Err(BindingMismatch));
            assert_eq!(check(&mut guard, f.live(), stale, 0), Err(BindingMismatch));
            assert_eq!(guard.observe(f.live()), Err(Locked));
        }
    }

    #[test]
    fn all_fences_precede_auth_clock_policy_and_transient_state() {
        let f = Fixture::new();
        let bad = Live {
            policy: None,
            state: State::Revoked,
            sealed: false,
            ..f.live()
        };
        let mut guard = f.guard();
        for (live, reason) in [
            (bad, Revoked),
            (
                Live {
                    locked: true,
                    ..bad
                },
                Locked,
            ),
            (
                Live {
                    immutable: true,
                    locked: true,
                    ..bad
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    immutable: true,
                    locked: true,
                    ..bad
                },
                LegalHold,
            ),
        ] {
            for now in [0, -1, i64::MAX] {
                let mut fresh = f.guard();
                assert_eq!(
                    fresh.check_with(live, f.export(), now, |_| panic!(
                        "unexpected authorization"
                    )),
                    Err(reason)
                );
                assert_eq!(fresh.observe(f.live()), Err(reason));
            }
            assert_eq!(guard.observe(live), Err(reason));
            let transient = Live {
                state: State::Quarantined,
                ..f.live()
            };
            assert_eq!(check(&mut guard, transient, f.export(), -1), Err(reason));
        }
        assert!(guard.legal_hold && guard.immutable && guard.locked && guard.revoked);
    }

    #[test]
    fn policy_clock_and_quarantine_failures_do_not_poison_guard() {
        let f = Fixture::new();
        let mut guard = f.guard();
        let live = f.live();
        let export = f.export();
        assert!(check(&mut guard, live, export, 0).is_ok());
        for now in [-1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.check_with(live, export, now, |_| panic!("unexpected authorization")),
                Err(InvalidTime)
            );
        }
        for policy in [
            None,
            Some(Policy {
                max_items: 0,
                ..LIMIT
            }),
            Some(Policy {
                max_bytes: 0,
                ..LIMIT
            }),
            Some(Policy {
                max_items: 3,
                ..LIMIT
            }),
            Some(Policy {
                max_bytes: 7,
                ..LIMIT
            }),
            Some(Policy {
                max_bytes: u64::MAX,
                ..LIMIT
            }),
        ] {
            assert_eq!(
                check(&mut guard, Live { policy, ..live }, export, 100),
                Err(InvalidPolicy)
            );
        }
        for ceiling in [
            Policy {
                max_bytes: MAX_EXPORT_BYTES + 1,
                ..LIMIT
            },
            Policy {
                max_items: u64::MAX,
                ..LIMIT
            },
        ] {
            assert!(matches!(
                ExportHashGuard::new(f.seal(), ceiling),
                Err(InvalidPolicy)
            ));
        }
        assert_eq!(
            check(
                &mut guard,
                Live {
                    state: State::Quarantined,
                    ..live
                },
                export,
                100
            ),
            Err(Quarantined)
        );
        assert_eq!(
            guard.check_with(live, export, 100, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(guard.last_now, 0);
        assert!(check(&mut guard, live, export, 5).is_ok());
        assert_eq!(check(&mut guard, live, export, 4), Err(InvalidTime));
        assert!(check(&mut guard, live, export, 5).is_ok());
    }

    #[test]
    fn sealed_complete_inventory_and_current_tenant_scope_are_required() {
        let f = Fixture::new();
        let mut guard = f.guard();
        let live = f.live();
        let export = f.export();
        let mut attempt = |evidence: Live<'_>| check(&mut guard, evidence, export, 10);
        assert_eq!(
            attempt(Live {
                sealed: false,
                ..live
            }),
            Err(Unsealed)
        );
        assert_eq!(
            attempt(Live {
                complete: false,
                ..live
            }),
            Err(Incomplete)
        );
        assert_eq!(
            attempt(Live {
                holds: None,
                ..live
            }),
            Err(Incomplete)
        );
        let empty = HoldManager::default();
        assert_eq!(
            attempt(Live {
                holds: Some(&empty),
                ..live
            }),
            Err(InvalidManifest)
        );
        let other = Location {
            mailbox_id: 14,
            ..LOCATION
        };
        let foreign = Location {
            tenant_id: 8,
            ..LOCATION
        };
        for granted_mailboxes in [
            None,
            Some(&[][..]),
            Some(&[other]),
            Some(&[foreign]),
            Some(&[LOCATION, LOCATION]),
            Some(&[LOCATION, foreign]),
        ] {
            assert_eq!(
                attempt(Live {
                    granted_mailboxes,
                    ..live
                }),
                Err(Forbidden)
            );
        }
        let grants = [LOCATION, other];
        assert!(attempt(Live {
            granted_mailboxes: Some(&grants),
            ..live
        })
        .is_ok());

        let mut prefix = f.manifest.clone();
        prefix.entries.pop();
        let partial = Export {
            manifest: &prefix,
            ..export
        };
        assert_eq!(check(&mut guard, live, partial, 10), Err(Incomplete));
        let missing = Export {
            objects: &[],
            ..export
        };
        assert_eq!(check(&mut guard, live, missing, 10), Err(Incomplete));
    }

    #[test]
    fn pins_reject_zero_substitution_tampering_and_archive_prefixes() {
        let f = Fixture::new();
        let seal = f.seal();
        let zero = Digest([0; 32]);
        for invalid in [
            Seal {
                manifest_sha256: zero,
                ..seal
            },
            Seal {
                archive_sha256: zero,
                ..seal
            },
        ] {
            assert!(matches!(
                ExportHashGuard::new(invalid, LIMIT),
                Err(InvalidDigest)
            ));
        }
        for wrong in [
            Seal {
                manifest_sha256: Digest([1; 32]),
                ..seal
            },
            Seal {
                archive_sha256: Digest([1; 32]),
                ..seal
            },
        ] {
            let mut guard = ExportHashGuard::new(wrong, LIMIT).unwrap();
            assert_eq!(
                check(&mut guard, f.live(), f.export(), 1),
                Err(InvalidDigest)
            );
        }
        let mut guard = f.guard();
        let export = f.export();
        let mut changed = f.manifest.clone();
        changed.entries[0].content.item_id = 42;
        let tampered = Export {
            manifest: &changed,
            ..export
        };
        assert_eq!(
            check(&mut guard, f.live(), tampered, 1),
            Err(InvalidManifest)
        );
        changed.entries[0].binding.scope.case_id = 2;
        let foreign = Export {
            manifest: &changed,
            ..export
        };
        assert_eq!(
            check(&mut guard, f.live(), foreign, 1),
            Err(BindingMismatch)
        );
        let mut empty_pin = f.manifest.clone();
        empty_pin.manifest_digest = zero;
        let missing = Export {
            manifest: &empty_pin,
            ..export
        };
        assert_eq!(check(&mut guard, f.live(), missing, 1), Err(InvalidDigest));
        let objects = [ExportObject {
            bytes: b"abd",
            ..f.objects[0]
        }];
        let altered = Export {
            objects: &objects,
            ..export
        };
        assert_eq!(
            check(&mut guard, f.live(), altered, 1),
            Err(InvalidManifest)
        );
        for bytes in [b"abc".as_slice(), b"abcdeg", b"fedcba"] {
            let altered = Export {
                chunks: &[bytes],
                ..export
            };
            assert_eq!(check(&mut guard, f.live(), altered, 1), Err(InvalidDigest));
        }
        assert_eq!(guard.last_now, 0);
        let single = Export {
            chunks: &[b"abcdef"],
            ..export
        };
        let admission = check(&mut guard, f.live(), single, 0).unwrap();
        assert_eq!(
            admission,
            Admission {
                items: 2,
                logical_bytes: 6,
                archive_bytes: 6
            }
        );
        assert_eq!(
            format!("{admission:?}"),
            "Admission { items: 2, logical_bytes: 6, archive_bytes: 6 }"
        );
    }

    #[test]
    fn counts_duplicates_and_bounds_both_source_and_archive_before_hashing() {
        let f = Fixture::new();
        let mut guard = f.guard();
        let export = f.export();
        let live = f.live();
        for (policy, reason) in [
            (
                Policy {
                    max_items: 1,
                    ..LIMIT
                },
                ItemLimit,
            ),
            (
                Policy {
                    max_bytes: 5,
                    ..LIMIT
                },
                ByteLimit,
            ),
        ] {
            let tighter = Live {
                policy: Some(policy),
                ..live
            };
            let small = Export {
                chunks: &[b"abc"],
                ..export
            };
            assert_eq!(check(&mut guard, tighter, small, 1), Err(reason));
        }
        for chunks in [&[b"abcdef".as_slice(), b"x"][..], &[b""], &[]] {
            assert_eq!(
                check(&mut guard, live, Export { chunks, ..export }, 1),
                Err(ByteLimit)
            );
        }
        let mut oversized = f.manifest.clone();
        oversized.entries[1].content.byte_count = u64::MAX;
        assert_eq!(
            check(
                &mut guard,
                live,
                Export {
                    manifest: &oversized,
                    ..export
                },
                1
            ),
            Err(ByteLimit)
        );
        assert_eq!(add_bytes(u64::MAX, 1, u64::MAX), Err(ByteLimit));
        assert_eq!(add_bytes(3, 3, 6), Ok(6));
        for item_count in [0, 3, u64::MAX] {
            assert!(matches!(
                ExportHashGuard::new(
                    Seal {
                        item_count,
                        ..f.seal()
                    },
                    LIMIT
                ),
                Err(ItemLimit)
            ));
        }
        assert!(check(&mut guard, live, export, 0).is_ok());
    }
}
