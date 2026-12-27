//! In-memory preflight for one case generation. Serialize all actors on the
//! same guard, including retries and denials. Persist the high-water mark,
//! fences, policy, clock and replay protection with the audited release.
//! Never seed a fresh guard from a client cursor or a delivered archive.
//!
//! The caller authenticates the seal independently, enforces the route's
//! mail.export grant and case/search coverage, and delivers only the verified
//! bytes to the resolved recipient. Only aggregate receipts and fixed denials
//! are suitable for logging.
#![forbid(unsafe_code)]

use crate::ediscovery_bundle_verify::{BundleManifest, Format, MAX_CHUNKS, MAX_CHUNK_BYTES};
use crate::ediscovery_export_cap_guard::MAX_TTL_SECONDS;
use crate::ediscovery_export_manifest::{
    ExportObject, MAX_EXPORT_BYTES, MAX_ITEMS, MAX_ITEM_BYTES,
};
use crate::ediscovery_hold::HoldManager;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_REPLAYS: usize = 4096;
const WRITE: &str = "compliance.write";

// Exact security column of admin-identity's private PERM_CLASSES, including
// shared reads. The catalog parity test below detects drift.
const PERM_CLASSES: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    WRITE,
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub case_id: i64,
    pub generation: Generation,
}

/// Sequences are consecutive starting at one. The independent source
/// watermark may skip positions, for example after filtering a search.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Position {
    pub sequence: u64,
    pub watermark: u64,
}

impl Position {
    pub const INITIAL: Self = Self {
        sequence: 0,
        watermark: 0,
    };
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub max_batch: usize,
    pub max_bytes: u64,
    pub allow_eml: bool,
    pub allow_pst: bool,
}

impl Policy {
    pub const MAX: Self = Self {
        max_batch: MAX_ITEMS,
        max_bytes: MAX_EXPORT_BYTES,
        allow_eml: true,
        allow_pst: true,
    };

    fn validate(self, ceiling: Self) -> Result<Self, Denial> {
        if !(1..=ceiling.max_batch).contains(&self.max_batch)
            || !(1..=ceiling.max_bytes).contains(&self.max_bytes)
            || !(self.allow_eml || self.allow_pst)
            || (self.allow_eml && !ceiling.allow_eml)
            || (self.allow_pst && !ceiling.allow_pst)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, other: Self) -> Result<Self, Denial> {
        Self {
            max_batch: self.max_batch.min(other.max_batch),
            max_bytes: self.max_bytes.min(other.max_bytes),
            allow_eml: self.allow_eml && other.allow_eml,
            allow_pst: self.allow_pst && other.allow_pst,
        }
        .validate(self)
    }
}

/// Authenticated together by the custody service. The manifest digest is
/// the final BundleManifest digest, including the ordered delivery chunks.
#[derive(Clone, Copy)]
pub struct Seal {
    pub binding: Binding,
    pub actor_id: ActorId,
    pub position: Position,
    pub recipient_digest: Digest,
    pub manifest_digest: Digest,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Compromised,
    Revoked,
    Disabled,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub state: State,
    pub policy: Option<Policy>,
    pub seal: Option<Seal>,
    pub holds: Option<&'a HoldManager>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub position: Position,
    /// Complete transport envelope after expansion, including blind copies.
    /// Each SHA-256 pin covers the tenant, directory identity and canonical
    /// delivery address. Never accept caller-supplied aliases or display text.
    pub recipients: &'a [Digest],
    pub manifest: &'a BundleManifest,
    pub objects: &'a [ExportObject<'a>],
    pub chunks: &'a [&'a [u8]],
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Admission {
    pub items: usize,
    pub logical_bytes: u64,
    pub bundle_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidSequence,
    Replay,
    RecipientMismatch,
    SealMismatch,
    FormatDenied,
    BatchLimit,
    ByteLimit,
    InvalidBundle,
    Capacity,
}

struct Writer<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Writer<'_> {
    fn require_direct_user(
        &self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<ActorId, Denial> {
        let tenant = binding.tenant_id;
        // With multiple roles, an unrestricted assignment might be unrelated
        // to the tenant's OU-restricted compliance grant.
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.user.1 != binding.generation
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > PERM_CLASSES.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !PERM_CLASSES.contains(&p.as_str()))
            || global_any(PERM_CLASSES)
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.user.0)
    }
}

fn authorize(
    binding: Binding,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
) -> Result<ActorId, Denial> {
    Writer {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        domain: user.domain_id(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(binding, |keys| admin.global_any(keys))
}

type Pin = CtOutput<Sha256>;

fn pin(digest: Digest) -> Pin {
    Pin::new(digest.0.into())
}

fn expiry(now: i64) -> Result<i64, Denial> {
    now.checked_add(MAX_TTL_SECONDS)
        .filter(|&end| now >= 0 && end <= MAX_UNIX_SECONDS)
        .ok_or(Denial::InvalidClock)
}

pub struct ComplianceExportWatermarkGuard {
    binding: Binding,
    recipient: Pin,
    baseline: Policy,
    held_floor: Policy,
    last_now: i64,
    position: Position,
    terminal: Option<Denial>,
    replays: Vec<(Pin, i64)>,
}

impl ComplianceExportWatermarkGuard {
    /// Seed from approved limits and trusted state. A recipient change
    /// requires a new generation. Restore terminal evidence before use.
    pub fn new(
        binding: Binding,
        recipient_digest: Digest,
        baseline: Policy,
        position: Position,
        last_now: i64,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.case_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        let recipient = pin(recipient_digest);
        if recipient == pin(Digest([0; 32])) {
            return Err(Denial::RecipientMismatch);
        }
        if position.watermark < position.sequence
            || (position.sequence == 0 && position != Position::INITIAL)
        {
            return Err(Denial::InvalidSequence);
        }
        baseline.validate(Policy::MAX)?;
        expiry(last_now)?;
        Ok(Self {
            binding,
            recipient,
            baseline,
            held_floor: baseline,
            last_now,
            position,
            terminal: None,
            replays: Vec::new(),
        })
    }

    /// Clockless, including when the seal or policy is unavailable. Only a
    /// stronger fence can replace an existing denial. Quarantine is transient.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.state == State::Compromised, Denial::Compromised),
            (live.state == State::Revoked, Denial::Revoked),
            (live.state == State::Disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply sealed principals from the same session and trusted Unix seconds.
    /// Success consumes the position even if a subsequent delivery fails.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.check_with(live, request, now, |binding| {
            authorize(binding, user, admin)
        })
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<ActorId, Denial>,
    ) -> Result<Admission, Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        let actor = authorize(self.binding)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live
            .policy
            .ok_or(Denial::InvalidPolicy)?
            .validate(self.baseline)?;
        let floor = self.held_floor.intersect(policy)?;
        let expires_at = expiry(now)?;
        if now < self.last_now {
            return Err(Denial::InvalidClock);
        }

        // A valid tightening and clock survive a refused batch. Expired pins
        // can now be reclaimed safely, since the clock cannot roll back.
        self.held_floor = floor;
        self.last_now = now;
        self.replays.retain(|(_, end)| *end > now);

        let position = request.position;
        if position.sequence <= self.position.sequence
            || position.watermark <= self.position.watermark
        {
            return Err(Denial::Replay);
        }
        if self.position.sequence.checked_add(1) != Some(position.sequence) {
            return Err(Denial::InvalidSequence);
        }
        let seal = live.seal.ok_or(Denial::SealMismatch)?;
        if seal.binding != self.binding || seal.actor_id != actor || seal.position != position {
            return Err(Denial::SealMismatch);
        }
        let [recipient] = request.recipients else {
            return Err(Denial::RecipientMismatch);
        };
        if (pin(*recipient) != self.recipient) | (pin(seal.recipient_digest) != self.recipient) {
            return Err(Denial::RecipientMismatch);
        }
        let manifest = pin(seal.manifest_digest);
        if (manifest == pin(Digest([0; 32]))) | (manifest != pin(request.manifest.digest)) {
            return Err(Denial::SealMismatch);
        }
        // A new sequence must not be used to redeliver a recent manifest.
        // Sequence and watermark protection outlive this bounded window.
        if self.replays.iter().any(|(seen, _)| *seen == manifest) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        let admission = request.verify(floor, live.holds.ok_or(Denial::InvalidBundle)?)?;
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push((manifest, expires_at));
        self.position = position;
        Ok(admission)
    }
}

impl Request<'_> {
    fn verify(self, policy: Policy, holds: &HoldManager) -> Result<Admission, Denial> {
        let scope = self.manifest.scope;
        if scope.tenant_id != self.binding.tenant_id || scope.case_id != self.binding.case_id {
            return Err(Denial::BindingMismatch);
        }
        let allowed = match scope.format {
            Format::Pst => policy.allow_pst,
            Format::Eml => policy.allow_eml,
        };
        if !allowed {
            return Err(Denial::FormatDenied);
        }
        let export = &self.manifest.export;
        if !(1..=policy.max_batch).contains(&export.entries.len()) {
            return Err(Denial::BatchLimit);
        }
        if self.objects.len().checked_add(export.duplicates.len()) != Some(export.entries.len())
            || self.manifest.redactions.len() > export.entries.len()
            || !(1..=MAX_CHUNKS).contains(&self.chunks.len())
            || self.manifest.chunks.len() != self.chunks.len()
            || pin(export.manifest_digest) == pin(Digest([0; 32]))
        {
            return Err(Denial::InvalidBundle);
        }

        // Bound the complete source selection (including duplicates) and the
        // delivered container independently before hashing either inventory.
        export.entries.iter().try_fold(0_u64, |total, entry| {
            let size = entry.content.byte_count;
            total
                .checked_add(size)
                .filter(|&sum| (1..=MAX_ITEM_BYTES).contains(&size) && sum <= policy.max_bytes)
                .ok_or(Denial::ByteLimit)
        })?;
        self.chunks.iter().try_fold(0_u64, |total, chunk| {
            let size = u64::try_from(chunk.len()).map_err(|_| Denial::ByteLimit)?;
            total
                .checked_add(size)
                .filter(|&sum| (1..=MAX_CHUNK_BYTES).contains(&size) && sum <= policy.max_bytes)
                .ok_or(Denial::ByteLimit)
        })?;

        // Only the presented digest enters the verifier's ordinary equality
        // checks. It independently reconstructs the chain and primary objects.
        let summary = self
            .manifest
            .verify(
                scope,
                self.manifest.digest,
                holds,
                self.objects,
                self.chunks,
            )
            .map_err(|_| Denial::InvalidBundle)?;
        Ok(Admission {
            items: summary.inventory.item_count,
            logical_bytes: summary.inventory.logical_bytes,
            bundle_bytes: summary.bundle_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custodian_bundle::HoldSnapshot;
    use crate::ediscovery_bundle_verify::BundleScope;
    use crate::ediscovery_export_manifest::ExportItem;
    use crate::ediscovery_hold::{HoldBinding, HoldScope};
    use Denial::*;

    const KEY: Binding = Binding {
        tenant_id: 7,
        case_id: 9007199254740993,
        generation: Generation(5),
    };
    const OTHER: Binding = Binding { case_id: 3, ..KEY };
    const DEST: Digest = Digest([7; 32]);
    const ZERO: Digest = Digest([0; 32]);
    const FIRST: Position = Position {
        sequence: 1,
        watermark: 30,
    };
    const NEXT: Position = Position {
        sequence: 2,
        watermark: 42,
    };
    const EML: Policy = Policy {
        allow_pst: false,
        max_batch: 2,
        max_bytes: 6,
        ..Policy::MAX
    };
    const PST: Policy = Policy {
        allow_eml: false,
        ..Policy::MAX
    };

    fn actor() -> ActorId {
        ActorId::new(987654321).unwrap()
    }

    fn guard() -> ComplianceExportWatermarkGuard {
        ComplianceExportWatermarkGuard::new(KEY, DEST, Policy::MAX, Position::INITIAL, 0).unwrap()
    }

    struct Bundle {
        holds: HoldManager,
        manifest: BundleManifest,
        objects: [ExportObject<'static>; 1],
        chunks: &'static [&'static [u8]],
    }

    impl Bundle {
        fn new(format: Format, bytes: &'static [u8], chunks: &'static [&'static [u8]]) -> Self {
            let binding = HoldBinding {
                hold_id: 1,
                scope: HoldScope {
                    case_id: KEY.case_id,
                    custodian_id: 2,
                    mailbox_id: 3,
                    search_id: Some(4),
                },
                placed_at_unix_seconds: 0,
            };
            let mut holds = HoldManager::default();
            holds.place(binding).unwrap();
            let item = ExportItem {
                binding,
                snapshot: HoldSnapshot {
                    case_id: KEY.case_id,
                    custodian_id: 2,
                    hold_epoch: 1,
                    max_indexable_bytes: 32,
                },
                item_id: 1,
                bytes,
            };
            let manifest = BundleManifest::build(
                BundleScope {
                    tenant_id: KEY.tenant_id,
                    case_id: KEY.case_id,
                    format,
                },
                &holds,
                &[item, ExportItem { item_id: 2, ..item }],
                &[],
                chunks,
            )
            .unwrap();
            let objects = [ExportObject {
                sha256: manifest.export.entries[0].content.sha256,
                bytes,
            }];
            Self {
                holds,
                manifest,
                objects,
                chunks,
            }
        }

        fn eml() -> Self {
            Self::new(Format::Eml, b"abc", &[b"abc"])
        }

        fn pair(&self, position: Position) -> (Live<'_>, Request<'_>) {
            let live = Live {
                binding: KEY,
                legal_hold: false,
                immutable: false,
                locked: false,
                state: State::Active,
                policy: Some(Policy::MAX),
                seal: Some(Seal {
                    binding: KEY,
                    actor_id: actor(),
                    position,
                    recipient_digest: DEST,
                    manifest_digest: self.manifest.digest,
                }),
                holds: Some(&self.holds),
            };
            let request = Request {
                binding: KEY,
                position,
                recipients: &[DEST],
                manifest: &self.manifest,
                objects: &self.objects,
                chunks: self.chunks,
            };
            (live, request)
        }
    }

    fn admit(
        guard: &mut ComplianceExportWatermarkGuard,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        guard.check_with(live, request, now, |_| Ok(actor()))
    }

    #[test]
    fn rejects_invalid_seeds() {
        for binding in [
            Binding {
                generation: Generation(0),
                ..KEY
            },
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding { case_id: -1, ..KEY },
        ] {
            assert_eq!(
                ComplianceExportWatermarkGuard::new(
                    binding,
                    DEST,
                    Policy::MAX,
                    Position::INITIAL,
                    0
                )
                .err(),
                Some(BindingMismatch)
            );
        }
        for (recipient, position, now, reason) in [
            (ZERO, FIRST, 0, RecipientMismatch),
            (
                DEST,
                Position {
                    sequence: 0,
                    ..FIRST
                },
                0,
                InvalidSequence,
            ),
            (
                DEST,
                Position {
                    watermark: 0,
                    ..FIRST
                },
                0,
                InvalidSequence,
            ),
            (DEST, FIRST, -1, InvalidClock),
            (DEST, FIRST, i64::MAX, InvalidClock),
        ] {
            assert_eq!(
                ComplianceExportWatermarkGuard::new(KEY, recipient, Policy::MAX, position, now)
                    .err(),
                Some(reason)
            );
        }
    }

    #[test]
    fn binding_precedes_all_observations_and_latches() {
        let mut g = guard();
        let bundle = Bundle::eml();
        let (live, request) = bundle.pair(FIRST);
        let held = Live {
            legal_hold: true,
            ..live
        };
        let foreign = Request {
            binding: OTHER,
            ..request
        };
        assert_eq!(admit(&mut g, held, foreign, 0), Err(BindingMismatch));
        assert_eq!(
            g.observe(Live {
                binding: OTHER,
                ..held
            }),
            Err(BindingMismatch)
        );
        assert_eq!(g.observe(live), Ok(()));
        let quarantine = Live {
            state: State::Quarantined,
            ..live
        };
        assert_eq!(admit(&mut g, quarantine, foreign, 0), Err(BindingMismatch));
        assert_eq!(g.observe(held), Err(LegalHold));
        assert_eq!(admit(&mut g, live, foreign, 0), Err(BindingMismatch));
        assert_eq!(
            admit(
                &mut g,
                Live {
                    binding: OTHER,
                    ..live
                },
                request,
                0
            ),
            Err(BindingMismatch)
        );
        assert_eq!(g.observe(live), Err(LegalHold));
    }

    #[test]
    fn clockless_fences_strengthen_before_authorization() {
        let mut g = guard();
        let bundle = Bundle::eml();
        let (live, request) = bundle.pair(FIRST);
        let missing = Live {
            policy: None,
            seal: None,
            holds: None,
            ..live
        };
        let revoked = Live {
            state: State::Revoked,
            ..missing
        };
        assert_eq!(
            g.check_with(
                Live {
                    state: State::Disabled,
                    ..missing
                },
                request,
                -1,
                |_| Err(Forbidden)
            ),
            Err(Disabled)
        );
        for (snapshot, reason) in [
            (revoked, Revoked),
            (
                Live {
                    state: State::Compromised,
                    ..missing
                },
                Compromised,
            ),
            (
                Live {
                    locked: true,
                    ..revoked
                },
                Locked,
            ),
            (
                Live {
                    immutable: true,
                    ..revoked
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    ..revoked
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(snapshot), Err(reason));
            assert_eq!(g.observe(live), Err(reason));
            assert_eq!(g.observe(revoked), Err(reason));
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn authorization_precedes_quarantine_clock_policy_and_inventory() {
        let mut g = guard();
        let bundle = Bundle::eml();
        let (live, request) = bundle.pair(FIRST);
        let quarantine = Live {
            state: State::Quarantined,
            ..live
        };
        for snapshot in [
            quarantine,
            live,
            Live {
                policy: None,
                ..live
            },
            Live {
                holds: None,
                ..live
            },
        ] {
            for now in [-1, 1, i64::MAX] {
                assert_eq!(
                    g.check_with(snapshot, request, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(admit(&mut g, quarantine, request, 0), Err(Quarantined));
        assert_eq!(
            admit(&mut g, live, request, 0),
            Ok(Admission {
                items: 2,
                logical_bytes: 6,
                bundle_bytes: 3
            })
        );
    }

    #[test]
    fn disjoint_or_invalid_policy_and_bad_clock_preserve_all_state() {
        let mut g = guard();
        let bundle = Bundle::eml();
        let (live, request) = bundle.pair(FIRST);
        assert!(admit(
            &mut g,
            Live {
                policy: Some(EML),
                ..live
            },
            request,
            10
        )
        .is_ok());
        let future = 10 + MAX_TTL_SECONDS;
        for policy in [
            None,
            Some(PST),
            Some(Policy {
                max_bytes: 0,
                ..EML
            }),
            Some(Policy {
                max_batch: usize::MAX,
                ..EML
            }),
            Some(Policy {
                allow_eml: false,
                ..EML
            }),
        ] {
            assert_eq!(
                admit(&mut g, Live { policy, ..live }, request, future),
                Err(InvalidPolicy)
            );
        }
        let tight = Live {
            policy: Some(Policy {
                max_batch: 1,
                ..EML
            }),
            ..live
        };
        for now in [-1, 9, i64::MAX, MAX_UNIX_SECONDS] {
            assert_eq!(admit(&mut g, tight, request, now), Err(InvalidClock));
        }
        assert!(g.held_floor == EML && g.position == FIRST);
        assert_eq!((g.last_now, g.replays.len()), (10, 1));
        let (live, request) = bundle.pair(NEXT);
        assert_eq!(admit(&mut g, live, request, 11), Err(Replay));
        let fresh = Bundle::new(Format::Eml, b"xyz", &[b"xyz"]);
        let (live, request) = fresh.pair(NEXT);
        assert!(admit(&mut g, live, request, 11).is_ok());
    }

    #[test]
    fn positions_are_consecutive_and_cannot_wrap_or_roll_back() {
        let mut g = guard();
        let bundle = Bundle::eml();
        let (live, request) = bundle.pair(FIRST);
        assert!(admit(&mut g, live, request, 0).is_ok());
        let fresh = Bundle::new(Format::Eml, b"def", &[b"def"]);
        for (position, reason) in [
            (FIRST, Replay),
            (
                Position {
                    sequence: 0,
                    ..NEXT
                },
                Replay,
            ),
            (
                Position {
                    sequence: 3,
                    ..NEXT
                },
                InvalidSequence,
            ),
            (
                Position {
                    watermark: 30,
                    ..NEXT
                },
                Replay,
            ),
            (
                Position {
                    watermark: 29,
                    ..NEXT
                },
                Replay,
            ),
        ] {
            let (live, request) = fresh.pair(position);
            assert_eq!(admit(&mut g, live, request, 0), Err(reason));
        }
        let (live, request) = fresh.pair(NEXT);
        assert!(admit(&mut g, live, request, 0).is_ok());
        let end = Position {
            sequence: u64::MAX,
            watermark: u64::MAX,
        };
        let mut full = ComplianceExportWatermarkGuard::new(KEY, DEST, Policy::MAX, end, 0).unwrap();
        assert_eq!(admit(&mut full, live, request, 0), Err(Replay));
    }

    #[test]
    fn replay_capacity_and_expiration_are_per_manifest() {
        let mut g = guard();
        let bundle = Bundle::eml();
        let (live, request) = bundle.pair(FIRST);
        assert!(admit(&mut g, live, request, 0).is_ok());
        let (live, request) = bundle.pair(NEXT);
        assert_eq!(admit(&mut g, live, request, 1), Err(Replay));
        let fresh = Bundle::new(Format::Eml, b"xyz", &[b"xyz"]);
        let (live, request) = fresh.pair(NEXT);
        assert!(admit(&mut g, live, request, 1).is_ok());
        let third = Position {
            sequence: 3,
            watermark: 43,
        };
        let (live, request) = fresh.pair(third);
        assert_eq!(admit(&mut g, live, request, MAX_TTL_SECONDS), Err(Replay));
        assert_eq!(g.replays.len(), 1);
        let (live, request) = bundle.pair(third);
        g.replays
            .resize_with(MAX_REPLAYS, || (pin(DEST), MAX_TTL_SECONDS + 1));
        assert_eq!(admit(&mut g, live, request, MAX_TTL_SECONDS), Err(Capacity));
        assert!(g.position == NEXT);
        assert!(admit(&mut g, live, request, MAX_TTL_SECONDS + 1).is_ok());
        assert_eq!(g.replays.len(), 1);
        assert_eq!(
            admit(&mut g, live, request, MAX_TTL_SECONDS * 3),
            Err(Replay)
        );
    }

    #[test]
    fn batch_and_byte_caps_tighten_even_on_denial() {
        let bundle = Bundle::eml();
        let (live, request) = bundle.pair(FIRST);
        for (floor, reason) in [
            (
                Policy {
                    max_batch: 1,
                    ..EML
                },
                BatchLimit,
            ),
            (
                Policy {
                    max_bytes: 5,
                    ..EML
                },
                ByteLimit,
            ),
            (PST, FormatDenied),
        ] {
            let mut g = guard();
            assert_eq!(
                admit(
                    &mut g,
                    Live {
                        policy: Some(floor),
                        ..live
                    },
                    request,
                    1
                ),
                Err(reason)
            );
            assert_eq!(admit(&mut g, live, request, 2), Err(reason));
            assert!(g.position == Position::INITIAL && g.replays.is_empty());
        }
        let pst = Bundle::new(Format::Pst, b"abc", &[b"1234", b"567"]);
        let (live, request) = pst.pair(FIRST);
        let limited = Live {
            policy: Some(Policy {
                max_bytes: 6,
                ..PST
            }),
            ..live
        };
        assert_eq!(admit(&mut guard(), limited, request, 0), Err(ByteLimit));
        assert!(admit(&mut guard(), live, request, 0).is_ok());
    }

    #[test]
    fn require_one_pinned_recipient_and_exact_authenticated_seal() {
        let mut g = guard();
        let bundle = Bundle::eml();
        let (live, request) = bundle.pair(FIRST);
        let seal = live.seal.unwrap();
        for recipients in [&[][..], &[ZERO], &[Digest([1; 32])], &[DEST, DEST]] {
            assert_eq!(
                admit(
                    &mut g,
                    live,
                    Request {
                        recipients,
                        ..request
                    },
                    0
                ),
                Err(RecipientMismatch)
            );
        }
        for digest in [ZERO, Digest([1; 32])] {
            let live = Live {
                seal: Some(Seal {
                    recipient_digest: digest,
                    ..seal
                }),
                ..live
            };
            assert_eq!(admit(&mut g, live, request, 0), Err(RecipientMismatch));
        }
        for seal in [
            None,
            Some(Seal {
                binding: OTHER,
                ..seal
            }),
            Some(Seal {
                actor_id: ActorId::new(2).unwrap(),
                ..seal
            }),
            Some(Seal {
                position: NEXT,
                ..seal
            }),
            Some(Seal {
                manifest_digest: ZERO,
                ..seal
            }),
            Some(Seal {
                manifest_digest: DEST,
                ..seal
            }),
        ] {
            assert_eq!(
                admit(&mut g, Live { seal, ..live }, request, 0),
                Err(SealMismatch)
            );
        }
        let mut zero = bundle.manifest.clone();
        zero.digest = ZERO;
        assert_eq!(
            admit(
                &mut g,
                Live {
                    seal: Some(Seal {
                        manifest_digest: ZERO,
                        ..seal
                    }),
                    ..live
                },
                Request {
                    manifest: &zero,
                    ..request
                },
                0
            ),
            Err(SealMismatch)
        );
        assert!(admit(&mut g, live, request, 0).is_ok());
    }

    #[test]
    fn recompute_the_exact_manifest_and_delivered_bytes_before_consumption() {
        let mut g = guard();
        let bundle = Bundle::eml();
        let (live, request) = bundle.pair(FIRST);
        let mut altered = bundle.manifest.clone();
        altered.export.entries[0].content.item_id = 12;
        let objects = [ExportObject {
            bytes: b"xyz",
            ..bundle.objects[0]
        }];
        for request in [
            Request {
                manifest: &altered,
                ..request
            },
            Request {
                chunks: &[b"abd"],
                ..request
            },
            Request {
                objects: &objects,
                ..request
            },
            Request {
                objects: &[],
                ..request
            },
        ] {
            assert_eq!(admit(&mut g, live, request, 0), Err(InvalidBundle));
        }
        assert_eq!(
            admit(
                &mut g,
                Live {
                    holds: None,
                    ..live
                },
                request,
                0
            ),
            Err(InvalidBundle)
        );
        assert!(admit(&mut g, live, request, 0).is_ok());
    }

    #[test]
    fn security_column_matches_the_role_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security.len(), PERM_CLASSES.len());
        assert_eq!(security, PERM_CLASSES.iter().copied().collect());
    }

    #[test]
    fn only_a_direct_single_role_tenant_security_writer_is_eligible() {
        let session = (actor(), KEY.generation);
        let writer = Writer {
            user: session,
            admin: session,
            direct: true,
            domain: Some(KEY.tenant_id),
            admin_scope: Some(KEY.tenant_id),
            roles: 1,
            unconfined: true,
            classes: Some(&BTreeSet::from(["security".into()])),
            permissions: &BTreeSet::from([WRITE.into()]),
        };
        let check = |writer: &Writer<'_>| writer.require_direct_user(KEY, |_| false);
        assert!(check(&writer).is_ok());
        let all = PERM_CLASSES.iter().map(|key| key.to_string()).collect();
        assert!(check(&Writer {
            permissions: &all,
            ..writer
        })
        .is_ok());
        assert_eq!(
            writer.require_direct_user(KEY, |keys| keys.contains(&WRITE)),
            Err(Forbidden)
        );
        for rejected in [
            Writer {
                direct: false,
                ..writer
            },
            Writer {
                user: (actor(), Generation(0)),
                admin: (actor(), Generation(0)),
                ..writer
            },
            Writer {
                admin: (ActorId::new(4).unwrap(), KEY.generation),
                ..writer
            },
            Writer {
                admin: (actor(), Generation(6)),
                ..writer
            },
            Writer {
                domain: None,
                ..writer
            },
            Writer {
                domain: Some(9),
                ..writer
            },
            Writer {
                admin_scope: Some(9),
                ..writer
            },
            Writer {
                admin_scope: None,
                ..writer
            },
            Writer { roles: 0, ..writer },
            Writer { roles: 2, ..writer },
            Writer {
                unconfined: false,
                ..writer
            },
            Writer {
                classes: None,
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::from(["audit".into()])),
                ..writer
            },
            Writer {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..writer
            },
            Writer {
                permissions: &BTreeSet::from(["compliance.read".into()]),
                ..writer
            },
        ] {
            assert_eq!(check(&rejected), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "mail.export",
            "audit.export",
            "compliance.write.extra",
        ] {
            let permissions = BTreeSet::from([WRITE.into(), extra.into()]);
            assert_eq!(
                check(&Writer {
                    permissions: &permissions,
                    ..writer
                }),
                Err(Forbidden)
            );
        }
    }
}
