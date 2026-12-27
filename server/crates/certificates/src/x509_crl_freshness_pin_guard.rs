//! RFC 5280 freshness for one direct CRL scope per issuer generation.
//! The verifier authenticates the signature, cRLSign authority, issuer, scope,
//! critical extensions and coverage. Supply complete, untruncated evidence.
//! Reject missing or duplicate mandatory fields during decoding. Never derive
//! the expected pin or live issuer status from an unverified response.
//!
//! Serialize admission and use with the installed lists. Apply each cumulative
//! delta to its full list. Persist and restore the accepted history, clock and
//! terminal observations before serving after restart. This guard retains no
//! names or serials and does not decide individual certificate revocation.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet};

pub use crate::crl_delta_freshness_guard::{MAX_AGE_SECS, MAX_FUTURE_SKEW_SECS as MAX_GRACE_SECS};
pub use crate::crl_issuer_pin_guard::{Generation, Status, MAX_REVOKED_ENTRIES};

const MAX_UNIX_SECS: i64 = 253_402_300_799;
const WRITE: &str = "security.write";

// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. The catalog parity test checks this projection.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    WRITE,
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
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

/// Only fixed diagnostic codes are printable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Compromised,
    Revoked,
    Unknown,
    Forbidden,
    InvalidPolicy,
    InvalidClock,
    InvalidWindow,
    Future,
    Expired,
    Stale,
    InvalidNumber,
    NumberRollback,
    UpdateRollback,
    MissingBase,
    WrongBase,
    EntryLimit,
    InvalidSerial,
    Capacity,
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    issuer_spki_pin: CtOutput<Sha256>,
    generation: Generation,
}

impl Binding {
    /// SHA-256 of the complete DER SubjectPublicKeyInfo of the signing CA.
    pub fn new(
        tenant_id: i64,
        issuer_spki_pin: [u8; 32],
        generation: Generation,
    ) -> Result<Self, Denial> {
        let pin = CtOutput::<Sha256>::new(issuer_spki_pin.into());
        if tenant_id <= 0 || generation == Generation(0) || pin == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            issuer_spki_pin: pin,
            generation,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.generation == other.generation)
            & (self.issuer_spki_pin == other.issuer_spki_pin)
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Per signed list, including every entry in a delta.
    pub max_revoked_entries: usize,
    pub max_age_secs: i64,
    /// Future thisUpdate tolerance only. nextUpdate always expires exclusively.
    pub grace_secs: i64,
}

impl Policy {
    pub const MAX: Self = Self {
        max_revoked_entries: MAX_REVOKED_ENTRIES,
        max_age_secs: MAX_AGE_SECS,
        grace_secs: MAX_GRACE_SECS,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_revoked_entries).contains(&self.max_revoked_entries)
            || !(1..=ceiling.max_age_secs).contains(&self.max_age_secs)
            || !(0..=ceiling.grace_secs).contains(&self.grace_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Independently authenticated current CA state and tenant policy.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy,
}

/// Authenticated fields from one signed list. All numbers and serials are
/// DER INTEGER contents, including any required sign octet. Times are Unix
/// seconds. Only a full CRL may omit the critical deltaCRLIndicator.
#[derive(Clone, Copy)]
pub struct VerifiedCrl<'a> {
    pub signer: &'a Binding,
    pub crl_number: &'a [u8],
    pub base_crl_number: Option<&'a [u8]>,
    pub this_update: i64,
    pub next_update: i64,
    pub revoked_serials: &'a [&'a [u8]],
}

// RFC 5280 §5.2.3 allows nonnegative values up to 20 octets. Zero extension
// preserves numeric ordering across different DER lengths without narrowing.
type Number = [u8; 20];

fn number(bytes: &[u8]) -> Result<Number, Denial> {
    if bytes.len() > 20 || matches!(bytes, [] | [0x80..=0xff, ..] | [0, 0..=0x7f, ..]) {
        return Err(Denial::InvalidNumber);
    }
    let mut result = [0; 20];
    for (out, byte) in result.iter_mut().rev().zip(bytes.iter().rev()) {
        *out = *byte;
    }
    Ok(result)
}

fn validate_serials(serials: &[&[u8]]) -> Result<(), Denial> {
    let mut seen = HashSet::new();
    seen.try_reserve(serials.len())
        .map_err(|_| Denial::Capacity)?;
    for &serial in serials {
        if serial == [0] || number(serial).is_err() || !seen.insert(serial) {
            return Err(Denial::InvalidSerial);
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Update {
    number: Number,
    this_update: i64,
    next_update: i64,
    entries: usize,
}

impl Update {
    fn fresh(self, policy: Policy, now: i64) -> Result<(), Denial> {
        if self.entries > policy.max_revoked_entries {
            return Err(Denial::EntryLimit);
        }
        if self.this_update < 0
            || self.next_update <= self.this_update
            || self.next_update > MAX_UNIX_SECS
        {
            return Err(Denial::InvalidWindow);
        }
        if self.this_update
            > now
                .checked_add(policy.grace_secs)
                .ok_or(Denial::InvalidClock)?
        {
            return Err(Denial::Future);
        }
        if now >= self.next_update {
            return Err(Denial::Expired);
        }
        if now
            .checked_sub(self.this_update)
            .ok_or(Denial::InvalidClock)?
            > policy.max_age_secs
        {
            return Err(Denial::Stale);
        }
        Ok(())
    }
}

struct Installed {
    full: Update,
    // Latest accepted update across both kinds. Expiry never clears it.
    held_floor: Update,
}

struct Access<'a> {
    user: (i64, u64),
    admin: (i64, u64),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "security";
        if self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.direct
            || self.user.0 <= 0
            || self.user.1 == 0
            || self.user != self.admin
            || self.roles == 0
            || !self.unconfined
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // A different role could be the only unconfined assignment.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[WRITE]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// One independently provisioned binding. Inputs cannot create new buckets.
pub struct X509CrlFreshnessPinGuard {
    expected: Binding,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    installed: Option<Installed>,
}

impl X509CrlFreshnessPinGuard {
    pub fn new(expected: Binding, ceiling: Policy) -> Result<Self, Denial> {
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            expected,
            ceiling,
            terminal: None,
            last_now: 0,
            installed: None,
        })
    }

    /// Deliver trusted issuer events even without a list, actor or clock.
    /// Compromise supersedes revocation and neither can be cleared.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        let reason = match (self.terminal, status) {
            (_, Status::Compromised) => Denial::Compromised,
            (Some(reason), _) => reason,
            (None, Status::Revoked) => Denial::Revoked,
            (None, Status::Unknown) => return Err(Denial::Unknown),
            (None, Status::Good) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Install a verified full list or cumulative delta under security.write.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        crl: VerifiedCrl<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, Some(crl), now, |tenant| {
            Access {
                user: (user.user().get(), user.generation().0),
                admin: (admin.actor().get(), admin.generation().0),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
        })
    }

    /// Recheck the installed full list and latest delta before each use.
    /// Never fall back to the full list when a newer delta expires.
    pub fn check(&mut self, user: &UserPrincipal, live: Live<'_>, now: i64) -> Result<(), Denial> {
        self.evaluate(live, None, now, |tenant| {
            if user.domain_id() != Some(tenant)
                || user.user().get() <= 0
                || user.generation().0 == 0
                || user.is_guest()
                || user.impersonator().is_some()
                || user.agent_grant_id().is_some()
            {
                return Err(Denial::Forbidden);
            }
            Ok(())
        })
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        candidate: Option<VerifiedCrl<'_>>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // Preserve independent CA evidence even on a mismatched submission.
        // Never disclose an existing latch for a foreign signer.
        let foreign_signer = candidate.is_some_and(|crl| !self.expected.matches(crl.signer));
        let observation = self.observe(live.binding, live.status);
        if foreign_signer {
            return Err(Denial::BindingMismatch);
        }
        observation?;
        let policy = live.policy;
        policy.validate(self.ceiling)?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        authorize(self.expected.tenant_id)?;
        // A trusted observation of expiry must also fence clock rollback.
        self.last_now = now;
        let Some(crl) = candidate else {
            let installed = self.installed.as_ref().ok_or(Denial::MissingBase)?;
            installed.full.fresh(policy, now)?;
            return installed.held_floor.fresh(policy, now);
        };

        let update = Update {
            number: number(crl.crl_number)?,
            this_update: crl.this_update,
            next_update: crl.next_update,
            entries: crl.revoked_serials.len(),
        };
        update.fresh(policy, now)?;
        if let Some(installed) = &self.installed {
            if update.number <= installed.held_floor.number {
                return Err(Denial::NumberRollback);
            }
            if update.this_update < installed.held_floor.this_update {
                return Err(Denial::UpdateRollback);
            }
        }
        let full = match crl.base_crl_number {
            None => update,
            Some(bytes) => {
                let full = self.installed.as_ref().ok_or(Denial::MissingBase)?.full;
                if number(bytes)? != full.number {
                    return Err(Denial::WrongBase);
                }
                full.fresh(policy, now)?;
                full
            }
        };
        validate_serials(crl.revoked_serials)?;
        self.installed = Some(Installed {
            full,
            held_floor: update,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, *};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const POLICY: Policy = Policy {
        max_revoked_entries: 2,
        max_age_secs: 60,
        grace_secs: 5,
    };

    fn binding() -> Binding {
        Binding::new(7, [42; 32], Generation(1)).unwrap()
    }

    fn guard() -> X509CrlFreshnessPinGuard {
        X509CrlFreshnessPinGuard::new(binding(), POLICY).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Good,
            policy: POLICY,
        }
    }

    fn list<'a>(signer: &'a Binding, n: &'a [u8], base: Option<&'a [u8]>) -> VerifiedCrl<'a> {
        VerifiedCrl {
            signer,
            crl_number: n,
            base_crl_number: base,
            this_update: 100,
            next_update: 200,
            revoked_serials: &[],
        }
    }

    fn accept(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 7);
        Ok(())
    }

    fn unexpected(_: i64) -> Result<(), Denial> {
        unreachable!("refuse before permission lookup")
    }

    #[test]
    fn pins_and_generation_isolate_terminal_observations() {
        for (tenant, pin, generation) in [(0, 1, 1), (-1, 1, 1), (7, 0, 1), (7, 1, 0)] {
            assert!(matches!(
                Binding::new(tenant, [pin; 32], Generation(generation)),
                Err(InvalidBinding)
            ));
        }
        let mut g = guard();
        let b = binding();
        for other in [
            Binding::new(8, [42; 32], Generation(1)).unwrap(),
            Binding::new(7, [43; 32], Generation(1)).unwrap(),
            Binding::new(7, [42; 32], Generation(2)).unwrap(),
        ] {
            assert_eq!(g.observe(&other, Status::Compromised), Err(BindingMismatch));
            assert_eq!(
                g.evaluate(live(&b), Some(list(&other, &[1], None)), 100, unexpected),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&b, Status::Good), Ok(()));
        }
        assert_eq!(g.observe(&b, Status::Unknown), Err(Unknown));
        assert_eq!(g.observe(&b, Status::Good), Ok(()));
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn compromise_supersedes_revocation_even_on_failed_requests() {
        let mut g = guard();
        let b = binding();
        let other = Binding::new(8, [42; 32], Generation(1)).unwrap();
        let mut evidence = live(&b);
        evidence.policy.max_revoked_entries = 0;
        evidence.status = Status::Revoked;
        assert_eq!(g.evaluate(evidence, None, -1, unexpected), Err(Revoked));
        assert_eq!(g.observe(&other, Status::Compromised), Err(BindingMismatch));
        assert_eq!(g.observe(&b, Status::Unknown), Err(Revoked));
        evidence.status = Status::Compromised;
        assert_eq!(
            g.evaluate(evidence, Some(list(&b, &[], None)), i64::MAX, unexpected),
            Err(Compromised)
        );
        for status in [Status::Revoked, Status::Good, Status::Unknown] {
            assert_eq!(g.observe(&b, status), Err(Compromised));
        }
        assert_eq!(g.observe(&other, Status::Good), Err(BindingMismatch));
        assert_eq!(g.evaluate(live(&b), None, -1, unexpected), Err(Compromised));
        assert!(g.installed.is_none());
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn foreign_submission_cannot_suppress_independent_issuer_evidence() {
        let mut g = guard();
        let other = Binding::new(8, [42; 32], Generation(1)).unwrap();
        let b = binding();
        let evidence = Live {
            status: Status::Compromised,
            ..live(&b)
        };
        assert_eq!(
            g.evaluate(evidence, Some(list(&other, &[1], None)), 100, unexpected),
            Err(BindingMismatch)
        );
        assert_eq!(g.observe(&b, Status::Good), Err(Compromised));
    }

    #[test]
    fn invalid_policy_clock_or_actor_cannot_poison_the_ratchet() {
        let b = binding();
        let mut g = guard();
        let initial = Some(list(&b, &[1], None));
        let higher = Some(list(&b, &[99], None));
        assert_eq!(g.evaluate(live(&b), initial, 100, accept), Ok(()));
        for policy in [
            Policy {
                max_revoked_entries: 0,
                ..POLICY
            },
            Policy {
                max_revoked_entries: MAX_REVOKED_ENTRIES + 1,
                ..POLICY
            },
            Policy {
                max_age_secs: 0,
                ..POLICY
            },
            Policy {
                max_age_secs: MAX_AGE_SECS + 1,
                ..POLICY
            },
            Policy {
                grace_secs: -1,
                ..POLICY
            },
            Policy {
                grace_secs: MAX_GRACE_SECS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                X509CrlFreshnessPinGuard::new(b.clone(), policy),
                Err(InvalidPolicy)
            ));
        }
        assert!(X509CrlFreshnessPinGuard::new(b.clone(), Policy::MAX).is_ok());
        for policy in [
            Policy {
                max_revoked_entries: 3,
                ..POLICY
            },
            Policy {
                max_age_secs: 61,
                ..POLICY
            },
            Policy {
                grace_secs: 6,
                ..POLICY
            },
            Policy {
                grace_secs: -1,
                ..POLICY
            },
            Policy {
                max_revoked_entries: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.evaluate(Live { policy, ..live(&b) }, higher, 150, unexpected),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 99, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(
                g.evaluate(live(&b), higher, now, unexpected),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            g.evaluate(live(&b), higher, 150, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(g.last_now, 100);
        assert_eq!(
            g.evaluate(live(&b), initial, 100, accept),
            Err(NumberRollback)
        );
        assert_eq!(
            g.evaluate(live(&b), Some(list(&b, &[2], None)), 100, accept),
            Ok(())
        );
    }

    #[test]
    fn full_and_delta_share_a_floor_but_only_full_replaces_the_base() {
        let mut g = guard();
        let b = binding();
        let mut apply = |n, base: Option<u8>, start| {
            let bytes = [n];
            let base = base.map(|v| [v]);
            let mut crl = list(&b, &bytes, base.as_ref().map(|v| v.as_slice()));
            crl.this_update = start;
            g.evaluate(live(&b), Some(crl), 110, accept)
        };
        assert_eq!(apply(11, Some(10), 100), Err(MissingBase));
        assert_eq!(apply(10, None, 100), Ok(()));
        assert_eq!(apply(11, Some(10), 105), Ok(()));
        for base in [None, Some(10)] {
            assert_eq!(apply(10, base, 105), Err(NumberRollback));
            assert_eq!(apply(11, base, 105), Err(NumberRollback));
            assert_eq!(apply(12, base, 104), Err(UpdateRollback));
        }
        for wrong in [9, 11, 12] {
            assert_eq!(apply(12, Some(wrong), 105), Err(WrongBase));
        }
        assert_eq!(apply(12, Some(10), 105), Ok(()));
        assert_eq!(apply(14, None, 106), Ok(()));
        assert_eq!(apply(15, Some(10), 107), Err(WrongBase));
        assert_eq!(apply(15, Some(14), 107), Ok(()));
    }

    #[test]
    fn numbers_are_canonical_and_compared_at_full_width() {
        let b = binding();
        let mut g = guard();
        let mut apply = |n: &[u8], base: Option<&[u8]>| {
            g.evaluate(live(&b), Some(list(&b, n, base)), 100, accept)
        };
        assert_eq!(apply(&[0], None), Ok(()));
        for invalid in [&[][..], &[0, 1], &[0x80], &[1; 21]] {
            assert_eq!(apply(invalid, None), Err(InvalidNumber));
            assert_eq!(apply(&[1], Some(invalid)), Err(InvalidNumber));
        }
        assert_eq!(apply(&[0x7f], Some(&[0])), Ok(()));
        assert_eq!(apply(&[0, 0x80], Some(&[0])), Ok(()));
        assert_eq!(apply(&[1; 20], None), Ok(()));
        assert_eq!(apply(&[2; 20], Some(&[1; 19])), Err(WrongBase));
        assert_eq!(apply(&[2; 20], Some(&[1; 20])), Ok(()));
        assert_eq!(apply(&[1; 20], None), Err(NumberRollback));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5280_0005_0002_0003),
            ..ProptestConfig::default()
        })]

        #[test]
        fn only_successful_updates_advance_the_number_or_replace_the_base(
            sequence in proptest::collection::vec((0u8..128, 0u8..3, 0u8..128), 1..64),
        ) {
            let b = binding();
            let mut g = guard();
            let mut full = None;
            let mut latest = None;
            for (n, kind, other) in sequence {
                let base = match kind {
                    0 => None,
                    1 => full.or(Some(other)),
                    _ => Some(other),
                };
                let allowed = latest.is_none_or(|previous| n > previous)
                    && (base.is_none() || base == full);
                let bytes = [n];
                let encoded = base.map(|v| [v]);
                let crl = list(&b, &bytes, encoded.as_ref().map(|v| v.as_slice()));
                prop_assert_eq!(g.evaluate(live(&b), Some(crl), 100, accept).is_ok(), allowed);
                if allowed {
                    latest = Some(n);
                    if base.is_none() {
                        full = Some(n);
                    }
                }
                let actual = g.installed.as_ref().map(|chain| {
                    (chain.full.number, chain.held_floor.number)
                });
                let expected = full.zip(latest).map(|(base, floor)| {
                    (number(&[base]).unwrap(), number(&[floor]).unwrap())
                });
                prop_assert_eq!(actual, expected);
            }
        }
    }

    #[test]
    fn grace_only_applies_to_this_update_and_age_is_inclusive() {
        let b = binding();
        let crl = list(&b, &[1], None);
        let mut g = guard();
        for (start, end) in [(-1, 200), (100, 100), (100, 99), (100, i64::MAX)] {
            let bad = VerifiedCrl {
                this_update: start,
                next_update: end,
                ..crl
            };
            assert_eq!(
                g.evaluate(live(&b), Some(bad), 94, accept),
                Err(InvalidWindow)
            );
        }
        assert_eq!(g.evaluate(live(&b), Some(crl), 94, accept), Err(Future));
        assert_eq!(g.evaluate(live(&b), Some(crl), 95, accept), Ok(()));
        let mut strict = live(&b);
        strict.policy.grace_secs = 0;
        assert_eq!(g.evaluate(strict, None, 95, accept), Err(Future));
        assert_eq!(g.evaluate(strict, None, 100, accept), Ok(()));
        assert_eq!(g.evaluate(strict, None, 160, accept), Ok(()));
        assert_eq!(g.evaluate(strict, None, 161, accept), Err(Stale));
        assert_eq!(g.evaluate(strict, None, 160, accept), Err(InvalidClock));
    }

    #[test]
    fn either_expiry_blocks_use_without_resetting_the_floor() {
        let b = binding();
        for (full_end, delta_end) in [(120, 130), (130, 120)] {
            let mut g = guard();
            let full = VerifiedCrl {
                next_update: full_end,
                ..list(&b, &[1], None)
            };
            let delta = VerifiedCrl {
                next_update: delta_end,
                ..list(&b, &[2], Some(&[1]))
            };
            assert_eq!(g.evaluate(live(&b), None, 100, accept), Err(MissingBase));
            assert_eq!(g.evaluate(live(&b), Some(full), 100, accept), Ok(()));
            assert_eq!(g.evaluate(live(&b), Some(delta), 100, accept), Ok(()));
            assert_eq!(g.evaluate(live(&b), None, 119, accept), Ok(()));
            assert_eq!(g.evaluate(live(&b), None, 120, accept), Err(Expired));
            assert_eq!(g.evaluate(live(&b), None, 119, accept), Err(InvalidClock));
            let replay = list(&b, &[2], None);
            assert_eq!(
                g.evaluate(live(&b), Some(replay), 120, accept),
                Err(NumberRollback)
            );
            let next = list(&b, &[3], Some(&[1]));
            if full_end == 120 {
                assert_eq!(g.evaluate(live(&b), Some(next), 120, accept), Err(Expired));
            }
            let expired = VerifiedCrl {
                next_update: 120,
                ..list(&b, &[4], None)
            };
            assert_eq!(
                g.evaluate(live(&b), Some(expired), 120, accept),
                Err(Expired)
            );
            assert_eq!(
                g.evaluate(live(&b), Some(list(&b, &[3], None)), 120, accept),
                Ok(())
            );
        }
    }

    #[test]
    fn entry_budget_counts_actual_entries_and_rechecks_the_full_list() {
        let mut g = guard();
        let b = binding();
        let mut crl = list(&b, &[1], None);
        crl.revoked_serials = &[&[1], &[2], &[3]];
        assert_eq!(
            g.evaluate(live(&b), Some(crl), 100, accept),
            Err(EntryLimit)
        );
        for invalid in [&[][..], &[0], &[0, 1], &[0x80], &[1; 21], &[1]] {
            let serials: &[&[u8]] = &[&[1], invalid];
            let bad = VerifiedCrl {
                revoked_serials: serials,
                ..crl
            };
            assert_eq!(
                g.evaluate(live(&b), Some(bad), 100, accept),
                Err(InvalidSerial)
            );
        }
        crl.revoked_serials = &[&[1], &[0, 128]];
        assert_eq!(g.evaluate(live(&b), Some(crl), 100, accept), Ok(()));
        let mut strict = live(&b);
        strict.policy.max_revoked_entries = 1;
        let delta = Some(list(&b, &[2], Some(&[1])));
        assert_eq!(g.evaluate(strict, None, 100, accept), Err(EntryLimit));
        assert_eq!(g.evaluate(strict, delta, 100, accept), Err(EntryLimit));
        assert_eq!(g.evaluate(live(&b), delta, 100, accept), Ok(()));
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn only_direct_matching_security_admins_can_install_lists() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from([WRITE.into(), "users.read".into()]);
        let valid = || Access {
            user: (5, 2),
            admin: (5, 2),
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(valid().require_direct_user(7, |_| false), Ok(()));
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let wrong = BTreeSet::from(["system".into()]);
        for invalid in [
            Access {
                domain: None,
                ..valid()
            },
            Access {
                domain: Some(8),
                ..valid()
            },
            Access {
                admin_scope: Some(8),
                ..valid()
            },
            Access {
                direct: false,
                ..valid()
            },
            Access {
                user: (0, 2),
                admin: (0, 2),
                ..valid()
            },
            Access {
                user: (5, 0),
                admin: (5, 0),
                ..valid()
            },
            Access {
                admin: (5, 3),
                ..valid()
            },
            Access {
                admin: (6, 2),
                ..valid()
            },
            Access {
                roles: 0,
                ..valid()
            },
            Access {
                unconfined: false,
                ..valid()
            },
            Access {
                classes: None,
                ..valid()
            },
            Access {
                classes: Some(&mixed),
                ..valid()
            },
            Access {
                classes: Some(&wrong),
                ..valid()
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(7, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        for bad in [
            "users.impersonate",
            "audit.read",
            "security.write.extra",
            "security",
        ] {
            let grants = BTreeSet::from([WRITE.into(), bad.into()]);
            let invalid = Access {
                permissions: &grants,
                ..valid()
            };
            assert_eq!(invalid.require_direct_user(7, |_| true), Err(Forbidden));
        }
        let read_only = BTreeSet::from(["users.read".into()]);
        let invalid = Access {
            permissions: &read_only,
            ..valid()
        };
        assert_eq!(invalid.require_direct_user(7, |_| true), Err(Forbidden));
        for (roles, admin_scope) in [(2, Some(7)), (1, None)] {
            let access = || Access {
                roles,
                admin_scope,
                ..valid()
            };
            assert_eq!(access().require_direct_user(7, |_| false), Err(Forbidden));
            assert_eq!(
                access().require_direct_user(7, |p| p == ["security.write"]),
                Ok(())
            );
        }
    }
}
