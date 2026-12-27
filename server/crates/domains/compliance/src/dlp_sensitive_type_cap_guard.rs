//! Admission of one complete sensitive information type (SIT) scan. Supply the
//! server's policy snapshot and one result per detector in policy order. Charge
//! every pass, including misses. A refusal must never count as a clean scan.
//!
//! Keep one guard per binding across attempts and restore durable fences before
//! use. Classifier text, matched values and policy names stay with the caller.
//! This guard performs no scanning, I/O or delivery authorization.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "compliance.write";

// Exact security column of admin-identity's private roles::PERM_CLASSES,
// including shared reads. The authz mirror is also crate-private.
const SECURITY_PERMISSIONS: &[&str] = &[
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
    pub policy_id: i64,
    pub actor_id: ActorId,
    pub generation: Generation,
}

/// Inclusive limits for the whole scan. A live policy can only reduce the
/// budgets or raise the confidence floor established for this binding.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_detectors: usize,
    pub max_scanned_bytes: usize,
    pub max_matches: usize,
    pub confidence_floor: f64,
}

fn valid_percent(value: f64) -> bool {
    !value.is_sign_negative() && (0.0..=100.0).contains(&value)
}

impl Policy {
    // Detector and byte ceilings follow rules::dlp_pattern_gate.
    pub const MAX: Self = Self {
        max_detectors: 64,
        max_scanned_bytes: 8 << 20,
        max_matches: 4_096,
        confidence_floor: 0.0,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_detectors).contains(&self.max_detectors)
            || !(1..=ceiling.max_scanned_bytes).contains(&self.max_scanned_bytes)
            || !(1..=ceiling.max_matches).contains(&self.max_matches)
            || !valid_percent(self.confidence_floor)
            || self.confidence_floor < ceiling.confidence_floor
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted evidence independent of scan results. Supply terminal flags even
/// when policy resolution fails or the requester is no longer authorized.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub legal_hold: bool,
    pub locked: bool,
    pub revoked: bool,
    pub policy: Option<Policy>,
    pub detector_count: usize,
}

/// Disjoint occurrences at one confidence percentage.
#[derive(Clone, Copy)]
pub struct Finding {
    pub count: usize,
    pub confidence: f64,
}

#[derive(Clone, Copy)]
pub enum DetectorResult<'a> {
    Incomplete,
    /// An empty slice is a verified miss.
    Complete(&'a [Finding]),
}

#[derive(Clone, Copy)]
pub struct Scan<'a> {
    pub binding: Binding,
    /// Full decoded length before any detector pass.
    pub message_bytes: usize,
    pub results: &'a [DetectorResult<'a>],
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    NoMatch,
    Matched { count: usize },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Locked,
    Revoked,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    DetectorLimit,
    ScanByteLimit,
    IncompleteScan,
    InvalidFinding,
    BelowConfidenceFloor,
    MatchLimit,
}

fn require_direct_user(
    binding: Binding,
    domain: Option<i64>,
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Denial> {
    if domain != Some(binding.tenant_id)
        || user != (binding.actor_id, binding.generation)
        || user != admin
        || guest
        || impersonator.is_some()
        || agent_grant.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_writer(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denial> {
    let expected = "security";
    // With multiple assignments the unconfined role may be unrelated to
    // compliance.write. Require proof for that exact permission.
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || classes.is_none()
        || classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains(WRITE)
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        || ((roles > 1 || admin_scope.is_none()) && !global_any(&[WRITE]))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

pub struct DlpSensitiveTypeCapGuard {
    binding: Binding,
    ceiling: Policy,
    legal_hold: bool,
    locked: bool,
    revoked: bool,
    last_now: i64,
}

impl DlpSensitiveTypeCapGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            legal_hold: false,
            locked: false,
            revoked: false,
            last_now: 0,
        })
    }

    /// Record all matching terminal evidence, even after a previous denial.
    pub fn observe(&mut self, live: Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.legal_hold |= live.legal_hold;
        self.locked |= live.locked;
        self.revoked |= live.revoked;
        if self.legal_hold {
            Err(Denial::LegalHold)
        } else if self.locked {
            Err(Denial::Locked)
        } else if self.revoked {
            Err(Denial::Revoked)
        } else {
            Ok(())
        }
    }

    /// Recheck both sealed principals from the same request at UTC Unix
    /// second `now`. Only a fully validated scan advances the clock.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Snapshot,
        scan: Scan<'_>,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.evaluate_with(live, scan, now, |binding| {
            require_direct_user(
                binding,
                user.domain_id(),
                (user.user(), user.generation()),
                (admin.actor(), admin.generation()),
                user.is_guest(),
                user.impersonator(),
                user.agent_grant_id(),
            )?;
            require_writer(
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

    fn evaluate_with(
        &mut self,
        live: Snapshot,
        scan: Scan<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
    ) -> Result<Decision, Denial> {
        // A foreign scan cannot suppress matching evidence or learn its status.
        let observed = self.observe(live);
        if scan.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        observed?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        authorize(self.binding)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        let decision = scan.check(live.detector_count, policy)?;
        self.last_now = now;
        Ok(decision)
    }
}

impl Scan<'_> {
    fn check(self, detectors: usize, policy: Policy) -> Result<Decision, Denial> {
        if !(1..=policy.max_detectors).contains(&detectors) {
            return Err(Denial::DetectorLimit);
        }
        if self.results.len() != detectors {
            return Err(Denial::IncompleteScan);
        }
        let bytes = self
            .message_bytes
            .checked_mul(detectors)
            .ok_or(Denial::ScanByteLimit)?;
        if !(1..=policy.max_scanned_bytes).contains(&bytes) {
            return Err(Denial::ScanByteLimit);
        }

        let mut count = 0usize;
        for result in self.results {
            let DetectorResult::Complete(findings) = result else {
                return Err(Denial::IncompleteScan);
            };
            // Each group consumes at least one match. Bound work before walking
            // the slice, then charge occurrences rather than groups.
            if count
                .checked_add(findings.len())
                .is_none_or(|n| n > policy.max_matches)
            {
                return Err(Denial::MatchLimit);
            }
            for finding in *findings {
                if finding.count == 0 || !valid_percent(finding.confidence) {
                    return Err(Denial::InvalidFinding);
                }
                if finding.confidence < policy.confidence_floor {
                    return Err(Denial::BelowConfidenceFloor);
                }
                count = count
                    .checked_add(finding.count)
                    .filter(|&n| n <= policy.max_matches)
                    .ok_or(Denial::MatchLimit)?;
            }
        }
        Ok(if count == 0 {
            Decision::NoMatch
        } else {
            Decision::Matched { count }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;

    const POLICY: Policy = Policy {
        max_detectors: 2,
        max_scanned_bytes: 200,
        max_matches: 5,
        confidence_floor: 75.5,
    };
    const HIT: Finding = Finding {
        count: 2,
        confidence: 75.5,
    };
    const MISS: DetectorResult<'static> = DetectorResult::Complete(&[]);

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            policy_id: 11,
            actor_id: ActorId::new(13).unwrap(),
            generation: Generation(17),
        }
    }

    fn live() -> Snapshot {
        Snapshot {
            binding: binding(),
            legal_hold: false,
            locked: false,
            revoked: false,
            policy: Some(POLICY),
            detector_count: 2,
        }
    }

    fn scan() -> Scan<'static> {
        Scan {
            binding: binding(),
            message_bytes: 100,
            results: &[
                DetectorResult::Complete(&[HIT]),
                DetectorResult::Complete(&[Finding {
                    count: 3,
                    confidence: 100.0,
                }]),
            ],
        }
    }

    fn guard() -> DlpSensitiveTypeCapGuard {
        DlpSensitiveTypeCapGuard::new(binding(), POLICY).unwrap()
    }

    fn allowed(b: Binding) -> Result<(), Denial> {
        assert!(b == binding());
        Ok(())
    }

    #[test]
    fn binding_is_checked_before_observing_or_disclosing_fences() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding { policy_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                DlpSensitiveTypeCapGuard::new(bad, POLICY).err(),
                Some(BindingMismatch)
            );
        }
        for foreign in [
            Binding { tenant_id: 8, ..b },
            Binding { policy_id: 12, ..b },
            Binding {
                actor_id: ActorId::new(14).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(18),
                ..b
            },
        ] {
            let mut g = guard();
            let other = Snapshot {
                binding: foreign,
                legal_hold: true,
                ..live()
            };
            assert_eq!(g.observe(other), Err(BindingMismatch));
            assert_eq!(g.observe(live()), Ok(()));
            let wrong_scan = Scan {
                binding: foreign,
                ..scan()
            };
            let locked = Snapshot {
                locked: true,
                ..live()
            };
            assert_eq!(
                g.evaluate_with(locked, wrong_scan, -1, allowed),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(other), Err(BindingMismatch));
            assert_eq!(g.observe(live()), Err(Locked));
            assert_eq!(
                g.evaluate_with(live(), wrong_scan, 1, allowed),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn terminal_evidence_precedes_auth_clock_and_missing_policy() {
        for (legal_hold, locked, reason) in [
            (false, false, Revoked),
            (false, true, Locked),
            (true, false, LegalHold),
            (true, true, LegalHold),
        ] {
            let mut g = guard();
            let stop = Snapshot {
                legal_hold,
                locked,
                revoked: true,
                policy: None,
                detector_count: 0,
                ..live()
            };
            let mut called = false;
            assert_eq!(
                g.evaluate_with(stop, scan(), -1, |_| {
                    called = true;
                    Err(Forbidden)
                }),
                Err(reason)
            );
            assert!(!called);
            assert_eq!(
                g.evaluate_with(live(), scan(), i64::MAX, allowed),
                Err(reason)
            );
            assert_eq!(g.evaluate_with(live(), scan(), 0, allowed), Err(reason));
            assert_eq!(g.last_now, 0);
            assert!(g.revoked);
        }
        let mut g = guard();
        for (stop, reason) in [
            (
                Snapshot {
                    revoked: true,
                    ..live()
                },
                Revoked,
            ),
            (
                Snapshot {
                    locked: true,
                    ..live()
                },
                Locked,
            ),
            (
                Snapshot {
                    legal_hold: true,
                    ..live()
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(stop), Err(reason));
            assert_eq!(g.observe(live()), Err(reason));
        }
        assert!(g.revoked && g.locked && g.legal_hold);
    }

    #[test]
    fn only_direct_matching_actor_and_generation_in_sealed_tenant() {
        let b = binding();
        let pair = (b.actor_id, b.generation);
        let other = (ActorId::new(99).unwrap(), b.generation);
        let stale = (b.actor_id, Generation(0));
        assert_eq!(
            require_direct_user(b, Some(7), pair, pair, false, None, None),
            Ok(())
        );
        for (domain, user, admin, guest, impersonator, grant) in [
            (None, pair, pair, false, None, None),
            (Some(8), pair, pair, false, None, None),
            (Some(7), other, other, false, None, None),
            (Some(7), pair, other, false, None, None),
            (Some(7), stale, stale, false, None, None),
            (Some(7), pair, stale, false, None, None),
            (Some(7), pair, pair, true, None, None),
            (Some(7), pair, pair, false, Some(b.actor_id), None),
            (Some(7), pair, pair, false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(b, domain, user, admin, guest, impersonator, grant),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn enforced_security_class_and_exact_grants_are_required() {
        let security = BTreeSet::from(["security".to_owned()]);
        let write = BTreeSet::from([WRITE.to_owned()]);
        let check = |classes: Option<&BTreeSet<String>>, permissions: &BTreeSet<String>| {
            require_writer(7, Some(7), 1, true, classes, permissions, |_| false)
        };
        assert_eq!(check(None, &write), Err(Forbidden));
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit".to_owned()]),
            BTreeSet::from(["security".to_owned(), "system".to_owned()]),
        ] {
            assert_eq!(check(Some(&classes), &write), Err(Forbidden));
        }
        assert_eq!(
            check(
                Some(&security),
                &BTreeSet::from(["compliance.read".to_owned()])
            ),
            Err(Forbidden)
        );
        for extra in [
            "users.impersonate",
            "users.create",
            "audit.read",
            "compliance.write.more",
            "security.",
            "COMPLIANCE.WRITE",
            "unknown",
        ] {
            let permissions = BTreeSet::from([WRITE.to_owned(), extra.to_owned()]);
            assert_eq!(check(Some(&security), &permissions), Err(Forbidden));
        }
        let shared = BTreeSet::from(
            [
                WRITE,
                "users.read",
                "compliance.read",
                "exchange.assessment.read",
            ]
            .map(str::to_owned),
        );
        assert_eq!(check(Some(&security), &shared), Ok(()));
    }

    #[test]
    fn unrelated_unrestricted_role_cannot_widen_a_confined_write() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from([WRITE.to_owned()]);
        let check = |scope, roles, unconfined, global| {
            require_writer(
                7,
                scope,
                roles,
                unconfined,
                Some(&classes),
                &permissions,
                |wanted| {
                    assert_eq!(wanted, ["compliance.write"]);
                    global
                },
            )
        };
        assert_eq!(check(Some(7), 1, true, false), Ok(()));
        assert_eq!(check(Some(7), 2, true, true), Ok(()));
        assert_eq!(check(None, 1, true, true), Ok(()));
        for (scope, roles, unconfined, global) in [
            (Some(8), 1, true, true),
            (Some(7), 0, true, true),
            (Some(7), 1, false, true),
            (Some(7), 2, true, false),
            (None, 1, true, false),
        ] {
            assert_eq!(check(scope, roles, unconfined, global), Err(Forbidden));
        }
    }

    const BAD_PERCENT: [f64; 6] = [
        -0.0,
        -0.01,
        100.01,
        f64::NAN,
        f64::NEG_INFINITY,
        f64::INFINITY,
    ];

    #[test]
    fn invalid_ceiling_and_live_policy_never_clamp_or_advance_time() {
        let mut g = guard();
        assert!(g.evaluate_with(live(), scan(), 5, allowed).is_ok());
        let mut refuse = |policy| {
            assert_eq!(
                g.evaluate_with(Snapshot { policy, ..live() }, scan(), 10, allowed),
                Err(InvalidPolicy)
            );
            assert_eq!(g.last_now, 5);
        };
        refuse(None);
        for bad in [
            Policy {
                max_detectors: 0,
                ..POLICY
            },
            Policy {
                max_scanned_bytes: 0,
                ..POLICY
            },
            Policy {
                max_matches: 0,
                ..POLICY
            },
            Policy {
                max_detectors: Policy::MAX.max_detectors + 1,
                ..POLICY
            },
            Policy {
                max_scanned_bytes: Policy::MAX.max_scanned_bytes + 1,
                ..POLICY
            },
            Policy {
                max_matches: Policy::MAX.max_matches + 1,
                ..POLICY
            },
        ]
        .into_iter()
        .chain(BAD_PERCENT.map(|confidence_floor| Policy {
            confidence_floor,
            ..POLICY
        })) {
            assert_eq!(
                DlpSensitiveTypeCapGuard::new(binding(), bad).err(),
                Some(InvalidPolicy)
            );
            refuse(Some(bad));
        }
        for widened in [
            Policy {
                max_detectors: 3,
                ..POLICY
            },
            Policy {
                max_scanned_bytes: 201,
                ..POLICY
            },
            Policy {
                max_matches: 6,
                ..POLICY
            },
            Policy {
                confidence_floor: 75.49,
                ..POLICY
            },
        ] {
            refuse(Some(widened));
        }
        assert!(g.evaluate_with(live(), scan(), 6, allowed).is_ok());
    }

    #[test]
    fn only_success_advances_monotonic_clock() {
        let mut g = guard();
        for now in [0, 5, 5] {
            assert!(g.evaluate_with(live(), scan(), now, allowed).is_ok());
        }
        for now in [-1, 4, i64::MAX] {
            assert_eq!(
                g.evaluate_with(live(), scan(), now, allowed),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            g.evaluate_with(live(), scan(), 20, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        let incomplete = Scan {
            results: &[MISS, DetectorResult::Incomplete],
            ..scan()
        };
        assert_eq!(
            g.evaluate_with(live(), incomplete, 20, allowed),
            Err(IncompleteScan)
        );
        assert_eq!(g.last_now, 5);
        assert!(g.evaluate_with(live(), scan(), 6, allowed).is_ok());
    }

    #[test]
    fn charge_every_pass_and_require_complete_results() {
        let misses = Scan {
            results: &[MISS, MISS],
            ..scan()
        };
        assert_eq!(misses.check(2, POLICY), Ok(Decision::NoMatch));
        for n in [0, 3, usize::MAX] {
            assert_eq!(misses.check(n, POLICY), Err(DetectorLimit));
        }
        for results in [
            &[MISS][..],
            &[MISS, MISS, MISS],
            &[MISS, DetectorResult::Incomplete],
        ] {
            assert_eq!(
                Scan { results, ..scan() }.check(2, POLICY),
                Err(IncompleteScan)
            );
        }
        for message_bytes in [0, 101, usize::MAX] {
            assert_eq!(
                Scan {
                    message_bytes,
                    ..misses
                }
                .check(2, POLICY),
                Err(ScanByteLimit)
            );
        }
        let max = Policy::MAX;
        let full = Scan {
            message_bytes: max.max_scanned_bytes / max.max_detectors,
            results: &[MISS; Policy::MAX.max_detectors],
            ..scan()
        };
        assert_eq!(full.check(max.max_detectors, max), Ok(Decision::NoMatch));
    }

    fn with_findings(findings: &[Finding], policy: Policy) -> Result<Decision, Denial> {
        Scan {
            results: &[
                DetectorResult::Complete(&[HIT]),
                DetectorResult::Complete(findings),
            ],
            ..scan()
        }
        .check(2, policy)
    }

    #[test]
    fn occurrence_budget_is_shared_across_detectors_and_groups() {
        assert_eq!(
            with_findings(&[HIT, Finding { count: 1, ..HIT }], POLICY),
            Ok(Decision::Matched { count: 5 })
        );
        for count in [4, usize::MAX] {
            assert_eq!(
                with_findings(&[Finding { count, ..HIT }], POLICY),
                Err(MatchLimit)
            );
        }
        assert_eq!(with_findings(&[HIT; 4], POLICY), Err(MatchLimit));
        assert_eq!(
            with_findings(&[Finding { count: 0, ..HIT }], POLICY),
            Err(InvalidFinding)
        );
    }

    #[test]
    fn confidence_is_inclusive_and_no_partial_decision_escapes() {
        for confidence in BAD_PERCENT {
            assert_eq!(
                with_findings(&[Finding { confidence, ..HIT }], POLICY),
                Err(InvalidFinding)
            );
        }
        assert_eq!(
            with_findings(
                &[Finding {
                    confidence: 75.49,
                    ..HIT
                }],
                POLICY
            ),
            Err(BelowConfidenceFloor)
        );
        for confidence in [0.0, 100.0] {
            let policy = Policy {
                confidence_floor: confidence,
                ..POLICY
            };
            let findings = [Finding { confidence, ..HIT }];
            let results = [MISS, DetectorResult::Complete(&findings)];
            assert_eq!(
                Scan {
                    results: &results,
                    ..scan()
                }
                .check(2, policy),
                Ok(Decision::Matched { count: 2 })
            );
        }
        let stricter = Snapshot {
            policy: Some(Policy {
                confidence_floor: 76.0,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(
            guard().evaluate_with(stricter, scan(), 1, allowed),
            Err(BelowConfidenceFloor)
        );
    }

    #[test]
    fn diagnostics_are_fixed_codes_and_count_only() {
        let decision = guard().evaluate_with(live(), scan(), 1, allowed).unwrap();
        assert_eq!(format!("{decision:?}"), "Matched { count: 5 }");
        let invalid = with_findings(
            &[Finding {
                confidence: f64::NAN,
                ..HIT
            }],
            POLICY,
        );
        assert_eq!(format!("{invalid:?}"), "Err(InvalidFinding)");
    }
}
