//! In-memory preflight for one immutable auto-label inventory generation.
//! Serialize checks across writers. Supply the complete server snapshot and
//! independently authenticated votes, never caller-provided classifier results.
//! On restart, enforce durable floors, fences and consumed operation IDs
//! independently. This guard only remembers observations within its lifetime.
//! The writer must recheck the same pre-image, grants and operation under lock
//! and commit the label, approval consumption and audit together.
//!
//! Only fieldless outcomes are suitable for diagnostics. Keep display names,
//! matched content, credentials and approval records out of responses.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MessageId, OperationId};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const WINDOW_SECONDS: i64 = 300;
pub const MAX_OPERATIONS: usize = 4_096;
pub const MAX_LABEL_BYTES: usize = 128;
const WRITE: &str = "compliance.write";

// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. The catalog parity test checks every entry.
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
    /// Inventory revision, independent of the signers' session generations.
    pub generation: Generation,
}

/// Inclusive limits. Higher sensitivity means stronger protection. Even a
/// quorum cannot override the minimum imposed by the tenant.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub max_rules: usize,
    pub max_labels: usize,
    pub min_sensitivity: u16,
}

impl Policy {
    pub const MAX: Self = Self {
        max_rules: crate::dlp_rule_priority_guard::MAX_RULES,
        max_labels: 256,
        min_sensitivity: 1,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_rules).contains(&self.max_rules)
            || !(1..=ceiling.max_labels).contains(&self.max_labels)
            || self.min_sensitivity < ceiling.min_sensitivity
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(&mut self, policy: Self) {
        self.max_rules = self.max_rules.min(policy.max_rules);
        self.max_labels = self.max_labels.min(policy.max_labels);
        self.min_sensitivity = self.min_sensitivity.max(policy.min_sensitivity);
    }
}

#[derive(Clone, Copy)]
pub struct Label<'a> {
    pub binding: Binding,
    /// Case-sensitive ASCII catalog key (letters, digits, dot, dash, underscore).
    pub key: &'a str,
    pub sensitivity: u16,
}

#[derive(Clone, Copy)]
pub struct Rule<'a> {
    pub binding: Binding,
    pub rule_id: i64,
    /// Lowest number runs first, including slot zero. Gaps are permitted.
    pub priority: i32,
    pub label: &'a str,
    /// Server classifier result. Unknown results cannot clear a message.
    pub matched: Option<bool>,
}

/// Facts can arrive independently, including when the policy read fails.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub policy: Option<Policy>,
    /// Counts from the authoritative inventory, independent of the slices.
    pub rule_count: usize,
    pub label_count: usize,
    pub rules: &'a [Rule<'a>],
    pub labels: &'a [Label<'a>],
    /// None means verified unlabeled. Never substitute it for a failed read.
    pub current_label: Option<&'a str>,
    pub message_id: MessageId,
    pub content_sha256: Digest,
    /// Unique server-assigned operation with a fixed issue time in Unix seconds.
    pub operation: OperationId,
    pub issued_at: i64,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub rule_id: i64,
    pub label: &'a str,
}

/// Resolve both principals from the reviewer's own live session. Fetch the
/// stored approval pin independently of the request. A hash alone proves no
/// authority. See the exact byte layout in approval_pin.
pub struct Approval<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub pin: Digest,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    Apply,
    ApprovedDowngrade,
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
    RuleLimit,
    LabelLimit,
    InvalidInventory,
    InvalidPriority,
    NoMatch,
    WrongTarget,
    BelowFloor,
    InvalidOperation,
    QuorumRequired,
    InvalidPin,
    Replay,
    Capacity,
}

type Session = (ActorId, Generation);

#[derive(Clone, Copy)]
struct Access<'a> {
    user: Session,
    admin: Session,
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
    ) -> Result<Session, Denial> {
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || !self.classes.is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
            // An unrelated unrestricted role cannot widen an OU-only grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[WRITE]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.user)
    }
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<Session, Denial> {
    Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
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
    .require_direct_user(tenant, |keys| admin.global_any(keys))
}

type Vote = (Session, Digest);

pub struct ComplianceAutoLabelPinGuard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    consumed: HashMap<[u8; 16], i64>,
}

impl ComplianceAutoLabelPinGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            terminal: None,
            consumed: HashMap::new(),
        })
    }

    /// Clockless. A stronger fence supersedes a weaker one. Quarantine
    /// is transient and is only checked after authorization in evaluate.
    pub fn observe(&mut self, live: &Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (live.revoked, Denial::Revoked),
            (live.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use trusted UTC Unix seconds. An explicit downgrade requires two
    /// independent compliance writers in addition to the initiating writer.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live<'_>,
        request: Request<'_>,
        approvals: Option<[Approval<'_>; 2]>,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, request, now, |tenant| {
            let writer = authorize(tenant, user, admin)?;
            let vote = |a: Approval<'_>| -> Result<Vote, Denial> {
                Ok((authorize(tenant, a.user, a.admin)?, a.pin))
            };
            let votes = match approvals {
                Some([a, b]) => Some([vote(a)?, vote(b)?]),
                None => None,
            };
            Ok((writer, votes))
        })
    }

    fn check(
        &mut self,
        live: &Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(Session, Option<[Vote; 2]>), Denial>,
    ) -> Result<Decision, Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        let (writer, votes) = authorize(self.binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let expires = live
            .issued_at
            .checked_add(WINDOW_SECONDS)
            .filter(|&end| end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        if live.issued_at < 0
            || !(live.issued_at..expires).contains(&now)
            || live.operation.0 == [0; 16]
            || is_zero(live.content_sha256)
        {
            return Err(Denial::InvalidOperation);
        }

        // Preserve a valid policy tightening even when it excludes this
        // inventory. Neither the request nor the current message sets policy.
        self.held_floor.tighten(policy);
        let change = live.resolve(self.held_floor, request)?;
        let decision = change.verify(live, writer, votes)?;
        self.consume(live.operation, expires, now)?;
        Ok(decision)
    }

    fn consume(&mut self, operation: OperationId, expires: i64, now: i64) -> Result<(), Denial> {
        if self
            .consumed
            .get(&operation.0)
            .is_some_and(|&end| end > now)
        {
            return Err(Denial::Replay);
        }
        // Reclamation advances the clock so a rollback cannot resurrect a
        // removed operation. A replay never changes another key's history.
        self.last_now = now;
        self.consumed.retain(|_, end| *end > now);
        if self.consumed.len() >= MAX_OPERATIONS {
            return Err(Denial::Capacity);
        }
        self.consumed.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.consumed.insert(operation.0, expires);
        Ok(())
    }
}

fn valid_key(key: &str) -> bool {
    // Canonical identifiers only. This also excludes controls, whitespace,
    // bidi overrides, fillers and variation selectors without normalization.
    (1..=MAX_LABEL_BYTES).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

struct Change<'a> {
    current: Option<Label<'a>>,
    target: Label<'a>,
    rule: Rule<'a>,
}

impl<'a> Live<'a> {
    fn resolve(&self, limits: Policy, request: Request<'_>) -> Result<Change<'a>, Denial> {
        if self.rules.len() > limits.max_rules || self.rule_count > limits.max_rules {
            return Err(Denial::RuleLimit);
        }
        if self.labels.len() > limits.max_labels || self.label_count > limits.max_labels {
            return Err(Denial::LabelLimit);
        }
        if self.rule_count == 0
            || self.rules.len() != self.rule_count
            || self.label_count == 0
            || self.labels.len() != self.label_count
        {
            return Err(Denial::InvalidInventory);
        }
        let mut catalog = HashMap::new();
        catalog
            .try_reserve(self.label_count)
            .map_err(|_| Denial::Capacity)?;
        for &label in self.labels {
            if label.binding != self.binding
                || label.sensitivity == 0
                || !valid_key(label.key)
                || catalog.insert(label.key, label).is_some()
            {
                return Err(Denial::InvalidInventory);
            }
        }
        let lookup = |key: &str| {
            if !valid_key(key) {
                return Err(Denial::InvalidInventory);
            }
            catalog.get(key).copied().ok_or(Denial::InvalidInventory)
        };
        let current = self.current_label.map(lookup).transpose()?;
        let mut ids = HashSet::new();
        ids.try_reserve(self.rule_count)
            .map_err(|_| Denial::Capacity)?;
        let mut previous = None;
        let mut first = None;
        for &rule in self.rules {
            if rule.binding != self.binding || rule.rule_id <= 0 || !ids.insert(rule.rule_id) {
                return Err(Denial::InvalidInventory);
            }
            if !(0..=100).contains(&rule.priority) || previous.is_some_and(|p| p >= rule.priority) {
                return Err(Denial::InvalidPriority);
            }
            previous = Some(rule.priority);
            let target = lookup(rule.label)?;
            if rule.matched.ok_or(Denial::InvalidInventory)? && first.is_none() {
                first = Some(Change {
                    current,
                    target,
                    rule,
                });
            }
        }
        let change = first.ok_or(Denial::NoMatch)?;
        if request.rule_id != change.rule.rule_id
            || !valid_key(request.label)
            || request.label != change.target.key
        {
            return Err(Denial::WrongTarget);
        }
        if change.target.sensitivity < limits.min_sensitivity {
            return Err(Denial::BelowFloor);
        }
        Ok(change)
    }
}

fn is_zero(digest: Digest) -> bool {
    CtOutput::<Sha256>::new(digest.0.into()) == CtOutput::new([0; 32].into())
}

impl Change<'_> {
    fn verify(
        &self,
        live: &Live<'_>,
        writer: Session,
        votes: Option<[Vote; 2]>,
    ) -> Result<Decision, Denial> {
        let Some(source) = self
            .current
            .filter(|l| l.sensitivity > self.target.sensitivity)
        else {
            return if votes.is_none() {
                Ok(Decision::Apply)
            } else {
                Err(Denial::InvalidPin)
            };
        };
        let votes = votes.ok_or(Denial::QuorumRequired)?;
        let [(first, _), (second, _)] = votes;
        if first.0 == second.0 || first.0 == writer.0 || second.0 == writer.0 {
            return Err(Denial::QuorumRequired);
        }
        for (reviewer, pin) in votes {
            let expected = self.approval_pin(live, source, writer, reviewer);
            if is_zero(pin)
                || CtOutput::<Sha256>::new(pin.0.into()) != CtOutput::new(expected.0.into())
            {
                return Err(Denial::InvalidPin);
            }
        }
        Ok(Decision::ApprovedDowngrade)
    }

    // Domain-separated SHA-256. All integers are big-endian, canonical keys
    // are NUL-terminated. Bind each review to both sessions and the exact
    // transition so votes cannot be moved between messages or generations.
    fn approval_pin(
        &self,
        live: &Live<'_>,
        source: Label<'_>,
        (writer, writer_generation): Session,
        (reviewer, reviewer_generation): Session,
    ) -> Digest {
        Digest(
            Sha256::new()
                .chain_update(b"setjoin/compliance/auto-label/v1\0")
                .chain_update(live.binding.tenant_id.to_be_bytes())
                .chain_update(live.binding.policy_id.to_be_bytes())
                .chain_update(live.binding.generation.0.to_be_bytes())
                .chain_update(live.operation.0)
                .chain_update(live.issued_at.to_be_bytes())
                .chain_update(live.message_id.get().to_be_bytes())
                .chain_update(live.content_sha256.0)
                .chain_update(writer.get().to_be_bytes())
                .chain_update(writer_generation.0.to_be_bytes())
                .chain_update(reviewer.get().to_be_bytes())
                .chain_update(reviewer_generation.0.to_be_bytes())
                .chain_update(self.rule.rule_id.to_be_bytes())
                .chain_update(self.rule.priority.to_be_bytes())
                .chain_update(source.key.as_bytes())
                .chain_update([0])
                .chain_update(source.sensitivity.to_be_bytes())
                .chain_update(self.target.key.as_bytes())
                .chain_update([0])
                .chain_update(self.target.sensitivity.to_be_bytes())
                .finalize()
                .into(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ComplianceAutoLabelPinGuard as Guard;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        policy_id: 11,
        generation: Generation(3),
    };
    const FOREIGN: Binding = Binding {
        tenant_id: 8,
        ..BINDING
    };
    const LIMITS: Policy = Policy {
        max_rules: 2,
        max_labels: 2,
        min_sensitivity: 1,
    };
    const LOW: Label<'static> = Label {
        binding: BINDING,
        key: "low",
        sensitivity: 1,
    };
    const HIGH: Label<'static> = Label {
        key: "high",
        sensitivity: 3,
        ..LOW
    };
    const FIRST: Rule<'static> = Rule {
        binding: BINDING,
        rule_id: 101,
        priority: 0,
        label: "low",
        matched: Some(true),
    };
    const SECOND: Rule<'static> = Rule {
        rule_id: 102,
        priority: 100,
        label: "high",
        ..FIRST
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        rule_id: 101,
        label: "low",
    };

    fn guard() -> Guard {
        Guard::new(BINDING, LIMITS).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            binding: BINDING,
            legal_hold: false,
            immutable: false,
            locked: false,
            compromised: false,
            revoked: false,
            disabled: false,
            quarantined: false,
            policy: Some(LIMITS),
            rule_count: 2,
            label_count: 2,
            rules: &[FIRST, SECOND],
            labels: &[LOW, HIGH],
            current_label: Some("high"),
            message_id: MessageId::new(42).unwrap(),
            content_sha256: Digest([2; 32]),
            operation: OperationId([1; 16]),
            issued_at: 10,
        }
    }

    fn session(id: i64) -> Session {
        (ActorId::new(id).unwrap(), Generation(4))
    }

    // Independently computed SHA-256 vectors for the two authenticated votes.
    fn votes() -> [Vote; 2] {
        [
            (
                session(22),
                Digest::from_hex(
                    "423f304c306a0d6572d3ca4a2c9ceccd33d18dd5087af7dc91ab69967cdf92b3",
                )
                .unwrap(),
            ),
            (
                session(33),
                Digest::from_hex(
                    "af2144f03675c62cf56e01e6acd5c87d09650db077396646f66c21da5cade15d",
                )
                .unwrap(),
            ),
        ]
    }

    fn run(g: &mut Guard, snapshot: &Live<'_>, now: i64) -> Result<Decision, Denial> {
        g.check(snapshot, REQUEST, now, |tenant| {
            assert_eq!(tenant, 7);
            Ok((session(13), Some(votes())))
        })
    }

    #[test]
    fn binding_precedes_observation_and_any_latch_read() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                policy_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(bad, LIMITS), Err(BindingMismatch)));
        }
        let mut g = guard();
        let held = Live {
            legal_hold: true,
            quarantined: true,
            ..live()
        };
        for binding in [
            FOREIGN,
            Binding {
                policy_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let foreign = Request { binding, ..REQUEST };
            assert_eq!(
                g.check(&held, foreign, 0, |_| unreachable!()),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&Live { binding, ..held }), Err(BindingMismatch));
            assert_eq!(g.observe(&live()), Ok(()));
            assert_eq!(
                g.check(
                    &Live {
                        quarantined: true,
                        ..live()
                    },
                    foreign,
                    0,
                    |_| unreachable!()
                ),
                Err(BindingMismatch)
            );
        }
        assert_eq!(g.observe(&held), Err(LegalHold));
        assert_eq!(
            g.check(
                &live(),
                Request {
                    binding: FOREIGN,
                    ..REQUEST
                },
                0,
                |_| unreachable!()
            ),
            Err(BindingMismatch)
        );
        assert_eq!(
            g.observe(&Live {
                binding: FOREIGN,
                ..held
            }),
            Err(BindingMismatch)
        );
    }

    #[test]
    fn clockless_fences_only_strengthen_before_authorization() {
        let mut g = guard();
        let base = Live {
            policy: None,
            quarantined: true,
            ..live()
        };
        for (evidence, reason) in [
            (
                Live {
                    disabled: true,
                    ..base
                },
                Disabled,
            ),
            (
                Live {
                    revoked: true,
                    ..base
                },
                Revoked,
            ),
            (
                Live {
                    compromised: true,
                    ..base
                },
                Compromised,
            ),
            (
                Live {
                    locked: true,
                    ..base
                },
                Locked,
            ),
            (
                Live {
                    immutable: true,
                    ..base
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    revoked: true,
                    ..base
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check(&evidence, REQUEST, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(&live()), Err(reason));
            assert_eq!(
                g.observe(&Live {
                    disabled: true,
                    ..base
                }),
                Err(reason)
            );
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn authorize_before_transient_state_policy_time_or_inventory() {
        let mut g = guard();
        for evidence in [
            Live {
                quarantined: true,
                ..live()
            },
            Live {
                policy: None,
                ..live()
            },
            Live {
                rule_count: usize::MAX,
                ..live()
            },
            Live {
                labels: &[],
                ..live()
            },
            live(),
        ] {
            for now in [10, -1, i64::MAX] {
                assert_eq!(
                    g.check(&evidence, REQUEST, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        let q = Live {
            quarantined: true,
            policy: None,
            ..live()
        };
        assert_eq!(g.observe(&q), Ok(()));
        assert_eq!(run(&mut g, &q, -1), Err(Quarantined));
        assert!(g.held_floor == LIMITS && g.last_now == 0 && g.consumed.is_empty());
        assert_eq!(run(&mut g, &live(), 10), Ok(Decision::ApprovedDowngrade));
    }

    #[test]
    fn security_column_matches_canonical_catalog() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS);
    }

    #[test]
    fn sealed_session_scope_and_exact_permission_subset() {
        let permissions = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        let access = Access {
            user: session(13),
            admin: session(13),
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&BTreeSet::from(["security".into()])),
            permissions: &permissions,
        };
        assert_eq!(access.require_direct_user(7, |_| false), Ok(session(13)));
        let zero = (session(13).0, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: session(22),
                ..access
            },
            Access {
                admin: (session(13).0, Generation(5)),
                ..access
            },
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                ..access
            },
            Access {
                direct: false,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access { roles: 0, ..access },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&BTreeSet::from(["audit".into()])),
                ..access
            },
            Access {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..access
            },
            Access {
                permissions: &BTreeSet::from(["compliance.read".into()]),
                ..access
            },
        ] {
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "audit.read",
            "compliance.write.extra",
            "*",
        ] {
            let bad = Access {
                permissions: &BTreeSet::from([WRITE.into(), extra.into()]),
                ..access
            };
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for mixed in [
            Access { roles: 2, ..access },
            Access {
                admin_scope: None,
                ..access
            },
        ] {
            assert_eq!(mixed.require_direct_user(7, |_| false), Err(Forbidden));
            assert_eq!(
                mixed.require_direct_user(7, |keys| keys == [WRITE]),
                Ok(session(13))
            );
        }
    }

    #[test]
    fn invalid_clocks_and_policies_never_poison_history() {
        let mut g = guard();
        for policy in [
            Policy {
                max_rules: 0,
                ..LIMITS
            },
            Policy {
                max_labels: 0,
                ..LIMITS
            },
            Policy {
                max_rules: usize::MAX,
                ..LIMITS
            },
            Policy {
                max_labels: usize::MAX,
                ..LIMITS
            },
            Policy {
                min_sensitivity: 0,
                ..LIMITS
            },
        ] {
            assert!(matches!(Guard::new(BINDING, policy), Err(InvalidPolicy)));
            assert_eq!(
                run(
                    &mut g,
                    &Live {
                        policy: Some(policy),
                        ..live()
                    },
                    100
                ),
                Err(InvalidPolicy)
            );
        }
        for policy in [
            None,
            Some(Policy {
                max_rules: 3,
                max_labels: 1,
                ..LIMITS
            }),
            Some(Policy {
                max_labels: 3,
                min_sensitivity: 3,
                ..LIMITS
            }),
        ] {
            assert_eq!(
                run(&mut g, &Live { policy, ..live() }, 99),
                Err(InvalidPolicy)
            );
        }
        let tight = Live {
            policy: Some(Policy {
                min_sensitivity: 3,
                ..LIMITS
            }),
            ..live()
        };
        for now in [-1, i64::MAX, MAX_UNIX_SECONDS + 1] {
            assert_eq!(run(&mut g, &tight, now), Err(InvalidClock));
        }
        assert_eq!(
            run(
                &mut g,
                &Live {
                    issued_at: i64::MAX,
                    ..tight
                },
                10
            ),
            Err(InvalidClock)
        );
        for invalid in [
            Live {
                operation: OperationId([0; 16]),
                ..tight
            },
            Live {
                content_sha256: Digest([0; 32]),
                ..tight
            },
            Live {
                issued_at: -1,
                ..tight
            },
            Live {
                issued_at: 11,
                ..tight
            },
        ] {
            assert_eq!(run(&mut g, &invalid, 10), Err(InvalidOperation));
        }
        assert!(g.held_floor == LIMITS && g.last_now == 0 && g.consumed.is_empty());
        assert_eq!(run(&mut g, &live(), 11), Ok(Decision::ApprovedDowngrade));
        assert_eq!(run(&mut g, &tight, 10), Err(InvalidClock));
        assert!(g.held_floor == LIMITS && g.last_now == 11);
    }

    #[test]
    fn verified_tightenings_survive_refusal_and_stale_snapshots() {
        for (policy, reason) in [
            (
                Policy {
                    min_sensitivity: 2,
                    ..LIMITS
                },
                BelowFloor,
            ),
            (
                Policy {
                    max_rules: 1,
                    ..LIMITS
                },
                RuleLimit,
            ),
            (
                Policy {
                    max_labels: 1,
                    ..LIMITS
                },
                LabelLimit,
            ),
        ] {
            let mut g = guard();
            assert_eq!(
                run(
                    &mut g,
                    &Live {
                        policy: Some(policy),
                        ..live()
                    },
                    10
                ),
                Err(reason)
            );
            assert_eq!(run(&mut g, &live(), 11), Err(reason));
            assert!(g.held_floor == policy && g.consumed.is_empty());
        }
    }

    #[test]
    fn only_first_match_can_apply_and_the_whole_inventory_must_be_valid() {
        let next = Request {
            rule_id: 102,
            label: "high",
            ..REQUEST
        };
        let direct = |_| Ok((session(13), None));
        let base = Live {
            current_label: None,
            ..live()
        };
        assert_eq!(guard().check(&base, next, 10, direct), Err(WrongTarget));
        assert_eq!(
            guard().check(&base, REQUEST, 10, direct),
            Ok(Decision::Apply)
        );
        let miss = Rule {
            matched: Some(false),
            ..FIRST
        };
        let rules = [miss, SECOND];
        let upgrade = Live {
            rules: &rules,
            current_label: Some("low"),
            ..base
        };
        assert_eq!(
            guard().check(&upgrade, next, 10, direct),
            Ok(Decision::Apply)
        );
        assert_eq!(
            guard().check(&upgrade, REQUEST, 10, direct),
            Err(WrongTarget)
        );
        assert_eq!(
            run(
                &mut guard(),
                &Live {
                    rules: &[
                        miss,
                        Rule {
                            matched: Some(false),
                            ..SECOND
                        }
                    ],
                    ..base
                },
                10
            ),
            Err(NoMatch)
        );
        for rules in [
            [SECOND, FIRST],
            [
                FIRST,
                Rule {
                    priority: 0,
                    ..SECOND
                },
            ],
            [
                Rule {
                    priority: -1,
                    ..FIRST
                },
                SECOND,
            ],
            [
                FIRST,
                Rule {
                    priority: 101,
                    ..SECOND
                },
            ],
        ] {
            assert_eq!(
                run(
                    &mut guard(),
                    &Live {
                        rules: &rules,
                        ..base
                    },
                    10
                ),
                Err(InvalidPriority)
            );
        }
        for tail in [
            Rule {
                binding: FOREIGN,
                ..SECOND
            },
            Rule {
                rule_id: 101,
                ..SECOND
            },
            Rule {
                rule_id: 0,
                ..SECOND
            },
            Rule {
                matched: None,
                ..SECOND
            },
            Rule {
                label: "missing",
                ..SECOND
            },
        ] {
            assert_eq!(
                run(
                    &mut guard(),
                    &Live {
                        rules: &[FIRST, tail],
                        ..base
                    },
                    10
                ),
                Err(InvalidInventory)
            );
        }
        for tail in [
            LOW,
            Label {
                binding: FOREIGN,
                ..HIGH
            },
            Label {
                sensitivity: 0,
                ..HIGH
            },
        ] {
            assert_eq!(
                run(
                    &mut guard(),
                    &Live {
                        labels: &[LOW, tail],
                        ..base
                    },
                    10
                ),
                Err(InvalidInventory)
            );
        }
        for bad in [
            Live {
                labels: &[LOW],
                ..base
            },
            Live {
                rule_count: 0,
                ..base
            },
            Live {
                current_label: Some("missing"),
                ..base
            },
        ] {
            assert_eq!(run(&mut guard(), &bad, 10), Err(InvalidInventory));
        }
        assert_eq!(
            run(
                &mut guard(),
                &Live {
                    rule_count: usize::MAX,
                    ..base
                },
                10
            ),
            Err(RuleLimit)
        );
        assert_eq!(
            run(
                &mut guard(),
                &Live {
                    label_count: usize::MAX,
                    ..base
                },
                10
            ),
            Err(LabelLimit)
        );
        assert_eq!(
            run(
                &mut guard(),
                &Live {
                    labels: &[LOW, HIGH, LOW],
                    ..base
                },
                10
            ),
            Err(LabelLimit)
        );
        assert_eq!(
            run(
                &mut guard(),
                &Live {
                    rules: &[FIRST, SECOND, FIRST],
                    ..base
                },
                10
            ),
            Err(RuleLimit)
        );
    }

    #[test]
    fn reject_controls_whitespace_fillers_and_variation_selectors_before_lookup() {
        assert!(valid_key(&"x".repeat(MAX_LABEL_BYTES)));
        assert!(!valid_key("") && !valid_key(&"x".repeat(MAX_LABEL_BYTES + 1)));
        for ch in [
            '\0',
            '\u{c}',
            '\u{1f}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let key = format!("a{ch}b");
            let labels = [LOW, Label { key: &key, ..HIGH }];
            assert_eq!(
                run(
                    &mut guard(),
                    &Live {
                        labels: &labels,
                        ..live()
                    },
                    10
                ),
                Err(InvalidInventory)
            );
            assert_eq!(
                guard().check(
                    &live(),
                    Request {
                        label: &key,
                        ..REQUEST
                    },
                    10,
                    |_| Ok((session(13), None))
                ),
                Err(WrongTarget)
            );
        }
    }

    #[test]
    fn downgrade_requires_two_independent_authenticated_pins() {
        let [a, b] = votes();
        let mut g = guard();
        for votes in [
            None,
            Some([a, a]),
            Some([a, ((session(22).0, Generation(5)), b.1)]),
            Some([(session(13), a.1), b]),
        ] {
            assert_eq!(
                g.check(&live(), REQUEST, 10, |_| Ok((session(13), votes))),
                Err(QuorumRequired)
            );
        }
        for votes in [
            [a, (b.0, a.1)],
            [(a.0, Digest([0; 32])), b],
            [(session(44), a.1), b],
        ] {
            assert_eq!(
                g.check(&live(), REQUEST, 10, |_| Ok((session(13), Some(votes)))),
                Err(InvalidPin)
            );
        }
        assert_eq!(
            g.check(&live(), REQUEST, 10, |_| Ok((session(44), Some(votes())))),
            Err(InvalidPin)
        );
        let labels = [
            LOW,
            Label {
                sensitivity: 2,
                ..HIGH
            },
        ];
        let rules = [
            Rule {
                priority: 1,
                ..FIRST
            },
            SECOND,
        ];
        for changed in [
            Live {
                issued_at: 9,
                ..live()
            },
            Live {
                message_id: MessageId::new(43).unwrap(),
                ..live()
            },
            Live {
                content_sha256: Digest([3; 32]),
                ..live()
            },
            Live {
                operation: OperationId([3; 16]),
                ..live()
            },
            Live {
                labels: &labels,
                ..live()
            },
            Live {
                rules: &rules,
                ..live()
            },
        ] {
            assert_eq!(run(&mut g, &changed, 10), Err(InvalidPin));
        }
        assert!(g.consumed.is_empty());
        assert_eq!(run(&mut g, &live(), 10), Ok(Decision::ApprovedDowngrade));
        assert_eq!(run(&mut g, &live(), 11), Err(Replay));
        assert_eq!(g.last_now, 10);
    }

    #[test]
    fn bounded_replay_history_is_per_operation_and_reclaims_only_expired_entries() {
        let mut g = guard();
        let apply = |g: &mut Guard, snapshot: &Live<'_>, now| {
            g.check(snapshot, REQUEST, now, |_| Ok((session(13), None)))
        };
        let base = Live {
            current_label: None,
            issued_at: 0,
            ..live()
        };
        let second = Live {
            operation: OperationId([2; 16]),
            issued_at: 1,
            ..base
        };
        assert_eq!(apply(&mut g, &base, 0), Ok(Decision::Apply));
        assert_eq!(apply(&mut g, &base, 1), Err(Replay));
        assert_eq!(apply(&mut g, &second, 1), Ok(Decision::Apply));
        for n in 2..MAX_OPERATIONS {
            g.consumed.insert((n as u128).to_be_bytes(), WINDOW_SECONDS);
        }
        let next = Live {
            operation: OperationId([3; 16]),
            ..second
        };
        assert_eq!(apply(&mut g, &next, WINDOW_SECONDS - 1), Err(Capacity));
        assert_eq!(apply(&mut g, &base, WINDOW_SECONDS), Err(InvalidOperation));
        assert_eq!(apply(&mut g, &next, WINDOW_SECONDS), Ok(Decision::Apply));
        assert_eq!(g.consumed.len(), 2);
        assert_eq!(apply(&mut g, &second, WINDOW_SECONDS), Err(Replay));
        assert_eq!(apply(&mut g, &base, WINDOW_SECONDS - 1), Err(InvalidClock));
        assert_eq!(
            format!("{:?} {:?}", Decision::Apply, InvalidPin),
            "Apply InvalidPin"
        );
    }
}
