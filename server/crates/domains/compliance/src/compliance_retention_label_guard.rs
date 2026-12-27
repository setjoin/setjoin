//! In-memory preflight for one label generation, shared across its writers.
//! Resolve live facts and affirmative votes independently of the request.
//! Keep the guard across denials. Recheck the same evidence under lock and
//! commit changes, approval consumption and audit together. Restore durable
//! floors, fences, clock and spent operations before serving after a restart.
//! Only fieldless outcomes are for diagnostics. Return uniform errors to clients.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MessageId, OperationId};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_RETENTION_SECS: i64 =
    crate::retention_label_conflict_guard::Limits::MAX.max_days * 86_400;
pub const REVIEW_WINDOW_SECS: i64 = 300;
pub const MAX_OPERATIONS: usize = 4096;
const WRITE: &str = "compliance.write";

// Security column of admin-identity's private PERM_CLASSES, including shared
// reads. The parity test verifies the complete column.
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
    pub label_id: i64,
    /// Label incarnation, independent of the actors' session generations.
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Kind {
    Standard,
    RegulatoryRecord,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Label {
    pub kind: Kind,
    pub retention_secs: i64,
    pub disposition_review: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub min_retention_secs: i64,
    pub max_retention_secs: i64,
    /// None allows both kinds. A singleton restricts the permitted post-image.
    pub required_kind: Option<Kind>,
    pub require_disposition_review: bool,
    pub immutable: bool,
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if !(1..=MAX_RETENTION_SECS).contains(&self.max_retention_secs)
            || !(1..=self.max_retention_secs).contains(&self.min_retention_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        if let (Some(a), Some(b)) = (self.required_kind, live.required_kind) {
            if a != b {
                return Err(Denial::InvalidPolicy);
            }
        }
        Self {
            min_retention_secs: self.min_retention_secs.max(live.min_retention_secs),
            max_retention_secs: self.max_retention_secs.min(live.max_retention_secs),
            required_kind: self.required_kind.or(live.required_kind),
            require_disposition_review: self.require_disposition_review
                || live.require_disposition_review,
            immutable: self.immutable || live.immutable,
        }
        .validate()
    }

    fn admits(self, label: Label) -> bool {
        (self.min_retention_secs..=self.max_retention_secs).contains(&label.retention_secs)
            && self.required_kind.is_none_or(|kind| kind == label.kind)
            && (!self.require_disposition_review || label.disposition_review)
    }
}

impl Label {
    fn preserves(self, old: Self) -> Result<(), Denial> {
        if old.kind == Kind::RegulatoryRecord && self.kind == Kind::Standard {
            return Err(Denial::Downgrade);
        }
        if self.retention_secs < old.retention_secs {
            return Err(Denial::Shortening);
        }
        if old.disposition_review && !self.disposition_review {
            return Err(Denial::ReviewRequired);
        }
        Ok(())
    }
}

/// One server-issued operation with a unique ID and fixed issue time.
#[derive(Clone, Copy)]
pub struct Disposition {
    pub item_id: MessageId,
    pub owner: ActorId,
    pub content_sha256: Digest,
    pub retention_start: i64,
    pub operation: OperationId,
    pub issued_at: i64,
}

/// Forward positive fences even on a partial read. Missing evidence never
/// establishes permission. Label-wide fences are distinct from policy terms.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub quarantined: bool,
    pub policy: Option<Policy>,
    pub current: Option<Label>,
    pub disposition: Option<Disposition>,
}

#[derive(Clone, Copy)]
pub enum Action {
    Update(Label),
    Dispose(MessageId),
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub action: Action,
}

/// An independently recorded affirmative vote from this exact live session.
/// The pin binds the reviewed facts. It cannot authenticate the voter.
pub struct Approval<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub pin: Digest,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    Updated,
    DispositionApproved,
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
    IncompleteEvidence,
    InvalidPolicy,
    InvalidTime,
    InvalidLabel,
    Downgrade,
    Shortening,
    ReviewRequired,
    InvalidDisposition,
    RetentionActive,
    QuorumRequired,
    InvalidPin,
    Replay,
    Capacity,
}

type Session = (ActorId, Generation);
type Vote = (Session, Digest);

#[derive(Clone, Copy)]
struct Access<'a> {
    user: Session,
    admin: Session,
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<Session, Denial> {
        // Unconfined reach and the write grant must come from one tenant role.
        if !self.direct
            || self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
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
        global: !admin.global_permissions().is_empty(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

pub struct ComplianceRetentionLabelGuard {
    binding: Binding,
    held_floor: Policy,
    protected: Option<Label>,
    terminal: Option<Denial>,
    last_now: i64,
    consumed: HashMap<[u8; 16], i64>,
}

impl ComplianceRetentionLabelGuard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.label_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            held_floor: policy.validate()?,
            protected: None,
            terminal: None,
            last_now: 0,
            consumed: HashMap::new(),
        })
    }

    /// Clockless observation only. A matching stronger fence supersedes any
    /// earlier one, even if no caller is authorized or the policy is missing.
    pub fn observe(&mut self, live: &Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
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

    /// Use trusted UTC Unix seconds. Disposition always needs two compliance
    /// reviewers independent of the initiating writer and the item owner.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live,
        request: Request,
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
        live: &Live,
        request: Request,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(Session, Option<[Vote; 2]>), Denial>,
    ) -> Result<Decision, Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        let (writer, votes) = authorize(self.binding.tenant_id)?;
        if let Some([(first, _), (second, _)]) = votes {
            if first.0 == second.0 || first.0 == writer.0 || second.0 == writer.0 {
                return Err(Denial::QuorumRequired);
            }
        }
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self
            .held_floor
            .intersect(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // The permitted post-images must include a way to preserve both
        // the committed terms and any stronger terms we already observed.
        for old in [self.protected, live.current].into_iter().flatten() {
            if !(1..=MAX_RETENTION_SECS).contains(&old.retention_secs) {
                return Err(Denial::InvalidLabel);
            }
            if old.retention_secs > floor.max_retention_secs
                || (old.kind == Kind::RegulatoryRecord
                    && floor.required_kind == Some(Kind::Standard))
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        // A valid tightening survives a rejected proposal. Never commit a
        // partial intersection or advance time on a malformed snapshot.
        self.held_floor = floor;
        if floor.immutable {
            return Err(Denial::Immutable);
        }
        if live.legal_hold.is_none() || live.immutable.is_none() || live.locked.is_none() {
            return Err(Denial::IncompleteEvidence);
        }
        let current = live.current.ok_or(Denial::IncompleteEvidence)?;
        if let Some(old) = self.protected {
            current.preserves(old)?;
        }
        self.protected = Some(current);
        // A trusted clock sample survives a rejected action too. Otherwise a
        // rollback after an expired vote could reopen its review window.
        self.last_now = now;
        match request.action {
            Action::Update(next) => {
                next.preserves(current)?;
                if !floor.admits(next) || next == current || votes.is_some() {
                    return Err(Denial::InvalidLabel);
                }
                self.protected = Some(next);
                Ok(Decision::Updated)
            }
            Action::Dispose(id) => {
                if !floor.admits(current) {
                    return Err(Denial::InvalidLabel);
                }
                let item = live.disposition.ok_or(Denial::IncompleteEvidence)?;
                let expires = item.validate(id, current, now)?;
                let votes = votes.ok_or(Denial::QuorumRequired)?;
                item.verify(self.binding, floor, current, writer, votes)?;
                self.consume(item.operation, expires)?;
                Ok(Decision::DispositionApproved)
            }
        }
    }

    fn consume(&mut self, operation: OperationId, expires: i64) -> Result<(), Denial> {
        let now = self.last_now;
        if self
            .consumed
            .get(&operation.0)
            .is_some_and(|&end| end > now)
        {
            return Err(Denial::Replay);
        }
        self.consumed.retain(|_, end| *end > now);
        if self.consumed.len() >= MAX_OPERATIONS {
            return Err(Denial::Capacity);
        }
        self.consumed.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.consumed.insert(operation.0, expires);
        Ok(())
    }
}

fn pin(digest: Digest) -> CtOutput<Sha256> {
    CtOutput::new(digest.0.into())
}

impl Disposition {
    fn validate(self, id: MessageId, label: Label, now: i64) -> Result<i64, Denial> {
        if self.item_id != id
            || self.retention_start < 0
            || self.issued_at < 0
            || self.operation.0 == [0; 16]
            || pin(self.content_sha256) == pin(Digest([0; 32]))
        {
            return Err(Denial::InvalidDisposition);
        }
        let deadline = self
            .retention_start
            .checked_add(label.retention_secs)
            .filter(|&t| t <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        if now < deadline || self.issued_at < deadline {
            return Err(Denial::RetentionActive);
        }
        let expires = self
            .issued_at
            .checked_add(REVIEW_WINDOW_SECS)
            .filter(|&t| t <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        if !(self.issued_at..expires).contains(&now) {
            return Err(Denial::InvalidDisposition);
        }
        Ok(expires)
    }

    fn verify(
        self,
        binding: Binding,
        floor: Policy,
        label: Label,
        writer: Session,
        votes: [Vote; 2],
    ) -> Result<(), Denial> {
        let [(first, _), (second, _)] = votes;
        if first.0 == self.owner || second.0 == self.owner {
            return Err(Denial::QuorumRequired);
        }
        let mut valid = true;
        for (reviewer, digest) in votes {
            let supplied = pin(digest);
            let expected = self.approval_pin(binding, floor, label, writer, reviewer);
            valid &= (supplied != pin(Digest([0; 32]))) & (supplied == expected);
        }
        if !valid {
            return Err(Denial::InvalidPin);
        }
        Ok(())
    }

    // Domain-separated, fixed-width, big-endian encoding. Each independent
    // vote covers the exact operation, item, terms and both live sessions.
    fn approval_pin(
        self,
        binding: Binding,
        floor: Policy,
        label: Label,
        writer: Session,
        reviewer: Session,
    ) -> CtOutput<Sha256> {
        let kind = |k: Kind| match k {
            Kind::Standard => 1u8,
            Kind::RegulatoryRecord => 2,
        };
        let mut hash = Sha256::new()
            .chain_update(b"setjoin/compliance/retention-label/dispose/v1\0")
            .chain_update(binding.tenant_id.to_be_bytes())
            .chain_update(binding.label_id.to_be_bytes())
            .chain_update(binding.generation.0.to_be_bytes())
            .chain_update(self.operation.0)
            .chain_update(self.issued_at.to_be_bytes())
            .chain_update(self.item_id.get().to_be_bytes())
            .chain_update(self.owner.get().to_be_bytes())
            .chain_update(self.content_sha256.0)
            .chain_update(self.retention_start.to_be_bytes())
            .chain_update(label.retention_secs.to_be_bytes())
            .chain_update([kind(label.kind), u8::from(label.disposition_review)])
            .chain_update(floor.min_retention_secs.to_be_bytes())
            .chain_update(floor.max_retention_secs.to_be_bytes())
            .chain_update([
                floor.required_kind.map_or(0, kind),
                u8::from(floor.require_disposition_review),
                u8::from(floor.immutable),
            ]);
        for (actor, generation) in [writer, reviewer] {
            hash.update(actor.get().to_be_bytes());
            hash.update(generation.0.to_be_bytes());
        }
        CtOutput::new(hash.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ComplianceRetentionLabelGuard as Guard;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        label_id: 51,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        min_retention_secs: 1,
        max_retention_secs: 1000,
        required_kind: None,
        require_disposition_review: false,
        immutable: false,
    };
    const RECORD: Label = Label {
        kind: Kind::RegulatoryRecord,
        retention_secs: 60,
        disposition_review: true,
    };
    const STANDARD: Label = Label {
        kind: Kind::Standard,
        disposition_review: false,
        ..RECORD
    };

    fn session(id: i64) -> Session {
        (ActorId::new(id).unwrap(), Generation(9))
    }

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY).unwrap()
    }

    fn live() -> Live {
        Live {
            binding: BINDING,
            legal_hold: Some(false),
            immutable: Some(false),
            locked: Some(false),
            compromised: false,
            revoked: false,
            disabled: false,
            quarantined: false,
            policy: Some(POLICY),
            current: Some(RECORD),
            disposition: Some(Disposition {
                item_id: MessageId::new(42).unwrap(),
                owner: session(8).0,
                content_sha256: Digest([3; 32]),
                retention_start: 10,
                operation: OperationId([5; 16]),
                issued_at: 70,
            }),
        }
    }

    fn request(action: Action) -> Request {
        Request {
            binding: BINDING,
            action,
        }
    }

    fn update(g: &mut Guard, l: &Live, next: Label, now: i64) -> Result<Decision, Denial> {
        g.check(l, request(Action::Update(next)), now, |_| {
            Ok((session(1), None))
        })
    }

    fn votes(l: &Live) -> [Vote; 2] {
        [session(2), session(3)].map(|reviewer| {
            let digest = l.disposition.unwrap().approval_pin(
                l.binding,
                l.policy.unwrap(),
                l.current.unwrap(),
                session(1),
                reviewer,
            );
            (reviewer, Digest(digest.into_bytes().into()))
        })
    }

    fn dispose(
        g: &mut Guard,
        l: &Live,
        approvals: Option<[Vote; 2]>,
        now: i64,
    ) -> Result<Decision, Denial> {
        let action = Action::Dispose(l.disposition.unwrap().item_id);
        g.check(l, request(action), now, |_| Ok((session(1), approvals)))
    }

    #[test]
    fn foreign_requests_and_evidence_neither_leak_nor_latch() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                label_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(Guard::new(binding, POLICY).err(), Some(BindingMismatch));
        }
        let mut g = guard();
        let held = Live {
            legal_hold: Some(true),
            quarantined: true,
            ..live()
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                label_id: 52,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let req = Request {
                binding,
                action: Action::Update(RECORD),
            };
            let foreign = Live { binding, ..held };
            assert_eq!(
                g.check(&held, req, 0, |_| unreachable!()),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&foreign), Err(BindingMismatch));
            assert_eq!(update(&mut g, &foreign, RECORD, 0), Err(BindingMismatch));
            assert_eq!(g.observe(&live()), Ok(()));
        }
        assert_eq!(g.observe(&held), Err(LegalHold));
        let foreign = Binding {
            tenant_id: 9,
            ..BINDING
        };
        let req = Request {
            binding: foreign,
            action: Action::Update(RECORD),
        };
        assert_eq!(
            g.check(&live(), req, 0, |_| unreachable!()),
            Err(BindingMismatch)
        );
        assert_eq!(
            g.observe(&Live {
                binding: foreign,
                ..held
            }),
            Err(BindingMismatch)
        );
    }

    #[test]
    fn clockless_fences_strengthen_even_without_authorization_or_policy() {
        let mut g = guard();
        let l = Live {
            policy: None,
            current: None,
            quarantined: true,
            ..live()
        };
        assert_eq!(g.observe(&l), Ok(()));
        for (evidence, reason) in [
            (
                Live {
                    disabled: true,
                    ..l
                },
                Disabled,
            ),
            (Live { revoked: true, ..l }, Revoked),
            (
                Live {
                    compromised: true,
                    ..l
                },
                Compromised,
            ),
            (
                Live {
                    locked: Some(true),
                    ..l
                },
                Locked,
            ),
            (
                Live {
                    immutable: Some(true),
                    ..l
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: Some(true),
                    immutable: Some(true),
                    ..l
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check(
                    &evidence,
                    request(Action::Update(RECORD)),
                    i64::MAX,
                    |_| unreachable!()
                ),
                Err(reason)
            );
            assert_eq!(g.observe(&live()), Err(reason));
        }
        assert_eq!(g.observe(&Live { revoked: true, ..l }), Err(LegalHold));
        assert!(g.last_now == 0 && g.held_floor == POLICY && g.consumed.is_empty());
    }

    #[test]
    fn authorize_before_quarantine_policy_clock_or_inventory() {
        let mut g = guard();
        let req = request(Action::Update(RECORD));
        for l in [
            Live {
                quarantined: true,
                ..live()
            },
            Live {
                policy: None,
                ..live()
            },
            Live {
                current: None,
                ..live()
            },
            Live {
                policy: Some(Policy {
                    immutable: true,
                    ..POLICY
                }),
                ..live()
            },
        ] {
            for now in [70, i64::MAX] {
                assert_eq!(g.check(&l, req, now, |_| Err(Forbidden)), Err(Forbidden));
            }
        }
        assert!(g.held_floor == POLICY && g.protected.is_none() && g.last_now == 0);
        let q = Live {
            quarantined: true,
            policy: None,
            ..live()
        };
        assert_eq!(update(&mut g, &q, RECORD, -1), Err(Quarantined));
        for partial in [
            Live {
                legal_hold: None,
                ..live()
            },
            Live {
                immutable: None,
                ..live()
            },
            Live {
                locked: None,
                ..live()
            },
            Live {
                current: None,
                ..live()
            },
        ] {
            assert_eq!(update(&mut g, &partial, RECORD, 0), Err(IncompleteEvidence));
        }
        assert_eq!(
            dispose(&mut g, &live(), Some(votes(&live())), 70),
            Ok(Decision::DispositionApproved)
        );
    }

    #[test]
    fn exact_security_column_and_single_direct_tenant_role() {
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

        let all = security.into_iter().map(String::from).collect();
        let access = Access {
            user: session(1),
            admin: session(1),
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&BTreeSet::from(["security".into()])),
            permissions: &all,
        };
        assert_eq!(access.require_direct_user(7), Ok(session(1)));
        let zero = (session(1).0, Generation(0));
        for denied in [
            Access {
                direct: false,
                ..access
            },
            Access {
                admin: session(2),
                ..access
            },
            Access {
                admin: (session(1).0, Generation(10)),
                ..access
            },
            Access {
                user: zero,
                admin: zero,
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
                admin_scope: None,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access { roles: 0, ..access },
            Access { roles: 2, ..access },
            Access {
                unconfined: false,
                ..access
            },
            Access {
                global: true,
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
            assert_eq!(denied.require_direct_user(7), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "audit.export",
            "compliance.write.extra",
            "unknown",
        ] {
            let permissions = BTreeSet::from([WRITE.into(), extra.into()]);
            assert_eq!(
                Access {
                    permissions: &permissions,
                    ..access
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn approval_cannot_downgrade_shorten_or_remove_review() {
        let mut g = guard();
        let l = live();
        for (next, reason) in [
            (
                Label {
                    kind: Kind::Standard,
                    ..RECORD
                },
                Downgrade,
            ),
            (
                Label {
                    retention_secs: 59,
                    ..RECORD
                },
                Shortening,
            ),
            (
                Label {
                    disposition_review: false,
                    ..RECORD
                },
                ReviewRequired,
            ),
        ] {
            let req = request(Action::Update(next));
            for approvals in [None, Some(votes(&l))] {
                assert_eq!(
                    g.check(&l, req, 70, |_| Ok((session(1), approvals))),
                    Err(reason)
                );
            }
        }
        let extended = Label {
            retention_secs: 61,
            ..RECORD
        };
        assert_eq!(update(&mut g, &l, extended, 70), Ok(Decision::Updated));
        assert_eq!(dispose(&mut g, &l, Some(votes(&l)), 71), Err(Shortening));
        let mut g = guard();
        let standard = Live {
            current: Some(STANDARD),
            ..l
        };
        assert_eq!(update(&mut g, &standard, RECORD, 0), Ok(Decision::Updated));
        assert_eq!(update(&mut g, &standard, extended, 1), Err(Downgrade));
    }

    #[test]
    fn stale_looser_policy_cannot_reverse_any_tightening_after_denial() {
        let mut g = guard();
        let strict = Policy {
            min_retention_secs: 80,
            max_retention_secs: 90,
            required_kind: Some(Kind::RegulatoryRecord),
            require_disposition_review: true,
            immutable: false,
        };
        let stale = Live {
            current: Some(STANDARD),
            ..live()
        };
        let tightened = Live {
            policy: Some(strict),
            ..stale
        };
        let good = Label {
            retention_secs: 80,
            ..RECORD
        };
        assert_eq!(update(&mut g, &tightened, RECORD, 0), Err(InvalidLabel));
        for bad in [
            Label {
                retention_secs: 79,
                ..good
            },
            Label {
                retention_secs: 91,
                ..good
            },
            Label {
                kind: Kind::Standard,
                ..good
            },
            Label {
                disposition_review: false,
                ..good
            },
        ] {
            assert_eq!(update(&mut g, &stale, bad, 1), Err(InvalidLabel));
            assert!(g.held_floor == strict);
        }
        assert_eq!(update(&mut g, &stale, good, 1), Ok(Decision::Updated));
        let frozen = Policy {
            immutable: true,
            ..POLICY
        };
        let l = Live {
            policy: Some(frozen),
            ..stale
        };
        assert_eq!(update(&mut g, &l, good, 2), Err(Immutable));
        assert_eq!(update(&mut g, &stale, good, 3), Err(Immutable));
        assert!(
            g.held_floor
                == Policy {
                    immutable: true,
                    ..strict
                }
        );
    }

    #[test]
    fn impossible_post_images_do_not_freeze_the_first_or_a_later_snapshot() {
        let mut g = guard();
        let extended = Label {
            retention_secs: 65,
            ..RECORD
        };
        for policy in [
            Policy {
                max_retention_secs: 59,
                ..POLICY
            },
            Policy {
                required_kind: Some(Kind::Standard),
                ..POLICY
            },
        ] {
            let l = Live {
                policy: Some(policy),
                ..live()
            };
            assert_eq!(update(&mut g, &l, extended, 10), Err(InvalidPolicy));
            assert!(g.held_floor == POLICY && g.last_now == 0 && g.protected.is_none());
        }
        assert_eq!(update(&mut g, &live(), extended, 5), Ok(Decision::Updated));
        let stale = Live {
            policy: Some(Policy {
                max_retention_secs: 60,
                ..POLICY
            }),
            ..live()
        };
        assert_eq!(update(&mut g, &stale, extended, 10), Err(InvalidPolicy));
        assert!(g.held_floor == POLICY && g.last_now == 5 && g.protected == Some(extended));
    }

    #[test]
    fn disjoint_intersections_and_invalid_inputs_leave_all_history_intact() {
        let policy = Policy {
            required_kind: Some(Kind::RegulatoryRecord),
            max_retention_secs: 100,
            ..POLICY
        };
        let l = Live {
            policy: Some(policy),
            ..live()
        };
        let mut g = guard();
        let quorum = Some(votes(&l));
        assert_eq!(
            dispose(&mut g, &l, quorum, 70),
            Ok(Decision::DispositionApproved)
        );
        let spent = g.consumed.clone();
        let freeze = Policy {
            immutable: true,
            ..POLICY
        };
        for bad in [
            None,
            Some(Policy {
                min_retention_secs: 0,
                ..freeze
            }),
            Some(Policy {
                max_retention_secs: i64::MAX,
                ..freeze
            }),
            Some(Policy {
                min_retention_secs: 101,
                max_retention_secs: 100,
                ..freeze
            }),
            // Each of these is valid in isolation but disjoint with held policy.
            Some(
                Policy {
                    min_retention_secs: 101,
                    ..freeze
                }
                .validate()
                .unwrap(),
            ),
            Some(
                Policy {
                    required_kind: Some(Kind::Standard),
                    ..freeze
                }
                .validate()
                .unwrap(),
            ),
        ] {
            let invalid = Live { policy: bad, ..l };
            assert_eq!(dispose(&mut g, &invalid, quorum, 500), Err(InvalidPolicy));
            assert!(g.held_floor == policy && g.last_now == 70 && g.consumed == spent);
        }
        for now in [-1, 69, i64::MAX] {
            let frozen = Live {
                policy: Some(freeze),
                ..l
            };
            assert_eq!(dispose(&mut g, &frozen, quorum, now), Err(InvalidTime));
            assert!(g.held_floor == policy && g.last_now == 70 && g.consumed == spent);
        }
        assert_eq!(dispose(&mut g, &l, quorum, 71), Err(Replay));
    }

    #[test]
    fn two_independent_nonzero_votes_cover_both_sessions_and_exact_item() {
        let mut g = guard();
        let l = live();
        let [a, b] = votes(&l);
        let zero = Digest([0; 32]);
        assert_eq!(dispose(&mut g, &l, None, 70), Err(QuorumRequired));
        let ((first, _), _) = a;
        let ((second, _), _) = b;
        for other in [session(1), session(2), (first, Generation(10)), session(8)] {
            assert_eq!(
                dispose(&mut g, &l, Some([a, (other, b.1)]), 70),
                Err(QuorumRequired)
            );
        }
        for invalid in [
            [(a.0, zero), b],
            [a, (b.0, zero)],
            [a, (b.0, a.1)],
            [a, ((second, Generation(10)), b.1)],
        ] {
            assert_eq!(dispose(&mut g, &l, Some(invalid), 70), Err(InvalidPin));
        }
        let item = l.disposition.unwrap();
        for changed in [
            Disposition {
                item_id: MessageId::new(43).unwrap(),
                ..item
            },
            Disposition {
                owner: session(9).0,
                ..item
            },
            Disposition {
                content_sha256: Digest([4; 32]),
                ..item
            },
            Disposition {
                operation: OperationId([6; 16]),
                ..item
            },
            Disposition {
                issued_at: 71,
                ..item
            },
            Disposition {
                retention_start: 9,
                ..item
            },
        ] {
            let other = Live {
                disposition: Some(changed),
                ..l
            };
            assert_eq!(dispose(&mut g, &other, Some([a, b]), 71), Err(InvalidPin));
        }
        let req = request(Action::Dispose(item.item_id));
        assert_eq!(
            g.check(&l, req, 71, |_| Ok((session(4), Some([a, b])))),
            Err(InvalidPin)
        );
        let tightened = Live {
            policy: Some(Policy {
                min_retention_secs: 2,
                ..POLICY
            }),
            ..l
        };
        assert_eq!(
            dispose(&mut g, &tightened, Some([a, b]), 71),
            Err(InvalidPin)
        );
        assert!(g.consumed.is_empty());
        assert_eq!(
            dispose(&mut g, &tightened, Some(votes(&tightened)), 71),
            Ok(Decision::DispositionApproved)
        );
    }

    #[test]
    fn expiry_and_review_window_boundaries_are_checked_before_consumption() {
        let mut g = guard();
        let l = live();
        let item = l.disposition.unwrap();
        let quorum = Some(votes(&l));
        assert_eq!(dispose(&mut g, &l, quorum, 69), Err(RetentionActive));
        for (changed, denial) in [
            (
                Disposition {
                    content_sha256: Digest([0; 32]),
                    ..item
                },
                InvalidDisposition,
            ),
            (
                Disposition {
                    operation: OperationId([0; 16]),
                    ..item
                },
                InvalidDisposition,
            ),
            (
                Disposition {
                    retention_start: -1,
                    ..item
                },
                InvalidDisposition,
            ),
            (
                Disposition {
                    retention_start: i64::MAX,
                    ..item
                },
                InvalidTime,
            ),
            (
                Disposition {
                    issued_at: i64::MAX,
                    ..item
                },
                InvalidTime,
            ),
            (
                Disposition {
                    issued_at: 69,
                    ..item
                },
                RetentionActive,
            ),
            (
                Disposition {
                    issued_at: 71,
                    ..item
                },
                InvalidDisposition,
            ),
        ] {
            let bad = Live {
                disposition: Some(changed),
                ..l
            };
            assert_eq!(dispose(&mut g, &bad, Some(votes(&bad)), 70), Err(denial));
        }
        let wrong = request(Action::Dispose(MessageId::new(43).unwrap()));
        assert_eq!(
            g.check(&l, wrong, 70, |_| Ok((session(1), quorum))),
            Err(InvalidDisposition)
        );
        assert_eq!(dispose(&mut g, &l, quorum, 370), Err(InvalidDisposition));
        assert!(g.consumed.is_empty());
        assert_eq!(dispose(&mut g, &l, quorum, 369), Err(InvalidTime));
        assert_eq!(
            dispose(&mut guard(), &l, quorum, 369),
            Ok(Decision::DispositionApproved)
        );
    }

    #[test]
    fn replay_is_per_operation_and_reclamation_cannot_revive_spent_votes() {
        let mut g = guard();
        let l = live();
        let next = |key, issued_at| Live {
            disposition: Some(Disposition {
                operation: OperationId([key; 16]),
                issued_at,
                ..l.disposition.unwrap()
            }),
            ..l
        };
        let later = next(6, 80);
        let last = next(7, 370);
        for (entry, now) in [(&l, 70), (&later, 80), (&last, 370)] {
            let quorum = Some(votes(entry));
            assert_eq!(
                dispose(&mut g, entry, quorum, now),
                Ok(Decision::DispositionApproved)
            );
            assert_eq!(dispose(&mut g, entry, quorum, now), Err(Replay));
        }
        assert_eq!(g.consumed.len(), 2);
        assert!(!g.consumed.contains_key(&[5; 16]));
        assert_eq!(
            dispose(&mut g, &later, Some(votes(&later)), 370),
            Err(Replay)
        );
        assert_eq!(dispose(&mut g, &l, Some(votes(&l)), 369), Err(InvalidTime));
    }

    #[test]
    fn full_cache_never_evicts_unexpired_keys() {
        let mut g = guard();
        for key in 1..=MAX_OPERATIONS {
            g.consumed.insert((key as u128).to_be_bytes(), 71);
        }
        let l = live();
        let quorum = Some(votes(&l));
        assert_eq!(dispose(&mut g, &l, quorum, 70), Err(Capacity));
        assert_eq!(g.consumed.len(), MAX_OPERATIONS);
        assert_eq!(
            dispose(&mut g, &l, quorum, 71),
            Ok(Decision::DispositionApproved)
        );
        assert_eq!(g.consumed.len(), 1);
    }
}
