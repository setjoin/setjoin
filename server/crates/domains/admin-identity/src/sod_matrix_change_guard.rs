//! In-memory admission for one tenant's DengBao separation-of-duties matrix.
//! Supply the locked, authoritative snapshot, fresh principals and two verified,
//! unconsumed affirmative decisions. The writer must recheck the generation,
//! role ownership and assignment precheck, consume the votes and audit atomically.
//! Keep one guard per tenant and restore compliance locks before serving requests.
//! Admission consumes a revision locally, even if the subsequent write is uncertain.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_TICKET_BYTES: usize = 64;
const MAX_NOTE_BYTES: usize = 512;
pub const MAX_ROLE_CONFLICTS: usize = 1024;

/// Each named pair is an unconditional, symmetric prohibition on combining
/// the two classes. Missing, advisory or conditional rules do not count.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Matrix<'a> {
    pub enabled: bool,
    pub system_security: bool,
    pub system_audit: bool,
    pub security_audit: bool,
    /// Additional mutually exclusive tenant role IDs, smaller ID first.
    /// The complete list must be strictly sorted, without duplicate pairs.
    pub role_conflicts: &'a [(i64, i64)],
}

impl Matrix<'_> {
    fn valid_pairs(self) -> bool {
        self.role_conflicts.len() <= MAX_ROLE_CONFLICTS
            && self.role_conflicts.is_sorted_by(|a, b| a < b)
            && self
                .role_conflicts
                .iter()
                .all(|&(left, right)| left > 0 && left < right)
    }

    fn validate_replacement(self, current: Self) -> Result<(), Denial> {
        // Only add prohibitions. In particular, no signer can free their own
        // roles to combine, including dormant roles absent from live sessions.
        if !self.enabled
            || !self.system_security
            || !self.system_audit
            || !self.security_audit
            || !self.valid_pairs()
            || !current.valid_pairs()
            || self == current
            || !current
                .role_conflicts
                .iter()
                .all(|pair| self.role_conflicts.binary_search(pair).is_ok())
        {
            return Err(Denial::InvalidMatrix);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub generation: Generation,
}

/// Trusted evidence, independent of the submitted proposal.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub compliance_locked: bool,
    pub current: Matrix<'a>,
}

/// The immutable decision payload. Times are UTC Unix seconds, end exclusive.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    pub binding: Binding,
    pub request_id: i64,
    pub requester: ActorId,
    pub proposed: Matrix<'a>,
    pub issued_at: i64,
    pub expires_at: i64,
    pub ticket: &'a str,
    pub note: &'a str,
}

pub struct Signer<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

/// Each decision must come from the signer's own authenticated session.
pub struct Approval<'a> {
    pub signer: Signer<'a>,
    pub request: Request<'a>,
}

/// Internal codes only. Map failures to a uniform refusal at the boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    ComplianceLocked,
    InvalidTime,
    InvalidMatrix,
    InvalidJustification,
    Conflict,
}

fn forbidden_char(ch: char) -> bool {
    use GeneralCategory::*;
    matches!(
        ch.general_category(),
        Control | Format | LineSeparator | ParagraphSeparator | Unassigned | PrivateUse
    ) || (ch.is_whitespace() && ch != ' ')
        || matches!(ch,
            '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e0fff}')
}

impl Request<'_> {
    fn validate_justification(self) -> Result<(), Denial> {
        let ticket = self.ticket.as_bytes();
        if ticket.len() > MAX_TICKET_BYTES
            || !ticket.first().is_some_and(u8::is_ascii_alphanumeric)
            || !ticket.last().is_some_and(u8::is_ascii_alphanumeric)
            || !ticket
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || self.note.len() > MAX_NOTE_BYTES
            || self.note.trim() != self.note
            || !self.note.chars().any(char::is_alphanumeric)
            || self.note.chars().any(forbidden_char)
        {
            return Err(Denial::InvalidJustification);
        }
        Ok(())
    }
}

// Private projection of the sealed principals. Never deserialize session facts.
struct Session<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonator: Option<ActorId>,
    agent: Option<&'a str>,
    admin_scope: Option<i64>,
    unconfined: bool,
    role_count: usize,
    sod_enforced: bool,
    classes: &'a BTreeSet<String>,
}

impl Session<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if self.user != self.admin
            || self.user.1 == Generation(0)
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonator.is_some()
            || self.agent.is_some()
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.role_count == 0
            || !self.sod_enforced
            || self.classes.len() != 1
            || !self.classes.contains("security")
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(
        &self,
        tenant: i64,
        permission: &str,
        allows: impl FnOnce(&str, bool) -> bool,
    ) -> Result<ActorId, Denial> {
        self.require_direct_user(tenant)?;
        // The permission union could come from an OU-only role while an
        // unrelated assignment supplies the unrestricted reach.
        let require_global = self.role_count > 1 || self.admin_scope.is_none();
        if !allows(permission, require_global) {
            return Err(Denial::Forbidden);
        }
        Ok(self.user.0)
    }
}

impl Signer<'_> {
    fn authorize(self, tenant: i64, permission: &str) -> Result<ActorId, Denial> {
        let Self { user, admin } = self;
        Session {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonator: user.impersonator(),
            agent: user.agent_grant_id(),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            role_count: admin.role_group_ids().len(),
            sod_enforced: admin.sod_enforced(),
            classes: admin.active_sod_classes(),
        }
        .authorize(tenant, permission, |key, require_global| {
            admin.require_permission(key).is_ok() && (!require_global || admin.global_any(&[key]))
        })
    }
}

/// Fixed space, independent of the number of changes or failed attempts.
pub struct SodMatrixChangeGuard {
    tenant_id: i64,
    locked: bool,
    last_admitted: Option<(Generation, i64)>,
}

impl SodMatrixChangeGuard {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            tenant_id,
            locked: false,
            last_admitted: None,
        })
    }

    /// Observe trusted evidence even when there is no usable clock or proposal.
    /// A tenant lock survives subsequent unlocked snapshots and matrix revisions.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Denial> {
        if live.binding.tenant_id != self.tenant_id || live.binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if live.compliance_locked {
            self.locked = true;
        }
        if self.locked {
            return Err(Denial::ComplianceLocked);
        }
        Ok(())
    }

    /// Require a security writer and two distinct access policy writers.
    /// Only success admits the exact proposed matrix at the returned generation.
    pub fn admit(
        &mut self,
        live: Snapshot<'_>,
        request: Request<'_>,
        requester: Signer<'_>,
        approvals: [Approval<'_>; 2],
        now: i64,
    ) -> Result<Generation, Denial> {
        let [first, second] = approvals;
        self.check(
            live,
            request,
            [first.request, second.request],
            now,
            |tenant| {
                Ok([
                    requester.authorize(tenant, "security.write")?,
                    first.signer.authorize(tenant, "access.policy_write")?,
                    second.signer.authorize(tenant, "access.policy_write")?,
                ])
            },
        )
    }

    fn check(
        &mut self,
        live: Snapshot<'_>,
        request: Request<'_>,
        votes: [Request<'_>; 2],
        now: i64,
        authenticate: impl FnOnce(i64) -> Result<[ActorId; 3], Denial>,
    ) -> Result<Generation, Denial> {
        if request.binding != live.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live)?;
        let generation = live.binding.generation;
        let next = generation.0.checked_add(1).ok_or(Denial::Conflict)?;
        if request.issued_at < 0
            || request.expires_at > MAX_UNIX_SECONDS
            || !(request.issued_at..request.expires_at).contains(&now)
            || self.last_admitted.is_some_and(|(_, last)| now < last)
        {
            return Err(Denial::InvalidTime);
        }
        if request.request_id <= 0
            || self
                .last_admitted
                .is_some_and(|(last, _)| generation <= last)
        {
            return Err(Denial::Conflict);
        }
        let [actor, first, second] = authenticate(self.tenant_id)?;
        if actor != request.requester || first == actor || second == actor || first == second {
            return Err(Denial::Forbidden);
        }
        request.proposed.validate_replacement(live.current)?;
        request.validate_justification()?;
        if votes.iter().any(|vote| *vote != request) {
            return Err(Denial::Forbidden);
        }
        self.last_admitted = Some((generation, now));
        Ok(Generation(next))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn session(classes: &BTreeSet<String>) -> Session<'_> {
        Session {
            user: (actor(1), Generation(4)),
            admin: (actor(1), Generation(4)),
            domain: Some(7),
            guest: false,
            impersonator: None,
            agent: None,
            admin_scope: Some(7),
            unconfined: true,
            role_count: 1,
            sod_enforced: true,
            classes,
        }
    }

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: Binding {
                tenant_id: 7,
                generation: Generation(3),
            },
            compliance_locked: false,
            current: Matrix {
                enabled: true,
                system_security: true,
                system_audit: true,
                security_audit: true,
                role_conflicts: &[(8, 9)],
            },
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: live().binding,
            request_id: 42,
            requester: actor(1),
            proposed: Matrix {
                role_conflicts: &[(6, 7), (8, 9)],
                ..live().current
            },
            issued_at: 10,
            expires_at: 20,
            ticket: "SEC-42",
            note: "Separate support roles",
        }
    }

    fn guard() -> SodMatrixChangeGuard {
        SodMatrixChangeGuard::new(7).unwrap()
    }

    fn eligible(tenant: i64) -> Result<[ActorId; 3], Denial> {
        assert_eq!(tenant, 7);
        Ok([actor(1), actor(2), actor(3)])
    }

    #[test]
    fn direct_session_and_tenant_checks_precede_permission_lookup() {
        let security = BTreeSet::from(["security".to_owned()]);
        let base = || session(&security);
        let zero = (actor(1), Generation(0));
        for bad in [
            Session {
                guest: true,
                ..base()
            },
            Session {
                impersonator: Some(actor(4)),
                ..base()
            },
            Session {
                agent: Some(""),
                ..base()
            },
            Session {
                admin: (actor(2), Generation(4)),
                ..base()
            },
            Session {
                admin: (actor(1), Generation(5)),
                ..base()
            },
            Session {
                user: zero,
                admin: zero,
                ..base()
            },
            Session {
                domain: None,
                ..base()
            },
            Session {
                domain: Some(8),
                admin_scope: None,
                ..base()
            },
            Session {
                admin_scope: Some(8),
                ..base()
            },
            Session {
                admin_scope: Some(8),
                role_count: 2,
                ..base()
            },
            Session {
                unconfined: false,
                ..base()
            },
            Session {
                role_count: 0,
                ..base()
            },
            Session {
                sod_enforced: false,
                ..base()
            },
        ] {
            assert_eq!(
                bad.authorize(7, "security.write", |_, _| panic!("permission lookup")),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn exact_security_class_and_unconfined_permission_for_each_writer() {
        let security = BTreeSet::from(["security".to_owned()]);
        for required in ["security.write", "access.policy_write"] {
            for classes in [
                BTreeSet::new(),
                BTreeSet::from(["system".to_owned()]),
                BTreeSet::from(["audit".to_owned()]),
                BTreeSet::from(["Security".to_owned()]),
                BTreeSet::from(["security".to_owned(), "audit".to_owned()]),
            ] {
                assert_eq!(
                    session(&classes).authorize(7, required, |_, _| true),
                    Err(Denial::Forbidden)
                );
            }
            for (role_count, admin_scope, needs_global) in [
                (1, Some(7), false),
                (1, None, true),
                (2, None, true),
                (2, Some(7), true),
            ] {
                let signer = Session {
                    role_count,
                    admin_scope,
                    ..session(&security)
                };
                let authorize = |held: &str, global: bool| {
                    signer.authorize(7, required, |key, must_be_global| {
                        key == held && (!must_be_global || global)
                    })
                };
                assert_eq!(authorize(required, true), Ok(actor(1)));
                assert_eq!(authorize(required, false).is_err(), needs_global);
                for other in ["*", "roles.manage", "security.*", "access.policy_read"] {
                    assert_eq!(authorize(other, true), Err(Denial::Forbidden));
                }
            }
        }
    }

    #[test]
    fn requester_and_two_independent_approvers_are_all_required() {
        let mut guard = guard();
        let req = request();
        for ids in [[4, 2, 3], [1, 1, 3], [1, 2, 1], [1, 2, 2]] {
            assert_eq!(
                guard.check(live(), req, [req; 2], 10, |_| Ok(ids.map(actor))),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            guard.check(live(), req, [req; 2], 10, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            guard.check(live(), req, [req; 2], 10, eligible),
            Ok(Generation(4))
        );
        assert_eq!(
            guard.check(live(), req, [req; 2], 11, eligible),
            Err(Denial::Conflict)
        );
    }

    #[test]
    fn both_decisions_cover_the_entire_immutable_request() {
        let req = request();
        for stale in [
            Request {
                binding: Binding {
                    tenant_id: 8,
                    ..req.binding
                },
                ..req
            },
            Request {
                binding: Binding {
                    generation: Generation(2),
                    ..req.binding
                },
                ..req
            },
            Request {
                request_id: 43,
                ..req
            },
            Request {
                requester: actor(4),
                ..req
            },
            Request {
                proposed: live().current,
                ..req
            },
            Request {
                issued_at: 9,
                ..req
            },
            Request {
                expires_at: 21,
                ..req
            },
            Request {
                ticket: "SEC-43",
                ..req
            },
            Request {
                note: "Different justification",
                ..req
            },
        ] {
            for votes in [[req, stale], [stale, req]] {
                assert_eq!(
                    guard().check(live(), req, votes, 11, eligible),
                    Err(Denial::Forbidden)
                );
            }
        }
    }

    #[test]
    fn no_disable_missing_class_pair_or_self_elevation_by_conflict_removal() {
        let proposed = request().proposed;
        let oversized = [(1, 2); MAX_ROLE_CONFLICTS + 1];
        for invalid in [
            Matrix {
                enabled: false,
                ..proposed
            },
            Matrix {
                system_security: false,
                ..proposed
            },
            Matrix {
                system_audit: false,
                ..proposed
            },
            Matrix {
                security_audit: false,
                ..proposed
            },
            Matrix {
                role_conflicts: &[(1, 2), (6, 7)],
                ..proposed
            },
            Matrix {
                role_conflicts: &[(8, 9), (8, 9)],
                ..proposed
            },
            Matrix {
                role_conflicts: &[(8, 9), (6, 7)],
                ..proposed
            },
            Matrix {
                role_conflicts: &[(6, 6), (8, 9)],
                ..proposed
            },
            Matrix {
                role_conflicts: &[(7, 6), (8, 9)],
                ..proposed
            },
            Matrix {
                role_conflicts: &[(0, 6), (8, 9)],
                ..proposed
            },
            Matrix {
                role_conflicts: &oversized,
                ..proposed
            },
            live().current,
        ] {
            let req = Request {
                proposed: invalid,
                ..request()
            };
            assert_eq!(
                guard().check(live(), req, [req; 2], 11, eligible),
                Err(Denial::InvalidMatrix)
            );
        }
        let mut disabled = live();
        disabled.current.enabled = false;
        let req = Request {
            proposed: live().current,
            ..request()
        };
        assert_eq!(
            guard().check(disabled, req, [req; 2], 11, eligible),
            Ok(Generation(4))
        );
    }

    #[test]
    fn matching_lock_survives_invalid_inputs_clock_rollback_and_new_revisions() {
        let mut guard = guard();
        let mut locked = live();
        locked.compliance_locked = true;
        locked.current.role_conflicts = &[(0, 0)];
        let req = Request {
            request_id: 0,
            ..request()
        };
        assert_eq!(
            guard.check(locked, req, [request(); 2], i64::MIN, |_| panic!(
                "authorization"
            )),
            Err(Denial::ComplianceLocked)
        );
        for now in [-1, 11, i64::MAX] {
            assert_eq!(
                guard.check(live(), request(), [request(); 2], now, eligible),
                Err(Denial::ComplianceLocked)
            );
        }
        let mut newer = live();
        newer.binding.generation = Generation(4);
        assert_eq!(guard.observe(newer), Err(Denial::ComplianceLocked));
    }

    #[test]
    fn binding_checks_precede_observing_or_disclosing_a_lock() {
        assert!(SodMatrixChangeGuard::new(0).is_err());
        let mut guard = guard();
        let mut locked = live();
        locked.compliance_locked = true;
        let mut foreign = locked;
        foreign.binding.tenant_id = 8;
        let mut zero = locked;
        zero.binding.generation = Generation(0);
        let mut stale = locked;
        stale.binding.generation = Generation(2);
        for already_locked in [false, true] {
            assert_eq!(guard.observe(foreign), Err(Denial::Forbidden));
            assert_eq!(guard.observe(zero), Err(Denial::Forbidden));
            assert_eq!(
                guard.check(stale, request(), [request(); 2], 11, eligible),
                Err(Denial::Forbidden)
            );
            assert_eq!(guard.locked, already_locked);
            assert_eq!(guard.observe(locked), Err(Denial::ComplianceLocked));
        }
    }

    #[test]
    fn invalid_clock_or_generation_cannot_poison_admission() {
        let mut guard = guard();
        let req = request();
        for now in [i64::MIN, -1, 9, 20, i64::MAX] {
            assert_eq!(
                guard.check(live(), req, [req; 2], now, |_| panic!("authorization")),
                Err(Denial::InvalidTime)
            );
        }
        let mut overflow = live();
        overflow.binding.generation = Generation(u64::MAX);
        let bad = Request {
            binding: overflow.binding,
            ..req
        };
        assert_eq!(
            guard.check(overflow, bad, [bad; 2], 11, |_| panic!("authorization")),
            Err(Denial::Conflict)
        );
        assert_eq!(
            guard.check(live(), req, [req; 2], 19, eligible),
            Ok(Generation(4))
        );
        let mut next = live();
        next.binding.generation = Generation(4);
        let newer = Request {
            binding: next.binding,
            request_id: 43,
            ..req
        };
        assert_eq!(
            guard.check(next, newer, [newer; 2], 18, eligible),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            guard.check(next, newer, [newer; 2], 19, eligible),
            Ok(Generation(5))
        );
    }

    #[test]
    fn malformed_windows_and_request_ids_do_not_consume_the_revision() {
        let mut guard = guard();
        for (issued_at, expires_at) in [(-1, 20), (10, 10), (12, 10), (10, MAX_UNIX_SECONDS + 1)] {
            let req = Request {
                issued_at,
                expires_at,
                ..request()
            };
            assert_eq!(
                guard.check(live(), req, [req; 2], 11, |_| panic!("authorization")),
                Err(Denial::InvalidTime)
            );
        }
        let bad = Request {
            request_id: 0,
            ..request()
        };
        assert_eq!(
            guard.check(live(), bad, [bad; 2], 11, |_| panic!("authorization")),
            Err(Denial::Conflict)
        );
        let req = Request {
            issued_at: 0,
            expires_at: MAX_UNIX_SECONDS,
            ..request()
        };
        assert_eq!(
            guard.check(live(), req, [req; 2], 0, eligible),
            Ok(Generation(4))
        );
    }

    #[test]
    fn justification_is_bounded_single_line_and_absent_from_results() {
        let oversized_ticket = "A".repeat(MAX_TICKET_BYTES + 1);
        let oversized_note = "x".repeat(MAX_NOTE_BYTES + 1);
        for ticket in ["", "bad ticket", "-bad", "bad_", "a\nb", &oversized_ticket] {
            let req = Request {
                ticket,
                ..request()
            };
            assert_eq!(
                req.validate_justification(),
                Err(Denial::InvalidJustification)
            );
        }
        for note in ["", " ", " 123", "123 ", &oversized_note] {
            let req = Request { note, ..request() };
            assert_eq!(
                req.validate_justification(),
                Err(Denial::InvalidJustification)
            );
        }
        for ch in [
            '\0',
            '\n',
            '\t',
            '\u{85}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let note = format!("private@example.invalid{ch}hidden");
            let req = Request {
                note: &note,
                ..request()
            };
            let result = guard().check(live(), req, [req; 2], 11, eligible);
            assert_eq!(format!("{result:?}"), "Err(InvalidJustification)");
        }
        let req = Request {
            note: "Review private@example.invalid",
            ..request()
        };
        let result = guard().check(live(), req, [req; 2], 11, eligible);
        assert_eq!(format!("{result:?}"), "Ok(Generation(4))");
    }
}
