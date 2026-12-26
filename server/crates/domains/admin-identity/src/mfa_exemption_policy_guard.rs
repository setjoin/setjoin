//! In-memory MFA exemptions for one tenant. Serialize issuance and use with
//! the authoritative writer. Supply fresh directory and revocation evidence,
//! never request claims. Persist consumed requests and terminal decisions
//! with the audit before relying on them across processes or restarts.
//! Only a successful check permits skipping MFA for this one authentication.
#![forbid(unsafe_code)]

use crate::org_policies::IDENTITY_WRITE;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap};
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

pub const MAX_TTL_SECS: i64 = 86_400;
pub const MAX_EXEMPTIONS_PER_TENANT: usize = 1_024;
const MAX_TICKET_BYTES: usize = 64;
const MAX_REASON_BYTES: usize = 512;

/// Server-issued request ID, unique within the tenant. A change of account
/// or security generation requires a new request and two fresh votes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub target: ActorId,
    pub generation: Generation,
    pub request_id: i64,
}

/// Classify as Ordinary only after excluding every privileged role, including
/// local admins and eligible or dormant assignments. Missing facts are Unknown.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Account {
    Ordinary,
    Admin,
    Security,
    Compliance,
    BreakGlass,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Current,
    Revoked,
    Expired,
}

/// Trusted state for this exact request. Report terminal events even when
/// the clock or the current account classification is unavailable.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub account: Account,
    pub status: Status,
}

/// Immutable proposal. Resolve requester from the authenticated submission.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    pub binding: Binding,
    pub requester: ActorId,
    pub ttl_secs: i64,
    pub ticket: &'a str,
    pub reason: &'a str,
}

/// One affirmative, unconsumed vote with the signer's own live principals.
pub struct Approval<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub request: Request<'a>,
}

/// Internal codes only. Never expose the reason for denial at login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTtl,
    InvalidTime,
    InvalidJustification,
    AlreadyIssued,
    Capacity,
    Revoked,
    Expired,
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<(), Denial> {
    if user != admin
        || user.1 == Generation(0)
        || guest
        || impersonator.is_some()
        || agent_grant.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

impl Approval<'_> {
    fn verify(self, request: Request<'_>) -> Result<ActorId, Denial> {
        let Self {
            user,
            admin,
            request: vote,
        } = self;
        require_direct_user(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        verify_vote(
            request,
            vote,
            user.user(),
            user.domain_id(),
            admin.active_sod_classes(),
            |required| admin.require_global_permission(required).is_ok(),
        )
    }
}

fn verify_vote(
    request: Request<'_>,
    vote: Request<'_>,
    actor: ActorId,
    tenant: Option<i64>,
    classes: &BTreeSet<String>,
    has_global: impl FnOnce(&[&str]) -> bool,
) -> Result<ActorId, Denial> {
    if tenant != Some(request.binding.tenant_id)
        || actor == request.binding.target
        || actor == request.requester
        || vote != request
        || classes.len() != 1
        || !classes.contains("security")
        || !has_global(&IDENTITY_WRITE)
    {
        return Err(Denial::Forbidden);
    }
    Ok(actor)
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
            || self.reason.len() > MAX_REASON_BYTES
            || self.reason.trim() != self.reason
            || !self.reason.chars().any(char::is_alphanumeric)
            || self.reason.chars().any(forbidden_char)
        {
            return Err(Denial::InvalidJustification);
        }
        Ok(())
    }
}

struct Record {
    binding: Binding,
    state: State,
}

struct Window {
    expires_at: i64,
    last_seen: i64,
}

enum State {
    Active(Window),
    Revoked,
    Expired,
}

/// Keep one instance per tenant. Terminal records consume capacity so that
/// exhaustion never evicts a revocation or lets the same votes extend a TTL.
pub struct MfaExemptionPolicyGuard {
    tenant_id: i64,
    max_ttl_secs: i64,
    records: HashMap<i64, Record>,
}

impl MfaExemptionPolicyGuard {
    pub fn new(tenant_id: i64, max_ttl_secs: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=MAX_TTL_SECS).contains(&max_ttl_secs) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            max_ttl_secs,
            records: HashMap::new(),
        })
    }

    fn require_binding(&self, binding: Binding, live: Snapshot) -> Result<(), Denial> {
        if binding.tenant_id != self.tenant_id
            || binding.request_id <= 0
            || binding.generation == Generation(0)
            || binding != live.binding
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn insert(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if self.records.len() >= MAX_EXEMPTIONS_PER_TENANT {
            return Err(Denial::Capacity);
        }
        self.records.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.records
            .insert(binding.request_id, Record { binding, state });
        Ok(())
    }

    /// The only lookup needed to apply a trusted terminal event. Never wait
    /// for a usable clock, an ordinary account or valid new votes to close it.
    fn observe(&mut self, live: Snapshot, now: i64) -> Result<Option<&mut Window>, Denial> {
        let id = live.binding.request_id;
        // Revocations can race ahead of issuance on this process.
        if !self.records.contains_key(&id) {
            match live.status {
                Status::Current => return Ok(None),
                Status::Revoked => self.insert(live.binding, State::Revoked)?,
                Status::Expired => self.insert(live.binding, State::Expired)?,
            }
        }
        let record = self.records.get_mut(&id).ok_or(Denial::Forbidden)?;
        if record.binding != live.binding {
            return Err(Denial::Forbidden);
        }
        if let State::Active(window) = &record.state {
            match live.status {
                Status::Revoked => record.state = State::Revoked,
                Status::Expired => record.state = State::Expired,
                Status::Current if now >= window.expires_at => record.state = State::Expired,
                Status::Current => {}
            }
        }
        match &mut record.state {
            State::Revoked => Err(Denial::Revoked),
            State::Expired => Err(Denial::Expired),
            State::Active(window) => Ok(Some(window)),
        }
    }

    /// Both votes must cover the exact same proposal. The type requires two
    /// votes, and neither voter may be the requester or the beneficiary.
    pub fn grant(
        &mut self,
        request: Request<'_>,
        approvals: [Approval<'_>; 2],
        live: Snapshot,
        now: i64,
    ) -> Result<(), Denial> {
        let [first, second] = approvals;
        self.issue(request, live, now, || {
            Ok([first.verify(request)?, second.verify(request)?])
        })
    }

    fn issue(
        &mut self,
        request: Request<'_>,
        live: Snapshot,
        now: i64,
        verify: impl FnOnce() -> Result<[ActorId; 2], Denial>,
    ) -> Result<(), Denial> {
        self.require_binding(request.binding, live)?;
        let existing = self.observe(live, now)?.is_some();
        let [first, second] = verify()?;
        if first == second {
            return Err(Denial::Forbidden);
        }
        if live.account != Account::Ordinary {
            return Err(Denial::Forbidden);
        }
        if !(1..=self.max_ttl_secs).contains(&request.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        let expires_at = now
            .checked_add(request.ttl_secs)
            .filter(|_| now >= 0)
            .ok_or(Denial::InvalidTime)?;
        request.validate_justification()?;
        if existing {
            return Err(Denial::AlreadyIssued);
        }
        self.insert(
            request.binding,
            State::Active(Window {
                expires_at,
                last_seen: now,
            }),
        )
    }

    /// Supply the authenticated binding independently of the live evidence.
    /// Apply a committed revocation here immediately, even without a clock.
    pub fn check(&mut self, binding: Binding, live: Snapshot, now: i64) -> Result<(), Denial> {
        self.require_binding(binding, live)?;
        let window = self.observe(live, now)?.ok_or(Denial::Forbidden)?;
        if live.account != Account::Ordinary {
            return Err(Denial::Forbidden);
        }
        if now < window.last_seen {
            return Err(Denial::InvalidTime);
        }
        window.last_seen = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn request() -> Request<'static> {
        Request {
            binding: Binding {
                tenant_id: 7,
                target: actor(11),
                generation: Generation(3),
                request_id: 41,
            },
            requester: actor(12),
            ttl_secs: 60,
            ticket: "INC-5281",
            reason: "Replace lost authenticator",
        }
    }

    fn current(binding: Binding) -> Snapshot {
        Snapshot {
            binding,
            account: Account::Ordinary,
            status: Status::Current,
        }
    }

    fn pair() -> Result<[ActorId; 2], Denial> {
        Ok([actor(13), actor(14)])
    }

    fn active() -> MfaExemptionPolicyGuard {
        let mut guard = MfaExemptionPolicyGuard::new(7, 60).unwrap();
        guard
            .issue(request(), current(request().binding), 10, pair)
            .unwrap();
        guard
    }

    #[test]
    fn only_direct_matching_nonzero_principals() {
        let who = (actor(13), Generation(1));
        let zero = (actor(13), Generation(0));
        assert_eq!(require_direct_user(who, who, false, None, None), Ok(()));
        for (user, admin, guest, impersonator, grant) in [
            (who, (actor(14), Generation(1)), false, None, None),
            (who, (actor(13), Generation(2)), false, None, None),
            (zero, zero, false, None, None),
            (who, who, true, None, None),
            (who, who, false, Some(actor(14)), None),
            (who, who, false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(user, admin, guest, impersonator, grant),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn both_voters_need_exact_global_permission_and_security_class() {
        let req = request();
        let voter = actor(13);
        let security = BTreeSet::from(["security".to_owned()]);
        let exact = |p: &[&str]| p == ["identity.write"];
        assert!(verify_vote(req, req, voter, Some(7), &security, exact).is_ok());
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit".to_owned()]),
            BTreeSet::from(["security".to_owned(), "system".to_owned()]),
        ] {
            assert!(verify_vote(req, req, voter, Some(7), &classes, exact).is_err());
        }
        for other in [
            "security.write",
            "roles.manage",
            "identity.read",
            "identity.*",
        ] {
            assert!(
                verify_vote(req, req, voter, Some(7), &security, |p| p.contains(&other)).is_err()
            );
        }
        for (signer, tenant) in [
            (voter, None),
            (voter, Some(8)),
            (req.requester, Some(7)),
            (req.binding.target, Some(7)),
        ] {
            assert!(verify_vote(req, req, signer, tenant, &security, exact).is_err());
        }
    }

    #[test]
    fn votes_are_distinct_and_bound_to_every_request_field() {
        let req = request();
        let mut guard = MfaExemptionPolicyGuard::new(7, 60).unwrap();
        let live = current(req.binding);
        assert_eq!(
            guard.issue(req, live, 0, || Ok([actor(13); 2])),
            Err(Denial::Forbidden)
        );
        for changed in [
            Request {
                ttl_secs: 59,
                ..req
            },
            Request {
                ticket: "INC-2",
                ..req
            },
            Request {
                reason: "Different reason",
                ..req
            },
            Request {
                requester: actor(15),
                ..req
            },
            Request {
                binding: Binding {
                    request_id: 2,
                    ..req.binding
                },
                ..req
            },
        ] {
            let classes = BTreeSet::from(["security".to_owned()]);
            assert!(verify_vote(req, changed, actor(13), Some(7), &classes, |_| true).is_err());
        }
        assert_eq!(guard.check(req.binding, live, 0), Err(Denial::Forbidden));
    }

    #[test]
    fn protected_and_unknown_accounts_never_qualify_even_after_approval() {
        let req = request();
        for account in [
            Account::Admin,
            Account::Security,
            Account::Compliance,
            Account::BreakGlass,
            Account::Unknown,
        ] {
            let live = Snapshot {
                account,
                ..current(req.binding)
            };
            let mut guard = MfaExemptionPolicyGuard::new(7, 60).unwrap();
            assert_eq!(guard.issue(req, live, 0, pair), Err(Denial::Forbidden));
            assert!(guard.records.is_empty());
            assert_eq!(
                active().check(req.binding, live, 11),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn invalid_scope_or_generation_cannot_admit_or_poison_another_binding() {
        let req = request();
        let b = req.binding;
        let mut guard = active();
        for binding in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: 8, ..b },
            Binding { request_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
            Binding {
                target: actor(15),
                ..b
            },
        ] {
            let live = Snapshot {
                status: Status::Revoked,
                ..current(binding)
            };
            assert_eq!(guard.check(b, live, i64::MAX), Err(Denial::Forbidden));
            assert_eq!(guard.check(binding, live, i64::MAX), Err(Denial::Forbidden));
        }
        assert_eq!(guard.check(b, current(b), 10), Ok(()));
    }

    #[test]
    fn terminal_events_before_issuance_block_stale_votes_only_for_that_request() {
        let req = request();
        let b = req.binding;
        for (status, denial) in [
            (Status::Revoked, Denial::Revoked),
            (Status::Expired, Denial::Expired),
        ] {
            let mut guard = MfaExemptionPolicyGuard::new(7, 60).unwrap();
            let event = Snapshot {
                binding: b,
                account: Account::Unknown,
                status,
            };
            assert_eq!(guard.issue(req, event, -1, || unreachable!()), Err(denial));
            assert_eq!(
                guard.issue(req, current(b), 0, || unreachable!()),
                Err(denial)
            );
            let next = Binding { request_id: 2, ..b };
            assert_eq!(guard.check(next, event, 1), Err(Denial::Forbidden));
            assert_eq!(
                guard.issue(
                    Request {
                        binding: next,
                        ..req
                    },
                    current(next),
                    1,
                    pair
                ),
                Ok(())
            );
            assert_eq!(guard.check(b, current(b), 1), Err(denial));
        }
    }

    #[test]
    fn invalid_policy_ttl_clock_and_overflow_never_grant_or_clamp() {
        for max in [i64::MIN, 0, MAX_TTL_SECS + 1, i64::MAX] {
            assert!(matches!(
                MfaExemptionPolicyGuard::new(7, max),
                Err(Denial::InvalidPolicy)
            ));
        }
        assert!(MfaExemptionPolicyGuard::new(0, 1).is_err());
        let req = request();
        let live = current(req.binding);
        let mut guard = MfaExemptionPolicyGuard::new(7, 60).unwrap();
        assert_eq!(
            guard.issue(
                Request {
                    ttl_secs: -1,
                    ..req
                },
                live,
                -1,
                || Err(Denial::Forbidden)
            ),
            Err(Denial::Forbidden)
        );
        for (ttl_secs, now, error) in [
            (-1, 0, Denial::InvalidTtl),
            (0, 0, Denial::InvalidTtl),
            (61, 0, Denial::InvalidTtl),
            (i64::MAX, 1, Denial::InvalidTtl),
            (60, -1, Denial::InvalidTime),
            (60, i64::MAX - 59, Denial::InvalidTime),
        ] {
            assert_eq!(
                guard.issue(Request { ttl_secs, ..req }, live, now, pair),
                Err(error)
            );
        }
        assert!(guard.records.is_empty());
        assert_eq!(guard.issue(req, live, i64::MAX - 60, pair), Ok(()));
        assert_eq!(
            guard.check(req.binding, live, i64::MAX),
            Err(Denial::Expired)
        );
        let mut guard = MfaExemptionPolicyGuard::new(7, MAX_TTL_SECS).unwrap();
        assert_eq!(
            guard.issue(
                Request {
                    ttl_secs: MAX_TTL_SECS,
                    ..req
                },
                live,
                0,
                pair
            ),
            Ok(())
        );
        assert_eq!(guard.check(req.binding, live, 0), Ok(()));
    }

    #[test]
    fn replay_cannot_extend_the_exclusive_expiry_or_rewind_the_clock() {
        let b = request().binding;
        let live = current(b);
        let mut guard = active();
        assert_eq!(guard.check(b, live, -1), Err(Denial::InvalidTime));
        assert_eq!(guard.check(b, live, 9), Err(Denial::InvalidTime));
        assert_eq!(guard.check(b, live, 69), Ok(()));
        assert_eq!(
            guard.issue(request(), live, 69, pair),
            Err(Denial::AlreadyIssued)
        );
        assert_eq!(guard.check(b, live, 68), Err(Denial::InvalidTime));
        assert_eq!(guard.check(b, live, 70), Err(Denial::Expired));
        assert_eq!(guard.check(b, live, 11), Err(Denial::Expired));
        assert_eq!(guard.issue(request(), live, -1, pair), Err(Denial::Expired));
    }

    #[test]
    fn first_terminal_evidence_wins_even_without_clock_or_account_facts() {
        let b = request().binding;
        for (status, now, denial) in [
            (Status::Revoked, -1, Denial::Revoked),
            (Status::Expired, -1, Denial::Expired),
            (Status::Revoked, i64::MAX, Denial::Revoked),
            (Status::Current, 70, Denial::Expired),
        ] {
            let mut guard = active();
            let live = Snapshot {
                binding: b,
                account: Account::Unknown,
                status,
            };
            assert_eq!(guard.check(b, live, now), Err(denial));
            for status in [Status::Current, Status::Revoked, Status::Expired] {
                let next = Snapshot {
                    status,
                    ..current(b)
                };
                assert_eq!(guard.check(b, next, -1), Err(denial));
                assert_eq!(guard.check(b, next, 11), Err(denial));
                assert_eq!(guard.issue(request(), next, 11, pair), Err(denial));
            }
        }
    }

    #[test]
    fn bounded_single_line_justification_and_fixed_errors() {
        let req = request();
        for ticket in [
            "",
            " ",
            " INC-1",
            "INC/1",
            "INC-",
            "a@b",
            "A\tB",
            "A\nB",
            "A\u{200d}B",
        ] {
            assert!(Request { ticket, ..req }.validate_justification().is_err());
        }
        for reason in ["", " ", "  reason", "reason ", "---", "\u{0300}"] {
            assert!(Request { reason, ..req }.validate_justification().is_err());
        }
        for ch in [
            '\0',
            '\n',
            '\r',
            '\t',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180b}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            let reason = format!("person{ch}detail");
            let error = Request {
                reason: &reason,
                ..req
            }
            .validate_justification()
            .unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidJustification");
        }
        let ticket = "A".repeat(MAX_TICKET_BYTES);
        let reason = "é".repeat(MAX_REASON_BYTES / 2);
        assert!(Request {
            ticket: &ticket,
            reason: &reason,
            ..req
        }
        .validate_justification()
        .is_ok());
        assert!(Request {
            ticket: &format!("{ticket}1"),
            ..req
        }
        .validate_justification()
        .is_err());
        assert!(Request {
            reason: &format!("{reason}1"),
            ..req
        }
        .validate_justification()
        .is_err());
    }

    #[test]
    fn full_tenant_never_evicts_a_revocation() {
        let mut guard = active();
        let req = request();
        let b = req.binding;
        let revoked = Snapshot {
            status: Status::Revoked,
            ..current(b)
        };
        assert_eq!(guard.check(b, revoked, 10), Err(Denial::Revoked));
        for index in 1..=MAX_EXEMPTIONS_PER_TENANT {
            let binding = Binding {
                request_id: b.request_id + i64::try_from(index).unwrap(),
                ..b
            };
            let result = guard.issue(Request { binding, ..req }, current(binding), 10, pair);
            if index == MAX_EXEMPTIONS_PER_TENANT {
                assert_eq!(result, Err(Denial::Capacity));
            } else {
                assert_eq!(result, Ok(()));
            }
        }
        assert_eq!(guard.check(b, current(b), 11), Err(Denial::Revoked));
    }
}
