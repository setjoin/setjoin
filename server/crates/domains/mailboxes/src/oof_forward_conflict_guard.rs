//! Preflight both automatic actions together under the mailbox lock. Keep one
//! guard per trusted binding across retries. Recheck the complete projection at
//! delivery, including when a scheduled OOF window opens. Success still requires
//! the per-sender OOF ledger and the transport's per-hop forwarding checks.
#![forbid(unsafe_code)]

use crate::auto_forward_loop_guard as routing;
pub use crate::auto_forward_loop_guard::{ExternalForwarding, Forward, MAX_FORWARDS, MAX_HOPS};
pub use crate::oof_engine::{ExternalAudience, OofState};
pub use crate::recoverable_items::Hold;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_mime::header_folding_abuse_guard::{
    validate_unfolded_value, MAX_FIELDS, MAX_FIELD_BYTES,
};

const MAX_TIME: i64 = 253_402_300_799; // Last Unix second of year 9999.
const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub actor_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub external_audience: ExternalAudience,
    pub external_forwarding: ExternalForwarding,
    /// Complete, exact accepted domains. Subdomains need separate entries.
    pub internal_domains: &'a [&'a str],
    /// Inclusive depth from the original delivery through the final target.
    pub max_hops: usize,
}

/// Trusted projection for this mailbox after applying the proposed change.
/// Include every reachable effective edge after resolving aliases, groups and
/// rule precedence. An empty slice means confirmed absence of forwarding.
#[derive(Clone, Copy)]
pub struct Pending<'a> {
    pub oof: OofState,
    pub external_audience: ExternalAudience,
    pub forwards: &'a [Forward<'a>],
    /// From the trusted transport trace, never a message header.
    pub completed_hops: usize,
}

/// Preserve positive lifecycle evidence even when other reads fail. Missing
/// evidence cannot authorize either action.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub locked: Option<bool>,
    pub revoked: Option<bool>,
    pub policy: Option<Policy<'a>>,
    pub pending: Option<Pending<'a>>,
}

/// Internal reasons only. Never expose the mailbox's policy to the sender.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Locked,
    Revoked,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    InvalidHeaders,
    AutoSubmitted,
    Bulk,
    ExternalOofBlocked,
    ExternalForwardBlocked,
    Conflict,
    Routing(routing::Denial),
}

#[derive(Clone, Copy)]
struct Session {
    domain: Option<i64>,
    user: (ActorId, Generation),
    owner: (ActorId, Generation),
    mailbox: MailboxId,
    is_owner: bool,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Session {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.domain != Some(binding.tenant_id)
            || self.user != (binding.actor_id, binding.generation)
            || self.owner != self.user
            || self.mailbox != binding.mailbox_id
            || !self.is_owner
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct OofForwardConflictGuard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

impl OofForwardConflictGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
        })
    }

    /// Record terminal evidence without a clock or a usable principal. Only
    /// stronger evidence for this binding can change a latched reason.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if matches!(live.hold, Some(Hold::Litigation | Hold::Discovery)) {
            self.terminal = Some(Denial::LegalHold);
        } else if live.locked == Some(true) && self.terminal != Some(Denial::LegalHold) {
            self.terminal = Some(Denial::Locked);
        } else if live.revoked == Some(true) && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        self.terminal.map_or(Ok(()), Err)
    }

    /// Use fresh sealed owner principals, nondecreasing UTC Unix seconds and
    /// every unfolded field, including duplicates. On refusal dispatch neither
    /// automatic action. Do not substitute empty headers for a failed read.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: &Snapshot<'_>,
        headers: &[(&str, &str)],
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate_with(live, headers, now, || Session {
            domain: user.domain_id(),
            user: (user.user(), user.generation()),
            owner: (mailbox.actor(), mailbox.generation()),
            mailbox: mailbox.mailbox(),
            is_owner: mailbox.authority().is_owner(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
        })
    }

    fn evaluate_with(
        &mut self,
        live: &Snapshot<'_>,
        headers: &[(&str, &str)],
        now: i64,
        session: impl FnOnce() -> Session,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        session().require_direct_user(self.binding)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if live.hold != Some(Hold::None)
            || live.locked != Some(false)
            || live.revoked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::Unavailable)?;
        if policy.tenant_id != self.binding.tenant_id || !(1..=MAX_HOPS).contains(&policy.max_hops)
        {
            return Err(Denial::InvalidPolicy);
        }
        let pending = live.pending.ok_or(Denial::Unavailable)?;
        check_headers(headers)?;
        let decision = policy.check(pending, now);
        // A retry must not roll back across the start of an OOF window
        // after a valid policy has suppressed an external action.
        if matches!(
            decision,
            Ok(())
                | Err(Denial::Conflict
                    | Denial::ExternalOofBlocked
                    | Denial::ExternalForwardBlocked)
        ) {
            self.last_now = now;
        }
        decision
    }
}

impl Policy<'_> {
    fn check(&self, pending: Pending<'_>, now: i64) -> Result<(), Denial> {
        use ExternalAudience::{All, Known};
        if let OofState::Scheduled { start, end } = pending.oof {
            if start < 0 || end <= start || end > MAX_TIME {
                return Err(Denial::InvalidPolicy);
            }
        }
        let external_oof =
            pending.oof.is_active(now) && pending.external_audience != ExternalAudience::None;
        self.check_forwards(pending, external_oof)?;
        if external_oof
            && !matches!(
                (pending.external_audience, self.external_audience),
                (Known, Known | All) | (All, All)
            )
        {
            return Err(Denial::ExternalOofBlocked);
        }
        Ok(())
    }

    fn check_forwards(&self, pending: Pending<'_>, external_oof: bool) -> Result<(), Denial> {
        let forwards = pending.forwards;
        if forwards.len() > MAX_FORWARDS {
            return Err(Denial::Routing(routing::Denial::TooManyForwards));
        }
        if forwards.iter().any(|edge| edge.tenant_id != self.tenant_id) {
            return Err(Denial::Forbidden);
        }
        let remaining = self
            .max_hops
            .checked_sub(pending.completed_hops)
            .ok_or(Denial::Routing(routing::Denial::HopLimit))?;
        if remaining == 0 && !forwards.is_empty() {
            return Err(Denial::Routing(routing::Denial::HopLimit));
        }

        // The projection is already effective. A second source selection
        // could hide an external branch behind a different admin destination.
        let mut edges = Vec::new();
        edges
            .try_reserve(forwards.len())
            .map_err(|_| Denial::Routing(routing::Denial::AllocationFailed))?;
        for edge in forwards {
            edges.push(Forward {
                source: routing::Source::User,
                ..*edge
            });
        }
        // Let the graph checker classify every exit, including indirect ones.
        // Even an empty graph must validate the tenant's accepted domains.
        let policy = routing::Policy {
            tenant_id: self.tenant_id,
            internal_domains: self.internal_domains,
            max_hops: if edges.is_empty() {
                self.max_hops
            } else {
                remaining
            },
            external: if external_oof {
                ExternalForwarding::Block
            } else {
                self.external_forwarding
            },
        };
        routing::evaluate(self.tenant_id, &policy, &edges)
            .map(|_| ())
            .map_err(|reason| match reason {
                routing::Denial::InvalidPolicy => Denial::InvalidPolicy,
                routing::Denial::ExternalBlocked
                    if self.external_forwarding == ExternalForwarding::Allow =>
                {
                    Denial::Conflict
                }
                routing::Denial::ExternalBlocked => Denial::ExternalForwardBlocked,
                other => Denial::Routing(other),
            })
    }
}

fn check_headers(headers: &[(&str, &str)]) -> Result<(), Denial> {
    if headers.len() > MAX_FIELDS {
        return Err(Denial::InvalidHeaders);
    }
    let mut remaining = MAX_HEADER_BYTES;
    let mut seen_auto = false;
    for &(name, value) in headers {
        let size = name
            .len()
            .checked_add(value.len())
            .filter(|&n| n <= MAX_FIELD_BYTES)
            .ok_or(Denial::InvalidHeaders)?;
        remaining = remaining.checked_sub(size).ok_or(Denial::InvalidHeaders)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
            || validate_unfolded_value(value).is_err()
            || value.chars().any(|c| !c.is_ascii() && c.is_whitespace())
        {
            return Err(Denial::InvalidHeaders);
        }
        if name.eq_ignore_ascii_case("Auto-Submitted") {
            if seen_auto || !explicitly_manual(value) {
                return Err(Denial::AutoSubmitted);
            }
            seen_auto = true;
        } else if name.eq_ignore_ascii_case("Precedence") {
            if !value.bytes().any(|b| b.is_ascii_alphanumeric())
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_ \t,;()".contains(&b))
            {
                return Err(Denial::InvalidHeaders);
            }
            if value.split([',', ';', ' ', '\t', '(', ')']).any(|word| {
                ["bulk", "list", "junk", "auto_reply"]
                    .iter()
                    .any(|token| word.eq_ignore_ascii_case(token))
            }) {
                return Err(Denial::Bulk);
            }
        }
    }
    Ok(())
}

// Match the OOF ledger's narrow RFC 3834 subset. Never accept coalesced
// automatic values or a second field, even after an explicit "no".
fn explicitly_manual(value: &str) -> bool {
    fn token(s: &str) -> bool {
        let s = s.trim_matches([' ', '\t']);
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_graphic() && !br#"()<>@,;:\"/[]?="#.contains(&b))
    }
    let mut parts = value.split(';');
    parts
        .next()
        .is_some_and(|v| v.trim_matches([' ', '\t']).eq_ignore_ascii_case("no"))
        && parts.all(|part| {
            part.split_once('=')
                .is_some_and(|(k, v)| token(k) && token(v))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use ExternalAudience::{All, Known};

    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        external_audience: All,
        external_forwarding: ExternalForwarding::Allow,
        internal_domains: &["Example.test"],
        max_hops: 3,
    };
    const PENDING: Pending<'static> = Pending {
        oof: OofState::Enabled,
        external_audience: Known,
        forwards: &[],
        completed_hops: 0,
    };
    const A: &str = "one@example.test";
    const B: &str = "two@example.test";
    const OUT: &str = "three@sub.example.test";

    fn edge<'a>(mailbox: &'a str, target: &'a str) -> routing::Forward<'a> {
        routing::Forward {
            tenant_id: 7,
            mailbox,
            target,
            source: routing::Source::User,
        }
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(21).unwrap(),
            actor_id: ActorId::new(32).unwrap(),
            generation: Generation(4),
        }
    }

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: binding(),
            hold: Some(Hold::None),
            locked: Some(false),
            revoked: Some(false),
            policy: Some(POLICY),
            pending: Some(PENDING),
        }
    }

    fn direct() -> Session {
        let b = binding();
        Session {
            domain: Some(b.tenant_id),
            user: (b.actor_id, b.generation),
            owner: (b.actor_id, b.generation),
            mailbox: b.mailbox_id,
            is_owner: true,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn new_guard() -> OofForwardConflictGuard {
        OofForwardConflictGuard::new(binding()).unwrap()
    }

    #[test]
    fn only_the_bound_direct_owner_can_proceed() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(OofForwardConflictGuard::new(bad), Err(Forbidden)));
        }
        let s = direct();
        let foreign = (ActorId::new(33).unwrap(), b.generation);
        let stale = (b.actor_id, Generation(3));
        let mut guard = new_guard();
        for denied in [
            Session { domain: None, ..s },
            Session {
                domain: Some(8),
                ..s
            },
            Session {
                user: foreign,
                owner: foreign,
                ..s
            },
            Session {
                user: stale,
                owner: stale,
                ..s
            },
            Session {
                owner: foreign,
                ..s
            },
            Session { owner: stale, ..s },
            Session {
                mailbox: MailboxId::new(22).unwrap(),
                ..s
            },
            Session {
                is_owner: false,
                ..s
            },
            Session { guest: true, ..s },
            Session {
                impersonated: true,
                ..s
            },
            Session { agent: true, ..s },
        ] {
            assert_eq!(
                guard.evaluate_with(&live(), &[], 1, || denied),
                Err(Forbidden)
            );
        }
        assert_eq!(guard.evaluate_with(&live(), &[], 0, direct), Ok(()));
    }

    #[test]
    fn binding_precedes_both_latch_read_and_write() {
        let b = binding();
        let mut guard = new_guard();
        for binding in [
            Binding { tenant_id: 8, ..b },
            Binding {
                mailbox_id: MailboxId::new(22).unwrap(),
                ..b
            },
            Binding {
                actor_id: ActorId::new(33).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(5),
                ..b
            },
        ] {
            let foreign = Snapshot {
                binding,
                hold: Some(Hold::Discovery),
                ..live()
            };
            assert_eq!(guard.observe(&foreign), Err(Forbidden));
            assert_eq!(guard.observe(&live()), Ok(()));
            let mut closed = new_guard();
            assert_eq!(
                closed.observe(&Snapshot {
                    revoked: Some(true),
                    ..live()
                }),
                Err(Revoked)
            );
            assert_eq!(closed.observe(&foreign), Err(Forbidden));
            assert_eq!(closed.observe(&live()), Err(Revoked));
        }
    }

    #[test]
    fn terminal_evidence_precedes_session_clock_and_partial_reads() {
        let revoked = Snapshot {
            hold: None,
            locked: None,
            revoked: Some(true),
            pending: None,
            policy: None,
            ..live()
        };
        let locked = Snapshot {
            locked: Some(true),
            ..revoked
        };
        let held = Snapshot {
            hold: Some(Hold::Litigation),
            ..locked
        };
        for (snapshot, reason) in [(revoked, Revoked), (locked, Locked), (held, LegalHold)] {
            let mut guard = new_guard();
            assert_eq!(
                guard.evaluate_with(&snapshot, &[], -1, || unreachable!()),
                Err(reason)
            );
            assert_eq!(
                guard.evaluate_with(&live(), &[], i64::MAX, || unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.evaluate_with(&live(), &[], 0, direct), Err(reason));
        }
        let mut guard = new_guard();
        assert_eq!(guard.observe(&revoked), Err(Revoked));
        assert_eq!(guard.observe(&locked), Err(Locked));
        assert_eq!(guard.observe(&revoked), Err(Locked));
        assert_eq!(
            guard.observe(&Snapshot {
                hold: Some(Hold::Discovery),
                ..live()
            }),
            Err(LegalHold)
        );
        assert_eq!(guard.observe(&locked), Err(LegalHold));
    }

    #[test]
    fn missing_evidence_and_invalid_policies_do_not_advance_time() {
        let mut guard = new_guard();
        for snapshot in [
            Snapshot {
                hold: None,
                ..live()
            },
            Snapshot {
                locked: None,
                ..live()
            },
            Snapshot {
                revoked: None,
                ..live()
            },
            Snapshot {
                policy: None,
                ..live()
            },
            Snapshot {
                pending: None,
                ..live()
            },
        ] {
            assert_eq!(
                guard.evaluate_with(&snapshot, &[], 51, direct),
                Err(Unavailable)
            );
        }
        for policy in [
            Policy {
                tenant_id: 8,
                ..POLICY
            },
            Policy {
                max_hops: 0,
                ..POLICY
            },
            Policy {
                max_hops: MAX_HOPS + 1,
                ..POLICY
            },
            Policy {
                max_hops: usize::MAX,
                ..POLICY
            },
            Policy {
                internal_domains: &[],
                ..POLICY
            },
            Policy {
                internal_domains: &["0x8.0x80808"],
                ..POLICY
            },
        ] {
            let snapshot = Snapshot {
                policy: Some(policy),
                ..live()
            };
            assert_eq!(
                guard.evaluate_with(&snapshot, &[], 50, direct),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MIN, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                guard.evaluate_with(&live(), &[], now, direct),
                Err(InvalidTime)
            );
        }
        for now in [0, 10, 10] {
            assert_eq!(guard.evaluate_with(&live(), &[], now, direct), Ok(()));
        }
        assert_eq!(
            guard.evaluate_with(&live(), &[], 9, direct),
            Err(InvalidTime)
        );
    }

    #[test]
    fn only_external_combinations_conflict_including_indirect_exits() {
        let internal = routing::Forward {
            source: routing::Source::Admin,
            ..edge(A, B)
        };
        let local = Pending {
            forwards: &[internal],
            ..PENDING
        };
        assert_eq!(POLICY.check(local, 1), Ok(()));
        let external = Pending {
            forwards: &[edge(A, OUT)],
            ..PENDING
        };
        for forwards in [
            external.forwards,
            &[internal, edge("TWO@EXAMPLE.TEST", OUT)],
            &[internal, edge(A, OUT)],
        ] {
            let snapshot = Snapshot {
                pending: Some(Pending {
                    forwards,
                    ..PENDING
                }),
                ..live()
            };
            assert_eq!(
                new_guard().evaluate_with(&snapshot, &[], 1, direct),
                Err(Conflict)
            );
        }
        assert_eq!(
            POLICY.check(
                Pending {
                    oof: OofState::Disabled,
                    ..external
                },
                1
            ),
            Ok(())
        );
        assert_eq!(
            POLICY.check(
                Pending {
                    external_audience: ExternalAudience::None,
                    ..external
                },
                1
            ),
            Ok(())
        );
        let scheduled = Pending {
            oof: OofState::Scheduled { start: 2, end: 4 },
            ..external
        };
        assert_eq!(POLICY.check(scheduled, 1), Ok(()));
        assert_eq!(POLICY.check(scheduled, 2), Err(Conflict));
        assert_eq!(POLICY.check(scheduled, 4), Ok(()));
        for (start, end) in [(-1, 1), (2, 2), (2, 1), (2, i64::MAX)] {
            let invalid = Pending {
                oof: OofState::Scheduled { start, end },
                ..PENDING
            };
            assert_eq!(POLICY.check(invalid, 1), Err(InvalidPolicy));
        }
    }

    #[test]
    fn scheduled_conflict_cannot_be_retried_with_an_earlier_clock() {
        let mut guard = new_guard();
        let pending = Pending {
            oof: OofState::Scheduled { start: 10, end: 20 },
            forwards: &[edge(A, OUT)],
            ..PENDING
        };
        let snapshot = Snapshot {
            pending: Some(pending),
            ..live()
        };
        assert_eq!(
            guard.evaluate_with(&snapshot, &[], 10, direct),
            Err(Conflict)
        );
        assert_eq!(
            guard.evaluate_with(&snapshot, &[], 9, direct),
            Err(InvalidTime)
        );
        assert_eq!(guard.evaluate_with(&snapshot, &[], 20, direct), Ok(()));
    }

    #[test]
    fn tenant_can_block_either_external_action_independently() {
        let known = Policy {
            external_audience: Known,
            ..POLICY
        };
        assert_eq!(known.check(PENDING, 0), Ok(()));
        assert_eq!(
            known.check(
                Pending {
                    external_audience: All,
                    ..PENDING
                },
                0
            ),
            Err(ExternalOofBlocked)
        );
        let blocked = Policy {
            external_audience: ExternalAudience::None,
            external_forwarding: ExternalForwarding::Block,
            ..POLICY
        };
        assert_eq!(blocked.check(PENDING, 0), Err(ExternalOofBlocked));
        let off = Pending {
            oof: OofState::Disabled,
            forwards: &[edge(A, B), edge(B, OUT)],
            ..PENDING
        };
        assert_eq!(blocked.check(off, 0), Err(ExternalForwardBlocked));
        assert_eq!(
            blocked.check(
                Pending {
                    forwards: &[edge(A, B)],
                    ..off
                },
                0
            ),
            Ok(())
        );
    }

    #[test]
    fn charge_longest_pending_path_plus_completed_hops() {
        let chain = Pending {
            forwards: &[edge(A, B), edge(B, "end@example.test")],
            completed_hops: 1,
            ..PENDING
        };
        assert_eq!(POLICY.check(chain, 0), Ok(()));
        for completed_hops in [2, 3, 4, usize::MAX] {
            assert_eq!(
                POLICY.check(
                    Pending {
                        completed_hops,
                        ..chain
                    },
                    0
                ),
                Err(Routing(routing::Denial::HopLimit))
            );
        }
        let cycle = Pending {
            forwards: &[edge(A, B), edge(B, "ONE@EXAMPLE.TEST")],
            ..PENDING
        };
        assert_eq!(
            POLICY.check(cycle, 0),
            Err(Routing(routing::Denial::ForwardingLoop))
        );
        let excess = vec![edge(A, B); MAX_FORWARDS + 1];
        assert_eq!(
            POLICY.check(
                Pending {
                    forwards: &excess,
                    ..PENDING
                },
                0
            ),
            Err(Routing(routing::Denial::TooManyForwards))
        );
        let foreign = routing::Forward {
            tenant_id: 8,
            ..edge(A, B)
        };
        assert_eq!(
            POLICY.check(
                Pending {
                    forwards: &[foreign],
                    ..PENDING
                },
                0
            ),
            Err(Forbidden)
        );
    }

    #[test]
    fn loop_headers_cannot_hide_behind_a_benign_first_field() {
        let manual = ("Auto-Submitted", "\tNo ; x=y");
        assert_eq!(
            check_headers(&[manual, ("Precedence", "normal\t"), ("Subject", "ok\ttext")]),
            Ok(())
        );
        for value in [
            "",
            "auto-generated",
            "AUTO-REPLIED; x=y",
            "no;",
            "no; x=y, auto-replied",
        ] {
            assert_eq!(
                new_guard().evaluate_with(&live(), &[("AUTO-submitted", value)], 0, direct),
                Err(AutoSubmitted)
            );
        }
        for value in ["no", "auto-replied"] {
            assert_eq!(
                check_headers(&[manual, ("auto-submitted", value)]),
                Err(AutoSubmitted)
            );
        }
        for value in ["\tBuLk ", "normal,bulk", "normal\tbulk", "(list)", "junk"] {
            assert_eq!(
                check_headers(&[("Precedence", "normal"), ("PRECEDENCE", value)]),
                Err(Bulk)
            );
        }
    }

    #[test]
    fn malformed_or_unbounded_headers_fail_closed_without_echoing_input() {
        for name in ["", "Bad:", "Precedence ", "Auto-\tSubmitted"] {
            assert_eq!(check_headers(&[(name, "bulk")]), Err(InvalidHeaders));
        }
        for c in [
            '\r',
            '\n',
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{202e}',
            '\u{200b}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(
                check_headers(&[("Subject", &format!("private{c}"))]),
                Err(InvalidHeaders)
            );
        }
        assert_eq!(
            check_headers(&[("Precedence", "\"bulk\"")]),
            Err(InvalidHeaders)
        );
        assert_eq!(
            check_headers(&[("X", ""); MAX_FIELDS + 1]),
            Err(InvalidHeaders)
        );
        let text = "x".repeat(MAX_FIELD_BYTES - 1);
        assert_eq!(check_headers(&[("X", text.as_str()); 4]), Ok(()));
        assert_eq!(
            check_headers(&[("X", text.as_str()); 5]),
            Err(InvalidHeaders)
        );
        assert_eq!(check_headers(&[("XX", &text)]), Err(InvalidHeaders));
        let pending = Pending {
            forwards: &[edge(A, OUT)],
            ..PENDING
        };
        let snapshot = Snapshot {
            pending: Some(pending),
            ..live()
        };
        let result = new_guard().evaluate_with(&snapshot, &[("Subject", "private")], 0, direct);
        assert_eq!(format!("{result:?}"), "Err(Conflict)");
    }
}
