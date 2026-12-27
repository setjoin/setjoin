//! Direct-owner JMAP Thread/changes. Keep one guard per sync cursor. Seed it from
//! the last authoritative Thread/get or accepted page for this binding.
//! Serialize acceptance and publication with revocation. Rebuild after state
//! loss only from a fresh sync. Never treat a client token as the initial pin.
//!
//! Prepare before a scoped read and accept the complete page before exposing
//! any IDs. A reducer that cannot calculate changes must force resync. Never
//! truncate its result or synthesize a continuation from a partial read.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::HashSet;

pub const MAX_CHANGES: usize = 500;
const MAX_STATE_BYTES: usize = 19;
const MAX_ID_BYTES: usize = 255;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub user_id: ActorId,
    pub generation: Generation,
}

/// Project fresh sealed principals from the same admission for each decision.
pub struct Proof {
    domain_id: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account_id: MailboxId,
    owner: bool,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Proof {
    pub fn new(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account_id: mailbox.mailbox(),
            owner: mailbox.authority().is_owner(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user != (binding.user_id, binding.generation)
            || self.user != self.mailbox_actor
            || self.account_id != binding.account_id
            || !self.owner
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_changes: usize,
}

#[derive(Clone, Copy)]
pub enum State {
    Readable,
    Unavailable,
    Revoked,
    StateLost,
}

/// Independent server evidence. Supply terminal facts even when other
/// fields are unavailable. State bounds are inclusive mailbox counters from
/// the scoped snapshot. Without a journal both bounds equal the current state.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Option<Policy>,
    pub oldest_state: i64,
    pub current_state: i64,
}

/// Strictly decoded arguments. Preserve an explicit zero for rejection.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub account_id: MailboxId,
    pub since_state: &'a str,
    pub max_changes: Option<i64>,
}

/// Project scope from the journal row, including for destroyed threads.
#[derive(Clone, Copy)]
pub struct Change<'a> {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub thread_id: &'a str,
}

pub struct Page<'a> {
    pub account_id: MailboxId,
    pub old_state: &'a str,
    pub new_state: &'a str,
    pub has_more_changes: bool,
    pub created: &'a [Change<'a>],
    pub updated: &'a [Change<'a>],
    pub destroyed: &'a [Change<'a>],
}

/// Internal categories only. Never reflect IDs, state, digests or email data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Revoked,
    StateLost,
    InvalidPolicy,
    InvalidTime,
    InvalidMaxChanges,
    InvalidState,
    InvalidPage,
    TooManyChanges,
    Capacity,
}

type Pin = CtOutput<Sha256>;

// Setjoin emits canonical, nonnegative PostgreSQL bigint text. Bound work
// before parsing or hashing and reject aliases such as "+1", "01" and "-0".
fn parse_state(token: &str) -> Result<(i64, Pin), Denial> {
    if !(1..=MAX_STATE_BYTES).contains(&token.len())
        || (token.len() > 1 && token.starts_with('0'))
        || !token.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Denial::InvalidState);
    }
    let value = token.parse().map_err(|_| Denial::InvalidState)?;
    let pin = Pin::new(Sha256::digest(token.as_bytes()));
    if pin == Pin::new([0; 32].into()) {
        return Err(Denial::InvalidState);
    }
    Ok((value, pin))
}

/// Single-use read budget. Withhold the result until Guard::accept succeeds.
#[must_use]
pub struct Prepared {
    binding: Binding,
    pin: Pin,
    max_changes: usize,
}

impl Prepared {
    pub fn max_changes(&self) -> usize {
        self.max_changes
    }
}

pub struct Guard {
    binding: Binding,
    pin: Pin,
    last_now: i64,
    last_head: i64,
    terminal: Option<Denial>,
}

impl Guard {
    /// The trusted pin is SHA-256 over the exact issued decimal token bytes.
    pub fn new(binding: Binding, since_state_sha256: [u8; 32]) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        let pin = Pin::new(since_state_sha256.into());
        if pin == Pin::new([0; 32].into()) {
            return Err(Denial::InvalidState);
        }
        Ok(Self {
            binding,
            pin,
            last_now: 0,
            last_head: 0,
            terminal: None,
        })
    }

    /// Clockless terminal observation. A foreign snapshot can neither close
    /// this cursor nor discover whether it has already been closed. Success
    /// here only means the cursor has no terminal fence.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match live.state {
            State::Revoked => Denial::Revoked,
            State::StateLost => Denial::StateLost,
            State::Readable | State::Unavailable => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn authorize(&mut self, proof: &Proof, live: Live, now: i64) -> Result<usize, Denial> {
        self.observe(live)?;
        proof.require_direct_user(self.binding)?;
        if !matches!(live.state, State::Readable) {
            return Err(Denial::Forbidden);
        }
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=MAX_CHANGES).contains(&policy.max_changes)
        {
            return Err(Denial::InvalidPolicy);
        }
        if live.oldest_state < 0
            || live.oldest_state > live.current_state
            || live.current_state < self.last_head
        {
            return Err(Denial::InvalidState);
        }
        Ok(policy.max_changes)
    }

    /// Validate the requested account and exact last-issued state before
    /// reading changes. Omission uses the live policy limit. Never replace
    /// an explicit out-of-range maxChanges with the server limit.
    pub fn prepare(
        &mut self,
        proof: &Proof,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<Prepared, Denial> {
        let limit = self.authorize(proof, live, now)?;
        if request.account_id != self.binding.account_id {
            return Err(Denial::Forbidden);
        }
        let max_changes = match request.max_changes {
            None => limit,
            Some(n) => usize::try_from(n)
                .ok()
                .filter(|n| (1..=limit).contains(n))
                .ok_or(Denial::InvalidMaxChanges)?,
        };
        let (since, pin) = parse_state(request.since_state)?;
        if pin != self.pin || !(live.oldest_state..=live.current_state).contains(&since) {
            return Err(Denial::InvalidState);
        }
        self.last_now = now;
        self.last_head = live.current_state;
        Ok(Prepared {
            binding: self.binding,
            pin,
            max_changes,
        })
    }

    /// Recheck against the read snapshot and fresh authority. An intervening
    /// cursor advance invalidates any other outstanding read at the old pin.
    pub fn accept(
        &mut self,
        proof: &Proof,
        live: Live,
        read: Prepared,
        page: &Page<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let limit = self.authorize(proof, live, now)?;
        if read.binding != self.binding || page.account_id != self.binding.account_id {
            return Err(Denial::Forbidden);
        }
        if read.max_changes > limit {
            return Err(Denial::InvalidMaxChanges);
        }
        let (old, old_pin) = parse_state(page.old_state)?;
        if read.pin != self.pin || old_pin != self.pin || old < live.oldest_state {
            return Err(Denial::InvalidState);
        }
        let (new, next_pin) = parse_state(page.new_state)?;
        if new < old
            || new > live.current_state
            || page.has_more_changes != (new < live.current_state)
            || (new == old && (page.has_more_changes || !page.is_empty()))
        {
            return Err(Denial::InvalidPage);
        }
        page.validate_changes(self.binding, read.max_changes)?;
        self.pin = next_pin;
        self.last_now = now;
        self.last_head = live.current_state;
        Ok(())
    }
}

impl Page<'_> {
    fn is_empty(&self) -> bool {
        self.created.is_empty() && self.updated.is_empty() && self.destroyed.is_empty()
    }

    fn validate_changes(&self, binding: Binding, limit: usize) -> Result<(), Denial> {
        let count = self
            .created
            .len()
            .checked_add(self.updated.len())
            .and_then(|n| n.checked_add(self.destroyed.len()))
            .filter(|&n| n <= limit)
            .ok_or(Denial::TooManyChanges)?;
        let mut seen = HashSet::new();
        seen.try_reserve(count).map_err(|_| Denial::Capacity)?;
        for row in self
            .created
            .iter()
            .chain(self.updated)
            .chain(self.destroyed)
        {
            if row.tenant_id != binding.tenant_id || row.account_id != binding.account_id {
                return Err(Denial::Forbidden);
            }
            let id = row.thread_id;
            if !(1..=MAX_ID_BYTES).contains(&id.len())
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                || !seen.insert(id)
            {
                return Err(Denial::InvalidPage);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            account_id: MailboxId::new(2).unwrap(),
            user_id: ActorId::new(3).unwrap(),
            generation: Generation(4),
        }
    }

    fn proof() -> Proof {
        let b = binding();
        let actor = (b.user_id, b.generation);
        Proof {
            domain_id: Some(b.tenant_id),
            user: actor,
            mailbox_actor: actor,
            account_id: b.account_id,
            owner: true,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            state: State::Readable,
            policy: Some(Policy {
                tenant_id: 1,
                max_changes: MAX_CHANGES,
            }),
            oldest_state: 0,
            current_state: 11,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), Sha256::digest(b"9").into()).unwrap()
    }

    fn request() -> Request<'static> {
        Request {
            account_id: binding().account_id,
            since_state: "9",
            max_changes: None,
        }
    }

    fn page() -> Page<'static> {
        Page {
            account_id: binding().account_id,
            old_state: "9",
            new_state: "11",
            has_more_changes: false,
            created: &[],
            updated: &[],
            destroyed: &[],
        }
    }

    fn change(id: &str) -> Change<'_> {
        Change {
            tenant_id: 1,
            account_id: binding().account_id,
            thread_id: id,
        }
    }

    #[test]
    fn rejects_unbound_cursor_and_ineligible_principals() {
        for b in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert_eq!(Guard::new(b, [1; 32]).err(), Some(Forbidden));
        }
        assert_eq!(Guard::new(binding(), [0; 32]).err(), Some(InvalidState));
        let mut g = guard();
        let foreign = MailboxId::new(77).unwrap();
        let other = ActorId::new(6).unwrap();
        for p in [
            Proof {
                domain_id: None,
                ..proof()
            },
            Proof {
                domain_id: Some(2),
                ..proof()
            },
            Proof {
                user: (other, Generation(4)),
                ..proof()
            },
            Proof {
                mailbox_actor: (other, Generation(4)),
                ..proof()
            },
            Proof {
                mailbox_actor: (binding().user_id, Generation(0)),
                ..proof()
            },
            Proof {
                account_id: foreign,
                ..proof()
            },
            Proof {
                owner: false,
                ..proof()
            },
            Proof {
                guest: true,
                ..proof()
            },
            Proof {
                impersonated: true,
                ..proof()
            },
            Proof {
                agent: true,
                ..proof()
            },
        ] {
            assert_eq!(g.prepare(&p, live(), request(), 10).err(), Some(Forbidden));
        }
        let wrong = Request {
            account_id: foreign,
            ..request()
        };
        assert_eq!(
            g.prepare(&proof(), live(), wrong, 10).err(),
            Some(Forbidden)
        );
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn terminal_evidence_precedes_authority_clock_and_policy_only_for_its_binding() {
        for (state, denial) in [(State::Revoked, Revoked), (State::StateLost, StateLost)] {
            let mut g = guard();
            let stop = Live {
                state,
                policy: None,
                ..live()
            };
            let foreign = [
                Binding {
                    tenant_id: 2,
                    ..binding()
                },
                Binding {
                    account_id: MailboxId::new(3).unwrap(),
                    ..binding()
                },
                Binding {
                    user_id: ActorId::new(4).unwrap(),
                    ..binding()
                },
                Binding {
                    generation: Generation(5),
                    ..binding()
                },
            ];
            for binding in foreign {
                assert_eq!(g.observe(Live { binding, ..stop }), Err(Forbidden));
            }
            let transient = Live {
                state: State::Unavailable,
                ..live()
            };
            assert_eq!(
                g.prepare(&proof(), transient, request(), 0).err(),
                Some(Forbidden)
            );
            let read = g.prepare(&proof(), live(), request(), 1).unwrap();
            let guest = Proof {
                guest: true,
                ..proof()
            };
            assert_eq!(g.accept(&guest, stop, read, &page(), -1), Err(denial));
            for binding in foreign {
                assert_eq!(g.observe(Live { binding, ..stop }), Err(Forbidden));
            }
            assert_eq!(
                g.prepare(&proof(), transient, request(), i64::MAX).err(),
                Some(denial)
            );
            assert_eq!(g.observe(live()), Err(denial));
            assert_eq!(g.last_now, 1);
            let mut fresh = guard();
            assert_eq!(fresh.observe(stop), Err(denial));
            assert_eq!(
                fresh.prepare(&proof(), live(), request(), 0).err(),
                Some(denial)
            );
            let mut before_read = guard();
            assert_eq!(
                before_read.prepare(&guest, stop, request(), -1).err(),
                Some(denial)
            );
            assert_eq!(before_read.observe(live()), Err(denial));
        }
    }

    #[test]
    fn invalid_clocks_policy_and_request_limits_leave_watermarks_untouched() {
        let mut g = guard();
        let policy = Policy {
            tenant_id: 1,
            max_changes: 2,
        };
        let valid = Live {
            policy: Some(policy),
            ..live()
        };
        let read = g.prepare(&proof(), valid, request(), 3).unwrap();
        assert_eq!(read.max_changes(), 2);
        for now in [-1, 2, i64::MAX] {
            assert_eq!(
                g.prepare(&proof(), valid, request(), now).err(),
                Some(InvalidTime)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 2,
                ..policy
            }),
            Some(Policy {
                max_changes: 0,
                ..policy
            }),
            Some(Policy {
                max_changes: 501,
                ..policy
            }),
        ] {
            let bad = Live {
                policy,
                current_state: i64::MAX,
                ..live()
            };
            assert_eq!(
                g.prepare(&proof(), bad, request(), 50).err(),
                Some(InvalidPolicy)
            );
        }
        for n in [i64::MIN, -1, 0, 3, 501, i64::MAX] {
            let req = Request {
                max_changes: Some(n),
                ..request()
            };
            assert_eq!(
                g.prepare(&proof(), valid, req, 50).err(),
                Some(InvalidMaxChanges)
            );
        }
        assert_eq!(g.accept(&proof(), valid, read, &page(), 3), Ok(()));
    }

    #[test]
    fn canonical_bigint_and_exact_pin_required_even_inside_history_window() {
        for bad in [
            "",
            "00",
            "09",
            "+9",
            "-0",
            "-9",
            "9 ",
            "9\n",
            "9\u{c}",
            "9\u{200b}",
            "9\u{1160}",
            "9\u{fe00}",
            "9\u{e0100}",
            "9223372036854775808",
            "10000000000000000000",
        ] {
            let mut g = Guard::new(binding(), Sha256::digest(bad).into()).unwrap();
            let req = Request {
                since_state: bad,
                ..request()
            };
            assert_eq!(
                g.prepare(&proof(), live(), req, 0).err(),
                Some(InvalidState)
            );
        }
        for token in ["0", "9223372036854775807"] {
            let mut g = Guard::new(binding(), Sha256::digest(token).into()).unwrap();
            let req = Request {
                since_state: token,
                ..request()
            };
            let snapshot = Live {
                current_state: i64::MAX,
                ..live()
            };
            assert!(g.prepare(&proof(), snapshot, req, 0).is_ok());
        }
        let mut g = guard();
        for since_state in ["8", "10"] {
            let req = Request {
                since_state,
                ..request()
            };
            assert_eq!(
                g.prepare(&proof(), live(), req, 0).err(),
                Some(InvalidState)
            );
        }
        for bad in [
            Live {
                oldest_state: 10,
                ..live()
            },
            Live {
                current_state: 8,
                ..live()
            },
            Live {
                oldest_state: -1,
                ..live()
            },
            Live {
                oldest_state: 12,
                ..live()
            },
        ] {
            assert_eq!(
                g.prepare(&proof(), bad, request(), 0).err(),
                Some(InvalidState)
            );
        }
    }

    #[test]
    fn continuation_advances_once_and_allows_only_an_empty_unchanged_poll() {
        let mut g = guard();
        let read = g.prepare(&proof(), live(), request(), 1).unwrap();
        let concurrent = g.prepare(&proof(), live(), request(), 1).unwrap();
        let first = Page {
            new_state: "10",
            has_more_changes: true,
            created: &[change("a")],
            ..page()
        };
        assert_eq!(g.accept(&proof(), live(), read, &first, 2), Ok(()));
        assert_eq!(
            g.accept(&proof(), live(), concurrent, &first, 3),
            Err(InvalidState)
        );
        assert_eq!(
            g.prepare(&proof(), live(), request(), 3).err(),
            Some(InvalidState)
        );
        let req = Request {
            since_state: "10",
            ..request()
        };
        let regressed = Live {
            current_state: 10,
            ..live()
        };
        assert_eq!(
            g.prepare(&proof(), regressed, req, 3).err(),
            Some(InvalidState)
        );
        let read = g.prepare(&proof(), live(), req, 3).unwrap();
        let last = Page {
            old_state: "10",
            updated: &[change("b")],
            ..page()
        };
        assert_eq!(g.accept(&proof(), live(), read, &last, 3), Ok(()));
        let poll = Request {
            since_state: "11",
            ..request()
        };
        let read = g.prepare(&proof(), live(), poll, 4).unwrap();
        let empty = Page {
            old_state: "11",
            ..page()
        };
        assert_eq!(g.accept(&proof(), live(), read, &empty, 4), Ok(()));
    }

    #[test]
    fn invalid_pages_do_not_move_the_cursor_or_clock() {
        let mut g = guard();
        let changes = [change("a")];
        for bad in [
            Page {
                old_state: "8",
                ..page()
            },
            Page {
                new_state: "011",
                ..page()
            },
            Page {
                new_state: "8",
                ..page()
            },
            Page {
                new_state: "12",
                ..page()
            },
            Page {
                new_state: "9",
                has_more_changes: true,
                ..page()
            },
            Page {
                new_state: "9",
                created: &changes,
                has_more_changes: true,
                ..page()
            },
            Page {
                new_state: "10",
                ..page()
            },
            Page {
                has_more_changes: true,
                ..page()
            },
            Page {
                created: &changes,
                destroyed: &changes,
                ..page()
            },
        ] {
            let read = g.prepare(&proof(), live(), request(), 1).unwrap();
            assert!(g.accept(&proof(), live(), read, &bad, 10).is_err());
        }
        let current = Live {
            current_state: 9,
            ..live()
        };
        let mut fresh = guard();
        let read = fresh.prepare(&proof(), current, request(), 0).unwrap();
        let same = Page {
            new_state: "9",
            created: &changes,
            ..page()
        };
        assert_eq!(
            fresh.accept(&proof(), current, read, &same, 1),
            Err(InvalidPage)
        );
        let read = g.prepare(&proof(), live(), request(), 1).unwrap();
        assert_eq!(g.accept(&proof(), live(), read, &page(), 1), Ok(()));
    }

    #[test]
    fn identical_state_does_not_make_read_budgets_portable_between_accounts() {
        let account_id = MailboxId::new(8).unwrap();
        let other = Binding {
            account_id,
            ..binding()
        };
        let owner = Proof {
            account_id,
            ..proof()
        };
        let snapshot = Live {
            binding: other,
            ..live()
        };
        let req = Request {
            account_id,
            ..request()
        };
        let mut source = Guard::new(other, Sha256::digest(b"9").into()).unwrap();
        let read = source.prepare(&owner, snapshot, req, 1).unwrap();
        let mut destination = guard();
        assert_eq!(
            destination.accept(&proof(), live(), read, &page(), 2),
            Err(Forbidden)
        );
        let own_read = destination.prepare(&proof(), live(), request(), 1).unwrap();
        assert_eq!(
            destination.accept(&proof(), live(), own_read, &page(), 1),
            Ok(())
        );
    }

    #[test]
    fn account_and_policy_are_rechecked_before_release() {
        let mut g = guard();
        let other = MailboxId::new(8).unwrap();
        let foreign = [Change {
            account_id: other,
            ..change("a")
        }];
        let foreign_tenant = [Change {
            tenant_id: 2,
            ..change("b")
        }];
        for bad in [
            Page {
                account_id: other,
                ..page()
            },
            Page {
                updated: &foreign,
                ..page()
            },
            Page {
                destroyed: &foreign_tenant,
                ..page()
            },
        ] {
            let read = g.prepare(&proof(), live(), request(), 1).unwrap();
            assert_eq!(g.accept(&proof(), live(), read, &bad, 2), Err(Forbidden));
        }
        let read = g.prepare(&proof(), live(), request(), 1).unwrap();
        let lower = Live {
            policy: Some(Policy {
                tenant_id: 1,
                max_changes: 1,
            }),
            ..live()
        };
        assert_eq!(
            g.accept(&proof(), lower, read, &page(), 2),
            Err(InvalidMaxChanges)
        );
        let read = g.prepare(&proof(), live(), request(), 1).unwrap();
        let expired = Live {
            oldest_state: 10,
            ..live()
        };
        assert_eq!(
            g.accept(&proof(), expired, read, &page(), 2),
            Err(InvalidState)
        );
    }

    #[test]
    fn shared_cap_counts_all_three_lists_before_filtering() {
        let mut g = guard();
        let ids: Vec<_> = (0..498).map(|n| n.to_string()).collect();
        let rows: Vec<_> = ids.iter().map(|id| change(id)).collect();
        let full = Page {
            created: &rows,
            updated: &[change("b")],
            destroyed: &[change("c")],
            ..page()
        };
        let req = Request {
            max_changes: Some(499),
            ..request()
        };
        let read = g.prepare(&proof(), live(), req, 1).unwrap();
        assert_eq!(
            g.accept(&proof(), live(), read, &full, 1),
            Err(TooManyChanges)
        );
        let exact = Request {
            max_changes: Some(500),
            ..request()
        };
        let read = g.prepare(&proof(), live(), exact, 1).unwrap();
        let extra = [change("c"), change("c")];
        let over = Page {
            destroyed: &extra,
            ..full
        };
        assert_eq!(
            g.accept(&proof(), live(), read, &over, 1),
            Err(TooManyChanges)
        );
        let read = g.prepare(&proof(), live(), exact, 1).unwrap();
        assert_eq!(g.accept(&proof(), live(), read, &full, 1), Ok(()));
    }

    #[test]
    fn malformed_thread_ids_return_only_a_fixed_category() {
        for id in [
            "",
            "a\u{c}",
            "a\u{3164}",
            "a\u{fe0f}",
            "a@b.invalid",
            &"a".repeat(256),
        ] {
            let mut g = guard();
            let read = g.prepare(&proof(), live(), request(), 0).unwrap();
            let bad = Page {
                created: &[change(id)],
                ..page()
            };
            let err = g.accept(&proof(), live(), read, &bad, 0).unwrap_err();
            assert_eq!(format!("{err:?}"), "InvalidPage");
        }
    }
}
