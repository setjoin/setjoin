//! Preflight for resolved, strictly decoded RFC 8621 Email/query arguments.
//! Share one UserSlots per (tenant, actor) across transports, accounts and
//! generations, and one Guard per binding. Replay committed terminal events
//! before reuse. Keep the permit through the scoped read and recheck it under
//! the access-change fence before publishing. Execution still requires a
//! current read capability and support for the exact validated query shape.
#![forbid(unsafe_code)]

use crate::email_query_budget_guard::{self as query, Page, QueryError};
use serde_json::Value;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::sync::{
    atomic::{AtomicUsize, Ordering::Relaxed},
    Mutex,
};

pub const MAX_SORT_KEYS: usize = 2;
pub const MAX_FILTER_DEPTH: usize = query::MAX_FILTER_DEPTH;
pub const MAX_FILTER_NODES: usize = query::MAX_CLAUSES;
pub const MAX_LIMIT: i32 = query::MAX_LIMIT;
/// Inclusive ceiling on the exclusive end of the page, including skipped rows.
pub const MAX_WINDOW: i32 = 10_000;
/// Match the concurrent request ceiling in JMAP discovery.
pub const MAX_CONCURRENT: usize = 4;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub actor_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Unavailable,
    Revoked,
    Expired,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_limit: i32,
    pub max_window: i32,
    pub max_concurrent: usize,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_FILTER_DEPTH).contains(&self.max_depth)
            || !(1..=MAX_FILTER_NODES).contains(&self.max_nodes)
            || !(1..=MAX_LIMIT).contains(&self.max_limit)
            || !(self.max_limit..=MAX_WINDOW).contains(&self.max_window)
            || !(1..=MAX_CONCURRENT).contains(&self.max_concurrent)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Server evidence for this binding. Supply the same current concurrency
/// policy for all of the actor's accounts. An unknown ACL must deny access.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
    pub readable_mailbox_ids: &'a [i64],
}

/// Fixed diagnostics only. Never retain arguments, addresses or results.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Forbidden,
    Revoked,
    Expired,
    InvalidClock,
    InvalidPolicy,
    InvalidArguments,
    InvalidSort,
    InvalidWindow,
    TooDeep,
    TooManyNodes,
    TooManyQueries,
    Capacity,
}

struct Admission {
    domain: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account: MailboxId,
    direct: bool,
}

impl Admission {
    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.user != (binding.actor_id, binding.generation)
            || self.mailbox_actor != self.user
            || self.account != binding.account_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Constant space per user. No shared tenant table or retained query IDs.
pub struct UserSlots {
    tenant_id: i64,
    actor_id: ActorId,
    active: AtomicUsize,
}

impl UserSlots {
    pub fn new(tenant_id: i64, actor_id: ActorId) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            actor_id,
            active: AtomicUsize::new(0),
        })
    }
}

#[derive(Default)]
struct Progress {
    closed: Option<Denial>,
    last_now: i64,
}

pub struct Guard<'a> {
    binding: Binding,
    slots: &'a UserSlots,
    progress: Mutex<Progress>,
}

#[must_use = "hold the query slot through completion or cancellation"]
pub struct Permit<'a> {
    guard: &'a Guard<'a>,
    page: Page,
}

impl Permit<'_> {
    /// Check for an intervening abort before dispatch and before publication.
    pub fn page(&self) -> Result<Page, Denial> {
        let progress = self.guard.progress.lock().map_err(|_| Denial::Forbidden)?;
        if let Some(reason) = progress.closed {
            return Err(reason);
        }
        Ok(self.page)
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        // The counter publishes no other data. Each permit owns one increment.
        let _ = self
            .guard
            .slots
            .active
            .try_update(Relaxed, Relaxed, |n| n.checked_sub(1));
    }
}

impl<'a> Guard<'a> {
    pub fn new(binding: Binding, slots: &'a UserSlots) -> Result<Self, Denial> {
        if binding.tenant_id != slots.tenant_id
            || binding.actor_id != slots.actor_id
            || binding.generation == Generation(0)
        {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            slots,
            progress: Mutex::default(),
        })
    }

    /// Feed committed events even when no principals or clock are available.
    /// Only the first matching terminal observation closes this binding.
    pub fn observe(&self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let mut progress = self.progress.lock().map_err(|_| Denial::Forbidden)?;
        if let Some(reason) = progress.closed {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Unavailable => return Err(Denial::Forbidden),
            State::Revoked => Denial::Revoked,
            State::Expired => Denial::Expired,
        };
        progress.closed = Some(reason);
        Err(reason)
    }

    /// Use fresh sealed principals and the original arguments before any
    /// classifier can replace an out-of-range limit with a default.
    pub fn admit(
        &self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Live<'_>,
        args: &Value,
        now: i64,
    ) -> Result<Permit<'_>, Denial> {
        self.check(live, args, now, || Admission {
            domain: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account: mailbox.mailbox(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none()
                && mailbox.authority().can_read(),
        })
    }

    fn check(
        &self,
        live: Live<'_>,
        args: &Value,
        now: i64,
        admission: impl FnOnce() -> Admission,
    ) -> Result<Permit<'_>, Denial> {
        self.observe(live.binding, live.state)?;
        admission().require_direct_user(self.binding)?;

        // Serialize admission with observations, including an abort that
        // arrived while checking the principal. Only success advances time.
        let mut progress = self.progress.lock().map_err(|_| Denial::Forbidden)?;
        if let Some(reason) = progress.closed {
            return Err(reason);
        }
        if !(progress.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        live.policy.validate()?;
        let page = validate(live, args)?;
        self.slots
            .active
            .try_update(Relaxed, Relaxed, |n| {
                n.checked_add(1)
                    .filter(|&next| next <= live.policy.max_concurrent)
            })
            .map_err(|_| Denial::TooManyQueries)?;
        progress.last_now = now;
        Ok(Permit { guard: self, page })
    }
}

fn validate(live: Live<'_>, args: &Value) -> Result<Page, Denial> {
    let account = query::ReadableAccount {
        tenant_id: live.binding.tenant_id,
        account_id: live.binding.account_id.get(),
        readable_mailbox_ids: live.readable_mailbox_ids,
    };
    // Share the exact receivedAt/sentAt/size/subject/from comparator schema,
    // canonical account and tag checks, term limits and checked i32 decoding.
    let page =
        query::validate(account.tenant_id, Some(account), args).map_err(|err| match err {
            QueryError::Unavailable => Denial::Forbidden,
            QueryError::InvalidPosition | QueryError::InvalidLimit => Denial::InvalidWindow,
            QueryError::InvalidSort | QueryError::TooManySortKeys => Denial::InvalidSort,
            QueryError::FilterTooDeep => Denial::TooDeep,
            QueryError::TooManyClauses => Denial::TooManyNodes,
            _ => Denial::InvalidArguments,
        })?;
    // Anchor-relative pagination would bypass the absolute window bound.
    if ["anchor", "anchorOffset", "#anchor", "#anchorOffset"]
        .iter()
        .any(|key| args.get(*key).is_some())
    {
        return Err(Denial::InvalidWindow);
    }
    let end = page
        .position
        .checked_add(page.limit)
        .ok_or(Denial::InvalidWindow)?;
    if page.limit > live.policy.max_limit || end > live.policy.max_window {
        return Err(Denial::InvalidWindow);
    }
    if let Some(keys) = args.get("sort").and_then(Value::as_array) {
        if keys.len() > MAX_SORT_KEYS {
            return Err(Denial::InvalidSort);
        }
        if let [first, second] = keys.as_slice() {
            if first.get("property") == second.get("property") {
                return Err(Denial::InvalidSort);
            }
        }
    }
    if let Some(root) = args.get("filter").filter(|v| !v.is_null()) {
        check_filter(root, live.policy)?;
    }
    Ok(page)
}

// The shared validator has bounded all terms, fields and lists. Apply the
// live depth and node limits to the entire AST, counting even empty leaves.
fn check_filter(root: &Value, policy: Policy) -> Result<(), Denial> {
    let mut pending = Vec::new();
    pending
        .try_reserve(policy.max_nodes)
        .map_err(|_| Denial::Capacity)?;
    pending.push((root, 1usize));
    let mut nodes = 1usize;
    while let Some((node, depth)) = pending.pop() {
        let fields = node.as_object().ok_or(Denial::InvalidArguments)?;
        if let Some(children) = fields.get("conditions").and_then(Value::as_array) {
            let next = depth.checked_add(1).ok_or(Denial::TooDeep)?;
            if next > policy.max_depth {
                return Err(Denial::TooDeep);
            }
            nodes = nodes
                .checked_add(children.len())
                .ok_or(Denial::TooManyNodes)?;
            if nodes > policy.max_nodes {
                return Err(Denial::TooManyNodes);
            }
            pending.extend(children.iter().map(|child| (child, next)));
        } else if fields
            .values()
            .filter_map(Value::as_str)
            .any(|s| s.chars().any(|c| !c.is_ascii() && c.is_whitespace()))
        {
            return Err(Denial::InvalidArguments);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use Denial::*;

    const POLICY: Policy = Policy {
        max_depth: MAX_FILTER_DEPTH,
        max_nodes: MAX_FILTER_NODES,
        max_limit: MAX_LIMIT,
        max_window: MAX_WINDOW,
        max_concurrent: MAX_CONCURRENT,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            account_id: MailboxId::new(12).unwrap(),
            actor_id: ActorId::new(9).unwrap(),
            generation: Generation(2),
        }
    }

    fn slots() -> UserSlots {
        UserSlots::new(7, binding().actor_id).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            state: State::Active,
            policy: POLICY,
            readable_mailbox_ids: &[41, 42],
        }
    }

    fn actor(b: Binding) -> Admission {
        Admission {
            domain: Some(b.tenant_id),
            user: (b.actor_id, b.generation),
            mailbox_actor: (b.actor_id, b.generation),
            account: b.account_id,
            direct: true,
        }
    }

    fn args() -> Value {
        json!({"accountId":"12"})
    }

    fn query(args: &Value, policy: Policy) -> Result<Page, Denial> {
        let slots = slots();
        let guard = Guard::new(binding(), &slots)?;
        let permit = guard.check(Live { policy, ..live() }, args, 0, || actor(binding()))?;
        permit.page()
    }

    #[test]
    fn sealed_scope_and_direct_read_required_before_query_diagnostics() {
        let b = binding();
        let slots = slots();
        assert_eq!(UserSlots::new(0, b.actor_id).err(), Some(BindingMismatch));
        for bad in [
            Binding { tenant_id: 8, ..b },
            Binding {
                actor_id: ActorId::new(10).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(Guard::new(bad, &slots).err(), Some(BindingMismatch));
        }
        let guard = Guard::new(b, &slots).unwrap();
        let other = (ActorId::new(10).unwrap(), b.generation);
        for denied in [
            Admission {
                domain: None,
                ..actor(b)
            },
            Admission {
                domain: Some(8),
                ..actor(b)
            },
            Admission {
                direct: false,
                ..actor(b)
            },
            Admission {
                user: other,
                mailbox_actor: other,
                ..actor(b)
            },
            Admission {
                mailbox_actor: other,
                ..actor(b)
            },
            Admission {
                user: (b.actor_id, Generation(0)),
                ..actor(b)
            },
            Admission {
                mailbox_actor: (b.actor_id, Generation(3)),
                ..actor(b)
            },
            Admission {
                account: MailboxId::new(13).unwrap(),
                ..actor(b)
            },
        ] {
            assert_eq!(
                guard.check(live(), &Value::Null, 50, || denied).err(),
                Some(Forbidden)
            );
        }
        for bad in [
            json!({"accountId":"13"}),
            json!({"accountId":"012"}),
            json!({"accountId":"12","filter":{"operator":"OR","conditions":[
                {"inMailbox":"41"},{"inMailboxOtherThan":["42","43"]}
            ]}}),
        ] {
            assert_eq!(
                guard.check(live(), &bad, 50, || actor(b)).err(),
                Some(Forbidden)
            );
        }
        assert_eq!(slots.active.load(Relaxed), 0);
        assert!(guard.check(live(), &args(), 0, || actor(b)).is_ok());
    }

    #[test]
    fn sort_properties_are_exact_distinct_and_bounded() {
        let sorted = |sort: Value| query(&json!({"accountId":"12","sort":sort}), POLICY);
        for key in ["receivedAt", "sentAt", "size", "subject", "from"] {
            assert!(sorted(json!([{"property":key}])).is_ok());
            assert_eq!(
                sorted(json!([{"property":key},{"property":key,"isAscending":false}])),
                Err(InvalidSort)
            );
        }
        assert!(
            sorted(json!([{"property":"receivedAt","isAscending":false},{"property":"from"}]))
                .is_ok()
        );
        for sort in [
            json!([{"property":"subject"},{"property":"size"},{"property":"from"}]),
            json!([{"property":"receivedAt"},{"property":"sentAt\u{fe0f}"}]),
            json!([{"property":"Subject"}]),
            json!([{"property":"size","isAscending":1}]),
            json!([{"property":"subject","collation":"other"}]),
            json!([{"property":"hasKeyword"}]),
            json!([{"property":"to"}]),
            json!({}),
        ] {
            assert_eq!(sorted(sort), Err(InvalidSort));
        }
    }

    #[test]
    fn depth_counts_the_root_and_nodes_span_all_branches() {
        let filter = |f: Value, policy| query(&json!({"accountId":"12","filter":f}), policy);
        let mut node = json!({"subject":"ok","inMailbox":"41"});
        for _ in 1..MAX_FILTER_DEPTH {
            node = json!({"operator":"NOT","conditions":[node]});
        }
        assert!(filter(node.clone(), POLICY).is_ok());
        assert_eq!(
            filter(
                node.clone(),
                Policy {
                    max_depth: MAX_FILTER_DEPTH - 1,
                    ..POLICY
                }
            ),
            Err(TooDeep)
        );
        assert_eq!(
            filter(json!({"operator":"NOT","conditions":[node]}), POLICY),
            Err(TooDeep)
        );
        let tree = |leaves| {
            json!({"operator":"AND","conditions":[
                {}, {"operator":"OR","conditions":vec![json!({}); leaves]}
            ]})
        };
        assert!(filter(tree(MAX_FILTER_NODES - 3), POLICY).is_ok());
        assert_eq!(
            filter(tree(MAX_FILTER_NODES - 2), POLICY),
            Err(TooManyNodes)
        );
        let small = Policy {
            max_nodes: 5,
            ..POLICY
        };
        assert!(filter(tree(2), small).is_ok());
        assert_eq!(filter(tree(3), small), Err(TooManyNodes));
        assert_eq!(
            filter(json!({"operator":"AND","conditions":[]}), POLICY),
            Err(InvalidArguments)
        );
    }

    #[test]
    fn terms_and_addresses_never_appear_in_diagnostics() {
        for c in "\u{c}\u{85}\u{a0}\u{34f}\u{115f}\u{1160}\u{2007}\u{202e}\u{3164}\u{fe00}\u{fe0f}\u{ffa0}\u{e0100}\u{e01ef}".chars() {
            let request = json!({"accountId":"12","filter":{"operator":"NOT","conditions":[
                {"text":"private search","subject":format!("private{c}subject"),"from":"user@example.invalid"}
            ]}});
            let result = query(&request, POLICY);
            assert_eq!(format!("{result:?}"), "Err(InvalidArguments)");
        }
    }

    #[test]
    fn window_checks_defaults_absolute_end_overflow_and_numeric_types() {
        assert_eq!(
            query(&args(), POLICY),
            Ok(Page {
                position: 0,
                limit: 50
            })
        );
        let window = |position: Value, limit: Value| {
            query(
                &json!({"accountId":"12","position":position,"limit":limit}),
                POLICY,
            )
        };
        let last = MAX_WINDOW - MAX_LIMIT;
        assert_eq!(
            window(json!(last), json!(MAX_LIMIT)),
            Ok(Page {
                position: last,
                limit: MAX_LIMIT
            })
        );
        for bad in [
            json!(-1),
            json!(-0.0),
            json!(last + 1),
            json!(i32::MAX),
            json!(u64::MAX),
        ] {
            assert_eq!(window(bad, json!(MAX_LIMIT)), Err(InvalidWindow));
        }
        for bad in [
            json!(0),
            json!(-1),
            json!(MAX_LIMIT + 1),
            json!(1.5),
            json!(u64::MAX),
        ] {
            assert_eq!(window(json!(0), bad), Err(InvalidWindow));
        }
        for key in ["anchor", "#anchor", "anchorOffset", "#anchorOffset"] {
            assert_eq!(
                query(&json!({"accountId":"12",(key):"1"}), POLICY),
                Err(InvalidWindow)
            );
        }
        let small = Policy {
            max_limit: 10,
            max_window: 20,
            ..POLICY
        };
        assert_eq!(query(&args(), small), Err(InvalidWindow));
        assert_eq!(
            query(&json!({"accountId":"12","position":11,"limit":10}), small),
            Err(InvalidWindow)
        );
    }

    #[test]
    fn rejected_policies_and_clocks_do_not_charge_or_advance_time() {
        let slots = slots();
        let guard = Guard::new(binding(), &slots).unwrap();
        let check =
            |policy, now| guard.check(Live { policy, ..live() }, &args(), now, || actor(binding()));
        for value in [0, usize::MAX] {
            for policy in [
                Policy {
                    max_depth: value,
                    ..POLICY
                },
                Policy {
                    max_nodes: value,
                    ..POLICY
                },
                Policy {
                    max_concurrent: value,
                    ..POLICY
                },
            ] {
                assert_eq!(check(policy, 100).err(), Some(InvalidPolicy));
            }
        }
        for value in [0, i32::MAX] {
            for policy in [
                Policy {
                    max_window: value,
                    ..POLICY
                },
                Policy {
                    max_limit: value,
                    ..POLICY
                },
            ] {
                assert_eq!(check(policy, 100).err(), Some(InvalidPolicy));
            }
        }
        for now in [-1, i64::MAX] {
            assert_eq!(check(POLICY, now).err(), Some(InvalidClock));
        }
        assert_eq!(slots.active.load(Relaxed), 0);
        assert!(check(POLICY, 2).is_ok());
        assert_eq!(check(POLICY, 1).err(), Some(InvalidClock));
    }

    #[test]
    fn only_matching_terminal_evidence_aborts_even_before_auth_clock_and_policy() {
        let b = binding();
        let slots = slots();
        for (state, reason) in [(State::Revoked, Revoked), (State::Expired, Expired)] {
            let guard = Guard::new(b, &slots).unwrap();
            let foreign = [
                Binding { tenant_id: 8, ..b },
                Binding {
                    account_id: MailboxId::new(13).unwrap(),
                    ..b
                },
                Binding {
                    actor_id: ActorId::new(10).unwrap(),
                    ..b
                },
                Binding {
                    generation: Generation(3),
                    ..b
                },
            ];
            for other in foreign {
                assert_eq!(guard.observe(other, state), Err(BindingMismatch));
            }
            assert_eq!(guard.observe(b, State::Unavailable), Err(Forbidden));
            let running = guard.check(live(), &args(), 1, || actor(b)).unwrap();
            let stop = Live {
                state,
                policy: Policy {
                    max_nodes: 0,
                    ..POLICY
                },
                ..live()
            };
            assert_eq!(
                guard
                    .check(stop, &Value::Null, -1, || panic!(
                        "unexpected authorization"
                    ))
                    .err(),
                Some(reason)
            );
            assert_eq!(running.page(), Err(reason));
            assert_eq!(guard.observe(b, State::Unavailable), Err(reason));
            assert_eq!(guard.observe(b, State::Revoked), Err(reason));
            assert_eq!(
                guard.check(live(), &args(), -1, || actor(b)).err(),
                Some(reason)
            );
            assert_eq!(
                guard.check(live(), &args(), 2, || actor(b)).err(),
                Some(reason)
            );
            for other in foreign {
                assert_eq!(guard.observe(other, State::Active), Err(BindingMismatch));
            }
        }
        assert_eq!(slots.active.load(Relaxed), 0);
    }

    #[test]
    fn an_abort_during_authorization_wins_before_reservation() {
        let slots = slots();
        let guard = Guard::new(binding(), &slots).unwrap();
        let result = guard.check(live(), &args(), 0, || {
            assert_eq!(guard.observe(binding(), State::Revoked), Err(Revoked));
            actor(binding())
        });
        assert_eq!(result.err(), Some(Revoked));
        assert_eq!(slots.active.load(Relaxed), 0);
    }

    #[test]
    fn parallel_admissions_cannot_overbook_the_same_user() {
        let slots = slots();
        let guards: Vec<_> = (1..=8)
            .map(|generation| {
                let b = Binding {
                    generation: Generation(generation),
                    ..binding()
                };
                Guard::new(b, &slots).unwrap()
            })
            .collect();
        let start = std::sync::Barrier::new(guards.len());
        std::thread::scope(|scope| {
            let workers: Vec<_> = guards
                .iter()
                .map(|guard| {
                    let start = &start;
                    scope.spawn(move || {
                        let binding = guard.binding;
                        start.wait();
                        guard.check(Live { binding, ..live() }, &args(), 0, || actor(binding))
                    })
                })
                .collect();
            // Keep every successful permit alive until all requests have run.
            let results: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
            assert_eq!(results.iter().filter(|r| r.is_ok()).count(), MAX_CONCURRENT);
            assert_eq!(slots.active.load(Relaxed), MAX_CONCURRENT);
            for err in results.iter().filter_map(|r| r.as_ref().err()) {
                assert_eq!(*err, TooManyQueries);
            }
        });
        assert_eq!(slots.active.load(Relaxed), 0);
    }

    #[test]
    fn slot_follows_the_user_across_accounts_and_generations_and_releases_on_drop() {
        let slots = slots();
        let first = Guard::new(binding(), &slots).unwrap();
        let next = Binding {
            account_id: MailboxId::new(13).unwrap(),
            generation: Generation(3),
            ..binding()
        };
        let second = Guard::new(next, &slots).unwrap();
        let policy = Policy {
            max_concurrent: 1,
            ..POLICY
        };
        let start = |now| {
            second.check(
                Live {
                    binding: next,
                    policy,
                    ..live()
                },
                &json!({"accountId":"13"}),
                now,
                || actor(next),
            )
        };
        let running = first
            .check(Live { policy, ..live() }, &args(), 0, || actor(binding()))
            .unwrap();
        assert_eq!(start(10).err(), Some(TooManyQueries));
        let other = Binding {
            actor_id: ActorId::new(10).unwrap(),
            ..binding()
        };
        let separate = UserSlots::new(7, other.actor_id).unwrap();
        let guard = Guard::new(other, &separate).unwrap();
        assert!(guard
            .check(
                Live {
                    binding: other,
                    policy,
                    ..live()
                },
                &args(),
                0,
                || actor(other)
            )
            .is_ok());
        assert_eq!(first.observe(binding(), State::Expired), Err(Expired));
        assert_eq!(start(10).err(), Some(TooManyQueries));
        drop(running);
        assert!(start(1).is_ok());
        assert_eq!(slots.active.load(Relaxed), 0);
    }
}
