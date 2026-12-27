//! Process-local admission for each personal `EmailSubmission/set` creation.
//! Share one guard across accounts and transports. Charge at admission, even
//! for deferred sends. Restarts lose history. The reducer still owns durable
//! submission, replay handling and the final live authorization check.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_smtp::inbound::loop_breaker::LoopBreaker;
use std::collections::{HashMap, VecDeque};

pub use setjoin_smtp::rcpt_limit_window_guard::MAX_RECIPIENTS;

pub const MAX_MESSAGE_BYTES: u64 = 150 * 1024 * 1024;
pub const MAX_WINDOW_SECS: i64 = 86_400;
/// The maxDelayedSend advertised by JMAP discovery.
pub const MAX_FUTURE_SECS: i64 = 31_536_000;
pub const MAX_EVENTS: usize = 16_384;

/// Account and tenant budgets apply to the same rolling window. Each
/// accepted creation costs one submission and its serialized bytes once,
/// independent of recipient count and the selected identity.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub window_secs: i64,
    pub recipients_per_message: usize,
    pub submissions_per_account: usize,
    pub bytes_per_account: u64,
    /// Each live account bucket costs at least one event. Reserve headroom
    /// for other tenants even if the sender rotates through accounts.
    pub events_per_tenant: usize,
    /// Zero permits immediate delivery only.
    pub max_future_secs: i64,
}

/// Internal diagnostics only. No identity, address or parser text is retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidLimits,
    Forbidden,
    InvalidTime,
    InvalidSchedule,
    InvalidRecipients,
    InvalidSize,
    RateLimit,
    ByteLimit,
    TenantLimit,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope<'a> {
    pub tenant_id: i64,
    pub account_id: i64,
    /// Exact Identity/get selector, including the primary or alias prefix.
    pub identity_id: &'a str,
}

/// Trusted, live directory row for one enabled identity. Never populate
/// this from the submission. Pass None on missing or ambiguous evidence.
#[derive(Clone, Copy)]
pub struct Identity<'a> {
    pub scope: Scope<'a>,
    pub owner_id: i64,
    pub address: &'a str,
    pub frozen: bool,
}

/// Use the single parsed From mailbox and the effective SMTP envelope,
/// including any Bcc and expanded recipients. All addresses are bare.
#[derive(Clone, Copy)]
pub struct Submission<'a> {
    pub scope: Scope<'a>,
    pub from: &'a str,
    pub mail_from: &'a str,
    pub rcpt_to: &'a [&'a str],
    /// Server-measured serialized size, including MIME and attachments.
    pub wire_bytes: u64,
    pub hold_for_secs: Option<i64>,
    pub send_at_unix: Option<i64>,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Account {
    tenant: i64,
    mailbox: i64,
}

#[derive(Clone, Copy, Default)]
struct Usage {
    submissions: usize,
    bytes: u64,
}

struct Event {
    account: Account,
    expires_at: i64,
    bytes: u64,
}

pub struct SubmissionRateGuard {
    limits: Limits,
    last_seen: i64,
    events: VecDeque<Event>,
    accounts: HashMap<Account, Usage>,
    tenants: HashMap<i64, usize>,
}

#[derive(Clone, Copy)]
struct Actor {
    account: Account,
    user_id: i64,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Actor {
    fn require_direct_user(self, live: Identity<'_>, scope: Scope<'_>) -> Result<(), Denial> {
        if self.guest
            || self.impersonated
            || self.agent
            || live.frozen
            || self.user_id <= 0
            || self.account.tenant <= 0
            || self.account.mailbox <= 0
            || self.user_id != live.owner_id
            || self.account.tenant != scope.tenant_id
            || self.account.mailbox != scope.account_id
            || !valid_identity(scope.identity_id, self.user_id)
            || live.scope != scope
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Identity/get emits i<user id> and a<alias id>. Reject retired selectors
// and alternate decimal spellings even in a malformed directory projection.
fn valid_identity(id: &str, owner: i64) -> bool {
    if id.len() > 20 {
        return false;
    }
    let Some(digits) = id.strip_prefix(['i', 'a']) else {
        return false;
    };
    !digits.starts_with('0')
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits
            .parse::<i64>()
            .is_ok_and(|n| id.starts_with('a') || n == owner)
}

fn valid_address(address: &str) -> bool {
    // Use SMTP's ASCII dot-atom and DNS labels, excluding its header-only
    // wrappers and whitespace. This also excludes controls and invisible text.
    if address.len() > setjoin_smtp::envelope_sender_size_guard::MAX_MAILBOX_BYTES
        || address.starts_with('<')
        || address.trim_ascii() != address
        || LoopBreaker::default().check(&[], address).is_err()
    {
        return false;
    }
    let Some((_, domain)) = address.split_once('@') else {
        return false;
    };
    domain.contains('.')
        && matches!(url::Host::parse(domain), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(domain))
}

impl Submission<'_> {
    fn schedule(self, now: i64, horizon: i64) -> Result<i64, Denial> {
        let send_at = match (self.hold_for_secs, self.send_at_unix) {
            (None, None) => now,
            (Some(delay), None) => now.checked_add(delay).ok_or(Denial::InvalidSchedule)?,
            (None, Some(at)) => at,
            (Some(_), Some(_)) => return Err(Denial::InvalidSchedule),
        };
        if !(now..=horizon).contains(&send_at) {
            return Err(Denial::InvalidSchedule);
        }
        Ok(send_at)
    }
}

impl SubmissionRateGuard {
    pub fn new(limits: Limits) -> Result<Self, Denial> {
        if !(1..=MAX_WINDOW_SECS).contains(&limits.window_secs)
            || !(1..=MAX_RECIPIENTS).contains(&limits.recipients_per_message)
            || !(1..MAX_EVENTS).contains(&limits.events_per_tenant)
            || !(1..=limits.events_per_tenant).contains(&limits.submissions_per_account)
            || !(0..=MAX_FUTURE_SECS).contains(&limits.max_future_secs)
        {
            return Err(Denial::InvalidLimits);
        }
        let max_bytes = u64::try_from(limits.submissions_per_account)
            .ok()
            .and_then(|count| count.checked_mul(MAX_MESSAGE_BYTES))
            .ok_or(Denial::InvalidLimits)?;
        if !(1..=max_bytes).contains(&limits.bytes_per_account) {
            return Err(Denial::InvalidLimits);
        }
        Ok(Self {
            limits,
            last_seen: 0,
            events: VecDeque::new(),
            accounts: HashMap::new(),
            tenants: HashMap::new(),
        })
    }

    /// Supply fresh principals and Unix seconds sampled under the guard's
    /// lock. Only success authorizes submission at the returned Unix time.
    /// Delegated sending has its own authorization and originator rules.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Option<Identity<'_>>,
        request: Submission<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        if user.generation().0 == 0
            || user.generation() != mailbox.generation()
            || user.user() != mailbox.actor()
            || !mailbox.authority().is_owner()
            || !mailbox.authority().can_submit()
        {
            return Err(Denial::Forbidden);
        }
        let actor = Actor {
            account: Account {
                tenant: user.domain_id().ok_or(Denial::Forbidden)?,
                mailbox: mailbox.mailbox().get(),
            },
            user_id: user.user().get(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
        };
        self.admit_for(actor, live, request, now)
    }

    fn admit_for(
        &mut self,
        actor: Actor,
        live: Option<Identity<'_>>,
        request: Submission<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        let live = live.ok_or(Denial::Forbidden)?;
        actor.require_direct_user(live, request.scope)?;
        // Fold ASCII case on both sides, including the local part. Equality
        // with a validated bare address also bounds both untrusted strings.
        if !valid_address(live.address)
            || !live.address.eq_ignore_ascii_case(request.from)
            || !live.address.eq_ignore_ascii_case(request.mail_from)
        {
            return Err(Denial::Forbidden);
        }
        if now < 0 || now < self.last_seen {
            return Err(Denial::InvalidTime);
        }
        let expires_at = now
            .checked_add(self.limits.window_secs)
            .ok_or(Denial::InvalidTime)?;
        let horizon = now
            .checked_add(self.limits.max_future_secs)
            .ok_or(Denial::InvalidTime)?;
        let send_at = request.schedule(now, horizon)?;
        if !(1..=MAX_MESSAGE_BYTES).contains(&request.wire_bytes) {
            return Err(Denial::InvalidSize);
        }
        // Count every envelope entry before any deduplication.
        if !(1..=self.limits.recipients_per_message).contains(&request.rcpt_to.len())
            || !request.rcpt_to.iter().all(|addr| valid_address(addr))
        {
            return Err(Denial::InvalidRecipients);
        }

        self.charge(
            Event {
                account: actor.account,
                expires_at,
                bytes: request.wire_bytes,
            },
            now,
        )?;
        Ok(send_at)
    }

    // Expiry order follows the shared nondecreasing clock and fixed window.
    // Retain precisely the charges in (now - window_secs, now].
    fn expire(&mut self, now: i64) -> Result<(), Denial> {
        while let Some(event) = self.events.front() {
            if event.expires_at > now {
                break;
            }
            let account = event.account;
            let usage = self.accounts.get_mut(&account).ok_or(Denial::Capacity)?;
            let tenant = self
                .tenants
                .get_mut(&account.tenant)
                .ok_or(Denial::Capacity)?;
            let submissions = usage.submissions.checked_sub(1).ok_or(Denial::Capacity)?;
            let bytes = usage
                .bytes
                .checked_sub(event.bytes)
                .ok_or(Denial::Capacity)?;
            let remaining = tenant.checked_sub(1).ok_or(Denial::Capacity)?;

            *usage = Usage { submissions, bytes };
            *tenant = remaining;
            if submissions == 0 {
                self.accounts.remove(&account);
            }
            if remaining == 0 {
                self.tenants.remove(&account.tenant);
            }
            self.events.pop_front();
        }
        Ok(())
    }

    fn charge(&mut self, event: Event, now: i64) -> Result<(), Denial> {
        // A valid observation fences clock rollback even on quota refusal.
        // Refusals never add charges, create keys, or extend expirations.
        self.last_seen = now;
        self.expire(now)?;
        let key = event.account;
        let current = self.accounts.get(&key).copied().unwrap_or_default();
        let submissions = current
            .submissions
            .checked_add(1)
            .filter(|&n| n <= self.limits.submissions_per_account)
            .ok_or(Denial::RateLimit)?;
        let bytes = current
            .bytes
            .checked_add(event.bytes)
            .filter(|&n| n <= self.limits.bytes_per_account)
            .ok_or(Denial::ByteLimit)?;
        let tenant = self.tenants.get(&key.tenant).copied().unwrap_or(0);
        let next = tenant
            .checked_add(1)
            .filter(|&n| n <= self.limits.events_per_tenant)
            .ok_or(Denial::TenantLimit)?;
        if self.events.len() >= MAX_EVENTS {
            return Err(Denial::Capacity);
        }
        self.events.try_reserve(1).map_err(|_| Denial::Capacity)?;
        if current.submissions == 0 {
            self.accounts.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        if tenant == 0 {
            self.tenants.try_reserve(1).map_err(|_| Denial::Capacity)?;
        }
        self.accounts.insert(key, Usage { submissions, bytes });
        self.tenants.insert(key.tenant, next);
        self.events.push_back(event);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        window_secs: 10,
        recipients_per_message: 2,
        submissions_per_account: 2,
        bytes_per_account: 100,
        events_per_tenant: 3,
        max_future_secs: 30,
    };
    const ACTOR: Actor = Actor {
        account: Account {
            tenant: 1,
            mailbox: 2,
        },
        user_id: 3,
        guest: false,
        impersonated: false,
        agent: false,
    };
    const SCOPE: Scope<'static> = Scope {
        tenant_id: 1,
        account_id: 2,
        identity_id: "i3",
    };
    const LIVE: Identity<'static> = Identity {
        scope: SCOPE,
        owner_id: 3,
        address: "User@Example.test",
        frozen: false,
    };
    const RCPT: &str = "recipient@example.test";
    const SEND: Submission<'static> = Submission {
        scope: SCOPE,
        from: "user@example.test",
        mail_from: "USER@EXAMPLE.TEST",
        rcpt_to: &[RCPT],
        wire_bytes: 50,
        hold_for_secs: None,
        send_at_unix: None,
    };

    fn guard() -> SubmissionRateGuard {
        SubmissionRateGuard::new(LIMITS).unwrap()
    }

    impl SubmissionRateGuard {
        fn send(&mut self, request: Submission<'_>, now: i64) -> Result<i64, Denial> {
            self.admit_for(ACTOR, Some(LIVE), request, now)
        }
    }

    #[test]
    fn rejects_out_of_range_policy_without_clamping() {
        for limits in [
            Limits {
                window_secs: 0,
                ..LIMITS
            },
            Limits {
                window_secs: MAX_WINDOW_SECS + 1,
                ..LIMITS
            },
            Limits {
                recipients_per_message: 0,
                ..LIMITS
            },
            Limits {
                recipients_per_message: MAX_RECIPIENTS + 1,
                ..LIMITS
            },
            Limits {
                submissions_per_account: 0,
                ..LIMITS
            },
            Limits {
                submissions_per_account: 4,
                ..LIMITS
            },
            Limits {
                bytes_per_account: 0,
                ..LIMITS
            },
            Limits {
                bytes_per_account: u64::MAX,
                ..LIMITS
            },
            Limits {
                events_per_tenant: MAX_EVENTS,
                ..LIMITS
            },
            Limits {
                max_future_secs: -1,
                ..LIMITS
            },
            Limits {
                max_future_secs: MAX_FUTURE_SECS + 1,
                ..LIMITS
            },
        ] {
            assert!(matches!(
                SubmissionRateGuard::new(limits),
                Err(Denial::InvalidLimits)
            ));
        }
    }

    #[test]
    fn access_denials_precede_clock_and_never_age_usage() {
        let mut guard = guard();
        assert_eq!(guard.send(SEND, 1), Ok(1));
        for now in [-1, 0, 11, i64::MAX] {
            for actor in [
                Actor {
                    guest: true,
                    ..ACTOR
                },
                Actor {
                    impersonated: true,
                    ..ACTOR
                },
                Actor {
                    agent: true,
                    ..ACTOR
                },
                Actor {
                    user_id: 4,
                    ..ACTOR
                },
                Actor {
                    account: Account {
                        tenant: 9,
                        mailbox: 2,
                    },
                    ..ACTOR
                },
                Actor {
                    account: Account {
                        tenant: 1,
                        mailbox: 9,
                    },
                    ..ACTOR
                },
            ] {
                assert_eq!(
                    guard.admit_for(actor, Some(LIVE), SEND, now),
                    Err(Denial::Forbidden)
                );
            }
            let frozen = Identity {
                frozen: true,
                ..LIVE
            };
            for live in [None, Some(frozen)] {
                assert_eq!(
                    guard.admit_for(ACTOR, live, SEND, now),
                    Err(Denial::Forbidden)
                );
            }
        }
        assert_eq!(guard.last_seen, 1);
        assert_eq!(guard.events.len(), 1);
    }

    #[test]
    fn binds_both_senders_to_exact_live_identity() {
        let mut guard = guard();
        for scope in [
            Scope {
                tenant_id: 2,
                ..SCOPE
            },
            Scope {
                account_id: 1,
                ..SCOPE
            },
            Scope {
                identity_id: "a3",
                ..SCOPE
            },
        ] {
            let request = Submission { scope, ..SEND };
            let other = Identity { scope, ..LIVE };
            assert_eq!(guard.send(request, 10), Err(Denial::Forbidden));
            assert_eq!(
                guard.admit_for(ACTOR, Some(other), SEND, 10),
                Err(Denial::Forbidden)
            );
        }
        for id in [
            "",
            "i4",
            "i03",
            "a0",
            "d3",
            "a+1",
            "a9223372036854775808",
            "a1\n",
        ] {
            let scope = Scope {
                identity_id: id,
                ..SCOPE
            };
            let live = Identity { scope, ..LIVE };
            let request = Submission { scope, ..SEND };
            assert_eq!(
                guard.admit_for(ACTOR, Some(live), request, 10),
                Err(Denial::Forbidden)
            );
        }
        for spoof in [
            "",
            "<>",
            "other@example.test",
            "user+tag@example.test",
            "user@example.test\r\n",
        ] {
            let header = Submission {
                from: spoof,
                ..SEND
            };
            let envelope = Submission {
                mail_from: spoof,
                ..SEND
            };
            assert_eq!(guard.send(header, 10), Err(Denial::Forbidden));
            assert_eq!(guard.send(envelope, 10), Err(Denial::Forbidden));
        }
        assert_eq!(guard.send(SEND, 0), Ok(0));
    }

    #[test]
    fn rejects_ambiguous_mailboxes_even_if_the_directory_agrees() {
        let mut guard = guard();
        for address in [
            "x..y@example.test",
            "x@xn--.test",
            "x@bad_label.test",
            "x@%65xample.test",
            "x@127.0.0.1",
            "x@@example.test",
            "<x@example.test>",
            " x@example.test",
            "x@example.test, y@example.test",
            "x@example.test\t",
            "x@\u{0085}example.test",
            "x\u{202e}@example.test",
            "x\u{034f}@example.test",
            "x\u{115f}@example.test",
            "x\u{1160}@example.test",
            "x\u{3164}@example.test",
            "x\u{ffa0}@example.test",
            "x\u{fe00}@example.test",
            "x\u{fe0f}@example.test",
            "x\u{e0100}@example.test",
            "x\u{e0fff}@example.test",
        ] {
            let live = Identity { address, ..LIVE };
            let spoof = Submission {
                from: address,
                mail_from: address,
                ..SEND
            };
            assert_eq!(
                guard.admit_for(ACTOR, Some(live), spoof, 1),
                Err(Denial::Forbidden)
            );
            let bad = Submission {
                rcpt_to: &[RCPT, address],
                ..SEND
            };
            assert_eq!(guard.send(bad, 1), Err(Denial::InvalidRecipients));
        }
        assert!(guard.events.is_empty());
    }

    #[test]
    fn decisions_do_not_echo_addresses_or_directory_details() {
        let mut guard = guard();
        let spoof = Submission { from: RCPT, ..SEND };
        let invalid = Submission {
            rcpt_to: &["private@bad_host.test"],
            ..SEND
        };
        assert_eq!(format!("{:?}", guard.send(spoof, 1)), "Err(Forbidden)");
        assert_eq!(
            format!("{:?}", guard.send(invalid, 1)),
            "Err(InvalidRecipients)"
        );
        assert_eq!(format!("{:?}", guard.send(SEND, 1)), "Ok(1)");
    }

    #[test]
    fn fan_out_counts_duplicates_and_size_is_bounded() {
        let mut guard = guard();
        for rcpt_to in [&[][..], &[RCPT, RCPT, RCPT]] {
            let request = Submission { rcpt_to, ..SEND };
            assert_eq!(guard.send(request, 10), Err(Denial::InvalidRecipients));
        }
        for wire_bytes in [0, MAX_MESSAGE_BYTES + 1, u64::MAX] {
            let request = Submission { wire_bytes, ..SEND };
            assert_eq!(guard.send(request, 10), Err(Denial::InvalidSize));
        }
        let request = Submission {
            rcpt_to: &[RCPT, RCPT],
            ..SEND
        };
        assert_eq!(guard.send(request, 0), Ok(0));
    }

    #[test]
    fn rejects_past_conflicting_and_overflowing_schedules_without_charging() {
        let mut guard = guard();
        for now in [-1, i64::MAX, i64::MAX - LIMITS.window_secs] {
            assert_eq!(guard.send(SEND, now), Err(Denial::InvalidTime));
        }
        for (hold_for_secs, send_at_unix) in [
            (Some(0), Some(10)),
            (Some(-1), None),
            (None, Some(9)),
            (Some(31), None),
            (None, Some(41)),
            (Some(i64::MAX), None),
        ] {
            let request = Submission {
                hold_for_secs,
                send_at_unix,
                ..SEND
            };
            assert_eq!(guard.send(request, 10), Err(Denial::InvalidSchedule));
        }
        assert!(guard.accounts.is_empty());
        assert!(guard.tenants.is_empty());
        assert_eq!(guard.last_seen, 0);
        let held = Submission {
            hold_for_secs: Some(30),
            ..SEND
        };
        let timed = Submission {
            send_at_unix: Some(40),
            ..SEND
        };
        assert_eq!(guard.send(held, 10), Ok(40));
        assert_eq!(guard.send(timed, 10), Ok(40));
        assert_eq!(guard.send(SEND, 10), Err(Denial::RateLimit));
    }

    #[test]
    fn zero_horizon_permits_only_immediate_sends() {
        let mut guard = SubmissionRateGuard::new(Limits {
            max_future_secs: 0,
            ..LIMITS
        })
        .unwrap();
        let future = Submission {
            hold_for_secs: Some(1),
            ..SEND
        };
        assert_eq!(guard.send(future, 0), Err(Denial::InvalidSchedule));
        let now = Submission {
            send_at_unix: Some(0),
            ..SEND
        };
        assert_eq!(guard.send(now, 0), Ok(0));
        let immediate = Submission {
            hold_for_secs: Some(0),
            ..SEND
        };
        assert_eq!(guard.send(immediate, 0), Ok(0));
    }

    #[test]
    fn aliases_share_rolling_counts_and_bytes_without_refunding_live_events() {
        let mut guard = guard();
        let scope = Scope {
            identity_id: "a42",
            ..SCOPE
        };
        let address = "alternate@example.test";
        let alias = Identity {
            scope,
            address,
            ..LIVE
        };
        let request = Submission {
            scope,
            from: address,
            mail_from: address,
            ..SEND
        };
        let larger = Submission {
            wire_bytes: 51,
            ..request
        };
        assert_eq!(guard.send(SEND, 5), Ok(5));
        assert_eq!(
            guard.admit_for(ACTOR, Some(alias), larger, 10),
            Err(Denial::ByteLimit)
        );
        assert_eq!(guard.send(SEND, 9), Err(Denial::InvalidTime));
        assert_eq!(guard.admit_for(ACTOR, Some(alias), request, 10), Ok(10));
        assert_eq!(guard.send(SEND, 14), Err(Denial::RateLimit));
        assert_eq!(
            guard.admit_for(ACTOR, Some(alias), larger, 15),
            Err(Denial::ByteLimit)
        );
        assert_eq!(guard.send(SEND, 15), Ok(15));
        assert_eq!(guard.send(SEND, 19), Err(Denial::RateLimit));
        assert_eq!(guard.send(SEND, 20), Ok(20));
    }

    #[test]
    fn tenant_cap_resists_account_churn_and_expires_idle_keys() {
        let mut guard = guard();
        let mut submit = |tenant, mailbox, now| {
            let account = Account { tenant, mailbox };
            let actor = Actor { account, ..ACTOR };
            let scope = Scope {
                tenant_id: tenant,
                account_id: mailbox,
                ..SCOPE
            };
            let live = Identity { scope, ..LIVE };
            guard.admit_for(actor, Some(live), Submission { scope, ..SEND }, now)
        };
        for mailbox in 1..=3 {
            assert_eq!(submit(1, mailbox, 0), Ok(0));
        }
        assert_eq!(submit(1, 4, 1), Err(Denial::TenantLimit));
        assert_eq!(submit(2, 1, 1), Ok(1));
        assert_eq!(submit(2, 1, 1), Ok(1));
        assert_eq!(submit(1, 4, 10), Ok(10));
        assert_eq!(guard.events.len(), 3);
        assert_eq!(guard.accounts.len(), 2);
        assert_eq!(guard.tenants.len(), 2);
        assert_eq!(guard.send(SEND, 20), Ok(20));
        assert_eq!(guard.accounts.len(), 1);
        assert_eq!(guard.tenants.len(), 1);
    }

    #[test]
    fn global_capacity_never_evicts_live_charges() {
        let mut guard = guard();
        for tenant in 1..=i64::try_from(MAX_EVENTS).unwrap() {
            let account = Account { tenant, mailbox: 2 };
            guard
                .charge(
                    Event {
                        account,
                        expires_at: 10,
                        bytes: 1,
                    },
                    0,
                )
                .unwrap();
        }
        assert_eq!(guard.send(SEND, 9), Err(Denial::Capacity));
        assert_eq!(guard.events.len(), MAX_EVENTS);
        assert_eq!(guard.send(SEND, 10), Ok(10));
        assert_eq!(guard.events.len(), 1);
        assert_eq!(guard.accounts.len(), 1);
        assert_eq!(guard.tenants.len(), 1);
    }
}
