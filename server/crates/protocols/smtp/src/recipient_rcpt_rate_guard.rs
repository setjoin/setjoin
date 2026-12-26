//! Process-local RCPT TO limits. Keep one Session per connection and share
//! one RecipientRcptRateGuard across tenants. Restart loses window history.
//! Sample monotonic seconds under the guard lock. Release it for directory
//! I/O and any tarpit delay. Keep the listener's peer and wire limits.
//!
//! A charge is one newly accepted envelope address or one confirmed miss.
//! Repeating a miss always costs another probe. Sender and tenant charges
//! expire in a sliding window. Session charges last through RSET and DATA.
#![forbid(unsafe_code)]

use crate::inbound::loop_breaker::LoopBreaker;
pub use crate::rcpt_limit_window_guard::Lookup;
use crate::rcpt_limit_window_guard::{MAX_EVENTS, MAX_RECIPIENTS};
use std::collections::{HashMap, VecDeque};

pub const MAX_WINDOW_SECS: i64 = 86_400;
const MAX_MAILBOX_BYTES: usize = 254;

#[derive(Clone, Copy, Debug)]
pub struct Budget {
    /// Inclusive cap on valid and invalid recipients combined.
    pub total: usize,
    /// Start delaying denials on this miss, then refuse even known addresses.
    pub invalid_threshold: usize,
}

impl Budget {
    fn valid(self) -> bool {
        (1..=MAX_EVENTS).contains(&self.total) && (1..=self.total).contains(&self.invalid_threshold)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub per_session: Budget,
    /// Folded envelope sender within the routed tenant, across connections.
    pub per_sender: Budget,
    pub per_tenant: Budget,
    pub window_secs: i64,
    /// Global live charges. Each tenant must leave room for other tenants.
    pub capacity: usize,
}

/// Internal diagnostics. Use generic SMTP refusals and retry lookup outages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidPolicy,
    InvalidScope,
    InvalidTime,
    ClockRegression,
    InvalidMailbox,
    LookupFailed,
    UnknownRecipient,
    Duplicate,
    MessageLimit,
    SessionLimit,
    SenderLimit,
    TenantLimit,
    Capacity,
    /// Deny without further lookup. Apply ReceiveConnector::tarpit_delay
    /// outside the lock before replying. Probes cannot prolong the penalty.
    Tarpit,
}

// Bare ASCII dot-atoms only. LoopBreaker also accepts header wrappers and
// outer whitespace, so exclude those before using its mailbox checks.
type Mailbox = [u8; MAX_MAILBOX_BYTES];

fn mailbox(address: &str) -> Result<Mailbox, Rejection> {
    if address.len() > MAX_MAILBOX_BYTES
        || address.starts_with('<')
        || address.trim_ascii() != address
        || LoopBreaker::default().check(&[], address).is_err()
    {
        return Err(Rejection::InvalidMailbox);
    }
    let (_, host) = address.split_once('@').ok_or(Rejection::InvalidMailbox)?;
    // HTTPS uses url::Host::parse via reqwest's re-export. Label validation
    // above excludes URL delimiters. Reject IP literals and IDNA rewrites.
    if !reqwest::Url::parse(&format!("https://{host}"))
        .is_ok_and(|url| url.domain().is_some_and(|d| d.eq_ignore_ascii_case(host)))
    {
        return Err(Rejection::InvalidMailbox);
    }
    let mut key = [0; MAX_MAILBOX_BYTES];
    for (slot, byte) in key.iter_mut().zip(address.bytes()) {
        *slot = byte.to_ascii_lowercase();
    }
    Ok(key)
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
struct Counts {
    valid: usize,
    invalid: usize,
}

impl Counts {
    fn full(self, budget: Budget) -> Result<bool, Rejection> {
        let total = self
            .valid
            .checked_add(self.invalid)
            .ok_or(Rejection::Capacity)?;
        Ok(total >= budget.total)
    }

    fn adjusted(mut self, missing: bool, delta: isize) -> Result<Self, Rejection> {
        let count = if missing {
            &mut self.invalid
        } else {
            &mut self.valid
        };
        *count = count.checked_add_signed(delta).ok_or(Rejection::Capacity)?;
        Ok(self)
    }
}

#[derive(Default)]
pub struct Session {
    counts: Counts,
}

impl Session {
    /// Start only after successful MAIL FROM. Use the parsed bare sender or
    /// the empty string for the SMTP null reverse path. Drop on RSET or DATA.
    pub fn mail(&mut self, sender: &str) -> Result<Message<'_>, Rejection> {
        let sender = if sender.is_empty() {
            None
        } else {
            Some(mailbox(sender)?)
        };
        Ok(Message {
            session: self,
            sender,
            accepted: HashMap::new(),
        })
    }
}

pub struct Message<'a> {
    session: &'a mut Session,
    sender: Option<Mailbox>,
    accepted: HashMap<Mailbox, i64>,
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct Sender {
    tenant: i64,
    address: Option<Mailbox>,
}

struct Charge {
    expires_at: i64,
    sender: Sender,
    missing: bool,
}

struct Usage {
    session: Counts,
    sender: Counts,
    tenant: Counts,
}

impl Usage {
    fn tarpitted(&self, policy: Policy) -> bool {
        self.session.invalid >= policy.per_session.invalid_threshold
            || self.sender.invalid >= policy.per_sender.invalid_threshold
            || self.tenant.invalid >= policy.per_tenant.invalid_threshold
    }
}

struct Checked {
    recipient: Mailbox,
    sender: Sender,
    expires_at: i64,
    usage: Usage,
}

/// Each indexed sender and tenant has at least one live charge in the FIFO.
/// A tenant's total therefore also bounds its number of sender buckets.
pub struct RecipientRcptRateGuard {
    policy: Policy,
    last_seen: i64,
    charges: VecDeque<Charge>,
    senders: HashMap<Sender, Counts>,
    tenants: HashMap<i64, Counts>,
}

impl RecipientRcptRateGuard {
    pub fn new(policy: Policy) -> Result<Self, Rejection> {
        if !(1..=MAX_WINDOW_SECS).contains(&policy.window_secs)
            || !(2..=MAX_EVENTS).contains(&policy.capacity)
            || !policy.per_session.valid()
            || !policy.per_sender.valid()
            || !policy.per_tenant.valid()
            || policy.per_tenant.total >= policy.capacity
        {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(Self {
            policy,
            last_seen: 0,
            charges: VecDeque::new(),
            senders: HashMap::new(),
            tenants: HashMap::new(),
        })
    }

    fn expire(&mut self, now: i64) -> Result<(), Rejection> {
        while let Some(charge) = self.charges.front() {
            if charge.expires_at > now {
                break;
            }
            let key = &charge.sender;
            let sender = self.senders.get_mut(key).ok_or(Rejection::Capacity)?;
            let tenant = self
                .tenants
                .get_mut(&key.tenant)
                .ok_or(Rejection::Capacity)?;
            let next_sender = sender.adjusted(charge.missing, -1)?;
            let next_tenant = tenant.adjusted(charge.missing, -1)?;
            *sender = next_sender;
            *tenant = next_tenant;
            if next_sender == Counts::default() {
                self.senders.remove(key);
            }
            if next_tenant == Counts::default() {
                self.tenants.remove(&key.tenant);
            }
            self.charges.pop_front();
        }
        Ok(())
    }

    fn check(
        &mut self,
        message: &Message<'_>,
        tenant: i64,
        address: &str,
        now: i64,
    ) -> Result<Checked, Rejection> {
        if tenant <= 0 {
            return Err(Rejection::InvalidScope);
        }
        if now < 0 {
            return Err(Rejection::InvalidTime);
        }
        let expires_at = now
            .checked_add(self.policy.window_secs)
            .ok_or(Rejection::InvalidTime)?;
        if now < self.last_seen {
            return Err(Rejection::ClockRegression);
        }
        let recipient = mailbox(address)?;
        let previous = message.accepted.get(&recipient);
        if previous.is_some_and(|&owner| owner != tenant) {
            return Err(Rejection::InvalidScope);
        }

        self.last_seen = now;
        self.expire(now)?;
        let sender = Sender {
            tenant,
            address: message.sender,
        };
        let usage = Usage {
            session: message.session.counts,
            sender: self.senders.get(&sender).copied().unwrap_or_default(),
            tenant: self.tenants.get(&tenant).copied().unwrap_or_default(),
        };
        if usage.tarpitted(self.policy) {
            return Err(Rejection::Tarpit);
        }
        if previous.is_some() {
            return Err(Rejection::Duplicate);
        }
        if message.accepted.len() >= MAX_RECIPIENTS {
            return Err(Rejection::MessageLimit);
        }
        if usage.session.full(self.policy.per_session)? {
            return Err(Rejection::SessionLimit);
        }
        if usage.sender.full(self.policy.per_sender)? {
            return Err(Rejection::SenderLimit);
        }
        if usage.tenant.full(self.policy.per_tenant)? {
            return Err(Rejection::TenantLimit);
        }
        if self.charges.len() >= self.policy.capacity {
            return Err(Rejection::Capacity);
        }
        Ok(Checked {
            recipient,
            sender,
            expires_at,
            usage,
        })
    }

    /// Check before directory lookup using the positive tenant ID from
    /// trusted routing and the bare RCPT TO. Success reserves no capacity.
    pub fn preflight(
        &mut self,
        message: &Message<'_>,
        tenant: i64,
        address: &str,
        now: i64,
    ) -> Result<(), Rejection> {
        self.check(message, tenant, address, now).map(|_| ())
    }

    /// Recheck after trusted resolution of this exact address and tenant.
    /// Only Ok allows appending a recipient. Failed lookups never count as
    /// misses and must receive a temporary refusal.
    pub fn try_rcpt(
        &mut self,
        message: &mut Message<'_>,
        tenant: i64,
        address: &str,
        lookup: Lookup,
        now: i64,
    ) -> Result<(), Rejection> {
        let Checked {
            recipient,
            sender,
            expires_at,
            usage,
        } = self.check(message, tenant, address, now)?;
        let missing = match lookup {
            Lookup::Found => false,
            Lookup::Missing => true,
            Lookup::Failed => return Err(Rejection::LookupFailed),
        };
        let next = Usage {
            session: usage.session.adjusted(missing, 1)?,
            sender: usage.sender.adjusted(missing, 1)?,
            tenant: usage.tenant.adjusted(missing, 1)?,
        };
        // Complete all fallible arithmetic and reservations before charging.
        self.charges
            .try_reserve(1)
            .and_then(|()| {
                self.senders
                    .try_reserve(usize::from(usage.sender == Counts::default()))
            })
            .and_then(|()| {
                self.tenants
                    .try_reserve(usize::from(usage.tenant == Counts::default()))
            })
            .and_then(|()| message.accepted.try_reserve(usize::from(!missing)))
            .map_err(|_| Rejection::Capacity)?;

        self.charges.push_back(Charge {
            expires_at,
            sender,
            missing,
        });
        self.senders.insert(sender, next.sender);
        self.tenants.insert(tenant, next.tenant);
        message.session.counts = next.session;
        if missing {
            return Err(if next.tarpitted(self.policy) {
                Rejection::Tarpit
            } else {
                Rejection::UnknownRecipient
            });
        }
        message.accepted.insert(recipient, tenant);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Lookup::*;
    use Rejection::*;

    const FROM: &str = "Sender@example.test";
    const A: &str = "First.Last+tag@example.test";
    const B: &str = "b@example.test";
    const C: &str = "c@example.test";

    fn budget(total: usize, invalid_threshold: usize) -> Budget {
        Budget {
            total,
            invalid_threshold,
        }
    }

    fn policy() -> Policy {
        Policy {
            per_session: budget(4, 2),
            per_sender: budget(3, 2),
            per_tenant: budget(5, 3),
            window_secs: 60,
            capacity: 8,
        }
    }

    fn guard() -> RecipientRcptRateGuard {
        RecipientRcptRateGuard::new(policy()).unwrap()
    }

    #[test]
    fn policy_rejects_out_of_range_values_instead_of_clamping() {
        let invalid = |p| assert!(matches!(RecipientRcptRateGuard::new(p), Err(InvalidPolicy)));
        let p = policy();
        for bad in [
            budget(0, 0),
            budget(1, 0),
            budget(1, 2),
            budget(MAX_EVENTS + 1, 1),
        ] {
            invalid(Policy {
                per_session: bad,
                ..p
            });
            invalid(Policy {
                per_sender: bad,
                ..p
            });
            invalid(Policy {
                per_tenant: bad,
                ..p
            });
        }
        for capacity in [0, 1, p.per_tenant.total, MAX_EVENTS + 1, usize::MAX] {
            invalid(Policy { capacity, ..p });
        }
        for window_secs in [-1, 0, MAX_WINDOW_SECS + 1, i64::MAX] {
            invalid(Policy { window_secs, ..p });
        }
    }

    #[test]
    fn dedup_is_envelope_local_but_session_limit_survives_sender_and_tenant_changes() {
        let mut guard = guard();
        let mut session = Session::default();
        let mut mail = session.mail(FROM).unwrap();
        assert_eq!(guard.try_rcpt(&mut mail, 1, A, Found, 0), Ok(()));
        let alias = "first.LAST+TAG@EXAMPLE.TEST";
        assert_eq!(guard.preflight(&mail, 1, alias, 1), Err(Duplicate));
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, alias, Found, 1),
            Err(Duplicate)
        );
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, "first.last@example.test", Found, 1),
            Ok(())
        );
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, "firstlast+tag@example.test", Found, 1),
            Ok(())
        );

        let mut mail = session.mail(B).unwrap();
        assert_eq!(guard.try_rcpt(&mut mail, 2, alias, Found, 61), Ok(()));
        assert_eq!(
            guard.try_rcpt(&mut mail, 2, C, Missing, 62),
            Err(SessionLimit)
        );
        assert_eq!((session.counts.valid, session.counts.invalid), (4, 0));
        assert_eq!(guard.charges.len(), 1);
    }

    #[test]
    fn message_ceiling_survives_window_expiry_and_never_counts_misses() {
        let cap = budget(MAX_RECIPIENTS + 2, 2);
        let mut guard = RecipientRcptRateGuard::new(Policy {
            per_session: cap,
            per_sender: cap,
            per_tenant: cap,
            capacity: MAX_RECIPIENTS + 3,
            ..policy()
        })
        .unwrap();
        let mut session = Session::default();
        let mut mail = session.mail(FROM).unwrap();
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, A, Missing, 0),
            Err(UnknownRecipient)
        );
        for n in 0..MAX_RECIPIENTS {
            let address = format!("r{n}@example.test");
            assert_eq!(guard.try_rcpt(&mut mail, 1, &address, Found, 0), Ok(()));
        }
        assert_eq!(guard.preflight(&mail, 1, B, 60), Err(MessageLimit));
        assert!(guard.charges.is_empty());
        let mut next = session.mail(FROM).unwrap();
        assert_eq!(guard.try_rcpt(&mut next, 1, B, Found, 60), Ok(()));
        assert_eq!(guard.preflight(&next, 1, C, 60), Err(SessionLimit));
    }

    #[test]
    fn shared_sender_limit_rechecks_pending_lookup_and_expires_one_charge_at_a_time() {
        let mut guard = guard();
        let mut pending = Session::default();
        let mut pending = pending.mail("sENDER@EXAMPLE.TEST").unwrap();
        assert_eq!(guard.preflight(&pending, 1, B, 10), Ok(()));
        assert!(guard.charges.is_empty());
        let mut session = Session::default();
        let mut mail = session.mail(FROM).unwrap();
        assert_eq!(guard.try_rcpt(&mut mail, 1, A, Found, 10), Ok(()));
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, B, Missing, 11),
            Err(UnknownRecipient)
        );
        assert_eq!(guard.try_rcpt(&mut mail, 1, C, Found, 12), Ok(()));
        assert_eq!(
            guard.try_rcpt(&mut pending, 1, B, Found, 69),
            Err(SenderLimit)
        );
        assert!(pending.accepted.is_empty());
        assert_eq!(pending.session.counts.valid, 0);
        assert_eq!(guard.preflight(&pending, 2, B, 69), Ok(()));
        assert_eq!(guard.try_rcpt(&mut pending, 1, B, Found, 70), Ok(()));
        assert_eq!(guard.preflight(&pending, 1, A, 70), Err(SenderLimit));
        assert_eq!(guard.preflight(&pending, 1, A, 71), Ok(()));
        let counts = guard.tenants.get(&1).unwrap();
        assert_eq!((counts.valid, counts.invalid), (2, 0));
    }

    #[test]
    fn repeated_miss_tarpits_session_across_mail_and_sender_across_connections() {
        let mut guard = guard();
        let mut session = Session::default();
        let mut mail = session.mail("").unwrap();
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, A, Failed, 0),
            Err(LookupFailed)
        );
        assert!(guard.charges.is_empty());
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, A, Missing, 0),
            Err(UnknownRecipient)
        );
        assert_eq!(guard.try_rcpt(&mut mail, 1, A, Missing, 1), Err(Tarpit));
        assert!(mail.accepted.is_empty());
        assert_eq!((session.counts.valid, session.counts.invalid), (0, 2));
        let mut other = Session::default();
        let mut other = other.mail("").unwrap();
        assert_eq!(guard.preflight(&other, 1, B, 2), Err(Tarpit));
        assert_eq!(guard.try_rcpt(&mut other, 1, B, Found, 59), Err(Tarpit));
        assert_eq!(guard.charges.len(), 2);
        assert_eq!(guard.try_rcpt(&mut other, 1, B, Found, 60), Ok(()));
        assert_eq!(
            guard.preflight(&session.mail(FROM).unwrap(), 2, C, 61),
            Err(Tarpit)
        );
    }

    #[test]
    fn rotating_both_sender_and_session_cannot_evade_tenant_probe_limit() {
        let mut guard = guard();
        for (sender, expected) in [(FROM, UnknownRecipient), (B, UnknownRecipient), (C, Tarpit)] {
            let mut session = Session::default();
            let mut mail = session.mail(sender).unwrap();
            assert_eq!(guard.try_rcpt(&mut mail, 7, A, Missing, 0), Err(expected));
        }
        let mut session = Session::default();
        let mut mail = session.mail("").unwrap();
        assert_eq!(guard.preflight(&mail, 7, A, 1), Err(Tarpit));
        assert_eq!(guard.try_rcpt(&mut mail, 7, B, Found, 2), Err(Tarpit));
        assert_eq!(guard.try_rcpt(&mut mail, 8, B, Found, 2), Ok(()));
        assert_eq!(guard.preflight(&mail, 7, A, 60), Ok(()));
        assert!(!guard.tenants.contains_key(&7));
        assert_eq!(guard.senders.len(), 1);
    }

    #[test]
    fn tenant_churn_leaves_headroom_and_full_capacity_never_evicts_live_buckets() {
        let mut guard = guard();
        for n in 0..5 {
            let mut session = Session::default();
            let mut mail = session.mail(&format!("s{n}@example.test")).unwrap();
            assert_eq!(guard.try_rcpt(&mut mail, 1, A, Found, 0), Ok(()));
        }
        let mut session = Session::default();
        let mut mail = session.mail(FROM).unwrap();
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, B, Missing, 1),
            Err(TenantLimit)
        );
        for (tenant, address) in [(2, A), (3, B), (4, C)] {
            assert_eq!(guard.try_rcpt(&mut mail, tenant, address, Found, 1), Ok(()));
        }
        let mut fresh = Session::default();
        let mut fresh = fresh.mail("").unwrap();
        assert_eq!(guard.try_rcpt(&mut fresh, 5, A, Found, 59), Err(Capacity));
        assert_eq!(
            (
                guard.charges.len(),
                guard.senders.len(),
                guard.tenants.len()
            ),
            (8, 8, 4)
        );
        assert_eq!(guard.preflight(&fresh, 1, A, 59), Err(TenantLimit));
        assert_eq!(guard.preflight(&fresh, 5, A, 60), Ok(()));
        assert_eq!(guard.charges.len(), 3);
        assert_eq!(guard.preflight(&fresh, 5, A, 61), Ok(()));
        assert!(guard.charges.is_empty() && guard.senders.is_empty() && guard.tenants.is_empty());
    }

    #[test]
    fn invalid_scope_and_time_never_sweep_or_disclose_duplicates() {
        let mut guard = guard();
        let mut session = Session::default();
        let mut mail = session.mail(FROM).unwrap();
        assert_eq!(guard.try_rcpt(&mut mail, 1, A, Found, 10), Ok(()));
        for (tenant, now, expected) in [
            (0, 100, InvalidScope),
            (-1, 100, InvalidScope),
            (2, 100, InvalidScope),
            (1, -1, InvalidTime),
            (1, 9, ClockRegression),
            (1, i64::MAX - 59, InvalidTime),
            (1, i64::MAX, InvalidTime),
        ] {
            assert_eq!(
                guard.try_rcpt(&mut mail, tenant, A, Missing, now),
                Err(expected)
            );
            assert_eq!(
                (guard.last_seen, guard.charges.len(), mail.accepted.len()),
                (10, 1, 1)
            );
        }
        assert_eq!(guard.preflight(&mail, 1, A, 11), Err(Duplicate));
        assert_eq!(guard.preflight(&mail, 1, B, 10), Err(ClockRegression));
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, B, Found, i64::MAX - 60),
            Ok(())
        );
        assert_eq!(guard.charges.front().unwrap().expires_at, i64::MAX);
    }

    #[test]
    fn mailbox_rejections_do_not_leak_input_or_mutate_state() {
        let mut guard = guard();
        let mut session = Session::default();
        for bad in [
            "<>",
            "<a@example.test>",
            " a@example.test",
            "a@example.test ",
            "a..b@example.test",
            "a@b@c.test",
            "a@-b.test",
            "a@a..test",
            "a@%65xample.test",
            "a@xn--a.test",
            "a@0xc0000201",
            "a@0xc0.0.2.1",
            "a@192.0.2.1",
            "a@[::1]",
            "a@example.test\r\nRCPT TO:<>",
            "a\t@example.test",
            "a\0@example.test",
            "a\u{202e}@example.test",
            "a\u{200b}@example.test",
            "a\u{feff}@example.test",
            "a\u{00ad}@example.test",
            "a\u{034f}@example.test",
            "a\u{180e}@example.test",
            "a\u{2028}@example.test",
            "a\u{2029}@example.test",
            "a\u{e0061}@example.test",
            &format!("{}@example.test", "a".repeat(65)),
            &"a".repeat(255),
        ] {
            assert!(matches!(session.mail(bad), Err(InvalidMailbox)));
            let mut mail = session.mail(FROM).unwrap();
            let result = guard.try_rcpt(&mut mail, 1, bad, Missing, 500);
            assert_eq!(result, Err(InvalidMailbox));
            assert_eq!(format!("{result:?}"), "Err(InvalidMailbox)");
        }
        assert_eq!(guard.last_seen, 0);
        assert!(guard.charges.is_empty());
        let mut mail = session.mail(FROM).unwrap();
        assert_eq!(guard.preflight(&mail, 1, "", 0), Err(InvalidMailbox));
        assert_eq!(
            guard.try_rcpt(&mut mail, 1, "a@xn--bcher-kva.test", Found, 0),
            Ok(())
        );
    }
}
