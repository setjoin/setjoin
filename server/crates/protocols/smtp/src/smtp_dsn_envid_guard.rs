//! RFC 3461 admission for one proposed notification. Keep one guard per
//! connection and share its tenant budget across connections and generations.
//! Charge once after the planner's recipient, loop and replay checks, before
//! generation. Suppress on any error. Send only to the verified reverse path
//! with MAIL FROM:<>. ENVID and ORCPT are opaque metadata, never routing input.
//! The caller owns coordination across processes and restarts.
#![forbid(unsafe_code)]

pub use crate::bounce_dsn_rate_guard::{MAX_EVENTS, MAX_WINDOW_SECS};
use crate::dsn_policy_gate::{self, Context, DsnPolicyGate, Receipt, Suppression};
use crate::envelope_sender_size_guard::MAX_MAILBOX_BYTES;
use setjoin_contracts::ids::Generation;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};

/// Trusted listener identity. Never derive this from SMTP parameters.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub conn_id: u64,
    pub generation: Generation,
}

/// Counts cover (now - window_secs, now]. The live policy can tighten
/// either count. The expiry window is fixed for the life of the budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub window_secs: i64,
    pub per_sender: usize,
    /// Also bounds the number of distinct sender buckets.
    pub per_tenant: usize,
}

impl Policy {
    fn validate(self) -> Result<(), Error> {
        // One sender must leave room for another.
        if !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
            || !(2..=MAX_EVENTS).contains(&self.per_tenant)
            || !(1..self.per_tenant).contains(&self.per_sender)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub aborted: bool,
    pub revoked: bool,
    pub policy: Policy,
}

/// Internal reasons only. Never echo envelope data or quota state to peers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    Aborted,
    Revoked,
    InvalidPolicy,
    InvalidTime,
    ClockRegression,
    Parameters(dsn_policy_gate::Error),
    InvalidEnvid,
    InvalidOrcpt,
    Suppressed(Suppression),
    SenderLimit,
    TenantLimit,
    Capacity,
    Unavailable,
}

pub struct TenantBudget {
    tenant_id: i64,
    ceiling: Policy,
    ledger: Mutex<Ledger>,
}

impl TenantBudget {
    pub fn new(tenant_id: i64, ceiling: Policy) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::InvalidBinding);
        }
        ceiling.validate()?;
        Ok(Self {
            tenant_id,
            ceiling,
            ledger: Mutex::default(),
        })
    }
}

pub struct SmtpDsnEnvidGuard {
    binding: Binding,
    budget: Arc<TenantBudget>,
    terminal: Option<Error>,
}

impl fmt::Debug for SmtpDsnEnvidGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SmtpDsnEnvidGuard([redacted])")
    }
}

impl SmtpDsnEnvidGuard {
    pub fn new(binding: Binding, budget: Arc<TenantBudget>) -> Result<Self, Error> {
        if binding.tenant_id != budget.tenant_id
            || binding.conn_id == 0
            || binding.generation == Generation(0)
        {
            return Err(Error::InvalidBinding);
        }
        Ok(Self {
            binding,
            budget,
            terminal: None,
        })
    }

    /// Also call between attempts, even without a usable clock or policy.
    /// The first matching terminal reason persists for this connection only.
    pub fn observe(&mut self, live: Live) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if live.revoked {
            self.terminal = Some(Error::Revoked);
        } else if live.aborted {
            self.terminal = Some(Error::Aborted);
        }
        self.terminal.map_or(Ok(()), Err)
    }

    /// Pass the original DSN-only MAIL and RCPT tails without surrounding
    /// spaces or CRLF, and trusted evidence from that same delivery record.
    /// Use nondecreasing seconds across the tenant. Ok charges one report
    /// and grants no permission to include a message body.
    pub fn try_acquire(
        &mut self,
        live: Live,
        context: Context<'_>,
        mail: &str,
        rcpt: &str,
        now: i64,
    ) -> Result<(), Error> {
        self.observe(live)?;
        let policy = live.policy;
        policy.validate()?;
        let ceiling = self.budget.ceiling;
        if policy.window_secs != ceiling.window_secs
            || policy.per_sender > ceiling.per_sender
            || policy.per_tenant > ceiling.per_tenant
        {
            return Err(Error::InvalidPolicy);
        }
        if now < 0 {
            return Err(Error::InvalidTime);
        }
        let expires_at = now
            .checked_add(policy.window_secs)
            .ok_or(Error::InvalidTime)?;
        check_parameters(context, mail, rcpt)?;
        let sender = sender_key(self.binding.tenant_id, context.original_sender);
        let mut ledger = self.budget.ledger.lock().map_err(|_| Error::Unavailable)?;
        ledger.charge(policy, sender, now, expires_at)
    }
}

fn check_parameters(context: Context<'_>, mail: &str, rcpt: &str) -> Result<(), Error> {
    // The shared gate bounds both tails, validates the sender, rejects
    // duplicate/misplaced fields and enforces NOTIFY, uppercase +HH escapes
    // and the 100/500 wire-octet limits (including ORCPT's address type).
    let receipt = DsnPolicyGate::default()
        .evaluate(context, mail, rcpt)
        .map_err(Error::Parameters)?;
    // Split only validated wire text. Decoded delimiters cannot add fields.
    for field in mail.split(' ').chain(rcpt.split(' ')) {
        if let Some((key, value)) = field.split_once('=') {
            if key.eq_ignore_ascii_case("ENVID") {
                check_decoded(value, Error::InvalidEnvid)?;
            } else if key.eq_ignore_ascii_case("ORCPT") {
                let (_, address) = value.split_once(';').ok_or(Error::InvalidOrcpt)?;
                check_decoded(address, Error::InvalidOrcpt)?;
            }
        }
    }
    match receipt {
        Receipt::Suppressed(reason) => Err(Error::Suppressed(reason)),
        Receipt::Headers(_) | Receipt::Full => Ok(()),
    }
}

// Inspect a single decode without rewriting or retaining the wire value.
fn check_decoded(value: &str, invalid: Error) -> Result<(), Error> {
    let mut decoded = [0; 500];
    let mut used = 0usize;
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        let octet = if byte == b'+' {
            let pair = [bytes.next().ok_or(invalid)?, bytes.next().ok_or(invalid)?];
            let hex = std::str::from_utf8(&pair).map_err(|_| invalid)?;
            u8::from_str_radix(hex, 16).map_err(|_| invalid)?
        } else {
            byte
        };
        *decoded.get_mut(used).ok_or(invalid)? = octet;
        used = used.checked_add(1).ok_or(invalid)?;
    }
    let text = std::str::from_utf8(decoded.get(..used).ok_or(invalid)?).map_err(|_| invalid)?;
    if text.is_empty() || text.chars().any(forbidden) {
        return Err(invalid);
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

type SenderKey = [u8; 32];

// Only the gate's verified, bounded ASCII reverse path reaches this point.
// Fold both parts for quota purposes only. No address text enters the ledger.
fn sender_key(tenant_id: i64, sender: &str) -> SenderKey {
    let mut folded = [0; MAX_MAILBOX_BYTES];
    for (slot, byte) in folded.iter_mut().zip(sender.bytes()) {
        *slot = byte.to_ascii_lowercase();
    }
    Sha256::new()
        .chain_update(tenant_id.to_be_bytes())
        .chain_update(folded)
        .finalize()
        .into()
}

#[derive(Default)]
struct Ledger {
    last_now: i64,
    events: VecDeque<(i64, SenderKey)>,
    counts: HashMap<SenderKey, usize>,
}

impl Ledger {
    fn charge(
        &mut self,
        policy: Policy,
        sender: SenderKey,
        now: i64,
        expires_at: i64,
    ) -> Result<(), Error> {
        if now < self.last_now {
            return Err(Error::ClockRegression);
        }
        // The fixed window keeps deadlines ordered. Even quota refusals
        // fence rollback after expiry, but never refresh a sender's debt.
        self.last_now = now;
        while let Some((deadline, key)) = self.events.front() {
            if *deadline > now {
                break;
            }
            let count = self.counts.get_mut(key).ok_or(Error::Unavailable)?;
            *count = count.checked_sub(1).ok_or(Error::Unavailable)?;
            if *count == 0 {
                self.counts.remove(key);
            }
            self.events.pop_front();
        }
        let count = self.counts.get(&sender).copied().unwrap_or(0);
        if count >= policy.per_sender {
            return Err(Error::SenderLimit);
        }
        if self.events.len() >= policy.per_tenant {
            return Err(Error::TenantLimit);
        }
        let next = count.checked_add(1).ok_or(Error::Capacity)?;
        self.events.try_reserve(1).map_err(|_| Error::Capacity)?;
        if let Some(current) = self.counts.get_mut(&sender) {
            *current = next;
        } else {
            self.counts.try_reserve(1).map_err(|_| Error::Capacity)?;
            self.counts.insert(sender, next);
        }
        self.events.push_back((expires_at, sender));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsn_delivery_status::{Action, Origin};
    use proptest::{prelude::*, test_runner::RngSeed};
    use std::fmt::Write;

    const LIVE: Live = Live {
        binding: Binding {
            tenant_id: 17,
            conn_id: 987654321,
            generation: Generation(3),
        },
        aborted: false,
        revoked: false,
        policy: Policy {
            window_secs: 10,
            per_sender: 2,
            per_tenant: 3,
        },
    };
    const FAILURE: Context<'static> = Context {
        origin: Origin::AcceptedVerifiedSender,
        original_sender: "Sender@Example.test",
        message_bytes: 128,
        bulk: false,
        action: Action::Failed,
    };

    fn guard() -> SmtpDsnEnvidGuard {
        let budget = TenantBudget::new(LIVE.binding.tenant_id, LIVE.policy).unwrap();
        SmtpDsnEnvidGuard::new(LIVE.binding, Arc::new(budget)).unwrap()
    }

    #[test]
    fn wire_limits_include_escapes_and_address_type() {
        let mail = format!("ret=HDRS EnViD=x{}", "+2B".repeat(33));
        let rcpt = format!("NOTIFY=failure orcpt=rfc822;ab{}@test", "+3D".repeat(162));
        assert_eq!(mail.len(), "ret=HDRS EnViD=".len() + 100);
        assert_eq!(rcpt.len(), "NOTIFY=failure orcpt=".len() + 500);
        assert_eq!(check_parameters(FAILURE, &mail, &rcpt), Ok(()));
        assert!(check_parameters(FAILURE, &format!("{mail}x"), &rcpt).is_err());
        assert!(check_parameters(FAILURE, &mail, &format!("{rcpt}x")).is_err());
        // An encoded plus followed by digits stays literal after one decode.
        assert_eq!(
            check_parameters(FAILURE, "ENVID=Ab+2B0D+20+C3+A9", "ORCPT=x;NOTIFY+3DNEVER"),
            Ok(())
        );
    }

    fn reject_both(value: &str) {
        assert!(check_parameters(FAILURE, &format!("ENVID={value}"), "").is_err());
        assert!(check_parameters(FAILURE, "", &format!("ORCPT=rfc822;{value}")).is_err());
    }

    #[test]
    fn strict_xtext_and_utf8_for_both_fields() {
        for bad in [
            "",
            "+",
            "a+A",
            "+G0",
            "+0g",
            "+2b",
            "++1",
            "+3d",
            "a=b",
            "a b",
            "é",
            "+FF",
            "+C0+AF",
            "+E2",
            "+ED+A0+80",
            "+0D+0A",
            "x\r\ny",
        ] {
            reject_both(bad);
        }
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}',
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{180e}',
                '\u{3000}',
                '\u{3164}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e0001}',
            ])
            .chain('\u{2000}'..='\u{200f}')
            .chain('\u{2028}'..='\u{202f}')
            .chain('\u{2060}'..='\u{206f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            let raw = format!("a{c}b");
            reject_both(&raw);
            let mut encoded = String::new();
            for byte in raw.bytes() {
                write!(encoded, "+{byte:02X}").unwrap();
            }
            reject_both(&encoded);
        }
    }

    #[test]
    fn notify_is_unique_exclusive_and_event_specific() {
        for mail in ["ENVID=a envid=b", "NOTIFY=FAILURE", "ORCPT=x;y"] {
            assert_eq!(
                check_parameters(FAILURE, mail, "NOTIFY=NEVER"),
                Err(Error::Parameters(
                    dsn_policy_gate::Error::InvalidMailParameters
                ))
            );
        }
        for rcpt in [
            "ENVID=bad",
            "ORCPT=missing",
            "ORCPT=;x",
            "ORCPT=a@b;x",
            "ORCPT=x;",
            "ORCPT=x;a orcpt=x;b",
            "NOTIFY=",
            "NOTIFY=FAILURE,",
            "NOTIFY=,FAILURE",
            "NOTIFY=DELAY,,FAILURE",
            "NOTIFY=OTHER",
            "NOTIFY=SUCCESS,success",
            "NOTIFY=FAILURE notify=DELAY",
            "NOTIFY=never,NEVER",
            "NOTIFY=NEVER,SUCCESS",
            "NOTIFY=FAILURE,never",
            "NOTIFY=DeLaY,NEVER",
            "NOTIFY=FAILURE, DELAY",
        ] {
            assert_eq!(
                check_parameters(FAILURE, "", rcpt),
                Err(Error::Parameters(
                    dsn_policy_gate::Error::InvalidRcptParameters
                ))
            );
        }
        for (action, token) in [
            (Action::Failed, "failure"),
            (Action::Delayed, "Delay"),
            (Action::Delivered, "SUCCESS"),
        ] {
            let context = Context { action, ..FAILURE };
            assert_eq!(
                check_parameters(context, "", &format!("notify={token}")),
                Ok(())
            );
            assert_eq!(
                check_parameters(context, "", "NOTIFY=delay,Success,FAILURE"),
                Ok(())
            );
            assert_eq!(
                check_parameters(context, "", "notify=Never"),
                Err(Error::Suppressed(Suppression::Never))
            );
            assert_eq!(
                check_parameters(context, "", "").is_ok(),
                action == Action::Failed
            );
        }
    }

    #[test]
    fn malformed_and_suppressed_requests_cannot_spend_or_expire_quota() {
        let mut g = guard();
        assert_eq!(g.try_acquire(LIVE, FAILURE, "", "", 0), Ok(()));
        for original_sender in [
            "",
            "<>",
            "s@127.1",
            "s@0x7f.0x1",
            "s@bad..test",
            "s\u{c}@example.test",
        ] {
            let context = Context {
                original_sender,
                ..FAILURE
            };
            assert!(g.try_acquire(LIVE, context, "", "", 100).is_err());
        }
        let unverified = Context {
            origin: Origin::Unverified,
            ..FAILURE
        };
        assert_eq!(
            g.try_acquire(LIVE, unverified, "", "", 100),
            Err(Error::Suppressed(Suppression::UnverifiedSender))
        );
        assert_eq!(
            g.try_acquire(LIVE, FAILURE, "ENVID=+C2+A0", "NOTIFY=NEVER", 100),
            Err(Error::InvalidEnvid)
        );
        assert_eq!(
            g.try_acquire(LIVE, FAILURE, "", "ORCPT=x;+EF+BB+BF", 100),
            Err(Error::InvalidOrcpt)
        );
        assert_eq!(
            g.try_acquire(LIVE, FAILURE, "", "NOTIFY=NEVER", 100),
            Err(Error::Suppressed(Suppression::Never))
        );
        assert_eq!(g.try_acquire(LIVE, FAILURE, "", "", 1), Ok(()));
        assert_eq!(
            g.try_acquire(LIVE, FAILURE, "", "", 1),
            Err(Error::SenderLimit)
        );
    }

    #[test]
    fn binding_precedes_new_and_existing_terminal_evidence() {
        assert_eq!(
            TenantBudget::new(0, LIVE.policy).err(),
            Some(Error::InvalidBinding)
        );
        let mut g = guard();
        let base = LIVE.binding;
        for binding in [
            Binding {
                tenant_id: 0,
                ..base
            },
            Binding {
                tenant_id: 18,
                ..base
            },
            Binding { conn_id: 0, ..base },
            Binding {
                generation: Generation(0),
                ..base
            },
        ] {
            assert_eq!(
                SmtpDsnEnvidGuard::new(binding, g.budget.clone()).err(),
                Some(Error::InvalidBinding)
            );
        }
        for binding in [
            Binding {
                tenant_id: 18,
                ..base
            },
            Binding {
                conn_id: 42,
                ..base
            },
            Binding {
                generation: Generation(4),
                ..base
            },
        ] {
            let foreign = Live {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(g.observe(foreign), Err(Error::InvalidBinding));
        }
        assert_eq!(g.observe(LIVE), Ok(()));
        assert_eq!(
            g.observe(Live {
                aborted: true,
                ..LIVE
            }),
            Err(Error::Aborted)
        );
        let foreign = Live {
            binding: Binding {
                conn_id: 42,
                ..base
            },
            ..LIVE
        };
        assert_eq!(
            g.try_acquire(foreign, FAILURE, "", "", -1),
            Err(Error::InvalidBinding)
        );
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..LIVE
            }),
            Err(Error::Aborted)
        );
        assert_eq!(g.try_acquire(LIVE, FAILURE, "", "", 1), Err(Error::Aborted));
        let mut other = SmtpDsnEnvidGuard::new(foreign.binding, g.budget.clone()).unwrap();
        assert_eq!(other.try_acquire(foreign, FAILURE, "", "", 1), Ok(()));
    }

    #[test]
    fn terminals_latch_even_with_bad_policy_clock_and_parameters() {
        for (aborted, revoked, reason) in [
            (true, false, Error::Aborted),
            (false, true, Error::Revoked),
            (true, true, Error::Revoked),
        ] {
            let mut g = guard();
            let live = Live {
                aborted,
                revoked,
                policy: Policy {
                    per_sender: 0,
                    ..LIVE.policy
                },
                ..LIVE
            };
            assert_eq!(
                g.try_acquire(live, FAILURE, "ENVID=+", "", i64::MAX),
                Err(reason)
            );
            assert_eq!(g.try_acquire(LIVE, FAILURE, "", "", -1), Err(reason));
            assert_eq!(g.observe(LIVE), Err(reason));
            assert_eq!(g.try_acquire(LIVE, FAILURE, "", "", 0), Err(reason));
        }
    }

    #[test]
    fn invalid_policy_and_overflow_leave_clock_and_debt_untouched() {
        let mut g = guard();
        let policy = LIVE.policy;
        assert_eq!(g.try_acquire(LIVE, FAILURE, "", "", 4), Ok(()));
        for bad in [
            Policy {
                window_secs: 0,
                ..policy
            },
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..policy
            },
            Policy {
                per_sender: 0,
                ..policy
            },
            Policy {
                per_sender: 3,
                ..policy
            },
            Policy {
                per_tenant: 0,
                ..policy
            },
            Policy {
                per_tenant: MAX_EVENTS + 1,
                ..policy
            },
        ] {
            assert_eq!(TenantBudget::new(17, bad).err(), Some(Error::InvalidPolicy));
            assert_eq!(
                g.try_acquire(
                    Live {
                        policy: bad,
                        ..LIVE
                    },
                    FAILURE,
                    "",
                    "",
                    100
                ),
                Err(Error::InvalidPolicy)
            );
        }
        for changed in [
            Policy {
                window_secs: 1,
                ..policy
            },
            Policy {
                per_tenant: 4,
                ..policy
            },
        ] {
            assert_eq!(
                g.try_acquire(
                    Live {
                        policy: changed,
                        ..LIVE
                    },
                    FAILURE,
                    "",
                    "",
                    100
                ),
                Err(Error::InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX - 1, i64::MAX] {
            assert_eq!(
                g.try_acquire(LIVE, FAILURE, "", "", now),
                Err(Error::InvalidTime)
            );
        }
        assert_eq!(
            g.try_acquire(LIVE, FAILURE, "", "", 3),
            Err(Error::ClockRegression)
        );
        let strict = Live {
            policy: Policy {
                per_sender: 1,
                ..policy
            },
            ..LIVE
        };
        assert_eq!(
            g.try_acquire(strict, FAILURE, "", "", 5),
            Err(Error::SenderLimit)
        );
        assert_eq!(
            g.try_acquire(LIVE, FAILURE, "", "", 4),
            Err(Error::ClockRegression)
        );
        assert_eq!(g.try_acquire(LIVE, FAILURE, "", "", 5), Ok(()));
    }

    #[test]
    fn sliding_cap_survives_reconnect_and_reclaims_idle_senders() {
        let mut first = guard();
        let live = Live {
            binding: Binding {
                conn_id: 2,
                generation: Generation(4),
                ..LIVE.binding
            },
            ..LIVE
        };
        let mut next = SmtpDsnEnvidGuard::new(live.binding, first.budget.clone()).unwrap();
        let variant = Context {
            original_sender: "sEnDeR@example.TEST",
            action: Action::Delayed,
            ..FAILURE
        };
        let second = Context {
            original_sender: "b@example.test",
            ..FAILURE
        };
        let third = Context {
            original_sender: "c@example.test",
            ..FAILURE
        };
        assert_eq!(first.try_acquire(LIVE, FAILURE, "", "", 0), Ok(()));
        assert_eq!(
            next.try_acquire(live, variant, "ENVID=a", "NOTIFY=DELAY", 3),
            Ok(())
        );
        assert_eq!(
            first.try_acquire(LIVE, FAILURE, "ENVID=b", "ORCPT=x;other", 4),
            Err(Error::SenderLimit)
        );
        assert_eq!(next.try_acquire(live, second, "", "", 4), Ok(()));
        assert_eq!(
            first.try_acquire(LIVE, third, "", "", 9),
            Err(Error::TenantLimit)
        );
        assert_eq!(
            next.try_acquire(live, third, "", "", 8),
            Err(Error::ClockRegression)
        );
        assert_eq!(first.try_acquire(LIVE, FAILURE, "", "", 10), Ok(()));
        assert_eq!(
            next.try_acquire(live, FAILURE, "", "", 12),
            Err(Error::SenderLimit)
        );
        assert_eq!(next.try_acquire(live, third, "", "", 20), Ok(()));
        let ledger = first.budget.ledger.lock().unwrap();
        assert_eq!(ledger.events.len(), 1);
        assert_eq!(ledger.counts.len(), 1);
    }

    #[test]
    fn budgets_are_tenant_local_and_diagnostics_are_constant() {
        let mut first = guard();
        let live = Live {
            binding: Binding {
                tenant_id: 18,
                ..LIVE.binding
            },
            ..LIVE
        };
        let budget = Arc::new(TenantBudget::new(18, LIVE.policy).unwrap());
        let mut other = SmtpDsnEnvidGuard::new(live.binding, budget).unwrap();
        let mail = "ENVID=Private+20Id";
        let rcpt = "ORCPT=rfc822;private@example.test";
        for _ in 0..2 {
            let result = first.try_acquire(LIVE, FAILURE, mail, rcpt, 42);
            assert_eq!(format!("{result:?}"), "Ok(())");
        }
        let denied = first.try_acquire(LIVE, FAILURE, mail, rcpt, 42);
        assert_eq!(format!("{denied:?}"), "Err(SenderLimit)");
        assert_eq!(format!("{first:#?}"), "SmtpDsnEnvidGuard([redacted])");
        assert_eq!(other.try_acquire(live, FAILURE, mail, rcpt, 0), Ok(()));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x3461_0078),
            ..ProptestConfig::default()
        })]

        #[test]
        fn escaped_printable_ascii_obeys_wire_limits(bytes in proptest::collection::vec(32u8..=126, 1..=180)) {
            let mut value = String::new();
            for byte in bytes {
                write!(value, "+{byte:02X}").unwrap();
            }
            let mail = format!("ENVID={value}");
            let rcpt = format!("ORCPT=rfc822;{value}");
            prop_assert_eq!(check_parameters(FAILURE, &mail, "").is_ok(), value.len() <= 100);
            prop_assert_eq!(check_parameters(FAILURE, "", &rcpt).is_ok(), value.len() + 7 <= 500);
        }
    }
}
