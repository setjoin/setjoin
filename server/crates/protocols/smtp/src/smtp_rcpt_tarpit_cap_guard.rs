//! Inbound RCPT TO admission for one trusted connection generation. Keep the
//! same guard across greetings, RSET and MAIL. The listener owns sequencing,
//! DSN parameters, relay authorization and cross-connection rate limits.
//!
//! Call prepare before directory I/O. Resolve only the returned mailbox in
//! the bound tenant, then finish with fresh evidence. Append the original
//! recipient only on success. Serialize commands and delay negative replies
//! and further reads until the indicated monotonic millisecond deadline.
//! Close on must_disconnect(). The fixed replies hide distinctions between
//! negative results. Successful RCPTs remain visible to SMTP clients.
#![forbid(unsafe_code)]

pub use crate::auth_plain_tls_gate_guard::Binding;
use crate::envelope_sender_size_guard::MAX_MAILBOX_BYTES;
use crate::inbound::loop_breaker::LoopBreaker;
use crate::rcpt_limit_window_guard::MAX_RECIPIENTS;
use crate::receive_connector::MAX_TARPIT_INTERVAL;
use setjoin_contracts::ids::Generation;

pub const MAX_CONSECUTIVE_INVALID: usize = 100;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Active,
    Aborted,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive site policy (1..=1000). RFC 5321 requires capacity for
    /// at least 100 recipients independent of a site's policy restrictions.
    pub max_recipients: usize,
    /// Disconnect on this consecutive rejection, across transactions.
    pub max_consecutive_invalid: usize,
    /// Fixed delay for each negative verdict below the disconnect threshold.
    pub tarpit_ms: i64,
}

impl Policy {
    fn validate(self) -> Result<(), Rejection> {
        if !(1..=MAX_RECIPIENTS).contains(&self.max_recipients)
            || !(1..=MAX_CONSECUTIVE_INVALID).contains(&self.max_consecutive_invalid)
            || self.tarpit_ms <= 0
            || u128::try_from(self.tarpit_ms).map_err(|_| Rejection::InvalidPolicy)?
                > MAX_TARPIT_INTERVAL.as_millis()
        {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// Trusted result for the exact prepared mailbox. Disabled accounts and
/// other local policy refusals share the unknown-recipient response.
#[derive(Clone, Copy)]
pub enum Lookup {
    Found,
    Unknown,
    Denied,
    Failed,
}

/// Only send the fixed reply. Never include a directory diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidBinding,
    InvalidPolicy,
    InvalidTime,
    ClockRegression,
    Aborted,
    Revoked,
    Disconnect,
    TooManyRecipients,
    RecipientUnavailable { retry_at_ms: i64 },
    Tarpitted { retry_at_ms: i64 },
    LookupFailed,
    Capacity,
}

impl Rejection {
    pub fn reply(self) -> &'static str {
        match self {
            Self::RecipientUnavailable { .. } => "550 5.7.1 Recipient unavailable\r\n",
            Self::TooManyRecipients => "452 4.5.3 Too many recipients\r\n",
            Self::Tarpitted { .. } | Self::LookupFailed | Self::Capacity => {
                "451 4.3.0 Temporary failure\r\n"
            }
            _ => "421 4.3.2 Service unavailable\r\n",
        }
    }

    pub fn must_disconnect(self) -> bool {
        matches!(
            self,
            Self::InvalidBinding
                | Self::InvalidPolicy
                | Self::InvalidTime
                | Self::ClockRegression
                | Self::Aborted
                | Self::Revoked
                | Self::Disconnect
        )
    }
}

/// No peer table or recipient history. Dropping the connection releases all
/// probe state. Each accepted RCPT consumes a slot, including DSN duplicates.
pub struct SmtpRcptTarpitCapGuard {
    binding: Binding,
    terminal: Option<Rejection>,
    last_now: i64,
    retry_at_ms: i64,
    consecutive_invalid: usize,
    accepted: usize,
}

impl SmtpRcptTarpitCapGuard {
    pub fn new(binding: Binding) -> Result<Self, Rejection> {
        if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == Generation(0) {
            return Err(Rejection::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
            retry_at_ms: 0,
            consecutive_invalid: 0,
            accepted: 0,
        })
    }

    /// Also call between commands, even without a usable clock or policy.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Rejection> {
        if binding != self.binding {
            return Err(Rejection::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Aborted => Rejection::Aborted,
            State::Revoked => Rejection::Revoked,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn check(&mut self, live: Live, now_ms: i64) -> Result<i64, Rejection> {
        self.observe(live.binding, live.state)?;
        live.policy.validate()?;
        if now_ms < 0 {
            return Err(Rejection::InvalidTime);
        }
        let deadline = now_ms
            .checked_add(live.policy.tarpit_ms)
            .ok_or(Rejection::InvalidTime)?;
        if now_ms < self.last_now {
            return Err(Rejection::ClockRegression);
        }
        self.last_now = now_ms;
        // A tighter policy can exhaust the remaining budget immediately.
        if self.consecutive_invalid >= live.policy.max_consecutive_invalid {
            return Err(self.disconnect());
        }
        Ok(deadline)
    }

    /// Call only when the listener discards the previous envelope. A new
    /// MAIL cannot clear the connection's probe streak or shorten a delay.
    pub fn reset_transaction(&mut self, live: Live, now_ms: i64) -> Result<(), Rejection> {
        self.check(live, now_ms)?;
        self.accepted = 0;
        Ok(())
    }

    fn check_rcpt(&mut self, live: Live, now_ms: i64) -> Result<i64, Rejection> {
        let deadline = self.check(live, now_ms)?;
        if now_ms < self.retry_at_ms {
            return Err(Rejection::Tarpitted {
                retry_at_ms: self.retry_at_ms,
            });
        }
        if self.accepted >= live.policy.max_recipients {
            return Err(Rejection::TooManyRecipients);
        }
        Ok(deadline)
    }

    /// Supply an untrimmed bare envelope mailbox. Malformed paths consume
    /// the same budget as directory misses without reaching the directory.
    pub fn prepare(
        &mut self,
        live: Live,
        now_ms: i64,
        address: &str,
    ) -> Result<Pending<'_>, Rejection> {
        let deadline = self.check_rcpt(live, now_ms)?;
        let Some(mailbox) = mailbox(address)? else {
            return Err(self.reject(live.policy, deadline));
        };
        Ok(Pending {
            guard: self,
            mailbox,
        })
    }

    fn reject(&mut self, policy: Policy, deadline: i64) -> Rejection {
        let Some(next) = self.consecutive_invalid.checked_add(1) else {
            return self.disconnect();
        };
        if next >= policy.max_consecutive_invalid {
            return self.disconnect();
        }
        self.consecutive_invalid = next;
        self.retry_at_ms = deadline;
        Rejection::RecipientUnavailable {
            retry_at_ms: deadline,
        }
    }

    fn disconnect(&mut self) -> Rejection {
        self.terminal = Some(Rejection::Disconnect);
        Rejection::Disconnect
    }
}

/// Exclusive, single-use lookup. Dropping it grants no admission. If the
/// connection terminates during I/O, pass that state to finish or drop this
/// lookup and call observe immediately.
#[must_use]
pub struct Pending<'a> {
    guard: &'a mut SmtpRcptTarpitCapGuard,
    mailbox: String,
}

impl Pending<'_> {
    /// Directory input only. Keep this pair out of logs and replies.
    pub fn lookup_key(&self) -> (i64, &str) {
        (self.guard.binding.tenant_id, &self.mailbox)
    }

    pub fn finish(self, live: Live, now_ms: i64, lookup: Lookup) -> Result<(), Rejection> {
        let deadline = self.guard.check_rcpt(live, now_ms)?;
        match lookup {
            Lookup::Failed => Err(Rejection::LookupFailed),
            Lookup::Unknown | Lookup::Denied => Err(self.guard.reject(live.policy, deadline)),
            Lookup::Found => {
                self.guard.accepted = self
                    .guard
                    .accepted
                    .checked_add(1)
                    .ok_or(Rejection::Capacity)?;
                self.guard.consecutive_invalid = 0;
                Ok(())
            }
        }
    }
}

fn mailbox(address: &str) -> Result<Option<String>, Rejection> {
    // LoopBreaker validates ASCII dot-atoms and DNS labels but also allows
    // header wrappers. Exclude those and legacy percent/bang routes here.
    if address.len() > MAX_MAILBOX_BYTES
        || !address.bytes().all(|b| b.is_ascii_graphic())
        || address.contains(['<', '>', '%', '!', ':'])
        || LoopBreaker::default().check(&[], address).is_err()
    {
        return Ok(None);
    }
    let Some((_, domain)) = address.split_once('@') else {
        return Ok(None);
    };
    if !domain.contains('.') {
        return Ok(None);
    }

    // reqwest re-exports url::Url. HTTPS invokes the url::Host::parse
    // special-host parser. Reject IPs, malformed A-labels and rewrites.
    const PREFIX: &str = "https://";
    let mut buffer = String::new();
    buffer
        .try_reserve(PREFIX.len() + MAX_MAILBOX_BYTES)
        .map_err(|_| Rejection::Capacity)?;
    buffer.push_str(PREFIX);
    buffer.push_str(domain);
    if !reqwest::Url::parse(&buffer)
        .is_ok_and(|url| url.domain().is_some_and(|d| d.eq_ignore_ascii_case(domain)))
    {
        return Ok(None);
    }
    buffer.clear();
    buffer.push_str(address);
    buffer.make_ascii_lowercase();
    Ok(Some(buffer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};
    use Rejection::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        conn_id: 987654321,
        generation: Generation(3),
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: Policy {
            max_recipients: 2,
            max_consecutive_invalid: 3,
            tarpit_ms: 10,
        },
    };
    const ADDRESS: &str = "First.Last+tag@Example.TEST";

    fn guard() -> SmtpRcptTarpitCapGuard {
        SmtpRcptTarpitCapGuard::new(BINDING).unwrap()
    }

    fn rcpt(g: &mut SmtpRcptTarpitCapGuard, now: i64, lookup: Lookup) -> Result<(), Rejection> {
        g.prepare(LIVE, now, ADDRESS)?.finish(LIVE, now, lookup)
    }

    #[test]
    fn invalid_bindings_cannot_start_or_observe_a_connection() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                conn_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                SmtpRcptTarpitCapGuard::new(binding),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                conn_id: 2,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Live {
                binding,
                state: State::Aborted,
                ..LIVE
            };
            assert_eq!(g.reset_transaction(foreign, -1), Err(InvalidBinding));
            assert_eq!(
                g.prepare(LIVE, 0, ADDRESS)
                    .unwrap()
                    .finish(foreign, 100, Lookup::Found),
                Err(InvalidBinding)
            );
            assert_eq!(g.accepted, 0);
            assert_eq!(rcpt(&mut g, 1, Lookup::Found), Ok(()));
            assert_eq!(g.observe(BINDING, State::Revoked), Err(Revoked));
            assert_eq!(g.observe(binding, State::Active), Err(InvalidBinding));
        }
    }

    #[test]
    fn matching_terminal_evidence_always_wins_even_during_lookup() {
        for (state, reason) in [(State::Revoked, Revoked), (State::Aborted, Aborted)] {
            let mut live = LIVE;
            live.state = state;
            live.policy.max_recipients = 0;
            for path in 0..4 {
                let mut g = guard();
                let result = match path {
                    0 => g.observe(BINDING, state),
                    1 => g.prepare(live, -1, "").map(drop),
                    2 => g
                        .prepare(LIVE, 1, ADDRESS)
                        .unwrap()
                        .finish(live, i64::MAX, Lookup::Found),
                    _ => g.reset_transaction(live, -1),
                };
                assert_eq!(result, Err(reason));
                assert_eq!(g.observe(BINDING, State::Active), Err(reason));
                assert_eq!(g.reset_transaction(LIVE, -1), Err(reason));
                assert_eq!(rcpt(&mut g, 10, Lookup::Found), Err(reason));
                assert!(reason.must_disconnect());
                assert_eq!(g.accepted, 0);
            }
        }
    }

    #[test]
    fn invalid_policy_and_overflow_cannot_move_the_clock_or_reset_slots() {
        let mut g = guard();
        rcpt(&mut g, 1, Lookup::Found).unwrap();
        let p = LIVE.policy;
        for policy in [
            Policy {
                max_recipients: 0,
                ..p
            },
            Policy {
                max_recipients: MAX_RECIPIENTS + 1,
                ..p
            },
            Policy {
                max_recipients: usize::MAX,
                ..p
            },
            Policy {
                max_consecutive_invalid: 0,
                ..p
            },
            Policy {
                max_consecutive_invalid: MAX_CONSECUTIVE_INVALID + 1,
                ..p
            },
            Policy { tarpit_ms: -1, ..p },
            Policy { tarpit_ms: 0, ..p },
            Policy {
                tarpit_ms: 600_001,
                ..p
            },
            Policy {
                tarpit_ms: i64::MAX,
                ..p
            },
        ] {
            let bad = Live { policy, ..LIVE };
            assert_eq!(g.reset_transaction(bad, 100), Err(InvalidPolicy));
            assert_eq!(g.prepare(bad, 100, "").map(drop), Err(InvalidPolicy));
            assert_eq!(
                g.prepare(LIVE, 1, ADDRESS)
                    .unwrap()
                    .finish(bad, 100, Lookup::Found),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX, i64::MAX - 9] {
            assert_eq!(g.reset_transaction(LIVE, now), Err(InvalidTime));
            assert_eq!(rcpt(&mut g, now, Lookup::Unknown), Err(InvalidTime));
        }
        assert_eq!(g.last_now, 1);
        assert_eq!(g.accepted, 1);
        assert_eq!(g.consecutive_invalid, 0);
        assert_eq!(rcpt(&mut g, 0, Lookup::Found), Err(ClockRegression));
        assert_eq!(rcpt(&mut g, 2, Lookup::Found), Ok(()));
        assert_eq!(rcpt(&mut g, 2, Lookup::Found), Err(TooManyRecipients));
    }

    #[test]
    fn duplicates_count_and_full_transactions_stop_before_lookup() {
        let mut g = guard();
        let mut live = LIVE;
        live.policy.max_recipients = MAX_RECIPIENTS;
        live.policy.max_consecutive_invalid = MAX_CONSECUTIVE_INVALID;
        live.policy.tarpit_ms = 600_000;
        for _ in 0..MAX_RECIPIENTS {
            let pending = g.prepare(live, 0, ADDRESS).unwrap();
            assert_eq!(pending.lookup_key(), (7, "first.last+tag@example.test"));
            pending.finish(live, 0, Lookup::Found).unwrap();
        }
        for address in [ADDRESS, "other@example.test", ""] {
            assert_eq!(
                g.prepare(live, 0, address).map(drop),
                Err(TooManyRecipients)
            );
        }
        assert_eq!(
            TooManyRecipients.reply(),
            "452 4.5.3 Too many recipients\r\n"
        );
        assert!(!TooManyRecipients.must_disconnect());
        g.reset_transaction(live, 0).unwrap();
        assert_eq!(rcpt(&mut g, 0, Lookup::Found), Ok(()));
    }

    #[test]
    fn completion_rechecks_clock_and_tighter_limits() {
        let mut g = guard();
        rcpt(&mut g, 0, Lookup::Found).unwrap();
        let mut tighter = LIVE;
        tighter.policy.max_recipients = 1;
        for (live, now, reason) in [
            (LIVE, 1, ClockRegression),
            (LIVE, i64::MAX, InvalidTime),
            (tighter, 3, TooManyRecipients),
        ] {
            let pending = g.prepare(LIVE, 2, ADDRESS).unwrap();
            assert_eq!(pending.finish(live, now, Lookup::Found), Err(reason));
            assert_eq!(g.accepted, 1);
        }
    }

    #[test]
    fn negative_verdicts_share_a_reply_and_resets_cannot_bypass_the_delay() {
        let mut g = guard();
        let unavailable = RecipientUnavailable { retry_at_ms: 11 };
        for lookup in [Lookup::Unknown, Lookup::Denied] {
            assert_eq!(rcpt(&mut guard(), 1, lookup), Err(unavailable));
        }
        assert_eq!(
            g.prepare(LIVE, 1, "@route.test:user@example.test")
                .map(drop),
            Err(unavailable)
        );
        assert_eq!(unavailable.reply(), "550 5.7.1 Recipient unavailable\r\n");
        assert!(!unavailable.must_disconnect());
        g.reset_transaction(LIVE, 2).unwrap();
        for address in ["", ADDRESS, "other@example.test"] {
            assert_eq!(
                g.prepare(LIVE, 10, address).map(drop),
                Err(Tarpitted { retry_at_ms: 11 })
            );
        }
        assert_eq!(g.reset_transaction(LIVE, 9), Err(ClockRegression));
        assert_eq!(
            rcpt(&mut g, 11, Lookup::Denied),
            Err(RecipientUnavailable { retry_at_ms: 21 })
        );
        g.reset_transaction(LIVE, 21).unwrap();
        assert_eq!(rcpt(&mut g, 21, Lookup::Unknown), Err(Disconnect));
        assert!(Disconnect.must_disconnect());
        assert_eq!(Disconnect.reply(), "421 4.3.2 Service unavailable\r\n");
        assert_eq!(g.reset_transaction(LIVE, i64::MAX), Err(Disconnect));
        assert_eq!(rcpt(&mut g, 100, Lookup::Found), Err(Disconnect));
        let mut other = SmtpRcptTarpitCapGuard::new(Binding {
            conn_id: 2,
            ..BINDING
        })
        .unwrap();
        let live = Live {
            binding: other.binding,
            ..LIVE
        };
        assert_eq!(
            other
                .prepare(live, 0, ADDRESS)
                .unwrap()
                .finish(live, 0, Lookup::Found),
            Ok(())
        );
    }

    #[test]
    fn outages_preserve_the_streak_and_only_success_resets_it() {
        let mut g = guard();
        assert_eq!(
            rcpt(&mut g, 0, Lookup::Unknown),
            Err(RecipientUnavailable { retry_at_ms: 10 })
        );
        assert_eq!(rcpt(&mut g, 10, Lookup::Failed), Err(LookupFailed));
        assert_eq!(LookupFailed.reply(), "451 4.3.0 Temporary failure\r\n");
        assert_eq!(g.consecutive_invalid, 1);
        assert_eq!(g.accepted, 0);
        assert_eq!(rcpt(&mut g, 10, Lookup::Found), Ok(()));
        assert_eq!(g.consecutive_invalid, 0);
        let pending = g.prepare(LIVE, 10, ADDRESS).unwrap();
        assert_eq!(
            pending.finish(LIVE, 15, Lookup::Unknown),
            Err(RecipientUnavailable { retry_at_ms: 25 })
        );
        let mut tighter = LIVE;
        tighter.policy.max_consecutive_invalid = 1;
        assert_eq!(g.prepare(tighter, 16, ADDRESS).map(drop), Err(Disconnect));
        assert_eq!(g.observe(BINDING, State::Active), Err(Disconnect));
    }

    #[test]
    fn diagnostics_and_wire_replies_omit_binding_and_recipient_data() {
        for address in [ADDRESS, "private@[192.0.2.1]"] {
            let mut g = guard();
            let reason = g
                .prepare(LIVE, 0, address)
                .and_then(|pending| pending.finish(LIVE, 0, Lookup::Denied))
                .unwrap_err();
            assert_eq!(
                format!("{reason:?}"),
                "RecipientUnavailable { retry_at_ms: 10 }"
            );
            assert_eq!(reason.reply(), "550 5.7.1 Recipient unavailable\r\n");
        }
    }

    #[test]
    fn only_bounded_bare_dot_atoms_and_dns_names_reach_lookup() {
        for address in [
            "",
            "<>",
            "<user@example.test>",
            "@route.test:user",
            "@a.test,@b.test:u@c.test",
            "u%a.test@b.test",
            "a!b@example.test",
            "u@a@b.test",
            " user@example.test",
            "u..x@example.test",
            ".x@example.test",
            "u.@example.test",
            "u@a..test",
            "u@example.test.",
            "u@-x.test",
            "u@xn--a.test",
            "u@localhost",
            "u@192.0.2.1",
            "u@[192.0.2.1]",
            "u@192.1",
            "u@0300.0.2.1",
            "u@0xc0.0.2.1",
            "u@example.test:25",
            "u@example.test\r\nRCPT TO:<u@example.test>",
            &format!("{}@example.test", "a".repeat(65)),
            &format!("a@{}.test", "x".repeat(64)),
        ] {
            assert_eq!(
                guard().prepare(LIVE, 0, address).map(drop),
                Err(RecipientUnavailable { retry_at_ms: 10 })
            );
        }
        let label = "a".repeat(63);
        let at_limit = format!("{}@{label}.{label}.{}", "b".repeat(64), "d".repeat(61));
        assert_eq!(at_limit.len(), MAX_MAILBOX_BYTES);
        assert!(mailbox(&at_limit).unwrap().is_some());
        assert_eq!(mailbox(&format!("{at_limit}x")), Ok(None));
    }

    #[test]
    fn controls_whitespace_and_invisible_characters_are_never_trimmed() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                ' ', '\u{a0}', '\u{034f}', '\u{061c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{202e}', '\u{2066}', '\u{3164}', '\u{ffa0}', '\u{feff}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            for address in [
                format!("a{c}b@example.test"),
                format!("u@a{c}b.test"),
                format!("{ADDRESS}{c}"),
            ] {
                assert_eq!(mailbox(&address), Ok(None));
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5321_79b0),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_paths_cannot_escape_the_lookup_profile(
            address in prop_oneof![".{0,300}", "[A-Za-z0-9+._-]{1,70}@[A-Za-z0-9-]{1,65}\\.test"]
        ) {
            let mut g = guard();
            match g.prepare(LIVE, 0, &address) {
                Ok(pending) => {
                    let (tenant, key) = pending.lookup_key();
                    prop_assert_eq!(tenant, BINDING.tenant_id);
                    prop_assert!(key.len() <= MAX_MAILBOX_BYTES);
                    prop_assert!(key.bytes().all(|b| b.is_ascii_graphic()));
                    prop_assert_eq!(key, address.to_ascii_lowercase());
                    prop_assert_eq!(key.matches('@').count(), 1);
                }
                Err(reason) => prop_assert_eq!(reason, RecipientUnavailable { retry_at_ms: 10 }),
            }
            prop_assert_eq!(g.accepted, 0);
        }
    }
}
