//! RFC 5321 §§3.5 and 7.3. Intercept both verbs before directory dispatch.
//! Even local AUTH grants no exception. Keep one guard per socket generation
//! across EHLO, RSET, STARTTLS and AUTH, and drop it on close. Share one
//! tenant budget across listeners. The separate vrfy_expn_disable_guard
//! owns peer limits across reconnects.
#![forbid(unsafe_code)]

pub use crate::command_verb_rate_guard::MAX_TENANT_BUCKETS;
pub use crate::starttls_strip_detect_guard::Binding;
pub use crate::vrfy_expn_disable_guard::MAX_WINDOW_SECS;
use setjoin_contracts::ids::Generation;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Hard per-socket ceiling, bounding the expiry queue to 256 timestamps.
pub const MAX_PROBES: usize = 256;
// RFC 5321 §4.5.3.1.4 includes the four-letter verb, space and CRLF.
const MAX_ARGUMENT_BYTES: usize = 512 - b"VRFY \r\n".len();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    Vrfy,
    Expn,
}

impl Command {
    /// Pass the exact token from the listener's SMTP space split.
    pub fn from_verb(verb: &str) -> Option<Self> {
        if verb.eq_ignore_ascii_case("VRFY") {
            Some(Self::Vrfy)
        } else if verb.eq_ignore_ascii_case("EXPN") {
            Some(Self::Expn)
        } else {
            None
        }
    }

    fn reply(self) -> &'static str {
        match self {
            Self::Vrfy => "252 Cannot VRFY user, but will accept message and attempt delivery\r\n",
            Self::Expn => "502 5.5.1 Command not implemented\r\n",
        }
    }
}

/// The window is fixed at accept. Live counts may tighten within the ceiling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub window_secs: i64,
    /// Close on the first excess probe in (now - window_secs, now].
    pub per_window: usize,
    /// Close after this many probes even if spread over many windows.
    pub per_connection: usize,
}

impl Policy {
    fn validate(self) -> Result<(), Rejection> {
        if !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
            || !(1..=MAX_PROBES).contains(&self.per_connection)
            || !(1..=self.per_connection).contains(&self.per_window)
        {
            return Err(Rejection::InvalidPolicy);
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

/// Internal diagnostics only. Every variant refuses the probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    Disabled,
    InvalidArgument,
    InvalidBinding,
    InvalidPolicy,
    InvalidTime,
    ClockRegression,
    TenantLimit,
    WindowLimit,
    ConnectionLimit,
    Capacity,
    Aborted,
    Revoked,
}

#[must_use = "send only the fixed reply and honor disconnect before reading again"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub reply: &'static str,
    pub disconnect: bool,
    pub rejection: Rejection,
}

/// Only the number of available slots is shared. A socket cannot advance
/// another socket's clock, consume its probe quota or leave a tombstone.
pub struct TenantBudget {
    tenant_id: i64,
    ceiling: Policy,
    available: AtomicUsize,
}

impl TenantBudget {
    pub fn new(tenant_id: i64, slots: usize, ceiling: Policy) -> Result<Self, Rejection> {
        if tenant_id <= 0 {
            return Err(Rejection::InvalidBinding);
        }
        ceiling.validate()?;
        if !(1..=MAX_TENANT_BUCKETS).contains(&slots) {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            ceiling,
            available: AtomicUsize::new(slots),
        })
    }
}

pub struct SmtpVrfyExpnBlockGuard<'a> {
    tenant: &'a TenantBudget,
    binding: Binding,
    terminal: Option<Rejection>,
    last_now: i64,
    total: usize,
    expiries: VecDeque<i64>,
}

impl Drop for SmtpVrfyExpnBlockGuard<'_> {
    fn drop(&mut self) {
        let _ = self
            .tenant
            .available
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1));
    }
}

impl<'a> SmtpVrfyExpnBlockGuard<'a> {
    /// Use only trusted listener routing and socket identity.
    pub fn new(binding: Binding, tenant: &'a TenantBudget) -> Result<Self, Rejection> {
        if binding.tenant_id != tenant.tenant_id
            || binding.conn_id == 0
            || binding.generation == Generation(0)
        {
            return Err(Rejection::InvalidBinding);
        }
        tenant
            .available
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .map_err(|_| Rejection::TenantLimit)?;
        Ok(Self {
            tenant,
            binding,
            terminal: None,
            last_now: 0,
            total: 0,
            expiries: VecDeque::new(),
        })
    }

    /// Feed terminal evidence between commands even without a usable clock
    /// or policy. First reason wins, with revocation ahead of a concurrent abort.
    pub fn observe(&mut self, live: Live) -> Result<(), Rejection> {
        if live.binding != self.binding {
            return Err(Rejection::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if live.revoked {
            self.terminal = Some(Rejection::Revoked);
        } else if live.aborted {
            self.terminal = Some(Rejection::Aborted);
        }
        self.terminal.map_or(Ok(()), Err)
    }

    /// Sample nondecreasing seconds on this socket. Pass untrimmed text after
    /// the first space, excluding framing CRLF, or "" for a missing argument.
    /// Charge even malformed probes. Never dispatch the argument after this call.
    pub fn handle(&mut self, live: Live, command: Command, argument: &str, now: i64) -> Decision {
        let rejection = match self.charge(live, now) {
            Err(reason) => reason,
            Ok(()) if valid_argument(argument) => Rejection::Disabled,
            Ok(()) => Rejection::InvalidArgument,
        };
        Decision {
            reply: command.reply(),
            disconnect: !matches!(rejection, Rejection::Disabled | Rejection::InvalidArgument),
            rejection,
        }
    }

    fn charge(&mut self, live: Live, now: i64) -> Result<(), Rejection> {
        self.observe(live)?;
        let policy = live.policy;
        policy.validate()?;
        let ceiling = self.tenant.ceiling;
        if policy.window_secs != ceiling.window_secs
            || policy.per_window > ceiling.per_window
            || policy.per_connection > ceiling.per_connection
        {
            return Err(Rejection::InvalidPolicy);
        }
        if now < 0 {
            return Err(Rejection::InvalidTime);
        }
        let expires = now
            .checked_add(policy.window_secs)
            .ok_or(Rejection::InvalidTime)?;
        if now < self.last_now {
            return Err(Rejection::ClockRegression);
        }

        let next = self.total.checked_add(1).ok_or(Rejection::Capacity)?;
        while self.expiries.front().is_some_and(|&end| end <= now) {
            self.expiries.pop_front();
        }
        if self.expiries.len() >= policy.per_window {
            self.terminal = Some(Rejection::WindowLimit);
        } else if next >= policy.per_connection {
            self.terminal = Some(Rejection::ConnectionLimit);
        } else if self.expiries.try_reserve(1).is_err() {
            self.terminal = Some(Rejection::Capacity);
        } else {
            self.expiries.push_back(expires);
            self.total = next;
        }
        self.last_now = now;
        self.terminal.map_or(Ok(()), Err)
    }
}

// A conservative ASCII profile suffices for a disabled command. A source
// route requires ':', even inside angle brackets. Never decode or resolve.
fn valid_argument(argument: &str) -> bool {
    (1..=MAX_ARGUMENT_BYTES).contains(&argument.len())
        && !argument.starts_with([' ', '@'])
        && !argument.ends_with(' ')
        && argument
            .bytes()
            .all(|b| (b' '..=b'~').contains(&b) && !matches!(b, b':' | b','))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Command::{Expn, Vrfy};
    use Rejection::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        conn_id: 918_273_645,
        generation: Generation(3),
    };
    const POLICY: Policy = Policy {
        window_secs: 10,
        per_window: 2,
        per_connection: 5,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        aborted: false,
        revoked: false,
        policy: POLICY,
    };

    fn budget() -> TenantBudget {
        TenantBudget::new(BINDING.tenant_id, 1, POLICY).unwrap()
    }

    #[test]
    fn only_exact_verbs_and_one_reply_per_verb_even_on_disconnect() {
        for token in ["", "HELP", "VRFYx", "EXPN ", " VRFY", "VRFY\t", "EXPN\r\n"] {
            assert_eq!(Command::from_verb(token), None);
        }
        for (token, command, reply) in [
            (
                "vRfY",
                Vrfy,
                "252 Cannot VRFY user, but will accept message and attempt delivery\r\n",
            ),
            ("exPN", Expn, "502 5.5.1 Command not implemented\r\n"),
        ] {
            assert_eq!(Command::from_verb(token), Some(command));
            let tenant = budget();
            let mut guard = SmtpVrfyExpnBlockGuard::new(BINDING, &tenant).unwrap();
            for (argument, rejection, disconnect) in [
                ("private-list", Disabled, false),
                ("unknown@example.test", Disabled, false),
                ("private-list", WindowLimit, true),
                ("@relay:target", WindowLimit, true),
            ] {
                let decision = guard.handle(LIVE, command, argument, 0);
                assert_eq!(decision.reply, reply);
                assert_eq!(decision.rejection, rejection);
                assert_eq!(decision.disconnect, disconnect);
                let diagnostic = format!("{decision:?}");
                assert!(!diagnostic.contains(argument));
                assert!(!diagnostic.contains(&BINDING.conn_id.to_string()));
            }
        }
    }

    #[test]
    fn malformed_arguments_cost_the_same_and_never_change_replies() {
        let tenant = budget();
        for bad in [
            "",
            " leading",
            "trailing ",
            "@relay.test:user@example.test",
            "<@a.test,@b.test:user@example.test>",
            "list\r\nNOOP",
            &"a".repeat(MAX_ARGUMENT_BYTES + 1),
        ] {
            let mut guard = SmtpVrfyExpnBlockGuard::new(BINDING, &tenant).unwrap();
            for command in [Vrfy, Expn] {
                let decision = guard.handle(LIVE, command, bad, 0);
                assert_eq!(decision.rejection, InvalidArgument);
                assert_eq!(decision.reply, command.reply());
                assert!(!decision.disconnect);
            }
            assert_eq!(guard.handle(LIVE, Vrfy, "x", 0).rejection, WindowLimit);
        }
        assert!(valid_argument(&"a".repeat(MAX_ARGUMENT_BYTES)));
        for c in ('\0'..='\x1f').chain('\x7f'..='\u{9f}').chain([
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            assert!(!valid_argument(&format!("a{c}b")));
        }
    }

    #[test]
    fn rolling_expiry_and_lifetime_limit_span_both_verbs() {
        let tenant = budget();
        let mut guard = SmtpVrfyExpnBlockGuard::new(BINDING, &tenant).unwrap();
        for (command, now) in [(Expn, 0), (Vrfy, 7), (Expn, 10), (Vrfy, 17)] {
            assert_eq!(guard.handle(LIVE, command, "x", now).rejection, Disabled);
        }
        let last = guard.handle(LIVE, Expn, "x", 100);
        assert_eq!(last.rejection, ConnectionLimit);
        assert!(last.disconnect);
        assert_eq!(guard.observe(LIVE), Err(ConnectionLimit));
    }

    #[test]
    fn crossing_a_window_boundary_does_not_refund_later_charges() {
        let tenant = budget();
        let mut guard = SmtpVrfyExpnBlockGuard::new(BINDING, &tenant).unwrap();
        for now in [0, 9, 10] {
            assert_eq!(guard.handle(LIVE, Vrfy, "x", now).rejection, Disabled);
        }
        assert_eq!(guard.handle(LIVE, Expn, "x", 18).rejection, WindowLimit);
        assert_eq!(guard.handle(LIVE, Vrfy, "x", 100).rejection, WindowLimit);
    }

    #[test]
    fn terminal_evidence_precedes_clock_policy_and_argument_checks() {
        let tenant = budget();
        for (aborted, revoked, reason) in [
            (true, false, Aborted),
            (false, true, Revoked),
            (true, true, Revoked),
        ] {
            let evidence = Live {
                aborted,
                revoked,
                policy: Policy {
                    per_window: 0,
                    ..POLICY
                },
                ..LIVE
            };
            {
                let mut guard = SmtpVrfyExpnBlockGuard::new(BINDING, &tenant).unwrap();
                assert_eq!(guard.observe(evidence), Err(reason));
                assert_eq!(guard.observe(LIVE), Err(reason));
            }
            let mut guard = SmtpVrfyExpnBlockGuard::new(BINDING, &tenant).unwrap();
            let decision = guard.handle(evidence, Expn, "", -1);
            assert_eq!(decision.rejection, reason);
            assert!(decision.disconnect);
            assert_eq!(guard.handle(LIVE, Vrfy, "x", i64::MAX).rejection, reason);
            assert_eq!(guard.handle(LIVE, Expn, "x", 0).rejection, reason);
        }
    }

    #[test]
    fn foreign_bindings_cannot_set_or_read_a_fence() {
        let tenant = budget();
        let mut guard = SmtpVrfyExpnBlockGuard::new(BINDING, &tenant).unwrap();
        let foreign = [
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
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ];
        for binding in foreign {
            let live = Live {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(guard.handle(live, Vrfy, "x", 90).rejection, InvalidBinding);
        }
        assert_eq!(guard.handle(LIVE, Expn, "x", 0).rejection, Disabled);
        assert_eq!(
            guard.observe(Live {
                aborted: true,
                ..LIVE
            }),
            Err(Aborted)
        );
        for binding in foreign {
            assert_eq!(guard.observe(Live { binding, ..LIVE }), Err(InvalidBinding));
        }
        assert_eq!(
            guard.observe(Live {
                revoked: true,
                ..LIVE
            }),
            Err(Aborted)
        );
    }

    #[test]
    fn invalid_inputs_neither_spend_nor_refund_probes_or_move_time() {
        let tenant = budget();
        let mut guard = SmtpVrfyExpnBlockGuard::new(BINDING, &tenant).unwrap();
        assert_eq!(guard.handle(LIVE, Vrfy, "x", 5).rejection, Disabled);
        for policy in [
            Policy {
                window_secs: 0,
                ..POLICY
            },
            Policy {
                window_secs: 11,
                ..POLICY
            },
            Policy {
                window_secs: 9,
                ..POLICY
            },
            Policy {
                per_window: 0,
                ..POLICY
            },
            Policy {
                per_window: 3,
                ..POLICY
            },
            Policy {
                per_connection: 6,
                ..POLICY
            },
            Policy {
                per_connection: 1,
                ..POLICY
            },
        ] {
            let bad = guard.handle(Live { policy, ..LIVE }, Expn, "x", 100);
            assert_eq!(bad.rejection, InvalidPolicy);
            assert!(bad.disconnect);
        }
        for (now, reason) in [
            (-1, InvalidTime),
            (4, ClockRegression),
            (i64::MAX, InvalidTime),
            (i64::MAX - 9, InvalidTime),
        ] {
            let bad = guard.handle(LIVE, Vrfy, "x", now);
            assert_eq!(bad.rejection, reason);
            assert!(bad.disconnect);
        }
        assert_eq!(guard.last_now, 5);
        assert_eq!(guard.total, 1);
        assert_eq!(guard.handle(LIVE, Expn, "x", 5).rejection, Disabled);
        assert_eq!(guard.handle(LIVE, Vrfy, "x", 5).rejection, WindowLimit);
    }

    #[test]
    fn live_tightening_applies_to_existing_history() {
        let tenant = budget();
        for (policy, reason) in [
            (
                Policy {
                    per_window: 1,
                    ..POLICY
                },
                WindowLimit,
            ),
            (
                Policy {
                    per_connection: 2,
                    ..POLICY
                },
                ConnectionLimit,
            ),
        ] {
            let mut guard = SmtpVrfyExpnBlockGuard::new(BINDING, &tenant).unwrap();
            assert_eq!(guard.handle(LIVE, Expn, "x", 0).rejection, Disabled);
            let last = guard.handle(Live { policy, ..LIVE }, Vrfy, "x", 0);
            assert_eq!(last.rejection, reason);
            assert!(last.disconnect);
            assert_eq!(guard.observe(LIVE), Err(reason));
        }
    }

    #[test]
    fn reject_invalid_ceilings_and_bindings_before_slot_acquisition() {
        for tenant_id in [-1, 0] {
            assert!(matches!(
                TenantBudget::new(tenant_id, 1, POLICY),
                Err(InvalidBinding)
            ));
        }
        for slots in [0, MAX_TENANT_BUCKETS + 1] {
            assert!(matches!(
                TenantBudget::new(7, slots, POLICY),
                Err(InvalidPolicy)
            ));
        }
        for policy in [
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..POLICY
            },
            Policy {
                per_connection: MAX_PROBES + 1,
                ..POLICY
            },
            Policy {
                per_connection: 0,
                ..POLICY
            },
            Policy {
                per_window: 6,
                ..POLICY
            },
        ] {
            assert!(matches!(
                TenantBudget::new(7, 1, policy),
                Err(InvalidPolicy)
            ));
        }
        let tenant = budget();
        for binding in [
            Binding {
                tenant_id: 8,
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
                SmtpVrfyExpnBlockGuard::new(binding, &tenant),
                Err(InvalidBinding)
            ));
        }
        assert!(SmtpVrfyExpnBlockGuard::new(BINDING, &tenant).is_ok());
    }

    #[test]
    fn smallest_and_largest_connection_caps_close_on_the_exact_probe() {
        for count in [1, MAX_PROBES] {
            let policy = Policy {
                per_connection: count,
                per_window: count,
                window_secs: MAX_WINDOW_SECS,
            };
            let tenant = TenantBudget::new(7, MAX_TENANT_BUCKETS, policy).unwrap();
            let mut guard = SmtpVrfyExpnBlockGuard::new(BINDING, &tenant).unwrap();
            let live = Live { policy, ..LIVE };
            for _ in 1..count {
                assert_eq!(guard.handle(live, Vrfy, "x", 0).rejection, Disabled);
            }
            let last = guard.handle(live, Expn, "x", 0);
            assert_eq!(last.rejection, ConnectionLimit);
            assert!(last.disconnect);
        }
    }

    #[test]
    fn disconnect_is_local_and_drop_reclaims_the_slot() {
        let tenant = TenantBudget::new(7, 2, POLICY).unwrap();
        let second = Binding {
            conn_id: 42,
            ..BINDING
        };
        let fresh = Binding {
            generation: Generation(4),
            ..BINDING
        };
        let mut first = SmtpVrfyExpnBlockGuard::new(BINDING, &tenant).unwrap();
        let mut other = SmtpVrfyExpnBlockGuard::new(second, &tenant).unwrap();
        assert!(matches!(
            SmtpVrfyExpnBlockGuard::new(fresh, &tenant),
            Err(TenantLimit)
        ));
        for reason in [Disabled, Disabled, WindowLimit] {
            assert_eq!(
                first.handle(LIVE, Vrfy, "x", i64::MAX - 10).rejection,
                reason
            );
        }
        let live = Live {
            binding: second,
            ..LIVE
        };
        assert_eq!(other.handle(live, Expn, "x", 0).rejection, Disabled);
        drop(first);
        let mut reused = SmtpVrfyExpnBlockGuard::new(fresh, &tenant).unwrap();
        let live = Live {
            binding: fresh,
            ..LIVE
        };
        assert_eq!(reused.handle(live, Vrfy, "x", 0).rejection, Disabled);
    }
}
