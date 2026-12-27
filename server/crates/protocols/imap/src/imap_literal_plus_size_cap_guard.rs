//! RFC 7888 non-synchronizing literals only. Keep one guard per connection
//! across STARTTLS and login. Share the tenant budget across listeners and
//! serialize framing, authentication and terminal notifications on the guard.
//!
//! Admit each exact marker before reading its body. On framing failure close
//! the transport and discard staged data, since body bytes may already be in
//! flight. Invalid host evidence permits no progress. Retry only the same step
//! with fresh evidence or report an abort. Command authorization stays separate.
#![forbid(unsafe_code)]

use crate::connection_budget::ConnectionId;
use crate::literal_plus_cap_guard::{self as framing, AuthState};
use crate::multiappend_batch_plan::{MAX_LITERAL_BYTES, MAX_MESSAGES};
pub use framing::{
    Admission, Capability, Error as FramingError, TenantBudget, LITERAL_MINUS_BYTES,
};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;

/// Bound a connection's lifetime charge to one full hard tenant window.
pub const MAX_CONNECTION_BYTES: u64 = framing::MAX_TENANT_BYTES;

/// Use the opaque ID issued by the listener's connection budget and the
/// trusted routing tenant, never a tenant inferred from a login argument.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub conn_id: ConnectionId,
    pub generation: Generation,
}

/// Live ceilings apply in addition to the shared framer's static limits.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_pre_auth_bytes: u64,
    pub max_literal_bytes: u64,
    pub max_command_literals: usize,
    pub max_connection_bytes: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_pre_auth_bytes: LITERAL_MINUS_BYTES,
            max_literal_bytes: MAX_LITERAL_BYTES,
            max_command_literals: MAX_MESSAGES,
            max_connection_bytes: MAX_CONNECTION_BYTES,
        }
    }
}

impl Policy {
    fn validate(self) -> Result<(), Error> {
        if !(1..=LITERAL_MINUS_BYTES).contains(&self.max_pre_auth_bytes)
            || self.max_pre_auth_bytes >= self.max_literal_bytes
            || self.max_literal_bytes > MAX_LITERAL_BYTES
            || !(1..=MAX_MESSAGES).contains(&self.max_command_literals)
            || !(self.max_literal_bytes..=MAX_CONNECTION_BYTES).contains(&self.max_connection_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

/// Host decision for the bound connection in its current authentication state.
/// Supply terminal flags even if eligibility or policy resolution failed.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub revoked: bool,
    pub aborted: bool,
    pub eligible: bool,
    pub policy: Policy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Revoked,
    Aborted,
    InvalidTime,
    InvalidPolicy,
    ConnectionLimit,
    Capacity,
    Framing(FramingError),
}

struct Actor {
    domain_id: Option<i64>,
    generation: Generation,
    direct: bool,
}

impl Actor {
    fn from_principal(user: &UserPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }

    fn require_direct_user(self, binding: Binding) -> Result<(), Error> {
        if self.domain_id != Some(binding.tenant_id)
            || self.generation == Generation(0)
            || !self.direct
        {
            return Err(Error::AccessDenied);
        }
        Ok(())
    }
}

fn require_direct_user(user: &UserPrincipal, binding: Binding) -> Result<(), Error> {
    Actor::from_principal(user).require_direct_user(binding)
}

// The shared framer also accepts padded and synchronizing markers. Restrict
// this entry point to a canonical IMAP unsigned 32-bit number with a plus.
fn literal_size(marker: &str) -> Result<u64, Error> {
    let invalid = Error::Framing(FramingError::InvalidMarker);
    let digits = marker
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix("+}"))
        .ok_or(invalid)?;
    if !(1..=10).contains(&digits.len())
        || (digits.len() > 1 && digits.starts_with('0'))
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid);
    }
    digits.parse::<u32>().map(u64::from).map_err(|_| invalid)
}

#[derive(Clone, Copy, Default)]
struct Usage {
    command_bytes: u64,
    largest: u64,
    connection_bytes: u64,
}

impl Usage {
    fn adding(self, bytes: u64) -> Result<Self, Error> {
        let overflow = Error::Framing(FramingError::Overflow);
        Ok(Self {
            command_bytes: self.command_bytes.checked_add(bytes).ok_or(overflow)?,
            largest: self.largest.max(bytes),
            connection_bytes: self.connection_bytes.checked_add(bytes).ok_or(overflow)?,
        })
    }

    fn check(self, auth: AuthState, count: usize, p: Policy) -> Result<(), Error> {
        if auth == AuthState::PreAuth && self.command_bytes > p.max_pre_auth_bytes {
            return Err(Error::Framing(FramingError::PreAuthLimit));
        }
        if self.largest > p.max_literal_bytes {
            return Err(Error::Framing(FramingError::LiteralLimit));
        }
        if count > p.max_command_literals {
            return Err(Error::Framing(FramingError::CountLimit));
        }
        if self.connection_bytes > p.max_connection_bytes {
            return Err(Error::ConnectionLimit);
        }
        Ok(())
    }
}

struct Open<'a> {
    auth: AuthState,
    framing: framing::Guard<'a>,
    usage: Usage,
    lengths: Vec<u64>,
}

enum State<'a> {
    Open(Open<'a>),
    Aborted,
    Revoked,
}

pub struct Guard<'a> {
    binding: Binding,
    tenant: &'a TenantBudget,
    capability: Capability,
    last_now: i64,
    state: State<'a>,
}

impl<'a> Guard<'a> {
    /// Pin the advertised extension. Begin in the pre-authentication bucket.
    pub fn bind(
        binding: Binding,
        tenant: &'a TenantBudget,
        capability: Capability,
    ) -> Result<Self, Error> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Error::AccessDenied);
        }
        let auth = AuthState::PreAuth;
        let framing = tenant
            .start(binding.tenant_id, auth, capability)
            .map_err(|_| Error::AccessDenied)?;
        Ok(Self {
            binding,
            tenant,
            capability,
            last_now: 0,
            state: State::Open(Open {
                auth,
                framing,
                usage: Usage::default(),
                lengths: Vec::new(),
            }),
        })
    }

    /// Clockless and independent of policy. Dropping the open command frees
    /// active tenant reservations but leaves rolling charges intact.
    pub fn observe(&mut self, live: Live) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        if live.revoked || matches!(self.state, State::Revoked) {
            self.state = State::Revoked;
            return Err(Error::Revoked);
        }
        if live.aborted || matches!(self.state, State::Aborted) {
            self.state = State::Aborted;
            return Err(Error::Aborted);
        }
        Ok(())
    }

    fn step<T>(
        &mut self,
        live: Live,
        now: i64,
        run: impl FnOnce(&mut Open<'a>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.observe(live)?;
        if now < 0 || now < self.last_now || now.checked_add(framing::WINDOW_SECONDS).is_none() {
            return Err(Error::InvalidTime);
        }
        if !live.eligible {
            return Err(Error::AccessDenied);
        }
        live.policy.validate()?;
        let State::Open(open) = &mut self.state else {
            return Err(Error::Aborted);
        };
        let result = run(open);
        match result {
            Ok(_) => self.last_now = now,
            Err(Error::AccessDenied) => {}
            Err(_) => self.state = State::Aborted,
        }
        result
    }

    /// Call once after successful host admission, between commands. Login
    /// changes tenant buckets without replenishing the connection allowance.
    pub fn authenticate(
        &mut self,
        live: Live,
        now: i64,
        user: &UserPrincipal,
    ) -> Result<(), Error> {
        let tenant = self.tenant;
        let capability = self.capability;
        self.step(live, now, |open| {
            require_direct_user(user, live.binding)?;
            open.authenticate(tenant, live, capability)
        })
    }

    /// Supply exactly the marker without CRLF and monotonic tenant seconds.
    /// Each marker, including an empty literal, consumes one command slot.
    pub fn begin_literal(
        &mut self,
        live: Live,
        now: i64,
        marker: &str,
    ) -> Result<Admission, Error> {
        self.step(live, now, |open| {
            let bytes = literal_size(marker)?;
            let next = open.usage.adding(bytes)?;
            let count = open
                .lengths
                .len()
                .checked_add(1)
                .ok_or(Error::Framing(FramingError::Overflow))?;
            next.check(open.auth, count, live.policy)?;
            open.lengths.try_reserve(1).map_err(|_| Error::Capacity)?;
            let admission = open
                .framing
                .begin_literal(marker, now)
                .map_err(Error::Framing)?;
            open.lengths.push(bytes);
            open.usage = next;
            Ok(admission)
        })
    }

    /// Charge actual octets before staging a chunk. Zero means complete.
    pub fn consume(&mut self, live: Live, now: i64, bytes: usize) -> Result<usize, Error> {
        self.step(live, now, |open| {
            open.check_usage(live.policy)?;
            open.framing.consume(bytes).map_err(Error::Framing)
        })
    }

    /// At a parser-confirmed command terminator, return the ordered lengths
    /// for matching staged bodies. Only command-local accounting resets.
    pub fn finish_command(&mut self, live: Live, now: i64) -> Result<Vec<u64>, Error> {
        let tenant = self.tenant;
        let capability = self.capability;
        self.step(live, now, |open| {
            open.check_usage(live.policy)?;
            let next = tenant
                .start(live.binding.tenant_id, open.auth, capability)
                .map_err(Error::Framing)?;
            std::mem::replace(&mut open.framing, next)
                .finish()
                .map_err(Error::Framing)?;
            open.usage.command_bytes = 0;
            open.usage.largest = 0;
            Ok(std::mem::take(&mut open.lengths))
        })
    }
}

impl<'a> Open<'a> {
    // A tighter live policy also covers previously admitted literals.
    fn check_usage(&self, policy: Policy) -> Result<(), Error> {
        self.usage.check(self.auth, self.lengths.len(), policy)
    }

    fn authenticate(
        &mut self,
        tenant: &'a TenantBudget,
        live: Live,
        capability: Capability,
    ) -> Result<(), Error> {
        if self.auth != AuthState::PreAuth || !self.lengths.is_empty() {
            return Err(Error::AccessDenied);
        }
        self.check_usage(live.policy)?;
        self.framing = tenant
            .start(live.binding.tenant_id, AuthState::Authenticated, capability)
            .map_err(Error::Framing)?;
        self.auth = AuthState::Authenticated;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Capability::*, Error::Framing, *};
    use crate::connection_budget::{self, ConnectionBudget};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use std::{net::Ipv4Addr, time::Duration};

    fn fixture() -> (TenantBudget, Live, ConnectionId) {
        let mut budget = ConnectionBudget::new(connection_budget::Policy {
            max_connections: 2,
            max_per_ip: 2,
            max_per_user: 1,
            command_burst: 1,
            commands_per_second: 1,
            max_literal_bytes: MAX_LITERAL_BYTES,
            max_session_literal_bytes: MAX_CONNECTION_BYTES,
            unauthenticated_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(30),
        })
        .unwrap();
        let mut open = || {
            budget
                .open(Ipv4Addr::LOCALHOST.into(), Duration::ZERO)
                .unwrap()
        };
        let live = Live {
            binding: Binding {
                tenant_id: 1,
                conn_id: open(),
                generation: Generation(3),
            },
            eligible: true,
            aborted: false,
            revoked: false,
            policy: Policy::default(),
        };
        (
            TenantBudget::new(1, framing::Policy::default()).unwrap(),
            live,
            open(),
        )
    }

    // The sealed principal is issued only by the host. Exercise the transition
    // after its direct-user check without constructing a substitute principal.
    fn login(guard: &mut Guard<'_>, live: Live, now: i64) -> Result<(), Error> {
        let tenant = guard.tenant;
        let capability = guard.capability;
        guard.step(live, now, |open| {
            open.authenticate(tenant, live, capability)
        })
    }

    #[test]
    fn binding_precedes_terminal_evidence_and_disclosure() -> Result<(), Error> {
        let (tenant, live, other) = fixture();
        let b = live.binding;
        for binding in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
            Binding { tenant_id: 2, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                Guard::bind(binding, &tenant, LiteralPlus),
                Err(Error::AccessDenied)
            ));
        }
        let mut guard = Guard::bind(b, &tenant, LiteralPlus)?;
        let foreign = [
            Binding { tenant_id: 2, ..b },
            Binding {
                conn_id: other,
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ];
        for binding in foreign {
            let wrong = Live {
                binding,
                revoked: true,
                aborted: true,
                ..live
            };
            assert_eq!(
                guard.begin_literal(wrong, -1, "bad"),
                Err(Error::AccessDenied)
            );
        }
        guard.begin_literal(live, 0, "{0+}")?;
        assert_eq!(
            guard.observe(Live {
                aborted: true,
                ..live
            }),
            Err(Error::Aborted)
        );
        for binding in foreign {
            assert_eq!(
                guard.observe(Live {
                    binding,
                    revoked: true,
                    ..live
                }),
                Err(Error::AccessDenied)
            );
        }
        assert_eq!(guard.observe(live), Err(Error::Aborted));
        Ok(())
    }

    #[test]
    fn matching_closure_survives_bad_clock_policy_and_access_on_every_path() -> Result<(), Error> {
        let (tenant, live, _) = fixture();
        for (revoked, aborted, reason) in [
            (false, true, Error::Aborted),
            (true, false, Error::Revoked),
            (true, true, Error::Revoked),
        ] {
            let terminal = Live {
                revoked,
                aborted,
                eligible: false,
                policy: Policy {
                    max_command_literals: 0,
                    ..live.policy
                },
                ..live
            };
            for path in 0..5 {
                let mut guard = Guard::bind(live.binding, &tenant, LiteralPlus)?;
                guard.begin_literal(live, 1, "{1+}")?;
                let result = match path {
                    0 => guard.observe(terminal),
                    1 => guard.begin_literal(terminal, -1, "bad").map(drop),
                    2 => guard.consume(terminal, i64::MAX, 2).map(drop),
                    3 => guard.finish_command(terminal, 0).map(drop),
                    _ => login(&mut guard, terminal, -1),
                };
                assert_eq!(result, Err(reason));
                assert_eq!(guard.consume(live, -1, 1), Err(reason));
                assert_eq!(guard.finish_command(live, 1), Err(reason));
                assert_eq!(guard.begin_literal(live, 2, "{0+}"), Err(reason));
            }
        }
        Ok(())
    }

    #[test]
    fn only_exact_non_sync_markers_are_accepted_and_errors_are_opaque() -> Result<(), Error> {
        let (tenant, live, _) = fixture();
        for marker in [
            "",
            "{}",
            "{+}",
            "{0}",
            "{01+}",
            "{00+}",
            "{+1+}",
            "{-1+}",
            "{1-}",
            "{1++}",
            "{ 1+}",
            "{1 +}",
            "{1+\t}",
            "{1+\u{c}}",
            "{\u{a0}1+}",
            "{\u{ff11}+}",
            "{1\0+}",
            " {1+}",
            "{1+}\r\n",
            "~{1+}",
            "{1+}{2+}",
            "{4294967296+}",
            "{12345678901+}",
            "private-mailbox {1+} private-body",
        ] {
            let mut guard = Guard::bind(live.binding, &tenant, LiteralPlus)?;
            let err = guard.begin_literal(live, 0, marker).unwrap_err();
            assert_eq!(err, Framing(FramingError::InvalidMarker));
            assert_eq!(format!("{err:?}"), "Framing(InvalidMarker)");
            assert_eq!(guard.observe(live), Err(Error::Aborted));
        }
        assert_eq!(literal_size("{4294967295+}"), Ok(u64::from(u32::MAX)));
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x7888_5E71_0000_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn canonical_marker_round_trip(n in any::<u32>(), raw in ".{0,32}") {
            prop_assert_eq!(literal_size(&format!("{{{n}+}}")), Ok(u64::from(n)));
            prop_assert!(literal_size(&format!("{{0{n}+}}")).is_err(), "padded decimal");
            if let Ok(size) = literal_size(&raw) {
                prop_assert_eq!(raw, format!("{{{size}+}}"));
            }
        }
    }

    #[test]
    fn negotiated_limits_and_bounded_reads() -> Result<(), Error> {
        let (tenant, live, _) = fixture();
        let start = |cap| Guard::bind(live.binding, &tenant, cap);
        assert_eq!(
            start(Disabled)?.begin_literal(live, 0, "{0+}"),
            Err(Framing(FramingError::NotAdvertised))
        );
        let mut minus = start(LiteralMinus)?;
        login(&mut minus, live, 0)?;
        assert_eq!(
            minus.begin_literal(live, 0, "{4096+}")?,
            Admission {
                send_continuation: false,
                read_bound: 4096
            }
        );
        assert_eq!(minus.consume(live, 0, 4096)?, 0);
        assert_eq!(
            minus.begin_literal(live, 0, "{4097+}"),
            Err(Framing(FramingError::LiteralMinusLimit))
        );

        let mut plus = start(LiteralPlus)?;
        login(&mut plus, live, 0)?;
        assert_eq!(plus.begin_literal(live, 0, "{4097+}")?.read_bound, 4096);
        assert_eq!(plus.consume(live, 0, 4096)?, 1);
        assert_eq!(plus.consume(live, 0, 1)?, 0);
        assert_eq!(plus.finish_command(live, 0)?, [4097]);
        assert_eq!(
            plus.begin_literal(live, 0, "{50000001+}"),
            Err(Framing(FramingError::LiteralLimit))
        );
        let mut max = start(LiteralPlus)?;
        login(&mut max, live, 0)?;
        assert_eq!(max.begin_literal(live, 0, "{50000000+}")?.read_bound, 4096);
        Ok(())
    }

    #[test]
    fn slots_reset_but_bytes_survive_login_and_tenant_rollover() -> Result<(), Error> {
        let (tenant, mut live, _) = fixture();
        live.policy = Policy {
            max_pre_auth_bytes: 2,
            max_literal_bytes: 5,
            max_command_literals: 2,
            max_connection_bytes: 7,
        };
        let start = || Guard::bind(live.binding, &tenant, LiteralPlus);
        let mut guard = start()?;
        guard.begin_literal(live, 0, "{2+}")?;
        guard.consume(live, 0, 2)?;
        assert_eq!(
            guard.begin_literal(live, 0, "{1+}"),
            Err(Framing(FramingError::PreAuthLimit))
        );

        let mut guard = start()?;
        assert_eq!(guard.begin_literal(live, 0, "{0+}")?.read_bound, 0);
        guard.begin_literal(live, 0, "{0+}")?;
        assert_eq!(
            guard.begin_literal(live, 0, "{0+}"),
            Err(Framing(FramingError::CountLimit))
        );

        let mut guard = start()?;
        guard.begin_literal(live, 0, "{2+}")?;
        let mut tighter = live;
        tighter.policy.max_pre_auth_bytes = 1;
        assert_eq!(login(&mut guard, tighter, 9), Err(Error::AccessDenied));
        guard.consume(live, 0, 2)?;
        guard.begin_literal(live, 0, "{0+}")?;
        assert_eq!(guard.finish_command(live, 0)?, [2, 0]);
        login(&mut guard, live, 1)?;
        assert_eq!(login(&mut guard, live, 2), Err(Error::AccessDenied));
        guard.begin_literal(live, 1, "{5+}")?;
        guard.consume(live, 1, 5)?;
        assert_eq!(guard.finish_command(live, 1)?, [5]);
        assert_eq!(
            guard.begin_literal(live, 61, "{1+}"),
            Err(Error::ConnectionLimit)
        );
        assert_eq!(guard.observe(live), Err(Error::Aborted));
        Ok(())
    }

    #[test]
    fn invalid_host_input_never_advances_time_or_charges_a_slot() -> Result<(), Error> {
        let (tenant, live, _) = fixture();
        let mut guard = Guard::bind(live.binding, &tenant, LiteralPlus)?;
        guard.begin_literal(live, 5, "{1+}")?;
        let p = live.policy;
        for policy in [
            Policy {
                max_pre_auth_bytes: 0,
                ..p
            },
            Policy {
                max_pre_auth_bytes: LITERAL_MINUS_BYTES + 1,
                ..p
            },
            Policy {
                max_literal_bytes: p.max_pre_auth_bytes,
                ..p
            },
            Policy {
                max_literal_bytes: 0,
                ..p
            },
            Policy {
                max_literal_bytes: MAX_LITERAL_BYTES + 1,
                ..p
            },
            Policy {
                max_command_literals: 0,
                ..p
            },
            Policy {
                max_command_literals: MAX_MESSAGES + 1,
                ..p
            },
            Policy {
                max_connection_bytes: p.max_literal_bytes - 1,
                ..p
            },
            Policy {
                max_connection_bytes: MAX_CONNECTION_BYTES + 1,
                ..p
            },
        ] {
            let bad = Live { policy, ..live };
            assert_eq!(guard.consume(bad, 90, 1), Err(Error::InvalidPolicy));
            assert_eq!(
                guard.begin_literal(bad, 90, "{0+}"),
                Err(Error::InvalidPolicy)
            );
            assert_eq!(guard.finish_command(bad, 90), Err(Error::InvalidPolicy));
        }
        for now in [-1, 4, i64::MAX - 1, i64::MAX] {
            assert_eq!(guard.consume(live, now, 1), Err(Error::InvalidTime));
        }
        assert_eq!(
            guard.consume(
                Live {
                    eligible: false,
                    ..live
                },
                99,
                1
            ),
            Err(Error::AccessDenied)
        );
        assert_eq!(guard.consume(live, 5, 1)?, 0);
        assert_eq!(guard.finish_command(live, 5)?, [1]);
        assert_eq!(
            guard.begin_literal(live, 4, "{0+}"),
            Err(Error::InvalidTime)
        );
        guard.begin_literal(live, 5, "{0+}")?;
        Ok(())
    }

    #[test]
    fn tightened_limits_and_incomplete_bodies_fail_closed() -> Result<(), Error> {
        let (tenant, live, _) = fixture();
        let start = || Guard::bind(live.binding, &tenant, LiteralPlus);
        for path in 0..4 {
            let mut guard = start()?;
            guard.begin_literal(live, 0, "{2+}")?;
            match path {
                0 => assert_eq!(
                    guard.consume(live, 0, 3),
                    Err(Framing(FramingError::InvalidChunk))
                ),
                1 => assert_eq!(
                    guard.finish_command(live, 0),
                    Err(Framing(FramingError::IncompleteLiteral))
                ),
                2 => assert_eq!(
                    guard.begin_literal(live, 0, "{0+}"),
                    Err(Framing(FramingError::IncompleteLiteral))
                ),
                _ => {
                    let policy = Policy {
                        max_pre_auth_bytes: 1,
                        ..live.policy
                    };
                    assert_eq!(
                        guard.consume(Live { policy, ..live }, 0, 1),
                        Err(Framing(FramingError::PreAuthLimit))
                    );
                }
            }
            assert_eq!(guard.observe(live), Err(Error::Aborted));
        }
        let mut guard = start()?;
        login(&mut guard, live, 0)?;
        guard.begin_literal(live, 0, "{3+}")?;
        guard.consume(live, 0, 3)?;
        guard.begin_literal(live, 0, "{0+}")?;
        let policy = Policy {
            max_pre_auth_bytes: 1,
            max_literal_bytes: 2,
            ..live.policy
        };
        assert_eq!(
            guard.finish_command(Live { policy, ..live }, 0),
            Err(Framing(FramingError::LiteralLimit))
        );
        Ok(())
    }

    #[test]
    fn tenant_budget_survives_abort_and_connection_overflow_is_checked() -> Result<(), Error> {
        let (_, live, other) = fixture();
        let tenant = TenantBudget::new(
            1,
            framing::Policy {
                max_pre_auth_bytes: 2,
                max_literal_bytes: 3,
                max_command_bytes: 3,
                max_tenant_bytes: 3,
                ..framing::Policy::default()
            },
        )
        .unwrap();
        let mut guard = Guard::bind(live.binding, &tenant, LiteralPlus)?;
        guard.begin_literal(live, 0, "{2+}")?;
        assert_eq!(
            guard.observe(Live {
                aborted: true,
                ..live
            }),
            Err(Error::Aborted)
        );
        let mut second = live;
        second.binding.conn_id = other;
        let start = || Guard::bind(second.binding, &tenant, LiteralPlus);
        assert_eq!(
            start()?.begin_literal(second, 59, "{2+}"),
            Err(Framing(FramingError::TenantLimit))
        );
        start()?.begin_literal(second, 60, "{2+}")?;
        let usage = Usage {
            connection_bytes: u64::MAX,
            ..Usage::default()
        };
        assert!(matches!(
            usage.adding(1),
            Err(Framing(FramingError::Overflow))
        ));
        Ok(())
    }

    #[test]
    fn user_generation_is_independent_of_preauth_connection_generation() {
        let (_, live, _) = fixture();
        let b = Binding {
            tenant_id: 7,
            generation: Generation(5),
            ..live.binding
        };
        let valid = || Actor {
            domain_id: Some(7),
            generation: Generation(99),
            direct: true,
        };
        assert_eq!(valid().require_direct_user(b), Ok(()));
        for bad in [
            Actor {
                domain_id: Some(8),
                ..valid()
            },
            Actor {
                domain_id: None,
                ..valid()
            },
            Actor {
                generation: Generation(0),
                ..valid()
            },
            Actor {
                direct: false,
                ..valid()
            },
        ] {
            assert_eq!(bad.require_direct_user(b), Err(Error::AccessDenied));
        }
    }
}
