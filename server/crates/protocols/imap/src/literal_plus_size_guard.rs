//! RFC 7888 admission for one authenticated session generation. Serialize
//! notifications and framing on the same guard. Share the listener's
//! TenantBudget across sessions and pin the advertised capability at bind.
//! Use nondecreasing seconds from the tenant budget's clock for all steps.
//!
//! Check each marker before a continuation or body read. Stage only checked
//! chunks, discard the command and close on framing failure. A rejected host
//! snapshot grants no progress. Retry only the same step with fresh evidence
//! or report an abort. Command authorization and durable quota remain separate.
#![forbid(unsafe_code)]

use crate::literal_plus_cap_guard as framing;
use crate::multiappend_batch_plan::{MAX_BATCH_BYTES, MAX_LITERAL_BYTES, MAX_MESSAGES};
pub use framing::{Admission, Capability, Error as FramingError, TenantBudget, Totals};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    /// Assigned by the server, unique among concurrent sessions.
    pub session_id: u64,
    pub user_id: i64,
    pub generation: Generation,
}

/// Live ceilings in addition to the shared tenant and listener limits.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_literal_bytes: u64,
    pub max_command_bytes: u64,
    pub max_command_literals: usize,
}

/// Trusted session evidence. Supply terminal flags even if authorization
/// or policy resolution failed. Expiry is exclusive.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub revoked: bool,
    pub aborted: bool,
    pub eligible: bool,
    pub expires_at: i64,
    pub policy: Policy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Revoked,
    Aborted,
    InvalidTime,
    InvalidPolicy,
    Framing(FramingError),
}

fn require_direct_user(user: &UserPrincipal, binding: Binding) -> Result<(), Error> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.user().get() != binding.user_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Error::AccessDenied);
    }
    Ok(())
}

// The listener parser allows padded numbers. Require a canonical unsigned
// IMAP number here before charging either the live or shared budget.
fn literal_size(marker: &str) -> Result<u64, FramingError> {
    let inner = marker
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or(FramingError::InvalidMarker)?;
    let digits = inner.strip_suffix('+').unwrap_or(inner);
    if !(1..=10).contains(&digits.len())
        || (digits.len() > 1 && digits.starts_with('0'))
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(FramingError::InvalidMarker);
    }
    digits
        .parse::<u32>()
        .map(u64::from)
        .map_err(|_| FramingError::InvalidMarker)
}

#[derive(Clone, Copy, Default)]
struct Usage {
    totals: Totals,
    largest: u64,
}

impl Usage {
    fn adding(self, bytes: u64) -> Result<Self, FramingError> {
        Ok(Self {
            totals: Totals {
                bytes: self
                    .totals
                    .bytes
                    .checked_add(bytes)
                    .ok_or(FramingError::Overflow)?,
                literals: self
                    .totals
                    .literals
                    .checked_add(1)
                    .ok_or(FramingError::Overflow)?,
            },
            largest: self.largest.max(bytes),
        })
    }

    fn check(self, policy: Policy) -> Result<(), FramingError> {
        if self.largest > policy.max_literal_bytes {
            return Err(FramingError::LiteralLimit);
        }
        if self.totals.bytes > policy.max_command_bytes {
            return Err(FramingError::CommandLimit);
        }
        if self.totals.literals > policy.max_command_literals {
            return Err(FramingError::CountLimit);
        }
        Ok(())
    }
}

struct Command<'a> {
    framing: framing::Guard<'a>,
    usage: Usage,
}

enum State<'a> {
    Open(Command<'a>),
    Revoked,
    Aborted,
}

pub struct Guard<'a> {
    binding: Binding,
    tenant: &'a TenantBudget,
    capability: Capability,
    last_now: i64,
    state: State<'a>,
}

impl<'a> Guard<'a> {
    pub fn bind(
        user: &UserPrincipal,
        binding: Binding,
        tenant: &'a TenantBudget,
        capability: Capability,
    ) -> Result<Self, Error> {
        require_direct_user(user, binding)?;
        Self::bind_verified(binding, tenant, capability)
    }

    fn bind_verified(
        binding: Binding,
        tenant: &'a TenantBudget,
        capability: Capability,
    ) -> Result<Self, Error> {
        if binding.tenant_id <= 0
            || binding.session_id == 0
            || binding.user_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Error::AccessDenied);
        }
        let framing = tenant
            .start(
                binding.tenant_id,
                framing::AuthState::Authenticated,
                capability,
            )
            .map_err(|_| Error::AccessDenied)?;
        Ok(Self {
            binding,
            tenant,
            capability,
            last_now: 0,
            state: State::Open(Command {
                framing,
                usage: Usage::default(),
            }),
        })
    }

    /// Clockless notification path. Closing releases active reservations
    /// while preserving rolling tenant charges. Success grants no access.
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
        run: impl FnOnce(&mut Command<'a>) -> Result<T, FramingError>,
    ) -> Result<T, Error> {
        self.observe(live)?;
        if now < 0 || now < self.last_now || now.checked_add(framing::WINDOW_SECONDS).is_none() {
            return Err(Error::InvalidTime);
        }
        if !live.eligible || now >= live.expires_at {
            return Err(Error::AccessDenied);
        }
        let p = live.policy;
        if !(1..=MAX_LITERAL_BYTES).contains(&p.max_literal_bytes)
            || !(p.max_literal_bytes..=MAX_BATCH_BYTES).contains(&p.max_command_bytes)
            || !(1..=MAX_MESSAGES).contains(&p.max_command_literals)
        {
            return Err(Error::InvalidPolicy);
        }
        let State::Open(command) = &mut self.state else {
            return Err(Error::Aborted);
        };
        // A tighter policy also covers previously admitted literals.
        match command.usage.check(p).and_then(|()| run(command)) {
            Ok(value) => {
                self.last_now = now;
                Ok(value)
            }
            Err(error) => {
                self.state = State::Aborted;
                Err(Error::Framing(error))
            }
        }
    }

    /// Supply exactly `{n}` or `{n+}` after checking and removing CRLF.
    /// The shared framer enforces the 4096-octet LITERAL- rule only on
    /// non-synchronizing markers and accounts for empty literals too.
    pub fn begin_literal(
        &mut self,
        live: Live,
        now: i64,
        marker: &str,
    ) -> Result<Admission, Error> {
        self.step(live, now, |command| {
            let next = command.usage.adding(literal_size(marker)?)?;
            next.check(live.policy)?;
            let admission = command.framing.begin_literal(marker, now)?;
            command.usage = next;
            Ok(admission)
        })
    }

    /// Charge a body chunk before staging it. Zero returned means complete.
    pub fn consume(&mut self, live: Live, now: i64, bytes: usize) -> Result<usize, Error> {
        self.step(live, now, |command| command.framing.consume(bytes))
    }

    /// Only at a parser-confirmed command terminator. Reset command charges
    /// after all declared bodies have arrived, preserving the session clock.
    pub fn finish_command(&mut self, live: Live, now: i64) -> Result<Totals, Error> {
        let tenant = self.tenant;
        let capability = self.capability;
        self.step(live, now, |command| {
            let next = tenant.start(
                live.binding.tenant_id,
                framing::AuthState::Authenticated,
                capability,
            )?;
            let totals = std::mem::replace(&mut command.framing, next).finish()?;
            command.usage = Usage::default();
            Ok(totals)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Capability::*, Error::Framing, *};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        session_id: 2,
        user_id: 3,
        generation: Generation(4),
    };
    const POLICY: Policy = Policy {
        max_literal_bytes: MAX_LITERAL_BYTES,
        max_command_bytes: MAX_BATCH_BYTES,
        max_command_literals: MAX_MESSAGES,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        revoked: false,
        aborted: false,
        eligible: true,
        expires_at: i64::MAX,
        policy: POLICY,
    };

    fn tenant() -> TenantBudget {
        TenantBudget::new(BINDING.tenant_id, framing::Policy::default()).unwrap()
    }

    fn guard(tenant: &TenantBudget, capability: Capability) -> Guard<'_> {
        Guard::bind_verified(BINDING, tenant, capability).unwrap()
    }

    #[test]
    fn reject_invalid_bindings_and_foreign_notifications_even_after_closure() {
        let tenant = tenant();
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                session_id: 0,
                ..BINDING
            },
            Binding {
                user_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::bind_verified(binding, &tenant, LiteralPlus),
                Err(Error::AccessDenied)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                session_id: 9,
                ..BINDING
            },
            Binding {
                user_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
        ] {
            let mut session = guard(&tenant, LiteralPlus);
            let foreign = Live {
                binding,
                revoked: true,
                aborted: true,
                ..LIVE
            };
            assert_eq!(
                session.begin_literal(foreign, -1, "{1+}"),
                Err(Error::AccessDenied)
            );
            assert!(session.begin_literal(LIVE, 0, "{1+}").is_ok());
            assert_eq!(
                session.observe(Live {
                    aborted: true,
                    ..LIVE
                }),
                Err(Error::Aborted)
            );
            assert_eq!(session.observe(foreign), Err(Error::AccessDenied));
            assert_eq!(session.observe(LIVE), Err(Error::Aborted));
        }
    }

    #[test]
    fn matching_evidence_latches_on_every_path_even_without_clock_or_access() {
        let tenant = tenant();
        for (revoked, aborted, error) in [
            (true, false, Error::Revoked),
            (false, true, Error::Aborted),
            (true, true, Error::Revoked),
        ] {
            let terminal = Live {
                revoked,
                aborted,
                eligible: false,
                expires_at: 0,
                policy: Policy {
                    max_command_literals: 0,
                    ..POLICY
                },
                ..LIVE
            };
            for path in 0..4 {
                let mut session = guard(&tenant, LiteralMinus);
                session.begin_literal(LIVE, 1, "{1}").unwrap();
                let result = match path {
                    0 => session.observe(terminal),
                    1 => session.begin_literal(terminal, -1, "bad").map(drop),
                    2 => session.consume(terminal, i64::MAX, 0).map(drop),
                    _ => session.finish_command(terminal, 0).map(drop),
                };
                assert_eq!(result, Err(error));
                assert_eq!(session.consume(LIVE, -1, 1), Err(error));
                assert_eq!(session.finish_command(LIVE, 2), Err(error));
                assert_eq!(session.begin_literal(LIVE, 2, "{0}"), Err(error));
            }
        }
    }

    #[test]
    fn non_sync_limit_depends_on_advertisement_and_exact_marker() -> Result<(), Error> {
        let tenant = tenant();
        let mut minus = guard(&tenant, LiteralMinus);
        assert_eq!(
            minus.begin_literal(LIVE, 0, "{4096+}")?,
            Admission {
                send_continuation: false,
                read_bound: 4096
            }
        );
        assert_eq!(minus.consume(LIVE, 0, 4096)?, 0);
        assert!(minus.begin_literal(LIVE, 0, "{4097}")?.send_continuation);
        assert_eq!(minus.consume(LIVE, 0, 4096)?, 1);
        assert_eq!(minus.consume(LIVE, 0, 1)?, 0);
        assert_eq!(
            minus.begin_literal(LIVE, 0, "{4097+}"),
            Err(Framing(FramingError::LiteralMinusLimit))
        );
        assert_eq!(minus.finish_command(LIVE, 0), Err(Error::Aborted));

        let mut disabled = guard(&tenant, Disabled);
        assert!(disabled.begin_literal(LIVE, 0, "{0}")?.send_continuation);
        assert_eq!(
            disabled.begin_literal(LIVE, 0, "{0+}"),
            Err(Framing(FramingError::NotAdvertised))
        );

        let mut plus = guard(&tenant, LiteralPlus);
        assert_eq!(
            plus.begin_literal(LIVE, 0, "{50000000+}")?,
            Admission {
                send_continuation: false,
                read_bound: 4096
            }
        );
        assert_eq!(
            guard(&tenant, LiteralPlus).begin_literal(LIVE, 0, "{50000001+}"),
            Err(Framing(FramingError::LiteralLimit))
        );
        Ok(())
    }

    #[test]
    fn checked_totals_reject_overflow_before_policy_comparison() {
        for totals in [
            Totals {
                bytes: u64::MAX,
                literals: 0,
            },
            Totals {
                bytes: 0,
                literals: usize::MAX,
            },
        ] {
            let usage = Usage { totals, largest: 0 };
            assert!(matches!(usage.adding(1), Err(FramingError::Overflow)));
        }
    }

    #[test]
    fn cumulative_charge_includes_sync_and_empty_literals_until_finish() -> Result<(), Error> {
        let tenant = tenant();
        let live = Live {
            policy: Policy {
                max_literal_bytes: 4,
                max_command_bytes: 7,
                max_command_literals: 3,
            },
            ..LIVE
        };
        let mut session = guard(&tenant, LiteralPlus);
        assert_eq!(
            session.begin_literal(live, 0, "{5+}"),
            Err(Framing(FramingError::LiteralLimit))
        );
        assert_eq!(session.observe(LIVE), Err(Error::Aborted));

        let mut session = guard(&tenant, LiteralPlus);
        session.begin_literal(live, 0, "{4+}")?;
        session.consume(live, 1, 4)?;
        session.begin_literal(live, 2, "{3}")?;
        session.consume(live, 2, 3)?;
        assert_eq!(session.begin_literal(live, 3, "{0+}")?.read_bound, 0);
        assert_eq!(
            session.finish_command(live, 3)?,
            Totals {
                bytes: 7,
                literals: 3
            }
        );
        assert_eq!(
            session.begin_literal(live, 2, "{0}"),
            Err(Error::InvalidTime)
        );
        for marker in ["{0}", "{0+}", "{0}"] {
            session.begin_literal(live, 3, marker)?;
        }
        assert_eq!(
            session.begin_literal(live, 3, "{0+}"),
            Err(Framing(FramingError::CountLimit))
        );
        assert_eq!(session.finish_command(LIVE, 3), Err(Error::Aborted));

        let mut session = guard(&tenant, LiteralPlus);
        session.begin_literal(live, 3, "{4}")?;
        session.consume(live, 3, 4)?;
        assert_eq!(
            session.begin_literal(live, 70, "{4+}"),
            Err(Framing(FramingError::CommandLimit))
        );
        assert_eq!(session.begin_literal(LIVE, 70, "{1}"), Err(Error::Aborted));
        Ok(())
    }

    #[test]
    fn invalid_host_evidence_never_advances_clock_or_spends_budget() -> Result<(), Error> {
        let tenant = tenant();
        let mut session = guard(&tenant, LiteralPlus);
        session.begin_literal(LIVE, 5, "{1+}")?;
        for policy in [
            Policy {
                max_literal_bytes: 0,
                ..POLICY
            },
            Policy {
                max_literal_bytes: MAX_LITERAL_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_command_bytes: 0,
                ..POLICY
            },
            Policy {
                max_command_bytes: MAX_LITERAL_BYTES - 1,
                ..POLICY
            },
            Policy {
                max_command_bytes: MAX_BATCH_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_command_literals: 0,
                ..POLICY
            },
            Policy {
                max_command_literals: MAX_MESSAGES + 1,
                ..POLICY
            },
        ] {
            let bad = Live { policy, ..LIVE };
            assert_eq!(session.consume(bad, 90, 1), Err(Error::InvalidPolicy));
            assert_eq!(session.finish_command(bad, 90), Err(Error::InvalidPolicy));
            assert_eq!(
                session.begin_literal(bad, 90, "{1+}"),
                Err(Error::InvalidPolicy)
            );
        }
        for now in [-1, 4, i64::MAX - 1, i64::MAX] {
            assert_eq!(session.consume(LIVE, now, 1), Err(Error::InvalidTime));
        }
        for live in [
            Live {
                eligible: false,
                ..LIVE
            },
            Live {
                expires_at: 90,
                ..LIVE
            },
        ] {
            assert_eq!(session.consume(live, 90, 1), Err(Error::AccessDenied));
        }
        assert_eq!(session.consume(LIVE, 5, 1)?, 0);
        assert_eq!(
            session.finish_command(LIVE, 5)?,
            Totals {
                bytes: 1,
                literals: 1
            }
        );
        Ok(())
    }

    #[test]
    fn revocation_releases_active_bytes_but_preserves_tenant_window() -> Result<(), Error> {
        let tenant = TenantBudget::new(
            BINDING.tenant_id,
            framing::Policy {
                max_pre_auth_bytes: 1,
                max_literal_bytes: 5,
                max_command_bytes: 5,
                max_tenant_bytes: 5,
                ..framing::Policy::default()
            },
        )
        .unwrap();
        let mut first = guard(&tenant, LiteralPlus);
        first.begin_literal(LIVE, 0, "{5+}")?;
        assert_eq!(
            first.observe(Live {
                revoked: true,
                ..LIVE
            }),
            Err(Error::Revoked)
        );
        let other = Live {
            binding: Binding {
                session_id: 7,
                user_id: 8,
                ..BINDING
            },
            ..LIVE
        };
        let second = || Guard::bind_verified(other.binding, &tenant, LiteralPlus);
        assert_eq!(
            second()?.begin_literal(other, 59, "{1+}"),
            Err(Framing(FramingError::TenantLimit))
        );
        second()?.begin_literal(other, 60, "{5+}")?;
        assert_eq!(first.consume(LIVE, 60, 5), Err(Error::Revoked));
        Ok(())
    }

    #[test]
    fn tightened_limit_covers_prior_literals_and_body_errors_abort() -> Result<(), Error> {
        let tenant = tenant();
        let mut session = guard(&tenant, LiteralPlus);
        session.begin_literal(LIVE, 0, "{3}")?;
        session.consume(LIVE, 0, 3)?;
        session.begin_literal(LIVE, 0, "{0+}")?;
        let tighter = Live {
            policy: Policy {
                max_literal_bytes: 2,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            session.finish_command(tighter, 0),
            Err(Framing(FramingError::LiteralLimit))
        );
        assert_eq!(session.observe(LIVE), Err(Error::Aborted));

        for bytes in [0, 2, usize::MAX] {
            let mut session = guard(&tenant, LiteralPlus);
            session.begin_literal(LIVE, 0, "{1+}")?;
            assert_eq!(
                session.consume(LIVE, 0, bytes),
                Err(Framing(FramingError::InvalidChunk))
            );
            assert_eq!(session.consume(LIVE, 0, 1), Err(Error::Aborted));
        }
        let mut session = guard(&tenant, LiteralPlus);
        session.begin_literal(LIVE, 0, "{1+}")?;
        assert_eq!(
            session.finish_command(LIVE, 0),
            Err(Framing(FramingError::IncompleteLiteral))
        );
        assert_eq!(session.observe(LIVE), Err(Error::Aborted));
        Ok(())
    }

    #[test]
    fn malformed_markers_never_echo_input_and_abort_the_session() {
        let tenant = tenant();
        for marker in [
            "",
            "{}",
            "{+}",
            "{00}",
            "{01+}",
            "{0000000001+}",
            "{+1}",
            "{-1+}",
            "{1-}",
            "{1++}",
            "~{1+}",
            " {1}",
            "{1+}\r\n",
            "{1\0}",
            "{1\u{c}}",
            "{１+}",
            "{4294967296+}",
            "{12345678901}",
            "{1+}{2}",
            "{private-input}",
        ] {
            let mut session = guard(&tenant, LiteralPlus);
            let error = session.begin_literal(LIVE, 0, marker).unwrap_err();
            assert_eq!(error, Framing(FramingError::InvalidMarker));
            assert_eq!(format!("{error:?}"), "Framing(InvalidMarker)");
            assert_eq!(session.begin_literal(LIVE, 0, "{0}"), Err(Error::Aborted));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_7888),
            ..ProptestConfig::default()
        })]

        #[test]
        fn only_canonical_numbers_round_trip(n in any::<u32>(), suffix in prop::sample::select(vec!["", "+"])) {
            prop_assert_eq!(literal_size(&format!("{{{n}{suffix}}}")), Ok(u64::from(n)));
            prop_assert_eq!(literal_size(&format!("{{0{n}{suffix}}}")), Err(FramingError::InvalidMarker));
        }
    }
}
