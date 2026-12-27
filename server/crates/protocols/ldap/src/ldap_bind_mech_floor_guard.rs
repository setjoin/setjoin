//! RFC 4513 Bind admission for one server connection generation. Clear the
//! old principal first. Serialize binds and observations, discard any pending
//! exchange on rebind, and change generation on a new TLS handshake.
//!
//! Pass original octet counts and all mechanism fields. Check the name with
//! the appropriate GAL address or DN validator separately. Never pass a DN,
//! password or SASL response here. Verify credentials and threat policy before
//! finishing the exchange. A refusal must never fall back to another method.
#![forbid(unsafe_code)]

use crate::dn_depth_guard::MAX_DN_BYTES;
pub use crate::ldap_bind_dn_syntax_guard::{Binding, State};
pub use crate::sasl_bind_mech_floor_guard::{Bind, MAX_MECHANISM_BYTES};
pub use crate::sasl_ssf_floor_guard::{Tls, MIN_SENSITIVE_SSF};
use setjoin_authz::principals::UserPrincipal;

const MAX_PASSWORD_BYTES: usize = 4_096;
const MAX_TLS_SSF: u16 = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mechanism {
    External = 1,
    Gssapi = 2,
    ScramSha256 = 4,
    OAuthBearer = 8,
}

impl Mechanism {
    // RFC 4422 names are case sensitive. Exact matching also excludes all
    // controls, whitespace, invisible characters and mechanism aliases.
    fn parse(name: &str) -> Option<Self> {
        if name.len() > MAX_MECHANISM_BYTES {
            return None;
        }
        match name {
            "EXTERNAL" => Some(Self::External),
            "GSSAPI" => Some(Self::Gssapi),
            "SCRAM-SHA-256" => Some(Self::ScramSha256),
            "OAUTHBEARER" => Some(Self::OAuthBearer),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Simple,
    Sasl(Mechanism),
}

/// Trusted tenant configuration. Simple always requires a name, a nonempty
/// password and verified TLS. SASL PLAIN is outside this profile even on TLS.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    /// Inclusive TLS security strength factor in bits, 128 through 256.
    pub min_tls_ssf: u16,
    pub allow_simple: bool,
    /// One to four distinct RFC 4422 names from the approved set.
    pub mechanisms: &'a [&'a str],
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Floor {
    min_tls_ssf: u16,
    allow_simple: bool,
    mechanisms: u8,
}

impl Policy<'_> {
    fn compile(self, tenant_id: i64) -> Result<Floor, Denied> {
        if self.tenant_id != tenant_id
            || !(MIN_SENSITIVE_SSF..=MAX_TLS_SSF).contains(&self.min_tls_ssf)
            || !(1..=4).contains(&self.mechanisms.len())
        {
            return Err(Denied::InvalidPolicy);
        }
        let mut mechanisms = 0;
        for name in self.mechanisms {
            let bit = Mechanism::parse(name).ok_or(Denied::InvalidPolicy)? as u8;
            if mechanisms & bit != 0 {
                return Err(Denied::InvalidPolicy);
            }
            mechanisms |= bit;
        }
        Ok(Floor {
            min_tls_ssf: self.min_tls_ssf,
            allow_simple: self.allow_simple,
            mechanisms,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Actor {
    domain: Option<i64>,
    user_id: i64,
    generation: u64,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            user_id: user.user().get(),
            generation: user.generation().0,
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, tenant_id: i64) -> Result<(), Denied> {
        if self.domain != Some(tenant_id)
            || self.user_id <= 0
            || self.generation == 0
            || !self.direct
        {
            return Err(Denied::Ineligible);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Channel {
    tls: Tls,
    external: Option<Actor>,
}

impl Channel {
    /// Supply current negotiated TLS. Only a verified client certificate on
    /// this very handshake may supply the mapped EXTERNAL principal.
    pub fn new(tls: Tls, external: Option<&UserPrincipal>) -> Self {
        Self {
            tls,
            external: external.map(Actor::from),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy<'a>,
    pub channel: Channel,
}

/// Internal categories only. Send a uniform refusal without diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denied {
    BindingMismatch,
    Aborted,
    Revoked,
    InvalidTime,
    InvalidPolicy,
    Anonymous,
    MissingPassword,
    InvalidLength,
    InvalidMechanism,
    MethodDenied,
    TlsRequired,
    Ineligible,
    ChannelChanged,
}

pub struct LdapBindMechFloorGuard {
    binding: Binding,
    state: State,
    last_now: i64,
    held_floor: Floor,
}

impl LdapBindMechFloorGuard {
    pub fn new(binding: Binding, initial: Policy<'_>) -> Result<Self, Denied> {
        if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == 0 {
            return Err(Denied::BindingMismatch);
        }
        Ok(Self {
            binding,
            state: State::Active,
            last_now: 0,
            held_floor: initial.compile(binding.tenant_id)?,
        })
    }

    /// Record trusted lifecycle evidence even without policy, time or a user.
    /// Only this binding can set or see the first terminal cause.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denied> {
        if binding != self.binding {
            return Err(Denied::BindingMismatch);
        }
        if self.state == State::Active && state != State::Active {
            self.state = state;
        }
        match self.state {
            State::Active => Ok(()),
            State::Revoked => Err(Denied::Revoked),
            State::Aborted => Err(Denied::Aborted),
        }
    }

    // Commit trusted tightening even if the subsequent wire request fails.
    // Disjoint valid policies close SASL for this generation.
    fn refresh(&mut self, live: Live<'_>, now: i64) -> Result<(), Denied> {
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Denied::InvalidTime);
        }
        let floor = live.policy.compile(self.binding.tenant_id)?;
        self.held_floor.min_tls_ssf = self.held_floor.min_tls_ssf.max(floor.min_tls_ssf);
        self.held_floor.allow_simple &= floor.allow_simple;
        self.held_floor.mechanisms &= floor.mechanisms;
        self.last_now = now;
        Ok(())
    }

    fn check(&self, channel: Channel, method: Method) -> Result<(), Denied> {
        let floor = self.held_floor;
        let Tls::Verified { ssf } = channel.tls else {
            return Err(Denied::TlsRequired);
        };
        if !(floor.min_tls_ssf..=MAX_TLS_SSF).contains(&ssf) {
            return Err(Denied::TlsRequired);
        }
        let allowed = match method {
            Method::Simple => floor.allow_simple,
            Method::Sasl(mech) => floor.mechanisms & mech as u8 != 0,
        };
        if !allowed {
            return Err(Denied::MethodDenied);
        }
        if method == Method::Sasl(Mechanism::External) && channel.external.is_none() {
            return Err(Denied::Ineligible);
        }
        Ok(())
    }

    /// Begin credential verification only on success. Use monotonic seconds.
    pub fn admit(
        &mut self,
        live: Live<'_>,
        bind: Bind<'_>,
        now: i64,
    ) -> Result<Exchange<'_>, Denied> {
        self.observe(live.binding, live.state)?;
        if let Some(external) = live.channel.external {
            external.require_direct_user(self.binding.tenant_id)?;
        }
        self.refresh(live, now)?;
        let method = match bind {
            Bind::Simple { dn_len: 0, .. } => return Err(Denied::Anonymous),
            Bind::Simple {
                password_len: 0, ..
            } => return Err(Denied::MissingPassword),
            Bind::Simple {
                dn_len,
                password_len,
            } => {
                if dn_len > MAX_DN_BYTES || password_len > MAX_PASSWORD_BYTES {
                    return Err(Denied::InvalidLength);
                }
                Method::Simple
            }
            Bind::Sasl([name]) => {
                Method::Sasl(Mechanism::parse(name).ok_or(Denied::InvalidMechanism)?)
            }
            Bind::Sasl(_) => return Err(Denied::InvalidMechanism),
        };
        self.check(live.channel, method)?;
        Ok(Exchange {
            guard: self,
            channel: live.channel,
            method,
        })
    }
}

/// The exclusive borrow prevents a stale completion after a later Bind.
/// Drop the exchange on cancellation or failed verification.
#[must_use]
pub struct Exchange<'a> {
    guard: &'a mut LdapBindMechFloorGuard,
    channel: Channel,
    method: Method,
}

impl Exchange<'_> {
    pub fn method(&self) -> Method {
        self.method
    }

    /// Forward lifecycle evidence while verification is pending.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denied> {
        self.guard.observe(binding, state)
    }

    /// Recheck fresh server evidence and the sealed result of this exchange
    /// before installing a principal. User and connection generations are
    /// independent. EXTERNAL cannot switch identities or generations.
    pub fn finish(self, live: Live<'_>, user: &UserPrincipal, now: i64) -> Result<(), Denied> {
        self.complete(live, || Actor::from(user), now)
    }

    fn complete(
        self,
        live: Live<'_>,
        actor: impl FnOnce() -> Actor,
        now: i64,
    ) -> Result<(), Denied> {
        self.guard.observe(live.binding, live.state)?;
        if live.channel != self.channel {
            return Err(Denied::ChannelChanged);
        }
        let actor = actor();
        actor.require_direct_user(self.guard.binding.tenant_id)?;
        if self.method == Method::Sasl(Mechanism::External) && self.channel.external != Some(actor)
        {
            return Err(Denied::Ineligible);
        }
        self.guard.refresh(live, now)?;
        self.guard.check(live.channel, self.method)
    }
}

#[cfg(test)]
mod tests {
    use super::{Denied::*, *};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        conn_id: 39,
        generation: 3,
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: BINDING.tenant_id,
        min_tls_ssf: 128,
        allow_simple: true,
        mechanisms: &["EXTERNAL", "GSSAPI", "SCRAM-SHA-256", "OAUTHBEARER"],
    };
    const STRICT: Policy<'static> = Policy {
        min_tls_ssf: 256,
        allow_simple: false,
        mechanisms: &["GSSAPI"],
        ..POLICY
    };
    const USER: Actor = Actor {
        domain: Some(BINDING.tenant_id),
        user_id: 11,
        generation: 2,
        direct: true,
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
        channel: Channel {
            tls: Tls::Verified { ssf: 128 },
            external: None,
        },
    };
    const MUTUAL: Live<'static> = Live {
        channel: Channel {
            tls: Tls::Verified { ssf: 256 },
            external: Some(USER),
        },
        ..LIVE
    };
    const SIMPLE: Bind<'static> = Bind::Simple {
        dn_len: 1,
        password_len: 1,
    };
    const GSS: Bind<'static> = Bind::Sasl(&["GSSAPI"]);
    const EXTERNAL: Bind<'static> = Bind::Sasl(&["EXTERNAL"]);

    fn guard() -> Result<LdapBindMechFloorGuard, Denied> {
        LdapBindMechFloorGuard::new(BINDING, POLICY)
    }

    #[test]
    fn simple_requires_two_nonempty_bounded_fields_even_over_mtls() -> Result<(), Denied> {
        let mut guard = guard()?;
        for (dn_len, password_len, reason) in [
            (0, 0, Anonymous),
            (0, 1, Anonymous),
            (1, 0, MissingPassword),
            (MAX_DN_BYTES + 1, 1, InvalidLength),
            (1, MAX_PASSWORD_BYTES + 1, InvalidLength),
            (usize::MAX, usize::MAX, InvalidLength),
        ] {
            let bind = Bind::Simple {
                dn_len,
                password_len,
            };
            assert_eq!(guard.admit(MUTUAL, bind, 0).err(), Some(reason));
        }
        let bind = Bind::Simple {
            dn_len: MAX_DN_BYTES,
            password_len: MAX_PASSWORD_BYTES,
        };
        let exchange = guard.admit(LIVE, bind, 0)?;
        assert_eq!(exchange.method(), Method::Simple);
        exchange.complete(LIVE, || USER, 0)
    }

    #[test]
    fn every_method_requires_verified_tls_even_with_a_mapping() -> Result<(), Denied> {
        let mut guard = guard()?;
        for tls in [
            Tls::Absent,
            Tls::Unverified,
            Tls::Verified { ssf: 0 },
            Tls::Verified { ssf: 127 },
            Tls::Verified { ssf: 257 },
            Tls::Verified { ssf: u16::MAX },
        ] {
            let live = Live {
                channel: Channel {
                    tls,
                    ..MUTUAL.channel
                },
                ..MUTUAL
            };
            assert_eq!(guard.admit(live, SIMPLE, 0).err(), Some(TlsRequired));
            for name in POLICY.mechanisms {
                assert_eq!(
                    guard.admit(live, Bind::Sasl(&[name]), 0).err(),
                    Some(TlsRequired)
                );
            }
            assert_eq!(
                guard.admit(LIVE, SIMPLE, 0)?.complete(live, || USER, 0),
                Err(ChannelChanged)
            );
        }
        Ok(())
    }

    #[test]
    fn tenant_allowlist_selects_only_the_requested_verifier() -> Result<(), Denied> {
        for (name, mech, live) in [
            ("EXTERNAL", Mechanism::External, MUTUAL),
            ("GSSAPI", Mechanism::Gssapi, LIVE),
            ("SCRAM-SHA-256", Mechanism::ScramSha256, LIVE),
            ("OAUTHBEARER", Mechanism::OAuthBearer, LIVE),
        ] {
            let policy = Policy {
                mechanisms: &[name],
                ..POLICY
            };
            let mut guard = LdapBindMechFloorGuard::new(BINDING, policy)?;
            let exchange = guard.admit(live, Bind::Sasl(&[name]), 0)?;
            assert_eq!(exchange.method(), Method::Sasl(mech));
            exchange.complete(live, || USER, 1)?;
            for other in POLICY.mechanisms {
                if *other != name {
                    assert_eq!(
                        guard.admit(MUTUAL, Bind::Sasl(&[other]), 1).err(),
                        Some(MethodDenied)
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_names_are_neither_normalized_nor_echoed() -> Result<(), Denied> {
        let mut guard = guard()?;
        for name in [
            "",
            "PLAIN",
            "LOGIN",
            "DIGEST-MD5",
            "CRAM-MD5",
            "NTLM",
            "NTLMV2",
            "ANONYMOUS",
            "XOAUTH2",
            "SCRAM-SHA-1",
            "SCRAM-SHA-256-PLUS",
            "gssapi",
            "GSSAPI ",
            " GSSAPI",
            "GSSAPI,EXTERNAL",
            "GSSAPI\0",
            "GSSAPI\r\n",
            "GSSAPI\t",
            "GSSAPI\u{c}",
            "GSSAPI\u{7f}",
            "GSSAPI\u{85}",
            "GSSAPI\u{a0}",
            "GSSAPI\u{034f}",
            "GSSAPI\u{200b}",
            "GSSAPI\u{202e}",
            "GSSAPI\u{2066}",
            "GSSAPI\u{115f}",
            "GSSAPI\u{1160}",
            "GSSAPI\u{3164}",
            "GSSAPI\u{ffa0}",
            "GSSAPI\u{fe00}",
            "GSSAPI\u{fe0f}",
            "GSSAPI\u{e0100}",
            "GSSAPI\u{e01ef}",
            "ABCDEFGHIJKLMNOPQRSTU",
            "cn=private",
            "private-marker",
        ] {
            let error = guard.admit(MUTUAL, Bind::Sasl(&[name]), 0).err();
            assert_eq!(format!("{error:?}"), "Some(InvalidMechanism)");
            let policy = Policy {
                mechanisms: &["EXTERNAL", name],
                ..POLICY
            };
            assert_eq!(
                guard.admit(Live { policy, ..LIVE }, SIMPLE, 1).err(),
                Some(InvalidPolicy)
            );
        }
        for fields in [&[][..], &["GSSAPI", "GSSAPI"], &["GSSAPI", "EXTERNAL"]] {
            assert_eq!(
                guard.admit(LIVE, Bind::Sasl(fields), 0).err(),
                Some(InvalidMechanism)
            );
        }
        assert_eq!(
            guard
                .admit(
                    Live {
                        channel: Channel::new(Tls::Absent, None),
                        ..LIVE
                    },
                    Bind::Sasl(&["PLAIN"]),
                    0
                )
                .err(),
            Some(InvalidMechanism)
        );
        Ok(())
    }

    #[test]
    fn finish_requires_a_direct_user_and_pins_external_identity() -> Result<(), Denied> {
        let mut guard = guard()?;
        assert_eq!(guard.admit(LIVE, EXTERNAL, 0).err(), Some(Ineligible));
        for actor in [
            Actor {
                domain: None,
                ..USER
            },
            Actor {
                domain: Some(8),
                ..USER
            },
            Actor { user_id: 0, ..USER },
            Actor {
                generation: 0,
                ..USER
            },
            Actor {
                direct: false,
                ..USER
            },
        ] {
            let mut invalid = MUTUAL;
            invalid.channel.external = Some(actor);
            assert_eq!(guard.admit(invalid, EXTERNAL, 10).err(), Some(Ineligible));
            for bind in [SIMPLE, GSS] {
                assert_eq!(
                    guard.admit(LIVE, bind, 0)?.complete(LIVE, || actor, 10),
                    Err(Ineligible)
                );
            }
        }
        for other in [
            Actor {
                user_id: 12,
                ..USER
            },
            Actor {
                generation: 3,
                ..USER
            },
        ] {
            let mut changed = MUTUAL;
            changed.channel.external = Some(other);
            changed.policy = STRICT;
            assert_eq!(
                guard
                    .admit(MUTUAL, EXTERNAL, 0)?
                    .complete(MUTUAL, || other, 0),
                Err(Ineligible)
            );
            assert_eq!(
                guard
                    .admit(MUTUAL, EXTERNAL, 0)?
                    .complete(changed, || unreachable!(), 10),
                Err(ChannelChanged)
            );
            assert_eq!(guard.last_now, 0);
            assert!(guard.held_floor == POLICY.compile(BINDING.tenant_id)?);
        }
        Ok(())
    }

    #[test]
    fn valid_tightening_survives_rejected_requests_and_policy_rollback() -> Result<(), Denied> {
        let mut guard = guard()?;
        let strict = Live {
            policy: STRICT,
            ..LIVE
        };
        assert_eq!(guard.admit(strict, GSS, 5).err(), Some(TlsRequired));
        assert_eq!(guard.admit(MUTUAL, GSS, 4).err(), Some(InvalidTime));
        assert_eq!(guard.admit(LIVE, GSS, 5).err(), Some(TlsRequired));
        for bind in [SIMPLE, EXTERNAL, Bind::Sasl(&["OAUTHBEARER"])] {
            assert_eq!(guard.admit(MUTUAL, bind, 5).err(), Some(MethodDenied));
        }
        guard.admit(MUTUAL, GSS, 5)?.complete(MUTUAL, || USER, 6)?;
        let disjoint = Policy {
            mechanisms: &["EXTERNAL"],
            ..POLICY
        };
        assert_eq!(
            guard
                .admit(
                    Live {
                        policy: disjoint,
                        ..MUTUAL
                    },
                    EXTERNAL,
                    6
                )
                .err(),
            Some(MethodDenied)
        );
        assert_eq!(guard.admit(MUTUAL, GSS, 6).err(), Some(MethodDenied));
        Ok(())
    }

    #[test]
    fn invalid_policy_and_clock_cannot_advance_either_floor() -> Result<(), Denied> {
        let mut guard = guard()?;
        guard.admit(LIVE, SIMPLE, 1)?.complete(LIVE, || USER, 1)?;
        let initial = guard.held_floor;
        for policy in [
            Policy {
                tenant_id: 8,
                ..STRICT
            },
            Policy {
                min_tls_ssf: 127,
                ..STRICT
            },
            Policy {
                min_tls_ssf: 257,
                ..STRICT
            },
            Policy {
                min_tls_ssf: u16::MAX,
                ..STRICT
            },
            Policy {
                mechanisms: &[],
                ..STRICT
            },
            Policy {
                mechanisms: &["GSSAPI", "GSSAPI"],
                ..STRICT
            },
            Policy {
                mechanisms: &["GSSAPI", "PLAIN"],
                ..STRICT
            },
            Policy {
                mechanisms: &["GSSAPI"; 5],
                ..STRICT
            },
        ] {
            let live = Live { policy, ..MUTUAL };
            assert_eq!(
                LdapBindMechFloorGuard::new(BINDING, policy).err(),
                Some(InvalidPolicy)
            );
            assert_eq!(
                guard.admit(live, GSS, i64::MAX - 1).err(),
                Some(InvalidPolicy)
            );
            assert!(guard.held_floor == initial);
            assert_eq!(guard.last_now, 1);
        }
        for now in [i64::MIN, -1, 0, i64::MAX] {
            let live = Live {
                policy: STRICT,
                ..MUTUAL
            };
            assert_eq!(guard.admit(live, GSS, now).err(), Some(InvalidTime));
            assert!(guard.held_floor == initial);
            assert_eq!(guard.last_now, 1);
        }
        guard
            .admit(LIVE, SIMPLE, 1)?
            .complete(LIVE, || USER, i64::MAX - 1)
    }

    #[test]
    fn completion_rechecks_live_policy_and_clock() -> Result<(), Denied> {
        let mut guard = guard()?;
        let strict = Live {
            policy: STRICT,
            ..MUTUAL
        };
        let mut invalid = strict;
        invalid.policy.min_tls_ssf = 257;
        for (live, now, reason) in [
            (invalid, 7, InvalidPolicy),
            (strict, i64::MAX, InvalidTime),
            (strict, 1, InvalidTime),
        ] {
            assert_eq!(
                guard.admit(MUTUAL, SIMPLE, 2)?.complete(live, || USER, now),
                Err(reason)
            );
        }
        assert_eq!(
            guard.admit(MUTUAL, SIMPLE, 2)?.complete(strict, || USER, 3),
            Err(MethodDenied)
        );
        assert_eq!(guard.admit(MUTUAL, SIMPLE, 3).err(), Some(MethodDenied));
        Ok(())
    }

    #[test]
    fn binding_is_checked_before_reading_or_setting_terminal_state() -> Result<(), Denied> {
        for binding in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                conn_id: 0,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            assert_eq!(
                LdapBindMechFloorGuard::new(binding, POLICY).err(),
                Some(BindingMismatch)
            );
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                conn_id: 40,
                ..BINDING
            },
            Binding {
                generation: 4,
                ..BINDING
            },
        ] {
            let mut guard = guard()?;
            let foreign = Live {
                binding,
                state: State::Revoked,
                ..LIVE
            };
            assert_eq!(
                guard.admit(foreign, SIMPLE, -1).err(),
                Some(BindingMismatch)
            );
            guard.observe(BINDING, State::Active)?;
            assert_eq!(guard.observe(BINDING, State::Aborted), Err(Aborted));
            assert_eq!(guard.observe(binding, State::Active), Err(BindingMismatch));
            assert_eq!(guard.observe(BINDING, State::Revoked), Err(Aborted));
        }
        Ok(())
    }

    #[test]
    fn first_terminal_event_wins_without_clock_policy_or_actor() -> Result<(), Denied> {
        for (state, reason) in [(State::Aborted, Aborted), (State::Revoked, Revoked)] {
            let mut terminal = LIVE;
            terminal.state = state;
            terminal.policy.mechanisms = &[];
            let mut at_start = guard()?;
            assert_eq!(at_start.admit(terminal, SIMPLE, -1).err(), Some(reason));
            assert_eq!(at_start.admit(LIVE, GSS, 0).err(), Some(reason));

            let mut pending = guard()?;
            let mut exchange = pending.admit(LIVE, GSS, 0)?;
            assert_eq!(exchange.observe(BINDING, state), Err(reason));
            assert_eq!(exchange.complete(LIVE, || unreachable!(), 1), Err(reason));

            let mut at_finish = guard()?;
            let exchange = at_finish.admit(LIVE, SIMPLE, 0)?;
            assert_eq!(
                exchange.complete(terminal, || unreachable!(), i64::MAX),
                Err(reason)
            );
            assert_eq!(at_finish.observe(BINDING, State::Active), Err(reason));
        }
        Ok(())
    }
}
