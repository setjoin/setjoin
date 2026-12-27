//! LDAP Bind admission only. Clear the previous binding first. Check the
//! original fields before credential processing, then finish the same SASL
//! exchange before installing a principal. Discard pending exchanges on
//! rebind, disconnect or policy replacement. Never retry a refusal as Simple.
//! Credential verification, threat checks and directory ACLs remain separate.
#![forbid(unsafe_code)]

use crate::sasl_ssf_floor_guard::{Tls, MIN_SENSITIVE_SSF};
use setjoin_authz::principals::UserPrincipal;
use std::num::NonZeroU64;

/// RFC 4422 section 3.1. Names are case-sensitive ASCII without padding.
pub const MAX_MECHANISM_BYTES: usize = 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mechanism {
    External = 1,
    Plain = 2,
    OAuthBearer = 4,
}

impl Mechanism {
    fn parse(name: &str) -> Result<Self, Rejection> {
        if name.len() > MAX_MECHANISM_BYTES {
            return Err(Rejection::InvalidMechanism);
        }
        match name {
            "EXTERNAL" => Ok(Self::External),
            "PLAIN" => Ok(Self::Plain),
            "OAUTHBEARER" => Ok(Self::OAuthBearer),
            _ => Err(Rejection::InvalidMechanism),
        }
    }
}

pub struct Policy<'a> {
    pub mechanisms: &'a [&'a str],
    /// Applies only to an empty name and empty Simple password (RFC 4513).
    pub allow_anonymous: bool,
}

/// Preserve field multiplicity. Never pass the DN, password or SASL response.
pub enum Bind<'a> {
    Simple { dn_len: usize, password_len: usize },
    Sasl(&'a [&'a str]),
}

/// Internal reasons only. Return a generic refusal without a diagnostic,
/// matched DN, mechanism list or challenge on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidPolicy,
    InvalidScope,
    InvalidMechanism,
    MethodDenied,
    TlsRequired,
    ChannelChanged,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Actor {
    domain: Option<i64>,
    user_id: i64,
    generation: u64,
    direct: bool,
}

impl Actor {
    fn from_user(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            user_id: user.user().get(),
            generation: user.generation().0,
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }

    fn require_direct_user(self, tenant_id: i64) -> Result<(), Rejection> {
        if self.domain != Some(tenant_id)
            || self.user_id <= 0
            || self.generation == 0
            || !self.direct
        {
            return Err(Rejection::InvalidScope);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Channel {
    id: NonZeroU64,
    tls: Tls,
    external: Option<Actor>,
}

impl Channel {
    /// Use a fresh server ID per connection/handshake and current negotiated
    /// TLS (including implicit LDAPS). Only supply an EXTERNAL identity mapped
    /// from a verified client certificate on this channel, never a claimed DN.
    pub fn new(id: NonZeroU64, tls: Tls, external: Option<&UserPrincipal>) -> Self {
        Self {
            id,
            tls,
            external: external.map(Actor::from_user),
        }
    }
}

pub struct SaslBindMechFloorGuard {
    tenant_id: i64,
    allowed: u8,
    allow_anonymous: bool,
}

#[must_use]
pub enum Admission {
    /// Leave the session without a principal or directory rights.
    Anonymous,
    Sasl(Exchange),
}

pub struct Exchange {
    tenant_id: i64,
    channel: Channel,
    mechanism: Mechanism,
}

impl SaslBindMechFloorGuard {
    /// Compile one trusted directory tenant's complete policy. Reject the
    /// entire list on any invalid entry, including a repeated mechanism.
    pub fn new(tenant_id: i64, policy: Policy<'_>) -> Result<Self, Rejection> {
        if tenant_id <= 0 {
            return Err(Rejection::InvalidScope);
        }
        if !(1..=3).contains(&policy.mechanisms.len()) {
            return Err(Rejection::InvalidPolicy);
        }
        let mut allowed = 0;
        for name in policy.mechanisms {
            let bit = Mechanism::parse(name).map_err(|_| Rejection::InvalidPolicy)? as u8;
            if allowed & bit != 0 {
                return Err(Rejection::InvalidPolicy);
            }
            allowed |= bit;
        }
        Ok(Self {
            tenant_id,
            allowed,
            allow_anonymous: policy.allow_anonymous,
        })
    }

    /// Check every Bind, even after a successful protected exchange. A TLS
    /// offer, port number or previous handshake is insufficient.
    pub fn admit(&self, channel: Channel, bind: Bind<'_>) -> Result<Admission, Rejection> {
        if !matches!(
            channel.tls,
            Tls::Verified {
                ssf: MIN_SENSITIVE_SSF..=256
            }
        ) {
            return Err(Rejection::TlsRequired);
        }
        let mechanism = match bind {
            Bind::Simple {
                dn_len: 0,
                password_len: 0,
            } if self.allow_anonymous => {
                return Ok(Admission::Anonymous);
            }
            Bind::Simple { .. } => return Err(Rejection::MethodDenied),
            Bind::Sasl([name]) => Mechanism::parse(name)?,
            Bind::Sasl(_) => return Err(Rejection::InvalidMechanism),
        };
        if self.allowed & mechanism as u8 == 0 {
            return Err(Rejection::MethodDenied);
        }
        if mechanism == Mechanism::External {
            channel
                .external
                .ok_or(Rejection::InvalidScope)?
                .require_direct_user(self.tenant_id)?;
        }
        Ok(Admission::Sasl(Exchange {
            tenant_id: self.tenant_id,
            channel,
            mechanism,
        }))
    }
}

impl Exchange {
    pub fn mechanism(&self) -> Mechanism {
        self.mechanism
    }

    /// Use fresh channel evidence and the sealed result of this exact
    /// mechanism's verification. EXTERNAL cannot switch authorization IDs.
    pub fn finish(self, live: Channel, user: &UserPrincipal) -> Result<(), Rejection> {
        self.check(live, Actor::from_user(user))
    }

    fn check(self, live: Channel, actor: Actor) -> Result<(), Rejection> {
        if live != self.channel {
            return Err(Rejection::ChannelChanged);
        }
        actor.require_direct_user(self.tenant_id)?;
        if self.mechanism == Mechanism::External && live.external != Some(actor) {
            return Err(Rejection::InvalidScope);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[&str] = &["EXTERNAL", "PLAIN", "OAUTHBEARER"];
    const USER: Actor = Actor {
        domain: Some(7),
        user_id: 42,
        generation: 1,
        direct: true,
    };
    const TLS: Channel = Channel {
        id: NonZeroU64::MIN,
        tls: Tls::Verified { ssf: 128 },
        external: None,
    };
    const MTLS: Channel = Channel {
        external: Some(USER),
        ..TLS
    };
    const ANONYMOUS: Bind<'static> = Bind::Simple {
        dn_len: 0,
        password_len: 0,
    };

    fn policy<'a>(mechanisms: &'a [&'a str]) -> Policy<'a> {
        Policy {
            mechanisms,
            allow_anonymous: false,
        }
    }

    fn guard() -> SaslBindMechFloorGuard {
        SaslBindMechFloorGuard::new(7, policy(ALL)).unwrap()
    }

    fn exchange(channel: Channel, name: &str) -> Exchange {
        let Admission::Sasl(exchange) = guard().admit(channel, Bind::Sasl(&[name])).unwrap() else {
            panic!("expected SASL admission");
        };
        exchange
    }

    #[test]
    fn only_enabled_mechanisms_can_start_an_exchange() {
        for (name, mechanism, channel) in [
            ("EXTERNAL", Mechanism::External, MTLS),
            ("PLAIN", Mechanism::Plain, TLS),
            ("OAUTHBEARER", Mechanism::OAuthBearer, TLS),
        ] {
            let exchange = exchange(channel, name);
            assert_eq!(exchange.mechanism(), mechanism);
            assert_eq!(exchange.check(channel, USER), Ok(()));
            let restricted = SaslBindMechFloorGuard::new(7, policy(&[name])).unwrap();
            for candidate in ALL {
                let result = restricted.admit(MTLS, Bind::Sasl(&[candidate]));
                if *candidate == name {
                    assert!(matches!(result, Ok(Admission::Sasl(_))));
                } else {
                    assert_eq!(result.err(), Some(Rejection::MethodDenied));
                }
            }
        }
    }

    #[test]
    fn invalid_policy_never_becomes_a_partial_allowlist() {
        for tenant in [i64::MIN, -1, 0] {
            assert_eq!(
                SaslBindMechFloorGuard::new(tenant, policy(ALL)).err(),
                Some(Rejection::InvalidScope)
            );
        }
        for names in [
            &[][..],
            &["PLAIN", "PLAIN"],
            &["EXTERNAL", "PLAIN", "EXTERNAL"],
            &["EXTERNAL", "PLAIN", "OAUTHBEARER", "PLAIN"],
            &["PLAIN", "plain"],
            &["PLAIN", "LOGIN"],
        ] {
            assert_eq!(
                SaslBindMechFloorGuard::new(7, policy(names)).err(),
                Some(Rejection::InvalidPolicy)
            );
        }
    }

    #[test]
    fn refuses_legacy_aliases_and_malformed_tokens_without_echo() {
        for name in [
            "DIGEST-MD5",
            "CRAM-MD5",
            "NTLM",
            "LOGIN",
            "GSSAPI",
            "XOAUTH2",
            "ANONYMOUS",
            "plain",
            "Plain",
            "",
            " PLAIN",
            "PLAIN ",
            "PLAIN,PLAIN",
            "PLAIN\0",
            "PLAIN\t",
            "PLAIN\r\n",
            "PLAIN\u{7f}",
            "PLAIN\u{85}",
            "PL\u{0410}IN",
            "PLAIN\u{115f}",
            "PLAIN\u{fe0f}",
            "PLAIN\u{e0100}",
            "ABCDEFGHIJKLMNOPQRST",
            "ABCDEFGHIJKLMNOPQRSTU",
            "cn=private",
            "private-banner",
        ] {
            let result = guard().admit(MTLS, Bind::Sasl(&[name]));
            assert_eq!(format!("{:?}", result.err()), "Some(InvalidMechanism)");
            let invalid = Policy {
                mechanisms: &["PLAIN", name],
                allow_anonymous: false,
            };
            assert_eq!(
                SaslBindMechFloorGuard::new(7, invalid).err(),
                Some(Rejection::InvalidPolicy)
            );
        }
    }

    #[test]
    fn anonymous_opt_in_never_repairs_a_failed_or_ambiguous_bind() {
        assert_eq!(
            guard().admit(TLS, ANONYMOUS).err(),
            Some(Rejection::MethodDenied)
        );
        let guard = SaslBindMechFloorGuard::new(
            7,
            Policy {
                allow_anonymous: true,
                ..policy(ALL)
            },
        )
        .unwrap();
        assert!(matches!(
            guard.admit(TLS, ANONYMOUS),
            Ok(Admission::Anonymous)
        ));
        for (dn_len, password_len) in [(1, 0), (0, 1), (1, 1), (usize::MAX, usize::MAX)] {
            assert_eq!(
                guard
                    .admit(
                        TLS,
                        Bind::Simple {
                            dn_len,
                            password_len
                        }
                    )
                    .err(),
                Some(Rejection::MethodDenied)
            );
        }
        for names in [
            &[][..],
            &[""],
            &["ANONYMOUS"],
            &["PLAIN", "PLAIN"],
            &["PLAIN", "EXTERNAL"],
        ] {
            assert_eq!(
                guard.admit(MTLS, Bind::Sasl(names)).err(),
                Some(Rejection::InvalidMechanism)
            );
        }
    }

    #[test]
    fn verified_tls_is_required_at_admission_and_completion() {
        let guard = SaslBindMechFloorGuard::new(
            7,
            Policy {
                allow_anonymous: true,
                ..policy(ALL)
            },
        )
        .unwrap();
        for tls in [
            Tls::Absent,
            Tls::Unverified,
            Tls::Verified { ssf: 0 },
            Tls::Verified { ssf: 127 },
            Tls::Verified { ssf: 257 },
            Tls::Verified { ssf: u16::MAX },
        ] {
            let downgraded = Channel { tls, ..MTLS };
            assert_eq!(
                guard.admit(downgraded, ANONYMOUS).err(),
                Some(Rejection::TlsRequired)
            );
            for name in ALL {
                assert_eq!(
                    guard.admit(downgraded, Bind::Sasl(&[name])).err(),
                    Some(Rejection::TlsRequired)
                );
                assert_eq!(
                    exchange(MTLS, name).check(downgraded, USER),
                    Err(Rejection::ChannelChanged)
                );
            }
        }
        let other = Channel {
            id: NonZeroU64::MAX,
            tls: Tls::Verified { ssf: 256 },
            ..TLS
        };
        assert_eq!(exchange(other, "PLAIN").check(other, USER), Ok(()));
        let swapped = Channel {
            id: other.id,
            ..TLS
        };
        assert_eq!(
            exchange(TLS, "PLAIN").check(swapped, USER),
            Err(Rejection::ChannelChanged)
        );
    }

    #[test]
    fn external_needs_the_same_verified_client_identity() {
        assert_eq!(
            guard().admit(TLS, Bind::Sasl(&["EXTERNAL"])).err(),
            Some(Rejection::InvalidScope)
        );
        for other in [
            Actor {
                user_id: 43,
                ..USER
            },
            Actor {
                generation: 2,
                ..USER
            },
        ] {
            assert_eq!(
                exchange(MTLS, "EXTERNAL").check(MTLS, other),
                Err(Rejection::InvalidScope)
            );
            let remapped = Channel {
                external: Some(other),
                ..MTLS
            };
            assert_eq!(
                exchange(MTLS, "EXTERNAL").check(remapped, other),
                Err(Rejection::ChannelChanged)
            );
        }
    }

    #[test]
    fn every_authenticated_bind_requires_a_live_direct_user_in_the_tenant() {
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
            let invalid = Channel {
                external: Some(actor),
                ..TLS
            };
            assert_eq!(
                guard().admit(invalid, Bind::Sasl(&["EXTERNAL"])).err(),
                Some(Rejection::InvalidScope)
            );
            for name in ALL {
                assert_eq!(
                    exchange(MTLS, name).check(MTLS, actor),
                    Err(Rejection::InvalidScope)
                );
            }
        }
    }
}
