//! RFC 5321 sections 3.5 and 7.3. Disable verification and list expansion
//! even after AUTH. Never resolve a command argument or use it for routing.
//! Share one process-local guard across connections, including reconnects and
//! STARTTLS. Sample monotonic seconds under its lock, then release the lock
//! before waiting or writing. Restart loses the rolling history.
#![forbid(unsafe_code)]

use crate::receive_connector::MAX_TARPIT_INTERVAL;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::time::Duration;

pub const MAX_EVENTS: usize = 16_384;
pub const MAX_WINDOW_SECS: i64 = 86_400;

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub window_secs: i64,
    /// Immediate replies per canonical socket peer within one tenant.
    pub per_peer: usize,
    /// Also bounds distinct peer buckets, leaving room for other tenants.
    pub per_tenant: usize,
    /// Global maximum live charges across all three commands.
    pub capacity: usize,
    pub tarpit_delay: Duration,
}

#[derive(Clone, Copy)]
pub struct Session {
    /// Positive ID from trusted listener routing, independent of the probe.
    pub tenant_id: i64,
    /// Verified AUTH tenant, or None for an unauthenticated connection.
    pub authenticated_tenant_id: Option<i64>,
    pub peer: IpAddr,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    Vrfy,
    Expn,
    Help,
}

impl Command {
    /// Pass only the verb from the listener's SMTP space split.
    pub fn from_verb(verb: &str) -> Option<Self> {
        if verb.eq_ignore_ascii_case("VRFY") {
            Some(Self::Vrfy)
        } else if verb.eq_ignore_ascii_case("EXPN") {
            Some(Self::Expn)
        } else if verb.eq_ignore_ascii_case("HELP") {
            Some(Self::Help)
        } else {
            None
        }
    }

    fn reply(self) -> &'static str {
        match self {
            Self::Vrfy => "252 Cannot VRFY user, but will accept message and attempt delivery\r\n",
            Self::Expn => "502 5.5.1 Command not implemented\r\n",
            // Fixed common verbs only, regardless of HELP topic or server banner.
            Self::Help => "214 Commands: EHLO MAIL RCPT DATA RSET NOOP QUIT HELP\r\n",
        }
    }
}

/// Internal diagnostics only. Never append a reason to the SMTP reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidPolicy,
    InvalidScope,
    InvalidTime,
    ClockRegression,
    PeerLimit,
    TenantLimit,
    Capacity,
}

#[must_use = "delay further processing as directed and send only the fixed reply"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub reply: &'static str,
    pub delay: Duration,
    pub rejection: Option<Rejection>,
}

type Peer = (i64, IpAddr);

impl Session {
    fn key(self) -> Result<Peer, Rejection> {
        let peer = self.peer.to_canonical();
        if self.tenant_id <= 0
            || self
                .authenticated_tenant_id
                .is_some_and(|id| id != self.tenant_id)
            || peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Rejection::InvalidScope);
        }
        Ok((self.tenant_id, peer))
    }
}

// Each index entry is backed by a live charge. Expiring the last charge
// removes the key even if the peer never returns.
pub struct VrfyExpnDisableGuard {
    policy: Policy,
    last_seen: i64,
    expiries: VecDeque<(i64, Peer)>,
    peers: HashMap<Peer, usize>,
    tenants: HashMap<i64, usize>,
}

impl VrfyExpnDisableGuard {
    pub fn new(policy: Policy) -> Result<Self, Rejection> {
        if !(1..=MAX_WINDOW_SECS).contains(&policy.window_secs)
            || !(2..=MAX_EVENTS).contains(&policy.capacity)
            || !(1..policy.capacity).contains(&policy.per_tenant)
            || !(1..=policy.per_tenant).contains(&policy.per_peer)
            || policy.tarpit_delay.is_zero()
            || policy.tarpit_delay > MAX_TARPIT_INTERVAL
        {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(Self {
            policy,
            last_seen: 0,
            expiries: VecDeque::new(),
            peers: HashMap::new(),
            tenants: HashMap::new(),
        })
    }

    /// All three verbs share the same budget. Quotas and invalid context
    /// affect only the delay. No outcome permits directory dispatch.
    pub fn handle(&mut self, command: Command, session: Session, now: i64) -> Decision {
        let rejection = self.charge(session, now).err();
        Decision {
            reply: command.reply(),
            delay: if rejection.is_some() {
                self.policy.tarpit_delay
            } else {
                Duration::ZERO
            },
            rejection,
        }
    }

    fn charge(&mut self, session: Session, now: i64) -> Result<(), Rejection> {
        let key = session.key()?;
        if now < 0 {
            return Err(Rejection::InvalidTime);
        }
        let expires = now
            .checked_add(self.policy.window_secs)
            .ok_or(Rejection::InvalidTime)?;
        if now < self.last_seen {
            return Err(Rejection::ClockRegression);
        }

        // Keep (now - window, now]. Even a delayed probe fences rollback,
        // but it cannot extend the lifetime of any existing charge.
        self.last_seen = now;
        while let Some(&(end, peer)) = self.expiries.front() {
            if end > now {
                break;
            }
            release(&mut self.peers, &peer)?;
            release(&mut self.tenants, &peer.0)?;
            self.expiries.pop_front();
        }

        let peer = self.peers.get(&key).copied().unwrap_or(0);
        if peer >= self.policy.per_peer {
            return Err(Rejection::PeerLimit);
        }
        let tenant = self.tenants.get(&key.0).copied().unwrap_or(0);
        if tenant >= self.policy.per_tenant {
            return Err(Rejection::TenantLimit);
        }
        if self.expiries.len() >= self.policy.capacity {
            return Err(Rejection::Capacity);
        }

        let next_peer = peer.checked_add(1).ok_or(Rejection::Capacity)?;
        let next_tenant = tenant.checked_add(1).ok_or(Rejection::Capacity)?;
        self.expiries
            .try_reserve(1)
            .and_then(|()| self.peers.try_reserve(1))
            .and_then(|()| self.tenants.try_reserve(1))
            .map_err(|_| Rejection::Capacity)?;
        self.expiries.push_back((expires, key));
        self.peers.insert(key, next_peer);
        self.tenants.insert(key.0, next_tenant);
        Ok(())
    }
}

fn release<K: Eq + Hash>(counts: &mut HashMap<K, usize>, key: &K) -> Result<(), Rejection> {
    let count = counts.get_mut(key).ok_or(Rejection::Capacity)?;
    *count = count.checked_sub(1).ok_or(Rejection::Capacity)?;
    if *count == 0 {
        counts.remove(key);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use Command::*;
    use Rejection::*;

    const POLICY: Policy = Policy {
        window_secs: 10,
        per_peer: 2,
        per_tenant: 3,
        capacity: 4,
        tarpit_delay: Duration::from_secs(5),
    };

    fn session(tenant_id: i64, host: u8) -> Session {
        Session {
            tenant_id,
            authenticated_tenant_id: None,
            peer: Ipv4Addr::new(192, 0, 2, host).into(),
        }
    }

    #[test]
    fn exact_verbs_only_after_smtp_space_split() {
        for (token, expected) in [("vRfY", Vrfy), ("ExPn", Expn), ("help", Help)] {
            assert_eq!(Command::from_verb(token), Some(expected));
        }
        for token in [
            "",
            " VRFY",
            "VRFY\t",
            "EXPNX",
            "HELP\r\n",
            "HELP topic",
            "RCPT",
        ] {
            assert_eq!(Command::from_verb(token), None);
        }
    }

    #[test]
    fn constant_replies_for_anonymous_authenticated_and_foreign_sessions() {
        for (command, reply) in [
            (
                Vrfy,
                "252 Cannot VRFY user, but will accept message and attempt delivery\r\n",
            ),
            (Expn, "502 5.5.1 Command not implemented\r\n"),
            (
                Help,
                "214 Commands: EHLO MAIL RCPT DATA RSET NOOP QUIT HELP\r\n",
            ),
        ] {
            let mut guard = VrfyExpnDisableGuard::new(POLICY).unwrap();
            for authenticated_tenant_id in [None, Some(1), Some(2)] {
                let scope = Session {
                    authenticated_tenant_id,
                    ..session(1, 1)
                };
                let decision = guard.handle(command, scope, 0);
                assert_eq!(decision.reply, reply);
                if authenticated_tenant_id == Some(2) {
                    assert_eq!(decision.rejection, Some(InvalidScope));
                    assert_eq!(decision.delay, POLICY.tarpit_delay);
                } else {
                    assert_eq!(decision.rejection, None);
                    assert_eq!(decision.delay, Duration::ZERO);
                }
            }
            let limited = guard.handle(command, session(1, 1), 0);
            assert_eq!(limited.reply, reply);
            assert_eq!(limited.rejection, Some(PeerLimit));
            assert_eq!(limited.delay, POLICY.tarpit_delay);
        }
    }

    #[test]
    fn rolling_expiry_is_per_charge_across_verbs_auth_and_mapped_peers() {
        let mut guard = VrfyExpnDisableGuard::new(POLICY).unwrap();
        let peer = session(1, 1);
        let mapped = Session {
            peer: Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().into(),
            authenticated_tenant_id: Some(1),
            ..peer
        };
        assert_eq!(guard.handle(Vrfy, peer, 0).rejection, None);
        assert_eq!(guard.handle(Help, mapped, 6).rejection, None);
        assert_eq!(guard.handle(Expn, peer, 9).rejection, Some(PeerLimit));
        assert_eq!(guard.handle(Expn, mapped, 10).rejection, None);
        assert_eq!(guard.handle(Vrfy, peer, 10).rejection, Some(PeerLimit));
        assert_eq!(guard.handle(Help, peer, 15).rejection, Some(PeerLimit));
        assert_eq!(guard.handle(Vrfy, peer, 16).rejection, None);
    }

    #[test]
    fn tenant_churn_leaves_headroom_and_expiry_reclaims_all_indexes() {
        let mut guard = VrfyExpnDisableGuard::new(POLICY).unwrap();
        for host in 1..=3 {
            assert_eq!(guard.handle(Vrfy, session(1, host), 0).rejection, None);
        }
        let blocked = guard.handle(Expn, session(1, 4), 0);
        assert_eq!(blocked.rejection, Some(TenantLimit));
        assert_eq!(blocked.delay, POLICY.tarpit_delay);
        assert_eq!(guard.handle(Help, session(2, 1), 0).rejection, None);
        let full = guard.handle(Vrfy, session(3, 1), 9);
        assert_eq!(full.rejection, Some(Capacity));
        assert_eq!(full.delay, POLICY.tarpit_delay);
        assert_eq!(guard.peers.len(), POLICY.capacity);
        assert_eq!(guard.tenants.len(), 2);
        assert_eq!(guard.handle(Expn, session(3, 1), 10).rejection, None);
        assert_eq!(guard.peers.len(), 1);
        assert_eq!(guard.tenants.len(), 1);
        assert_eq!(guard.expiries.len(), 1);
    }

    #[test]
    fn invalid_scope_or_clock_cannot_age_out_live_probes_or_move_the_clock() {
        let mut guard = VrfyExpnDisableGuard::new(POLICY).unwrap();
        let peer = session(1, 1);
        for command in [Vrfy, Expn] {
            assert_eq!(guard.handle(command, peer, 1).rejection, None);
        }
        assert_eq!(guard.handle(Help, peer, 5).rejection, Some(PeerLimit));
        for bad in [
            session(0, 1),
            session(-1, 1),
            Session {
                authenticated_tenant_id: Some(2),
                ..peer
            },
            Session {
                authenticated_tenant_id: Some(0),
                ..peer
            },
            Session {
                peer: Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().into(),
                ..peer
            },
            Session {
                peer: Ipv4Addr::BROADCAST.into(),
                ..peer
            },
            Session {
                peer: Ipv4Addr::new(224, 0, 0, 1).into(),
                ..peer
            },
        ] {
            assert_eq!(guard.handle(Vrfy, bad, 100).rejection, Some(InvalidScope));
        }
        for (now, reason) in [
            (-1, InvalidTime),
            (i64::MAX, InvalidTime),
            (4, ClockRegression),
        ] {
            let decision = guard.handle(Expn, peer, now);
            assert_eq!(decision.rejection, Some(reason));
            assert_eq!(decision.delay, POLICY.tarpit_delay);
            assert_eq!(decision.reply, "502 5.5.1 Command not implemented\r\n");
        }
        assert_eq!(guard.last_seen, 5);
        assert_eq!(guard.handle(Vrfy, peer, 5).rejection, Some(PeerLimit));
        assert_eq!(
            guard
                .handle(Help, peer, i64::MAX - POLICY.window_secs)
                .rejection,
            None
        );
    }

    #[test]
    fn policy_rejects_disabled_or_excessive_limits_without_clamping() {
        for policy in [
            Policy {
                window_secs: 0,
                ..POLICY
            },
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..POLICY
            },
            Policy {
                per_peer: 0,
                ..POLICY
            },
            Policy {
                per_peer: POLICY.per_tenant + 1,
                ..POLICY
            },
            Policy {
                per_tenant: 0,
                ..POLICY
            },
            Policy {
                per_tenant: POLICY.capacity,
                ..POLICY
            },
            Policy {
                capacity: MAX_EVENTS + 1,
                ..POLICY
            },
            Policy {
                tarpit_delay: Duration::ZERO,
                ..POLICY
            },
            Policy {
                tarpit_delay: MAX_TARPIT_INTERVAL + Duration::from_nanos(1),
                ..POLICY
            },
        ] {
            assert!(matches!(
                VrfyExpnDisableGuard::new(policy),
                Err(InvalidPolicy)
            ));
        }
        assert!(VrfyExpnDisableGuard::new(Policy {
            window_secs: MAX_WINDOW_SECS,
            capacity: MAX_EVENTS,
            tarpit_delay: MAX_TARPIT_INTERVAL,
            ..POLICY
        })
        .is_ok());
    }
}
