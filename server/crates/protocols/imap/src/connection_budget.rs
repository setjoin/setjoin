//! In-memory IMAP admission and command accounting. Serialize calls on one
//! budget across listeners, sampling elapsed time from the same monotonic
//! origin inside that critical section. Never hold it across socket I/O.
//!
//! Open before greeting, authenticate only after the shared policy gate,
//! and charge each command before dispatch or sending a literal continuation.
//! Sweep on a timer and before admission to reclaim silent peers. Close the
//! transports returned by a sweep and those reporting Expired or Closed.
//! The host owns transport cancellation and revocation watermarks.
#![forbid(unsafe_code)]

use std::{
    collections::{hash_map::Entry, HashMap},
    net::IpAddr,
    time::Duration,
};

/// Hard bound on both the live table and any single eviction result.
pub const MAX_CONNECTIONS: usize = 65_536;
/// Keep in sync with the synchronizing APPEND limit in append.rs.
pub const MAX_LITERAL_BYTES: u64 = 50_000_000;
const READ_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const TOKEN: u128 = 1_000_000_000;

/// All limits must be positive. Command and byte budgets belong to the
/// connection and survive STARTTLS and successful authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_connections: usize,
    pub max_per_ip: usize,
    pub max_per_user: usize,
    pub command_burst: u32,
    pub commands_per_second: u32,
    pub max_literal_bytes: u64,
    pub max_session_literal_bytes: u64,
    /// Absolute allowance from accept, even on an active connection.
    pub unauthenticated_timeout: Duration,
    /// From authentication or the last admitted command, including IDLE.
    pub idle_timeout: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    InvalidPeer,
    InvalidUser,
    ClockRegressed,
    Overflow,
    Capacity,
    GlobalLimit,
    IpLimit,
    UserLimit,
    Closed,
    Expired,
    AlreadyAuthenticated,
    AuthenticationRequired,
    CommandRate,
    InvalidLiteral,
    LiteralBudget,
}

/// Opaque, unique for the lifetime of the issuing budget. A late disconnect
/// cannot remove the replacement for a revoked connection.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ConnectionId(u64);

struct Connection {
    peer: IpAddr,
    user: Option<i64>,
    expires_at: Duration,
    last_charge: Duration,
    credit: u128,
    remaining_bytes: u64,
}

impl Connection {
    fn charge(&mut self, policy: Policy, now: Duration) -> Result<(), Error> {
        // One billion units per command preserves fractions across refills.
        // On refusal leave the previous timestamp and balance together.
        let elapsed = now
            .checked_sub(self.last_charge)
            .ok_or(Error::ClockRegressed)?;
        let available = elapsed
            .as_nanos()
            .checked_mul(u128::from(policy.commands_per_second))
            .and_then(|earned| self.credit.checked_add(earned))
            .ok_or(Error::Overflow)?
            .min(policy.burst_credit()?);
        self.credit = available.checked_sub(TOKEN).ok_or(Error::CommandRate)?;
        self.last_charge = now;
        Ok(())
    }
}

impl Policy {
    fn burst_credit(self) -> Result<u128, Error> {
        u128::from(self.command_burst)
            .checked_mul(TOKEN)
            .ok_or(Error::Overflow)
    }
}

/// A single live record holds all slots. Admission and authentication scan
/// the bounded table, while command checks and individual revocations use
/// direct lookups. No address or user history survives final disconnect.
pub struct ConnectionBudget {
    policy: Policy,
    connections: HashMap<ConnectionId, Connection>,
    last_id: u64,
    now: Duration,
}

impl ConnectionBudget {
    pub fn new(policy: Policy) -> Result<Self, Error> {
        if !(1..=MAX_CONNECTIONS).contains(&policy.max_connections)
            || !(1..=policy.max_connections).contains(&policy.max_per_ip)
            || !(1..=policy.max_connections).contains(&policy.max_per_user)
            || policy.command_burst == 0
            || policy.commands_per_second == 0
            || !(1..=MAX_LITERAL_BYTES).contains(&policy.max_literal_bytes)
            || policy.max_session_literal_bytes < policy.max_literal_bytes
            || policy.unauthenticated_timeout.is_zero()
            || policy.unauthenticated_timeout > READ_TIMEOUT
            || policy.idle_timeout.is_zero()
            || policy.idle_timeout > READ_TIMEOUT
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            policy,
            connections: HashMap::new(),
            last_id: 0,
            now: Duration::ZERO,
        })
    }

    pub fn active_connections(&self) -> usize {
        self.connections.len()
    }

    fn observe(&mut self, now: Duration) -> Result<(), Error> {
        if now < self.now {
            return Err(Error::ClockRegressed);
        }
        self.now = now;
        Ok(())
    }

    /// Take global and IP slots together. Supply the transport peer without
    /// its port. IPv4 and its IPv4-mapped IPv6 representation share a cap.
    pub fn open(&mut self, peer: IpAddr, now: Duration) -> Result<ConnectionId, Error> {
        let expires_at = now
            .checked_add(self.policy.unauthenticated_timeout)
            .ok_or(Error::Overflow)?;
        let id = ConnectionId(self.last_id.checked_add(1).ok_or(Error::Overflow)?);
        let credit = self.policy.burst_credit()?;
        self.observe(now)?;
        let peer = peer.to_canonical();
        if peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Error::InvalidPeer);
        }
        if self.connections.len() >= self.policy.max_connections {
            return Err(Error::GlobalLimit);
        }
        if self.connections.values().filter(|c| c.peer == peer).count() >= self.policy.max_per_ip {
            return Err(Error::IpLimit);
        }
        self.connections
            .try_reserve(1)
            .map_err(|_| Error::Capacity)?;
        self.connections.insert(
            id,
            Connection {
                peer,
                user: None,
                expires_at,
                last_charge: now,
                credit,
                remaining_bytes: self.policy.max_session_literal_bytes,
            },
        );
        self.last_id = id.0;
        Ok(id)
    }

    fn live(&mut self, id: ConnectionId, now: Duration) -> Result<&mut Connection, Error> {
        self.observe(now)?;
        match self.connections.entry(id) {
            Entry::Occupied(entry) => {
                if now >= entry.get().expires_at {
                    entry.remove();
                    return Err(Error::Expired);
                }
                Ok(entry.into_mut())
            }
            Entry::Vacant(_) => Err(Error::Closed),
        }
    }

    /// Bind the verified account once. A refused login keeps both transport
    /// slots and the original login deadline until disconnect or expiry.
    pub fn authenticate(
        &mut self,
        id: ConnectionId,
        user: i64,
        now: Duration,
    ) -> Result<(), Error> {
        let expires_at = now
            .checked_add(self.policy.idle_timeout)
            .ok_or(Error::Overflow)?;
        if self.live(id, now)?.user.is_some() {
            return Err(Error::AlreadyAuthenticated);
        }
        if user <= 0 {
            return Err(Error::InvalidUser);
        }
        if self
            .connections
            .values()
            .filter(|c| c.user == Some(user))
            .count()
            >= self.policy.max_per_user
        {
            return Err(Error::UserLimit);
        }
        let connection = self.connections.get_mut(&id).ok_or(Error::Closed)?;
        connection.expires_at = expires_at;
        connection.user = Some(user);
        Ok(())
    }

    /// Pass None for an ordinary command and Some(declared_size) for APPEND.
    /// An invalid literal still costs one command, but consumes no bytes and
    /// cannot extend the idle deadline. Server pushes never call this method.
    pub fn command(
        &mut self,
        id: ConnectionId,
        now: Duration,
        literal: Option<u64>,
    ) -> Result<(), Error> {
        let policy = self.policy;
        // Pre-auth commands keep the absolute login deadline. Only a bound
        // connection needs a representable renewal before live observes now.
        let expires_at = self
            .connections
            .get(&id)
            .and_then(|c| c.user)
            .map(|_| now.checked_add(policy.idle_timeout).ok_or(Error::Overflow))
            .transpose()?;
        let connection = self.live(id, now)?;
        connection.charge(policy, now)?;
        let Some(expires_at) = expires_at else {
            return if literal.is_some() {
                Err(Error::AuthenticationRequired)
            } else {
                Ok(())
            };
        };
        if let Some(bytes) = literal {
            if !(1..=policy.max_literal_bytes).contains(&bytes) {
                return Err(Error::InvalidLiteral);
            }
            connection.remaining_bytes = connection
                .remaining_bytes
                .checked_sub(bytes)
                .ok_or(Error::LiteralBudget)?;
        }
        connection.expires_at = expires_at;
        Ok(())
    }

    /// Use on disconnect, logout or a targeted registry revocation. Reclaim
    /// every slot immediately, even if transport shutdown is still pending.
    pub fn release(&mut self, id: ConnectionId) -> bool {
        self.connections.remove(&id).is_some()
    }

    /// For an unconditional all-session revocation of one account. For a
    /// cutoff-based revocation, release only the registry-matched IDs.
    pub fn revoke_user(&mut self, user: i64) -> Result<Vec<ConnectionId>, Error> {
        if user <= 0 {
            return Err(Error::InvalidUser);
        }
        Ok(self.remove_matching(|c| c.user == Some(user)))
    }

    /// Remove expired sessions before checking new admissions. Only return
    /// IDs once so the host can close the corresponding transports.
    pub fn evict_expired(&mut self, now: Duration) -> Result<Vec<ConnectionId>, Error> {
        self.observe(now)?;
        Ok(self.remove_matching(|c| now >= c.expires_at))
    }

    fn remove_matching(&mut self, matches: impl Fn(&Connection) -> bool) -> Vec<ConnectionId> {
        self.connections
            .extract_if(|_, c| matches(c))
            .map(|(id, _)| id)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const A: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const B: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    const START: Duration = Duration::ZERO;
    const POLICY: Policy = Policy {
        max_connections: 3,
        max_per_ip: 2,
        max_per_user: 1,
        command_burst: 2,
        commands_per_second: 2,
        max_literal_bytes: 10,
        max_session_literal_bytes: 15,
        unauthenticated_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(30),
    };

    #[test]
    fn invalid_limits_fail_closed() {
        for policy in [
            Policy {
                max_connections: 0,
                ..POLICY
            },
            Policy {
                max_connections: 65_537,
                ..POLICY
            },
            Policy {
                max_per_ip: 0,
                ..POLICY
            },
            Policy {
                max_per_user: 0,
                ..POLICY
            },
            Policy {
                command_burst: 0,
                ..POLICY
            },
            Policy {
                commands_per_second: 0,
                ..POLICY
            },
            Policy {
                max_literal_bytes: 0,
                ..POLICY
            },
            Policy {
                max_literal_bytes: 50_000_001,
                max_session_literal_bytes: u64::MAX,
                ..POLICY
            },
            Policy {
                max_session_literal_bytes: 9,
                ..POLICY
            },
            Policy {
                unauthenticated_timeout: START,
                ..POLICY
            },
            Policy {
                idle_timeout: Duration::MAX,
                ..POLICY
            },
        ] {
            assert!(matches!(
                ConnectionBudget::new(policy),
                Err(Error::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn admission_counts_pending_and_bound_peers_without_aliases() -> Result<(), Error> {
        let mut budget = ConnectionBudget::new(POLICY)?;
        assert_eq!(
            budget.open(Ipv6Addr::UNSPECIFIED.into(), START),
            Err(Error::InvalidPeer)
        );
        let a = budget.open(A, START)?;
        budget.authenticate(a, 1, START)?;
        let mapped = Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped();
        let pending = budget.open(mapped.into(), START)?;
        assert_eq!(budget.open(A, START), Err(Error::IpLimit));
        let b = budget.open(B, START)?;
        assert_eq!(budget.authenticate(b, 1, START), Err(Error::UserLimit));
        assert_eq!(budget.authenticate(b, 0, START), Err(Error::InvalidUser));
        assert_eq!(
            budget.command(b, START, Some(1)),
            Err(Error::AuthenticationRequired)
        );
        assert_eq!(budget.open(B, START), Err(Error::GlobalLimit));
        assert_eq!(
            budget.authenticate(a, 2, START),
            Err(Error::AlreadyAuthenticated)
        );
        budget.authenticate(b, 2, START)?;
        assert!(budget.release(pending));
        assert_eq!(budget.active_connections(), 2);
        budget.open(A, START)?;
        Ok(())
    }

    #[test]
    fn revocation_frees_every_slot_before_late_disconnect() -> Result<(), Error> {
        let mut budget = ConnectionBudget::new(Policy {
            max_connections: 1,
            max_per_ip: 1,
            ..POLICY
        })?;
        let old = budget.open(A, START)?;
        budget.authenticate(old, 7, START)?;
        assert!(budget.release(old));
        let new = budget.open(A, START)?;
        budget.authenticate(new, 7, START)?;
        assert_ne!(new, old);
        assert!(!budget.release(old));
        assert_eq!(budget.command(old, START, None), Err(Error::Closed));
        assert_eq!(budget.authenticate(old, 8, START), Err(Error::Closed));
        assert_eq!(budget.open(A, START), Err(Error::GlobalLimit));
        budget.command(new, START, None)
    }

    #[test]
    fn user_revocation_is_scoped_and_idempotent() -> Result<(), Error> {
        let mut budget = ConnectionBudget::new(Policy {
            max_per_user: 2,
            ..POLICY
        })?;
        let one = budget.open(A, START)?;
        let two = budget.open(B, START)?;
        let other = budget.open(A, START)?;
        budget.authenticate(one, 7, START)?;
        budget.authenticate(two, 7, START)?;
        budget.authenticate(other, 8, START)?;
        assert_eq!(budget.revoke_user(-1), Err(Error::InvalidUser));
        let closed = budget.revoke_user(7)?;
        assert_eq!(closed.len(), 2);
        assert!(closed.contains(&one) && closed.contains(&two));
        assert!(budget.revoke_user(7)?.is_empty());
        assert_eq!(budget.active_connections(), 1);
        budget.command(other, START, None)?;
        let replacement = budget.open(A, START)?;
        budget.authenticate(replacement, 7, START)
    }

    #[test]
    fn fractional_credit_survives_login_and_retries_but_never_exceeds_burst() -> Result<(), Error> {
        let mut budget = ConnectionBudget::new(POLICY)?;
        let id = budget.open(A, START)?;
        budget.command(id, START, None)?;
        budget.command(id, Duration::from_millis(250), None)?;
        budget.authenticate(id, 1, Duration::from_millis(250))?;
        assert_eq!(
            budget.command(id, Duration::from_millis(499), None),
            Err(Error::CommandRate)
        );
        budget.command(id, Duration::from_millis(500), None)?;
        let later = Duration::from_secs(10);
        budget.command(id, later, None)?;
        budget.command(id, later, None)?;
        assert_eq!(budget.command(id, later, None), Err(Error::CommandRate));
        let independent = budget.open(A, later)?;
        budget.command(independent, later, None)
    }

    #[test]
    fn refused_literals_cost_commands_but_no_bytes() -> Result<(), Error> {
        let mut budget = ConnectionBudget::new(POLICY)?;
        let id = budget.open(A, START)?;
        budget.authenticate(id, 1, START)?;
        for size in [0, u64::MAX] {
            assert_eq!(
                budget.command(id, START, Some(size)),
                Err(Error::InvalidLiteral)
            );
        }
        assert_eq!(budget.command(id, START, Some(1)), Err(Error::CommandRate));
        let t = Duration::from_secs(1);
        budget.command(id, t, Some(10))?;
        assert_eq!(budget.command(id, t, Some(6)), Err(Error::LiteralBudget));
        let t = Duration::from_secs(2);
        budget.command(id, t, Some(5))?;
        assert_eq!(budget.command(id, t, Some(1)), Err(Error::LiteralBudget));
        budget.command(id, Duration::from_secs(3), None)
    }

    #[test]
    fn pre_auth_deadline_is_absolute_even_without_a_sweep() -> Result<(), Error> {
        let mut budget = ConnectionBudget::new(POLICY)?;
        let pending = budget.open(A, START)?;
        let silent = budget.open(B, START)?;
        budget.command(pending, Duration::from_secs(4), None)?;
        let deadline = POLICY.unauthenticated_timeout;
        assert_eq!(
            budget.authenticate(pending, 7, deadline),
            Err(Error::Expired)
        );
        assert_eq!(budget.evict_expired(deadline)?, vec![silent]);
        assert!(budget.evict_expired(deadline)?.is_empty());
        assert_eq!(budget.active_connections(), 0);
        Ok(())
    }

    #[test]
    fn sweeping_silent_authenticated_connections_releases_only_due_slots() -> Result<(), Error> {
        let mut budget = ConnectionBudget::new(POLICY)?;
        let silent = budget.open(A, START)?;
        let active = budget.open(A, START)?;
        budget.authenticate(silent, 1, START)?;
        budget.authenticate(active, 2, START)?;
        budget.command(active, Duration::from_secs(29), None)?;

        let deadline = POLICY.idle_timeout;
        assert_eq!(budget.evict_expired(deadline)?, vec![silent]);
        let replacement = budget.open(A, deadline)?;
        budget.authenticate(replacement, 1, deadline)?;
        assert_eq!(budget.command(silent, deadline, None), Err(Error::Closed));
        budget.command(active, deadline, None)
    }

    #[test]
    fn only_admitted_commands_renew_authenticated_idle_time() -> Result<(), Error> {
        let mut budget = ConnectionBudget::new(POLICY)?;
        let id = budget.open(A, START)?;
        budget.authenticate(id, 7, Duration::from_secs(4))?;
        budget.command(id, Duration::from_secs(33), None)?;
        let late = Duration::from_secs(62);
        assert!(budget.evict_expired(late)?.is_empty());
        assert_eq!(
            budget.command(id, late, Some(11)),
            Err(Error::InvalidLiteral)
        );
        assert_eq!(
            budget.command(id, Duration::from_secs(63), None),
            Err(Error::Expired)
        );
        assert!(!budget.release(id));
        Ok(())
    }

    #[test]
    fn deadline_overflow_leaves_clock_and_command_credit_unchanged() -> Result<(), Error> {
        let mut budget = ConnectionBudget::new(POLICY)?;
        assert_eq!(budget.open(A, Duration::MAX), Err(Error::Overflow));
        let start = Duration::MAX - POLICY.idle_timeout;
        let later = start + Duration::from_nanos(1);
        let id = budget.open(A, start)?;
        assert_eq!(budget.authenticate(id, 7, later), Err(Error::Overflow));
        budget.authenticate(id, 7, start)?;
        assert_eq!(budget.command(id, later, Some(10)), Err(Error::Overflow));
        budget.command(id, start, Some(10))?;
        budget.command(id, start, Some(5))?;
        assert_eq!(budget.command(id, start, None), Err(Error::CommandRate));
        Ok(())
    }

    #[test]
    fn backwards_time_and_exhaustion_never_grant_capacity() -> Result<(), Error> {
        let mut budget = ConnectionBudget::new(POLICY)?;
        let t = Duration::from_secs(1);
        let id = budget.open(A, t)?;
        assert_eq!(budget.command(id, START, None), Err(Error::ClockRegressed));
        assert_eq!(budget.evict_expired(START), Err(Error::ClockRegressed));
        budget.last_id = u64::MAX;
        assert_eq!(budget.open(B, t), Err(Error::Overflow));
        assert_eq!(budget.active_connections(), 1);
        assert!(budget.release(id));

        let mut budget = ConnectionBudget::new(POLICY)?;
        assert_eq!(budget.open(B, Duration::MAX), Err(Error::Overflow));
        assert_eq!(budget.active_connections(), 0);
        Ok(())
    }
}
