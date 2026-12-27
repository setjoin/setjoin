//! RFC 8628 §§3.4–3.5. Serialize issuance, authority events and polling for
//! one tenant, sampling trusted Unix seconds under the same lock. Bind only
//! fresh, server-generated codes. Never reconstruct a missing entry on poll.
//! Replicas and restarts need durable atomic consumption and clock continuity.
//!
//! Resolve the exact registered client and approval (including consent and
//! scopes) upstream. Reject ambiguous parameters and uncertain reads. Never
//! log inputs or expose internal binding, replay or capacity errors to peers.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Generation};

pub const MAX_CODES_PER_TENANT: usize = 1024;
pub const MAX_CODES_PER_CLIENT: usize = 64;
pub const MAX_TTL_SECONDS: i64 = 1800;
pub const MAX_INTERVAL_SECONDS: i64 = 60;
pub const MAX_POLLS: u32 = 360;
const MAX_CLIENT_BYTES: usize = 256;
const SLOW_DOWN_SECONDS: i64 = 5;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Exact client registration and SHA-256 of the complete presented code.
/// Never accept a digest supplied by the peer in place of the code.
#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub client_id: &'a str,
    pub generation: Generation,
    pub device_code_digest: [u8; 32],
}

/// Immutable issuance policy. Use the RFC default interval when omitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub ttl_seconds: i64,
    pub interval_seconds: i64,
    pub max_polls: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            ttl_seconds: 600,
            interval_seconds: 5,
            max_polls: 120,
        }
    }
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_TTL_SECONDS).contains(&self.ttl_seconds)
            || !(1..=MAX_INTERVAL_SECONDS).contains(&self.interval_seconds)
            || self.interval_seconds >= self.ttl_seconds
            || !(1..=MAX_POLLS).contains(&self.max_polls)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Approval identifies the consenting user independently of the client
/// registration. No user is present during the initial device flow.
#[derive(Clone, Copy)]
pub enum State {
    Pending,
    Approved {
        subject: ActorId,
        subject_generation: Generation,
    },
    Denied,
    Expired,
    Consumed,
}

/// Authoritative projection for this exact binding, never request fields.
#[derive(Clone, Copy)]
pub struct LiveCode<'a> {
    pub binding: Binding<'a>,
    pub policy: Policy,
    pub client_authorized: bool,
    pub state: State,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Unauthorized,
    InvalidPolicy,
    InvalidTime,
    AtCapacity,
    Unavailable,
    AuthorizationPending,
    SlowDown { interval_seconds: i64 },
    PollLimit,
    Denied,
    Expired,
    Replay,
}

/// Trusted host primitives. Digest equality must be constant time.
pub trait DeviceCodeProvider {
    type User;
    type Output: Eq;

    fn output(&self, digest: [u8; 32]) -> Self::Output;
    fn require_direct_user(
        &self,
        user: &Self::User,
        tenant_id: i64,
        subject: ActorId,
        generation: Generation,
    ) -> bool;
}

/// Expand in the host with setjoin-authz, setjoin-contracts and sha2 0.10
/// (digest/mac enabled via hmac), as for the federation PKCE guard.
#[macro_export]
macro_rules! device_code_poll_provider {
    ($name:ident) => {
        pub struct $name;

        impl $crate::device_code_poll_cap_guard::DeviceCodeProvider for $name {
            type User = ::setjoin_authz::principals::UserPrincipal;
            type Output = ::sha2::digest::CtOutput<::sha2::Sha256>;

            fn output(&self, digest: [u8; 32]) -> Self::Output {
                Self::Output::new(digest.into())
            }

            fn require_direct_user(
                &self,
                user: &Self::User,
                tenant_id: i64,
                subject: ::setjoin_contracts::ids::ActorId,
                generation: ::setjoin_contracts::ids::Generation,
            ) -> bool {
                user.domain_id() == Some(tenant_id)
                    && user.user() == subject
                    && user.generation() == generation
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
            }
        }
    };
}

struct Grant<D> {
    client_id: String,
    generation: Generation,
    digest: D,
    policy: Policy,
    expires_at: i64,
    last_poll: i64,
    interval_seconds: i64,
    polls: u32,
    terminal: Option<Denial>,
}

impl<D> Grant<D> {
    fn check_binding(&self, binding: &Binding<'_>) -> Result<(), Denial> {
        if self.client_id != binding.client_id || self.generation != binding.generation {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        Ok(())
    }

    fn observe(&mut self, live: &LiveCode<'_>) -> Result<(), Denial> {
        self.check_binding(&live.binding)?;
        let reason = match live.state {
            State::Denied => Denial::Denied,
            State::Expired => Denial::Expired,
            State::Consumed => Denial::Replay,
            State::Pending | State::Approved { .. } => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn attempt(&mut self, now: i64, approved: bool) -> Result<(), Denial> {
        if now >= self.expires_at {
            self.terminal = Some(Denial::Expired);
            return Err(Denial::Expired);
        }
        if self.polls >= self.policy.max_polls {
            return Err(Denial::PollLimit);
        }
        let elapsed = now.checked_sub(self.last_poll).ok_or(Denial::InvalidTime)?;
        let early = elapsed < self.interval_seconds;
        let polls = self.polls.checked_add(1).ok_or(Denial::PollLimit)?;
        if early {
            self.interval_seconds = self
                .interval_seconds
                .checked_add(SLOW_DOWN_SECONDS)
                .ok_or(Denial::InvalidTime)?;
        }
        // Every attempt counts, including early polls. Backoff persists
        // through subsequent authorization_pending responses.
        self.polls = polls;
        self.last_poll = now;
        if early {
            return Err(Denial::SlowDown {
                interval_seconds: self.interval_seconds,
            });
        }
        if !approved {
            return Err(Denial::AuthorizationPending);
        }
        self.terminal = Some(Denial::Replay);
        Ok(())
    }
}

pub struct DeviceCodePollCapGuard<P: DeviceCodeProvider> {
    tenant_id: i64,
    client_capacity: usize,
    provider: P,
    grants: Vec<Grant<P::Output>>,
    last_now: i64,
}

impl<P: DeviceCodeProvider> DeviceCodePollCapGuard<P> {
    pub fn new(tenant_id: i64, client_capacity: usize, provider: P) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=MAX_CODES_PER_CLIENT).contains(&client_capacity) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            client_capacity,
            provider,
            grants: Vec::new(),
            last_now: 0,
        })
    }

    fn digest(&self, binding: &Binding<'_>) -> Result<P::Output, Denial> {
        if binding.tenant_id != self.tenant_id
            || binding.generation == Generation(0)
            || !(1..=MAX_CLIENT_BYTES).contains(&binding.client_id.len())
            || !binding.client_id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Denial::InvalidBinding);
        }
        let digest = self.provider.output(binding.device_code_digest);
        if digest == self.provider.output([0; 32]) {
            return Err(Denial::InvalidBinding);
        }
        Ok(digest)
    }

    fn check_time(&self, now: i64) -> Result<(), Denial> {
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        Ok(())
    }

    /// Call only at issuance for an authorized client. Charge every generation
    /// to the same client. Keep even terminal entries for the full original TTL.
    pub fn bind(&mut self, binding: &Binding<'_>, policy: Policy, now: i64) -> Result<(), Denial> {
        let digest = self.digest(binding)?;
        // A collision is never fresh issuance. Preserve the original latch
        // even if the caller's clock or replacement policy is unusable.
        if let Some(existing) = self.grants.iter().find(|grant| grant.digest == digest) {
            existing.check_binding(binding)?;
            return Err(Denial::InvalidBinding);
        }
        policy.validate()?;
        self.check_time(now)?;
        let expires_at = now
            .checked_add(policy.ttl_seconds)
            .filter(|end| *end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)?;

        // Advance the rollback fence before forgetting any replay evidence.
        self.last_now = now;
        self.grants.retain(|grant| now < grant.expires_at);
        if self.grants.len() >= MAX_CODES_PER_TENANT
            || self
                .grants
                .iter()
                .filter(|g| g.client_id == binding.client_id)
                .count()
                >= self.client_capacity
        {
            return Err(Denial::AtCapacity);
        }
        let mut client_id = String::new();
        client_id
            .try_reserve_exact(binding.client_id.len())
            .map_err(|_| Denial::Unavailable)?;
        client_id.push_str(binding.client_id);
        self.grants
            .try_reserve(1)
            .map_err(|_| Denial::Unavailable)?;
        self.grants.push(Grant {
            client_id,
            generation: binding.generation,
            digest,
            policy,
            expires_at,
            last_poll: now,
            interval_seconds: policy.interval_seconds,
            polls: 0,
            terminal: None,
        });
        Ok(())
    }

    /// Apply matching terminal evidence even without a principal, valid policy
    /// or working clock. First terminal fact wins.
    pub fn observe(&mut self, live: &LiveCode<'_>) -> Result<(), Denial> {
        self.observe_index(live).map(|_| ())
    }

    fn observe_index(&mut self, live: &LiveCode<'_>) -> Result<usize, Denial> {
        let digest = self.digest(&live.binding)?;
        let (index, grant) = self
            .grants
            .iter_mut()
            .enumerate()
            .find(|(_, g)| g.digest == digest)
            .ok_or(Denial::InvalidBinding)?;
        grant.observe(live)?;
        Ok(index)
    }

    /// Only success permits token release. The code is already spent even if
    /// delivery fails. Supply the live direct principal for approved grants.
    pub fn poll(
        &mut self,
        live: &LiveCode<'_>,
        user: Option<&P::User>,
        now: i64,
    ) -> Result<(), Denial> {
        let index = self.observe_index(live)?;
        if !live.client_authorized {
            return Err(Denial::Unauthorized);
        }
        let approved = match live.state {
            State::Pending => false,
            State::Approved {
                subject,
                subject_generation,
            } => {
                let user = user.ok_or(Denial::Unauthorized)?;
                if subject_generation == Generation(0)
                    || !self.provider.require_direct_user(
                        user,
                        self.tenant_id,
                        subject,
                        subject_generation,
                    )
                {
                    return Err(Denial::Unauthorized);
                }
                true
            }
            State::Denied | State::Expired | State::Consumed => return Err(Denial::Unauthorized),
        };
        self.check_time(now)?;
        let grant = self.grants.get_mut(index).ok_or(Denial::InvalidBinding)?;
        if live.policy != grant.policy {
            return Err(Denial::InvalidPolicy);
        }
        self.last_now = now;
        grant.attempt(now, approved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Checks;
    type Guard = DeviceCodePollCapGuard<Checks>;
    type User = (Option<i64>, i64, Generation, bool);
    const USER: User = (Some(7), 42, Generation(9), true);

    impl DeviceCodeProvider for Checks {
        type User = User;
        type Output = [u8; 32];

        fn output(&self, digest: [u8; 32]) -> Self::Output {
            digest
        }

        fn require_direct_user(
            &self,
            user: &User,
            tenant_id: i64,
            subject: ActorId,
            generation: Generation,
        ) -> bool {
            *user == (Some(tenant_id), subject.get(), generation, true)
        }
    }

    fn pending() -> LiveCode<'static> {
        LiveCode {
            binding: Binding {
                tenant_id: 7,
                client_id: "client.A",
                generation: Generation(3),
                device_code_digest: [1; 32],
            },
            policy: Policy::default(),
            client_authorized: true,
            state: State::Pending,
        }
    }

    fn approved() -> LiveCode<'static> {
        LiveCode {
            state: State::Approved {
                subject: ActorId::new(42).unwrap(),
                subject_generation: Generation(9),
            },
            ..pending()
        }
    }

    fn issued() -> Guard {
        let mut guard = Guard::new(7, 2, Checks).unwrap();
        let live = pending();
        guard.bind(&live.binding, live.policy, 100).unwrap();
        guard
    }

    #[test]
    fn first_poll_waits_and_each_early_poll_adds_five_from_that_attempt() {
        let mut guard = issued();
        let live = pending();
        let slow = |interval_seconds| Err(Denial::SlowDown { interval_seconds });
        assert_eq!(guard.poll(&live, None, 104), slow(10));
        assert_eq!(guard.poll(&live, None, 113), slow(15));
        assert_eq!(
            guard.poll(&live, None, 128),
            Err(Denial::AuthorizationPending)
        );
        assert_eq!(guard.poll(&approved(), Some(&USER), 142), slow(20));
        assert_eq!(guard.poll(&approved(), Some(&USER), 162), Ok(()));
        assert_eq!(guard.poll(&live, None, 163), Err(Denial::Replay));
        assert_eq!(guard.poll(&approved(), None, -1), Err(Denial::Replay));
    }

    #[test]
    fn attempts_include_slow_down_and_limits_are_per_code() {
        let mut guard = Guard::new(7, 2, Checks).unwrap();
        let mut live = pending();
        live.policy.max_polls = 2;
        live.policy.interval_seconds = 2;
        guard.bind(&live.binding, live.policy, 0).unwrap();
        let mut other = approved();
        other.binding.device_code_digest = [2; 32];
        other.policy = live.policy;
        guard.bind(&other.binding, other.policy, 0).unwrap();
        assert_eq!(
            guard.poll(&live, None, 0),
            Err(Denial::SlowDown {
                interval_seconds: 7
            })
        );
        assert_eq!(guard.poll(&other, Some(&USER), 2), Ok(()));
        assert_eq!(
            guard.poll(&live, None, 7),
            Err(Denial::AuthorizationPending)
        );
        live.state = approved().state;
        assert_eq!(guard.poll(&live, Some(&USER), 14), Err(Denial::PollLimit));
        assert_eq!(guard.poll(&other, Some(&USER), 14), Err(Denial::Replay));
        live.state = State::Denied;
        assert_eq!(guard.observe(&live), Err(Denial::Denied));
    }

    #[test]
    fn clockless_and_inline_observation_precede_auth_time_policy_and_stale_state() {
        let cases = [
            (State::Denied, Denial::Denied),
            (State::Expired, Denial::Expired),
            (State::Consumed, Denial::Replay),
        ];
        for (state, reason) in cases {
            for clockless in [true, false] {
                let mut guard = issued();
                let mut live = pending();
                live.client_authorized = false;
                live.policy.ttl_seconds = i64::MAX;
                live.state = state;
                let result = if clockless {
                    guard.observe(&live)
                } else {
                    guard.poll(&live, None, -1)
                };
                assert_eq!(result, Err(reason));
                for (later, _) in cases {
                    live.state = later;
                    assert_eq!(guard.poll(&live, None, i64::MAX), Err(reason));
                }
                assert_eq!(guard.poll(&approved(), Some(&USER), 105), Err(reason));
                assert_eq!(guard.last_now, 100);
            }
        }
    }

    #[test]
    fn binding_precedes_both_reading_and_installing_terminal_evidence() {
        let mut guard = issued();
        let b = pending().binding;
        let mut different = b.device_code_digest;
        different[31] = 2;
        for binding in [
            Binding { tenant_id: 8, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
            Binding {
                client_id: "client.a",
                ..b
            },
            Binding {
                device_code_digest: [0; 32],
                ..b
            },
            Binding {
                device_code_digest: different,
                ..b
            },
        ] {
            let bad = LiveCode {
                binding,
                state: State::Denied,
                ..pending()
            };
            assert_eq!(guard.observe(&bad), Err(Denial::InvalidBinding));
            assert_eq!(guard.poll(&bad, None, -1), Err(Denial::InvalidBinding));
        }
        assert_eq!(guard.poll(&approved(), Some(&USER), 105), Ok(()));
        let mut bad = pending();
        bad.binding.client_id = "client.a";
        assert_eq!(guard.observe(&bad), Err(Denial::InvalidBinding));
        bad.binding = Binding {
            generation: Generation(4),
            ..b
        };
        assert_eq!(guard.observe(&bad), Err(Denial::InvalidBinding));
        assert_eq!(guard.observe(&pending()), Err(Denial::Replay));
    }

    #[test]
    fn invalid_clients_generations_and_zero_digests_never_reserve_space() {
        let mut guard = Guard::new(7, 1, Checks).unwrap();
        let b = pending().binding;
        for binding in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: 8, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                device_code_digest: [0; 32],
                ..b
            },
        ] {
            assert_eq!(
                guard.bind(&binding, Policy::default(), 1),
                Err(Denial::InvalidBinding)
            );
        }
        for client_id in [
            "",
            "a b",
            "\t",
            "\0",
            "\u{c}",
            "\u{85}",
            "\u{a0}",
            "\u{202e}",
            "\u{200b}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe00}",
            "\u{e01ef}",
            &"A".repeat(MAX_CLIENT_BYTES + 1),
        ] {
            assert_eq!(
                guard.bind(&Binding { client_id, ..b }, Policy::default(), 1),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(
            guard.bind(
                &Binding {
                    client_id: &"A".repeat(MAX_CLIENT_BYTES),
                    ..b
                },
                Policy::default(),
                0
            ),
            Ok(())
        );
    }

    #[test]
    fn approval_requires_the_live_direct_subject_and_current_client() {
        let mut guard = issued();
        let mut live = approved();
        for user in [
            None,
            Some((None, 42, Generation(9), true)),
            Some((Some(8), 42, Generation(9), true)),
            Some((Some(7), 43, Generation(9), true)),
            Some((Some(7), 42, Generation(8), true)),
            Some((Some(7), 42, Generation(9), false)),
        ] {
            assert_eq!(
                guard.poll(&live, user.as_ref(), 500),
                Err(Denial::Unauthorized)
            );
        }
        live.client_authorized = false;
        assert_eq!(
            guard.poll(&live, Some(&USER), 500),
            Err(Denial::Unauthorized)
        );
        live.client_authorized = true;
        live.state = State::Approved {
            subject: ActorId::new(42).unwrap(),
            subject_generation: Generation(0),
        };
        let zero = (Some(7), 42, Generation(0), true);
        assert_eq!(
            guard.poll(&live, Some(&zero), 500),
            Err(Denial::Unauthorized)
        );
        assert_eq!(guard.poll(&approved(), Some(&USER), 105), Ok(()));
    }

    #[test]
    fn policy_bounds_and_pinning_never_advance_time_or_evict() {
        let mut guard = issued();
        let p = Policy::default();
        let fresh = Binding {
            device_code_digest: [2; 32],
            ..pending().binding
        };
        for policy in [
            Policy {
                ttl_seconds: 0,
                ..p
            },
            Policy {
                ttl_seconds: MAX_TTL_SECONDS + 1,
                ..p
            },
            Policy {
                ttl_seconds: p.interval_seconds,
                ..p
            },
            Policy {
                interval_seconds: 0,
                ..p
            },
            Policy {
                interval_seconds: MAX_INTERVAL_SECONDS + 1,
                ..p
            },
            Policy { max_polls: 0, ..p },
            Policy {
                max_polls: MAX_POLLS + 1,
                ..p
            },
        ] {
            assert_eq!(guard.bind(&fresh, policy, 900), Err(Denial::InvalidPolicy));
            assert_eq!(
                guard.poll(
                    &LiveCode {
                        policy,
                        ..pending()
                    },
                    None,
                    900
                ),
                Err(Denial::InvalidPolicy)
            );
        }
        let max = Policy {
            ttl_seconds: MAX_TTL_SECONDS,
            interval_seconds: MAX_INTERVAL_SECONDS,
            max_polls: MAX_POLLS,
        };
        assert_eq!(
            guard.poll(
                &LiveCode {
                    policy: max,
                    ..pending()
                },
                None,
                900
            ),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(guard.last_now, 100);
        assert_eq!(guard.bind(&fresh, max, 100), Ok(()));
        assert_eq!(guard.poll(&approved(), Some(&USER), 105), Ok(()));
    }

    #[test]
    fn clock_failures_cannot_expire_consume_or_change_backoff() {
        let mut guard = issued();
        let fresh = Binding {
            device_code_digest: [2; 32],
            ..pending().binding
        };
        for now in [-1, 99, i64::MAX - 1, i64::MAX] {
            assert_eq!(
                guard.bind(&fresh, Policy::default(), now),
                Err(Denial::InvalidTime)
            );
            assert_eq!(guard.poll(&pending(), None, now), Err(Denial::InvalidTime));
        }
        assert_eq!(
            guard.bind(&fresh, Policy::default(), MAX_UNIX_SECONDS),
            Err(Denial::InvalidTime)
        );
        assert_eq!(guard.last_now, 100);
        assert_eq!(
            guard.poll(&pending(), None, 105),
            Err(Denial::AuthorizationPending)
        );
        assert_eq!(guard.poll(&pending(), None, 104), Err(Denial::InvalidTime));
        assert_eq!(guard.poll(&approved(), Some(&USER), 110), Ok(()));
    }

    #[test]
    fn expiry_is_exclusive_and_rollback_cannot_resurrect() {
        let mut guard = issued();
        assert_eq!(
            guard.poll(&approved(), Some(&USER), 700),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.poll(&approved(), Some(&USER), 699),
            Err(Denial::Expired)
        );
        let mut fresh = pending();
        fresh.binding.device_code_digest = [2; 32];
        guard.bind(&fresh.binding, fresh.policy, 700).unwrap();
        assert_eq!(guard.observe(&pending()), Err(Denial::InvalidBinding));
        assert_eq!(
            guard.bind(&pending().binding, pending().policy, 699),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn spent_slots_are_client_local_across_rotations_until_full_ttl() {
        let mut guard = Guard::new(7, 1, Checks).unwrap();
        let live = approved();
        guard.bind(&live.binding, live.policy, 100).unwrap();
        guard.poll(&live, Some(&USER), 105).unwrap();
        let rotated = Binding {
            generation: Generation(4),
            device_code_digest: [2; 32],
            ..live.binding
        };
        let other = Binding {
            client_id: "client.B",
            ..rotated
        };
        assert_eq!(
            guard.bind(&rotated, live.policy, 105),
            Err(Denial::AtCapacity)
        );
        assert_eq!(guard.bind(&other, live.policy, 105), Ok(()));
        assert_eq!(
            guard.bind(&live.binding, live.policy, 699),
            Err(Denial::Replay)
        );
        assert_eq!(guard.poll(&live, Some(&USER), 699), Err(Denial::Replay));
        let replacement = Binding {
            device_code_digest: [3; 32],
            ..rotated
        };
        assert_eq!(
            guard.bind(&replacement, live.policy, 699),
            Err(Denial::AtCapacity)
        );
        assert_eq!(guard.bind(&replacement, live.policy, 700), Ok(()));
        assert_eq!(
            guard.poll(
                &LiveCode {
                    binding: other,
                    ..live
                },
                Some(&USER),
                700
            ),
            Ok(())
        );
    }

    #[test]
    fn duplicate_issuance_checks_registration_before_replay_and_clock() {
        let mut guard = issued();
        let live = approved();
        let replacement = Policy {
            max_polls: 0,
            ..live.policy
        };
        assert_eq!(
            guard.bind(&live.binding, live.policy, 500),
            Err(Denial::InvalidBinding)
        );
        guard.poll(&live, Some(&USER), 105).unwrap();
        let wrong = Binding {
            generation: Generation(4),
            ..live.binding
        };
        assert_eq!(
            guard.bind(&wrong, replacement, -1),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            guard.bind(&live.binding, replacement, i64::MAX),
            Err(Denial::Replay)
        );
        assert_eq!(guard.last_now, 105);
    }

    #[test]
    fn tenant_and_client_capacity_are_bounded_and_reusable() {
        for (tenant, capacity) in [(0, 1), (-1, 1), (7, 0), (7, MAX_CODES_PER_CLIENT + 1)] {
            assert!(matches!(
                Guard::new(tenant, capacity, Checks),
                Err(Denial::InvalidPolicy)
            ));
        }
        let mut guard = Guard::new(7, MAX_CODES_PER_CLIENT, Checks).unwrap();
        let p = Policy::default();
        for i in 1..=MAX_CODES_PER_TENANT {
            let mut binding = pending().binding;
            let client = format!("client-{}", (i - 1) / MAX_CODES_PER_CLIENT);
            binding.client_id = &client;
            binding.device_code_digest[..8].copy_from_slice(&(i as u64).to_be_bytes());
            guard.bind(&binding, p, 0).unwrap();
        }
        assert_eq!(
            guard.bind(&pending().binding, p, 599),
            Err(Denial::AtCapacity)
        );
        assert_eq!(guard.bind(&pending().binding, p, 600), Ok(()));
        assert_eq!(guard.grants.len(), 1);
    }
}
