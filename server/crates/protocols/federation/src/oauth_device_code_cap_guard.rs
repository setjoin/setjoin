//! RFC 8628 device flow. Serialize one guard per tenant with authoritative
//! client checks, consent and trusted Unix seconds. Issue fresh random codes
//! only. Reject ambiguous requests, uncertain reads and excess scopes upstream.
//! Never rebuild a missing grant from a poll or log the inputs. Replicas and
//! restarts require durable atomic consumption, terminal facts and clock floors.
//!
//! Use `oauth_device_code_provider!` in the host for SHA-256 CtOutput pins
//! and sealed direct users. Only a successful poll permits token release.
#![forbid(unsafe_code)]

use super::device_code_poll_cap_guard::DeviceCodeProvider;
pub use super::device_code_poll_cap_guard::{MAX_CODES_PER_CLIENT, MAX_CODES_PER_TENANT};
use setjoin_contracts::ids::{ActorId, Generation};

pub const MAX_CLIENTS_PER_TENANT: usize = 64;
pub const MAX_TTL_SECONDS: i64 = 900;
pub const MIN_INTERVAL_SECONDS: i64 = 5;
const MAX_CLIENT_BYTES: usize = 256;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// The registration generation is independent of the approving user's generation.
#[derive(Clone, Copy)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub client_id: &'a str,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Live tenant phishing control. Require explicit opt-in on every operation.
    pub device_code_allowed: bool,
    pub ttl_seconds: i64,
    pub interval_seconds: i64,
    pub max_pending_per_client: usize,
}

/// Trusted registration and current tenant policy, never request parameters.
#[derive(Clone, Copy)]
pub struct LiveClient<'a> {
    pub binding: Binding<'a>,
    pub state: State,
    pub client_authorized: bool,
    pub policy: Policy,
}

impl LiveClient<'_> {
    fn check(&self, last_now: i64, now: i64) -> Result<(), Denial> {
        if !self.policy.device_code_allowed {
            return Err(Denial::Banned);
        }
        if !self.client_authorized || !matches!(self.state, State::Active) {
            return Err(Denial::Unauthorized);
        }
        let p = self.policy;
        if !(1..=MAX_TTL_SECONDS).contains(&p.ttl_seconds)
            || !(MIN_INTERVAL_SECONDS..p.ttl_seconds).contains(&p.interval_seconds)
            || !(1..=MAX_CODES_PER_CLIENT).contains(&p.max_pending_per_client)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        Ok(())
    }
}

/// Host-computed digests of the complete codes. At poll, hash the presented
/// device code and resolve the user-code pin from its trusted verification
/// record. The device never submits a user code to the token endpoint.
#[derive(Clone, Copy)]
pub struct CodePins {
    pub device_code_digest: [u8; 32],
    pub user_code_digest: [u8; 32],
}

/// Authoritative consent for this exact pair. Consumed includes known replays.
#[derive(Clone, Copy)]
pub enum Decision {
    Pending,
    Approved {
        subject: ActorId,
        subject_generation: Generation,
    },
    Denied,
    Consumed,
}

/// Internal outcomes. Map binding, replay and capacity details to generic
/// failures. Never include client or code material in diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidTime,
    Unauthorized,
    Banned,
    Revoked,
    Compromised,
    AtCapacity,
    Unavailable,
    AuthorizationPending,
    SlowDown { interval_seconds: i64 },
    Denied,
    Expired,
    Replay,
}

impl Denial {
    /// RFC 8628 §3.5 token endpoint error, without internal denial details.
    pub fn poll_error(self) -> &'static str {
        match self {
            Self::AuthorizationPending => "authorization_pending",
            Self::SlowDown { .. } => "slow_down",
            Self::Denied => "access_denied",
            Self::Expired => "expired_token",
            Self::Banned => "unauthorized_client",
            _ => "invalid_grant",
        }
    }
}

pub trait OAuthDeviceCodeProvider: DeviceCodeProvider {
    fn client_digest(&self, client_id: &str) -> Self::Output;
}

/// Reuse the device-flow adapter's constant-time output and direct user checks.
#[macro_export]
macro_rules! oauth_device_code_provider {
    ($name:ident) => {
        $crate::device_code_poll_provider!($name);

        impl $crate::oauth_device_code_cap_guard::OAuthDeviceCodeProvider for $name {
            fn client_digest(&self, client_id: &str) -> Self::Output {
                use ::sha2::{digest::CtOutput, Digest, Sha256};
                CtOutput::<Sha256>::new(Sha256::digest(client_id.as_bytes()))
            }
        }
    };
}

struct Client<D> {
    id: D,
    generation: Generation,
    terminal: Option<Denial>,
}

struct Pins<D> {
    device: D,
    user: D,
}

struct Grant<D> {
    client: usize,
    pins: Pins<D>,
    expires_at: i64,
    ttl_seconds: i64,
    initial_interval: i64,
    interval_seconds: i64,
    last_poll: i64,
    denied: bool,
    sealed_until: Option<i64>,
}

impl<D> Grant<D> {
    fn terminal(&self, now: i64) -> Option<Denial> {
        let end = self.sealed_until?;
        if (end..=MAX_UNIX_SECONDS).contains(&now) {
            return None;
        }
        Some(if self.denied {
            Denial::Denied
        } else {
            Denial::Replay
        })
    }

    fn attempt(&mut self, approved: bool, now: i64) -> Result<(), Denial> {
        if now >= self.expires_at {
            return Err(Denial::Expired);
        }
        let elapsed = now.checked_sub(self.last_poll).ok_or(Denial::InvalidTime)?;
        if elapsed < self.interval_seconds {
            // RFC 8628 §3.5 adds five seconds for this and all later polls.
            self.interval_seconds = self
                .interval_seconds
                .checked_add(5)
                .ok_or(Denial::InvalidTime)?;
            self.last_poll = now;
            return Err(Denial::SlowDown {
                interval_seconds: self.interval_seconds,
            });
        }
        self.last_poll = now;
        if !approved {
            return Err(Denial::AuthorizationPending);
        }
        self.sealed_until = Some(self.expires_at);
        Ok(())
    }
}

pub struct OAuthDeviceCodeCapGuard<P: OAuthDeviceCodeProvider> {
    tenant_id: i64,
    provider: P,
    clients: Vec<Client<P::Output>>,
    grants: Vec<Grant<P::Output>>,
    last_now: i64,
}

fn client_digest<P: OAuthDeviceCodeProvider>(
    provider: &P,
    tenant_id: i64,
    binding: Binding<'_>,
) -> Result<P::Output, Denial> {
    if binding.tenant_id != tenant_id
        || binding.generation == Generation(0)
        || !(1..=MAX_CLIENT_BYTES).contains(&binding.client_id.len())
        || !binding.client_id.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(Denial::InvalidBinding);
    }
    let id = provider.client_digest(binding.client_id);
    if id == provider.output([0; 32]) {
        return Err(Denial::InvalidBinding);
    }
    Ok(id)
}

impl<P: OAuthDeviceCodeProvider> OAuthDeviceCodeCapGuard<P> {
    /// Pin one generation per registered client. Rotation requires authoritative
    /// reconciliation, never a fresh guard as a way to bypass a quota or latch.
    pub fn new(tenant_id: i64, registrations: &[Binding<'_>], provider: P) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=MAX_CLIENTS_PER_TENANT).contains(&registrations.len()) {
            return Err(Denial::InvalidPolicy);
        }
        let mut clients = Vec::<Client<P::Output>>::new();
        clients
            .try_reserve_exact(registrations.len())
            .map_err(|_| Denial::Unavailable)?;
        for &binding in registrations {
            let id = client_digest(&provider, tenant_id, binding)?;
            if clients.iter().any(|c| c.id == id) {
                return Err(Denial::InvalidBinding);
            }
            clients.push(Client {
                id,
                generation: binding.generation,
                terminal: None,
            });
        }
        Ok(Self {
            tenant_id,
            provider,
            clients,
            grants: Vec::new(),
            last_now: 0,
        })
    }

    fn observe_client(&mut self, binding: Binding<'_>, state: State) -> Result<usize, Denial> {
        let id = client_digest(&self.provider, self.tenant_id, binding)?;
        let (index, client) = self
            .clients
            .iter_mut()
            .enumerate()
            .find(|(_, c)| c.id == id && c.generation == binding.generation)
            .ok_or(Denial::InvalidBinding)?;
        if let Some(reason) = client.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
            State::Active | State::Quarantined => return Ok(index),
        };
        client.terminal = Some(reason);
        Err(reason)
    }

    /// Latch a matching registration event without a clock, policy or actor.
    pub fn observe(&mut self, binding: Binding<'_>, state: State) -> Result<(), Denial> {
        self.observe_client(binding, state)?;
        if matches!(state, State::Quarantined) {
            return Err(Denial::Unauthorized);
        }
        Ok(())
    }

    fn pins(&self, codes: CodePins) -> Result<Pins<P::Output>, Denial> {
        let device = self.provider.output(codes.device_code_digest);
        let user = self.provider.output(codes.user_code_digest);
        let zero = self.provider.output([0; 32]);
        if (device == zero) | (user == zero) | (device == user) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Pins { device, user })
    }

    /// Admit a fresh pair before releasing either code. A terminal record
    /// frees a pending slot but still counts against both hard memory caps.
    pub fn bind(&mut self, live: &LiveClient<'_>, codes: CodePins, now: i64) -> Result<(), Denial> {
        let client = self.observe_client(live.binding, live.state)?;
        let pins = self.pins(codes)?;
        // Only a full match can reveal a latch. Defer collision and quota
        // decisions until the client, policy and clock have passed.
        let mut collision = false;
        for grant in &self.grants {
            let device = grant.pins.device == pins.device;
            let user = grant.pins.user == pins.user;
            if device & user && grant.client == client {
                if let Some(reason) = grant.terminal(now) {
                    return Err(reason);
                }
            }
            // The verification endpoint must never resolve an ambiguous user code.
            collision |= (device | user) & (now < grant.expires_at);
        }
        live.check(self.last_now, now)?;
        let p = live.policy;
        let expires_at = now
            .checked_add(p.ttl_seconds)
            .filter(|end| *end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)?;
        if collision {
            return Err(Denial::InvalidBinding);
        }
        let retained = self
            .grants
            .iter()
            .filter(|g| g.client == client && now < g.expires_at);
        if retained.clone().count() >= MAX_CODES_PER_CLIENT
            || retained.filter(|g| g.sealed_until.is_none()).count() >= p.max_pending_per_client
        {
            return Err(Denial::AtCapacity);
        }
        // Advance the rollback floor before discarding any replay evidence.
        self.last_now = now;
        self.grants.retain(|g| now < g.expires_at);
        if self.grants.len() >= MAX_CODES_PER_TENANT {
            return Err(Denial::AtCapacity);
        }
        self.grants
            .try_reserve(1)
            .map_err(|_| Denial::Unavailable)?;
        self.grants.push(Grant {
            client,
            pins,
            expires_at,
            ttl_seconds: p.ttl_seconds,
            initial_interval: p.interval_seconds,
            interval_seconds: p.interval_seconds,
            last_poll: now,
            denied: false,
            sealed_until: None,
        });
        Ok(())
    }

    /// Only an on-time poll with fresh approval can redeem. Consume before
    /// token release, even when the subsequent response cannot be delivered.
    pub fn poll(
        &mut self,
        live: &LiveClient<'_>,
        codes: CodePins,
        decision: Decision,
        user: Option<&P::User>,
        now: i64,
    ) -> Result<(), Denial> {
        let client = self.observe_client(live.binding, live.state)?;
        let pins = self.pins(codes)?;
        // Compare both pins in every occupied slot before reading the latch.
        let mut matched = None;
        for g in &mut self.grants {
            if (g.pins.device == pins.device) & (g.pins.user == pins.user) & (g.client == client) {
                matched = Some(g);
            }
        }
        let grant = matched.ok_or(Denial::InvalidBinding)?;
        if let Some(reason) = grant.terminal(now) {
            return Err(reason);
        }
        // Trusted terminal evidence survives clock, authorization and policy failures.
        if grant.sealed_until.is_none() && matches!(decision, Decision::Denied | Decision::Consumed)
        {
            grant.denied = matches!(decision, Decision::Denied);
            grant.sealed_until = Some(grant.expires_at);
            return Err(if grant.denied {
                Denial::Denied
            } else {
                Denial::Replay
            });
        }
        live.check(self.last_now, now)?;
        if live.policy.ttl_seconds != grant.ttl_seconds
            || live.policy.interval_seconds != grant.initial_interval
        {
            return Err(Denial::InvalidPolicy);
        }
        let approved = if let Decision::Approved {
            subject,
            subject_generation,
        } = decision
        {
            if subject_generation == Generation(0)
                || !self.provider.require_direct_user(
                    user.ok_or(Denial::Unauthorized)?,
                    self.tenant_id,
                    subject,
                    subject_generation,
                )
            {
                return Err(Denial::Unauthorized);
            }
            true
        } else {
            false
        };
        self.last_now = now;
        grant.attempt(approved, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Checks;
    type Guard = OAuthDeviceCodeCapGuard<Checks>;
    type User = (Option<i64>, i64, Generation, bool);
    const USER: User = (Some(7), 42, Generation(9), true);

    impl DeviceCodeProvider for Checks {
        type Output = [u8; 32];
        type User = User;

        fn output(&self, digest: [u8; 32]) -> Self::Output {
            digest
        }

        fn require_direct_user(
            &self,
            user: &User,
            tenant: i64,
            subject: ActorId,
            generation: Generation,
        ) -> bool {
            *user == (Some(tenant), subject.get(), generation, true)
        }
    }

    impl OAuthDeviceCodeProvider for Checks {
        fn client_digest(&self, client_id: &str) -> Self::Output {
            let mut bytes = [0; 32];
            for (dst, src) in bytes.iter_mut().zip(client_id.bytes()) {
                *dst = src;
            }
            bytes
        }
    }

    const CLIENT: Binding<'_> = Binding {
        tenant_id: 7,
        client_id: "a",
        generation: Generation(2),
    };
    const OTHER: Binding<'_> = Binding {
        client_id: "b",
        ..CLIENT
    };
    const POLICY: Policy = Policy {
        device_code_allowed: true,
        ttl_seconds: 900,
        interval_seconds: 5,
        max_pending_per_client: 1,
    };
    const LIVE: LiveClient<'_> = LiveClient {
        binding: CLIENT,
        state: State::Active,
        client_authorized: true,
        policy: POLICY,
    };
    const SECOND: LiveClient<'_> = LiveClient {
        binding: OTHER,
        ..LIVE
    };

    fn codes(n: u32) -> CodePins {
        let mut device = [1; 32];
        let mut user = [2; 32];
        device[..4].copy_from_slice(&n.to_be_bytes());
        user[..4].copy_from_slice(&n.to_be_bytes());
        CodePins {
            device_code_digest: device,
            user_code_digest: user,
        }
    }

    fn approved() -> Decision {
        Decision::Approved {
            subject: ActorId::new(42).unwrap(),
            subject_generation: Generation(9),
        }
    }

    fn issued() -> Guard {
        let mut g = Guard::new(7, &[CLIENT, OTHER], Checks).unwrap();
        g.bind(&LIVE, codes(1), 100).unwrap();
        g
    }

    #[test]
    fn backoff_starts_at_issuance_and_persists_even_after_pending() {
        let mut g = issued();
        let slow = |interval_seconds| Denial::SlowDown { interval_seconds };
        assert_eq!(
            g.poll(&LIVE, codes(1), Decision::Pending, None, 104),
            Err(slow(10))
        );
        assert_eq!(slow(10).poll_error(), "slow_down");
        assert_eq!(
            g.poll(&LIVE, codes(1), approved(), Some(&USER), 113),
            Err(slow(15))
        );
        assert_eq!(
            g.poll(&LIVE, codes(1), Decision::Pending, None, 128),
            Err(Denial::AuthorizationPending)
        );
        assert_eq!(
            Denial::AuthorizationPending.poll_error(),
            "authorization_pending"
        );
        assert_eq!(
            g.poll(&LIVE, codes(1), approved(), Some(&USER), 142),
            Err(slow(20))
        );
        assert_eq!(
            g.poll(&LIVE, codes(1), approved(), Some(&USER), 162),
            Ok(())
        );
        assert_eq!(
            g.poll(&LIVE, codes(1), Decision::Pending, None, 182),
            Err(Denial::Replay)
        );
        assert_eq!(Denial::Replay.poll_error(), "invalid_grant");
    }

    #[test]
    fn ban_and_transient_ineligibility_block_issue_and_redemption() {
        let mut g = issued();
        let banned = LiveClient {
            policy: Policy {
                device_code_allowed: false,
                ..POLICY
            },
            ..LIVE
        };
        for (live, reason) in [
            (banned, Denial::Banned),
            (
                LiveClient {
                    state: State::Quarantined,
                    ..LIVE
                },
                Denial::Unauthorized,
            ),
            (
                LiveClient {
                    client_authorized: false,
                    ..LIVE
                },
                Denial::Unauthorized,
            ),
        ] {
            assert_eq!(g.bind(&live, codes(2), 1100), Err(reason));
            assert_eq!(
                g.poll(&live, codes(1), approved(), Some(&USER), 1100),
                Err(reason)
            );
            assert_eq!(
                g.poll(&live, codes(1), Decision::Pending, None, 105),
                Err(reason)
            );
        }
        assert_eq!(
            g.observe(CLIENT, State::Quarantined),
            Err(Denial::Unauthorized)
        );
        assert_eq!(
            g.poll(&LIVE, codes(1), approved(), Some(&USER), 105),
            Ok(())
        );
    }

    #[test]
    fn clockless_and_inline_client_fences_survive_stale_reads_and_bad_inputs() {
        for (state, denial) in [
            (State::Revoked, Denial::Revoked),
            (State::Compromised, Denial::Compromised),
        ] {
            for operation in 0..3 {
                let mut g = issued();
                let bad = LiveClient {
                    state,
                    policy: Policy {
                        ttl_seconds: i64::MAX,
                        device_code_allowed: false,
                        ..POLICY
                    },
                    client_authorized: false,
                    ..LIVE
                };
                let result = match operation {
                    0 => g.observe(CLIENT, state),
                    1 => g.bind(&bad, codes(2), -1),
                    _ => g.poll(&bad, codes(1), approved(), None, i64::MAX),
                };
                assert_eq!(result, Err(denial));
                assert_eq!(g.observe(CLIENT, State::Quarantined), Err(denial));
                assert_eq!(g.bind(&LIVE, codes(2), i64::MAX), Err(denial));
                assert_eq!(
                    g.poll(&LIVE, codes(1), approved(), Some(&USER), 105),
                    Err(denial)
                );
                assert_eq!(g.bind(&SECOND, codes(2), 100), Ok(()));
            }
        }
    }

    #[test]
    fn registration_match_precedes_terminal_reads_and_writes() {
        let mut g = issued();
        for latched in [false, true] {
            if latched {
                assert_eq!(g.observe(CLIENT, State::Revoked), Err(Denial::Revoked));
            }
            for wrong in [
                Binding {
                    tenant_id: 0,
                    ..CLIENT
                },
                Binding {
                    tenant_id: 8,
                    ..CLIENT
                },
                Binding {
                    generation: Generation(0),
                    ..CLIENT
                },
                Binding {
                    generation: Generation(3),
                    ..CLIENT
                },
                Binding {
                    client_id: "A",
                    ..CLIENT
                },
            ] {
                assert_eq!(
                    g.observe(wrong, State::Compromised),
                    Err(Denial::InvalidBinding)
                );
            }
            let expected = if latched {
                Err(Denial::Revoked)
            } else {
                Ok(())
            };
            assert_eq!(g.observe(CLIENT, State::Active), expected);
        }
    }

    #[test]
    fn reject_ambiguous_or_unbounded_registrations() {
        assert!(Guard::new(0, &[CLIENT], Checks).is_err());
        assert!(Guard::new(7, &[], Checks).is_err());
        assert!(Guard::new(7, &[CLIENT; MAX_CLIENTS_PER_TENANT + 1], Checks).is_err());
        let rotated = Binding {
            generation: Generation(3),
            ..CLIENT
        };
        assert!(Guard::new(7, &[CLIENT, rotated], Checks).is_err());
        assert!(Guard::new(
            7,
            &[Binding {
                generation: Generation(0),
                ..CLIENT
            }],
            Checks
        )
        .is_err());
        for client_id in [
            "",
            "a b",
            "\t",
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
            &"a".repeat(MAX_CLIENT_BYTES + 1),
        ] {
            assert!(matches!(
                Guard::new(
                    7,
                    &[Binding {
                        client_id,
                        ..CLIENT
                    }],
                    Checks
                ),
                Err(Denial::InvalidBinding)
            ));
        }
    }

    #[test]
    fn both_nonzero_pins_and_registration_required_even_to_read_or_seal() {
        let mut g = issued();
        let pair = codes(1);
        let mut device = pair;
        device.device_code_digest[31] ^= 1;
        let mut user = pair;
        user.user_code_digest[31] ^= 1;
        for now in [100, 106] {
            for wrong in [
                CodePins {
                    device_code_digest: [0; 32],
                    ..codes(3)
                },
                CodePins {
                    user_code_digest: [0; 32],
                    ..codes(3)
                },
                CodePins {
                    user_code_digest: codes(3).device_code_digest,
                    ..codes(3)
                },
                device,
                user,
            ] {
                assert_eq!(g.bind(&SECOND, wrong, now), Err(Denial::InvalidBinding));
                assert_eq!(
                    g.poll(&LIVE, wrong, Decision::Consumed, None, -1),
                    Err(Denial::InvalidBinding)
                );
            }
            assert_eq!(
                g.poll(&SECOND, pair, Decision::Consumed, None, now),
                Err(Denial::InvalidBinding)
            );
            if now == 100 {
                assert_eq!(g.poll(&LIVE, pair, approved(), Some(&USER), 105), Ok(()));
            }
        }
    }

    #[test]
    fn require_current_direct_subject_in_tenant() {
        let mut g = issued();
        for user in [
            None,
            Some((None, 42, Generation(9), true)),
            Some((Some(8), 42, Generation(9), true)),
            Some((Some(7), 43, Generation(9), true)),
            Some((Some(7), 42, Generation(8), true)),
            Some((Some(7), 42, Generation(9), false)),
        ] {
            assert_eq!(
                g.poll(&LIVE, codes(1), approved(), user.as_ref(), 500),
                Err(Denial::Unauthorized)
            );
        }
        let zero = Decision::Approved {
            subject: ActorId::new(42).unwrap(),
            subject_generation: Generation(0),
        };
        let user = (Some(7), 42, Generation(0), true);
        assert_eq!(
            g.poll(&LIVE, codes(1), zero, Some(&user), 500),
            Err(Denial::Unauthorized)
        );
        assert_eq!(
            g.poll(&LIVE, codes(1), approved(), Some(&USER), 105),
            Ok(())
        );
    }

    #[test]
    fn invalid_policy_and_clock_cannot_evict_consume_or_move_the_floor() {
        let mut g = issued();
        for policy in [
            Policy {
                ttl_seconds: -1,
                ..POLICY
            },
            Policy {
                ttl_seconds: 0,
                ..POLICY
            },
            Policy {
                ttl_seconds: 5,
                ..POLICY
            },
            Policy {
                ttl_seconds: 901,
                ..POLICY
            },
            Policy {
                interval_seconds: 4,
                ..POLICY
            },
            Policy {
                interval_seconds: 900,
                ..POLICY
            },
            Policy {
                max_pending_per_client: 0,
                ..POLICY
            },
            Policy {
                max_pending_per_client: MAX_CODES_PER_CLIENT + 1,
                ..POLICY
            },
        ] {
            let bad = LiveClient { policy, ..LIVE };
            assert_eq!(g.bind(&bad, codes(2), 1200), Err(Denial::InvalidPolicy));
            assert_eq!(
                g.poll(&bad, codes(1), Decision::Pending, None, 1200),
                Err(Denial::InvalidPolicy)
            );
        }
        for policy in [
            Policy {
                ttl_seconds: 899,
                ..POLICY
            },
            Policy {
                interval_seconds: 6,
                ..POLICY
            },
        ] {
            let drift = LiveClient { policy, ..LIVE };
            assert_eq!(
                g.poll(&drift, codes(1), approved(), Some(&USER), 1200),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, 99, i64::MAX - 1, i64::MAX] {
            assert_eq!(g.bind(&LIVE, codes(2), now), Err(Denial::InvalidTime));
            assert_eq!(
                g.poll(&LIVE, codes(1), approved(), Some(&USER), now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            g.bind(&LIVE, codes(2), MAX_UNIX_SECONDS),
            Err(Denial::InvalidTime)
        );
        assert_eq!(g.last_now, 100);
        assert_eq!(
            g.poll(&LIVE, codes(1), approved(), Some(&USER), 105),
            Ok(())
        );
    }

    #[test]
    fn exclusive_ttl_and_rollback() {
        let mut g = issued();
        assert_eq!(
            g.poll(&LIVE, codes(1), approved(), Some(&USER), 1000),
            Err(Denial::Expired)
        );
        assert_eq!(Denial::Expired.poll_error(), "expired_token");
        assert_eq!(
            g.poll(&LIVE, codes(1), approved(), Some(&USER), 999),
            Err(Denial::InvalidTime)
        );
        assert_eq!(g.bind(&LIVE, codes(2), 1000), Ok(()));
        assert_eq!(g.grants.len(), 1);
        assert_eq!(
            g.poll(&LIVE, codes(2), approved(), Some(&USER), 1899),
            Ok(())
        );
    }

    #[test]
    fn terminal_code_evidence_precedes_clock_policy_and_quarantine() {
        for (decision, reason) in [
            (Decision::Denied, Denial::Denied),
            (Decision::Consumed, Denial::Replay),
        ] {
            let mut g = issued();
            let bad = LiveClient {
                state: State::Quarantined,
                policy: Policy {
                    interval_seconds: 0,
                    ..POLICY
                },
                ..LIVE
            };
            assert_eq!(
                g.poll(&bad, codes(1), decision, None, i64::MAX),
                Err(reason)
            );
            assert_eq!(g.poll(&bad, codes(1), approved(), None, -1), Err(reason));
            assert_eq!(g.bind(&bad, codes(1), i64::MAX), Err(reason));
            assert_eq!(
                g.poll(&LIVE, codes(1), approved(), Some(&USER), 999),
                Err(reason)
            );
            assert_eq!(
                g.poll(&LIVE, codes(1), approved(), Some(&USER), 1000),
                Err(Denial::Expired)
            );
        }
    }

    #[test]
    fn pending_limit_is_independent_of_replay_storage_and_other_clients() {
        let mut g = issued();
        assert_eq!(g.bind(&LIVE, codes(2), 101), Err(Denial::AtCapacity));
        assert_eq!(g.bind(&SECOND, codes(3), 101), Ok(()));
        assert_eq!(
            g.poll(&LIVE, codes(1), approved(), Some(&USER), 105),
            Ok(())
        );
        assert_eq!(g.bind(&LIVE, codes(2), 105), Ok(()));
        assert_eq!(
            g.poll(&SECOND, codes(3), approved(), Some(&USER), 106),
            Ok(())
        );
        assert_eq!(g.grants[0].sealed_until, Some(1000));
        assert_eq!(g.bind(&LIVE, codes(1), 999), Err(Denial::Replay));
        assert_eq!(
            g.poll(&LIVE, codes(2), approved(), Some(&USER), 999),
            Ok(())
        );
        assert_eq!(g.bind(&LIVE, codes(4), 1000), Ok(()));
        assert_eq!(
            g.poll(&LIVE, codes(1), approved(), Some(&USER), 1000),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            g.poll(&LIVE, codes(2), approved(), Some(&USER), 1000),
            Err(Denial::Replay)
        );
        assert_eq!(g.bind(&LIVE, codes(5), 999), Err(Denial::InvalidTime));
    }

    #[test]
    fn tenant_limit_fails_closed_until_expired_slots_can_be_reclaimed() {
        let names: Vec<_> = (0..=MAX_CODES_PER_TENANT / MAX_CODES_PER_CLIENT)
            .map(|i| format!("client-{i}"))
            .collect();
        let registrations: Vec<_> = names
            .iter()
            .map(|id| Binding {
                client_id: id,
                ..CLIENT
            })
            .collect();
        let mut g = Guard::new(7, &registrations, Checks).unwrap();
        let mut live = LIVE;
        live.policy.max_pending_per_client = MAX_CODES_PER_CLIENT;
        for i in 0..MAX_CODES_PER_TENANT {
            live.binding = registrations[i / MAX_CODES_PER_CLIENT];
            g.bind(&live, codes(i as u32), 0).unwrap();
        }
        live.binding = *registrations.last().unwrap();
        let fresh = codes(u32::MAX);
        assert_eq!(g.bind(&live, fresh, 899), Err(Denial::AtCapacity));
        assert_eq!(g.bind(&live, fresh, 900), Ok(()));
        assert_eq!(g.grants.len(), 1);
        assert_eq!(g.bind(&live, codes(0), 899), Err(Denial::InvalidTime));
    }

    #[test]
    fn spent_entries_are_bounded_per_client_and_reclaimed_at_deadline() {
        let mut g = Guard::new(7, &[CLIENT, OTHER], Checks).unwrap();
        for i in 0..MAX_CODES_PER_CLIENT {
            let pair = codes(i as u32);
            g.bind(&LIVE, pair, 0).unwrap();
            assert_eq!(
                g.poll(&LIVE, pair, Decision::Consumed, None, -1),
                Err(Denial::Replay)
            );
        }
        assert_eq!(g.bind(&LIVE, codes(500), 899), Err(Denial::AtCapacity));
        assert_eq!(g.bind(&SECOND, codes(500), 899), Ok(()));
        assert_eq!(g.bind(&LIVE, codes(501), 900), Ok(()));
        assert_eq!(g.grants.len(), 2);
    }
}
