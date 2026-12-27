//! One serialized guard per tenant and approved RP. Use trusted Unix seconds
//! and fresh server-generated challenges. The caller owns signature, ceremony
//! type, cross-origin, UV and account checks under the identity fence.
//!
//! Keep terminal records even on denial. Capacity includes spent challenges.
//! State loss invalidates outstanding ceremonies. Multiple writers require
//! shared atomic storage before use. Never log ceremony data.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

pub const MAX_TTL_SECS: i64 = 300;
pub const MAX_TENANT_CHALLENGES: usize = 4096;
const MAX_ORIGIN_BYTES: usize = 8 + 253 + 6;

type Hash = CtOutput<Sha256>;

/// Internal reasons only. Use a uniform refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidBinding,
    InvalidClock,
    Forbidden,
    AtCapacity,
    Unavailable,
    Consumed,
    Replayed,
    Expired,
    Revoked,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Purpose {
    Registration,
    Authentication,
    Management,
}

#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
    purpose: Purpose,
    challenge_sha256: Hash,
}

impl Binding {
    /// Bind the SHA-256 of the decoded random bytes, never a client-supplied
    /// digest. Resolve purpose from the server operation on each call.
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        generation: Generation,
        purpose: Purpose,
        challenge_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        let challenge_sha256 = Hash::new(challenge_sha256.into());
        if tenant_id <= 0 || generation == Generation(0) || zero(&challenge_sha256) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            generation,
            purpose,
            challenge_sha256,
        })
    }
}

fn zero(hash: &Hash) -> bool {
    *hash == Hash::new([0; 32].into())
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Status {
    Pending,
    Disabled,
    Consumed,
    Replayed,
    Expired,
    Revoked,
}

/// Fresh authoritative evidence, independent of the actor and presentation.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
}

/// Decoded client data and authenticator RP hash from the same verified ceremony.
#[derive(Clone, Copy)]
pub struct Presentation<'a> {
    pub challenge: &'a [u8],
    pub origin: &'a str,
    pub rp_id_hash: [u8; 32],
}

/// Pin a tenant-approved registrable domain (never a public suffix) and
/// one serialized HTTPS origin. Local development requires an explicit opt-in.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub rp_id: &'a str,
    pub origin: &'a str,
    pub allow_localhost: bool,
    pub ttl_secs: i64,
    pub capacity: usize,
}

fn dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && !name.ends_with(".localhost")
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(domain)) if domain == name)
}

struct Pins {
    rp_id: Hash,
    origin: Hash,
}

impl Pins {
    fn new(policy: Policy<'_>) -> Result<Self, Denial> {
        let rp = policy.rp_id;
        let origin = policy.origin;
        if origin.len() > MAX_ORIGIN_BYTES || !origin.starts_with("https://") {
            return Err(Denial::InvalidPolicy);
        }
        let url = url::Url::parse(origin).map_err(|_| Denial::InvalidPolicy)?;
        let host = url.domain().ok_or(Denial::InvalidPolicy)?;
        let allowed_host = if rp == "localhost" {
            policy.allow_localhost && host == rp
        } else {
            dns_name(rp)
                && dns_name(host)
                && (host == rp || host.strip_suffix(rp).is_some_and(|s| s.ends_with('.')))
        };
        // Exact serialization excludes userinfo, paths, default ports, URL
        // escapes, whitespace and every other spelling normalized by parsing.
        if !allowed_host || url.port() == Some(0) || url.origin().ascii_serialization() != origin {
            return Err(Denial::InvalidPolicy);
        }
        let rp_id = Hash::new(Sha256::digest(rp));
        let origin = Hash::new(Sha256::digest(origin));
        if zero(&rp_id) || zero(&origin) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self { rp_id, origin })
    }

    fn matches(&self, proof: Presentation<'_>, binding: &Binding) -> bool {
        if proof.challenge.len() != 32 || proof.origin.len() > MAX_ORIGIN_BYTES {
            return false;
        }
        (Hash::new(Sha256::digest(proof.challenge)) == binding.challenge_sha256)
            & (Hash::new(proof.rp_id_hash.into()) == self.rp_id)
            & (Hash::new(Sha256::digest(proof.origin)) == self.origin)
    }
}

#[derive(Clone, Copy)]
struct Actor {
    tenant_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            tenant_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: &Binding) -> Result<(), Denial> {
        if self.tenant_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Entry {
    binding: Binding,
    expires_at: i64,
    terminal: Option<Denial>,
}

pub struct Guard {
    tenant_id: i64,
    pins: Pins,
    ttl_secs: i64,
    capacity: usize,
    entries: Vec<Entry>,
    last_now: i64,
}

impl Guard {
    pub fn new(tenant_id: i64, policy: Policy<'_>) -> Result<Self, Denial> {
        if tenant_id <= 0
            || !(1..=MAX_TTL_SECS).contains(&policy.ttl_secs)
            || !(1..=MAX_TENANT_CHALLENGES).contains(&policy.capacity)
        {
            return Err(Denial::InvalidPolicy);
        }
        let pins = Pins::new(policy)?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(policy.capacity)
            .map_err(|_| Denial::Unavailable)?;
        Ok(Self {
            tenant_id,
            pins,
            ttl_secs: policy.ttl_secs,
            capacity: policy.capacity,
            entries,
            last_now: 0,
        })
    }

    /// Apply terminal evidence even without an eligible actor or valid clock.
    /// Success means only that the exact ceremony is still pending.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        Self::observe_entry(self.tenant_id, &mut self.entries, live)?;
        if live.status == Status::Disabled {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn observe_entry<'a>(
        tenant_id: i64,
        entries: &'a mut [Entry],
        live: Live<'_>,
    ) -> Result<&'a mut Entry, Denial> {
        if live.binding.tenant_id != tenant_id {
            return Err(Denial::InvalidBinding);
        }
        // Inspect the entire bounded table before reading any terminal state.
        let mut matched = None;
        for entry in entries {
            if entry.binding == *live.binding {
                matched = Some(entry);
            }
        }
        let entry = matched.ok_or(Denial::InvalidBinding)?;
        if let Some(reason) = entry.terminal {
            return Err(reason);
        }
        let reason = match live.status {
            Status::Pending | Status::Disabled => return Ok(entry),
            Status::Consumed => Denial::Consumed,
            Status::Replayed => Denial::Replayed,
            Status::Expired => Denial::Expired,
            Status::Revoked => Denial::Revoked,
        };
        entry.terminal = Some(reason);
        Err(reason)
    }

    /// Admit a fresh challenge before delivery. Never reuse its digest, even
    /// across purposes, owners or generation changes.
    pub fn issue(
        &mut self,
        user: &UserPrincipal,
        binding: Binding,
        now: i64,
    ) -> Result<(), Denial> {
        self.issue_for(user.into(), binding, now)
    }

    fn issue_for(&mut self, actor: Actor, binding: Binding, now: i64) -> Result<(), Denial> {
        if binding.tenant_id != self.tenant_id {
            return Err(Denial::InvalidBinding);
        }
        actor.require_direct_user(&binding)?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now.checked_add(self.ttl_secs).ok_or(Denial::InvalidClock)?;
        if self.entries.len() >= self.capacity {
            return Err(Denial::AtCapacity);
        }
        if self
            .entries
            .iter()
            .any(|entry| entry.binding.challenge_sha256 == binding.challenge_sha256)
        {
            return Err(Denial::InvalidBinding);
        }
        self.entries.push(Entry {
            binding,
            expires_at,
            terminal: None,
        });
        self.last_now = now;
        Ok(())
    }

    /// Only success spends a pending challenge locally. Persist every
    /// terminal outcome before releasing the identity fence, even on error.
    pub fn consume(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        proof: Presentation<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.consume_for(user.into(), live, proof, now)
    }

    fn consume_for(
        &mut self,
        actor: Actor,
        live: Live<'_>,
        proof: Presentation<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let entry = Self::observe_entry(self.tenant_id, &mut self.entries, live)?;
        if now >= entry.expires_at {
            entry.terminal = Some(Denial::Expired);
            // An eligible owner's trusted clock also fences rollback for
            // other ceremonies. An ineligible actor can only close this one.
            if live.status == Status::Pending
                && now.checked_add(self.ttl_secs).is_some()
                && actor.require_direct_user(live.binding).is_ok()
            {
                self.last_now = self.last_now.max(now);
            }
            return Err(Denial::Expired);
        }
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        actor.require_direct_user(live.binding)?;
        if live.status != Status::Pending {
            return Err(Denial::Forbidden);
        }
        if !self.pins.matches(proof, live.binding) {
            return Err(Denial::InvalidBinding);
        }
        entry.terminal = Some(Denial::Consumed);
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy<'static> = Policy {
        rp_id: "example.test",
        origin: "https://login.example.test:8443",
        allow_localhost: false,
        ttl_secs: 30,
        capacity: 2,
    };
    const CHALLENGE: &[u8; 32] = &[7; 32];

    fn actor() -> Actor {
        Actor {
            tenant_id: Some(7),
            user_id: ActorId::new(3).unwrap(),
            generation: Generation(4),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn binding() -> Binding {
        Binding::new(
            7,
            actor().user_id,
            actor().generation,
            Purpose::Authentication,
            Sha256::digest(CHALLENGE).into(),
        )
        .unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Pending,
        }
    }

    fn proof() -> Presentation<'static> {
        Presentation {
            challenge: CHALLENGE,
            origin: POLICY.origin,
            rp_id_hash: Sha256::digest(POLICY.rp_id).into(),
        }
    }

    fn issued() -> Guard {
        let mut guard = Guard::new(7, POLICY).unwrap();
        guard.issue_for(actor(), binding(), 10).unwrap();
        guard
    }

    #[test]
    fn reject_invalid_identities_digests_and_limits() {
        let key = |tenant, generation, digest| {
            Binding::new(
                tenant,
                actor().user_id,
                generation,
                Purpose::Registration,
                digest,
            )
        };
        assert!(key(0, Generation(1), [1; 32]).is_err());
        assert!(key(7, Generation(0), [1; 32]).is_err());
        assert!(key(7, Generation(1), [0; 32]).is_err());
        assert!(Guard::new(-1, POLICY).is_err());
        for ttl_secs in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            assert!(Guard::new(7, Policy { ttl_secs, ..POLICY }).is_err());
        }
        for capacity in [0, MAX_TENANT_CHALLENGES + 1, usize::MAX] {
            assert!(Guard::new(7, Policy { capacity, ..POLICY }).is_err());
        }
        assert!(Guard::new(
            7,
            Policy {
                capacity: MAX_TENANT_CHALLENGES,
                ttl_secs: MAX_TTL_SECS,
                ..POLICY
            }
        )
        .is_ok());
    }

    #[test]
    fn only_canonical_https_origin_and_dns_rp_are_admitted() {
        for rp_id in [
            "",
            "test",
            ".example.test",
            "example..test",
            "example.test.",
            "-example.test",
            "bad_.test",
            "EXAMPLE.test",
            "xn--.test",
            "example.test:8443",
            "127.0.0.1",
            "127.1",
            "0x7f.1",
            "0177.0.0.1",
            "2130706433",
            "[::1]",
            "localhost",
            "dev.localhost",
            "ex\u{c}ample.test",
            "ex\u{200b}ample.test",
            "ex\u{202e}ample.test",
            "ex\u{115f}ample.test",
            "ex\u{1160}ample.test",
            "ex\u{3164}ample.test",
            "ex\u{ffa0}ample.test",
            "ex\u{fe0f}ample.test",
            "ex\u{e0100}ample.test",
        ] {
            let origin = format!("https://{rp_id}");
            assert!(Guard::new(
                7,
                Policy {
                    rp_id,
                    origin: &origin,
                    ..POLICY
                }
            )
            .is_err());
        }
        for origin in [
            "http://example.test",
            "https://badexample.test",
            "https://example.test.invalid",
            "https://example.test.",
            "https://example.test/",
            "https://example.test/path",
            "https://example.test?",
            "https://example.test#frag",
            "https://@example.test",
            "https://name@example.test",
            "https://%65xample.test",
            "https://example.test:0",
            "https://example.test:443",
            "https://example.test:08443",
            "https://example.test:65536",
            "https://EXAMPLE.test",
            "https://exam\tple.test",
            "https://example.\r\ntest",
            "https://example.test\\",
            "https://-bad.example.test",
            &format!("https://{}.example.test", "a".repeat(64)),
            &"x".repeat(MAX_ORIGIN_BYTES + 1),
        ] {
            assert!(Guard::new(7, Policy { origin, ..POLICY }).is_err());
        }
        let local = Policy {
            rp_id: "localhost",
            origin: "https://localhost:8443",
            allow_localhost: true,
            ..POLICY
        };
        assert!(Guard::new(7, local).is_ok());
        for origin in ["http://localhost", "https://dev.localhost", "https://127.1"] {
            assert!(Guard::new(7, Policy { origin, ..local }).is_err());
        }
        assert!(Guard::new(
            7,
            Policy {
                origin: "https://example.test",
                ..POLICY
            }
        )
        .is_ok());
    }

    #[test]
    fn exact_presentation_spends_once_and_never_echoes_input() {
        let mut guard = issued();
        let key = binding();
        for bad in [
            Presentation {
                challenge: &[7; 31],
                ..proof()
            },
            Presentation {
                challenge: &[7; 33],
                ..proof()
            },
            Presentation {
                challenge: &[8; 32],
                ..proof()
            },
            Presentation {
                rp_id_hash: [0; 32],
                ..proof()
            },
            Presentation {
                rp_id_hash: Sha256::digest("login.example.test").into(),
                ..proof()
            },
            Presentation {
                origin: "https://other.example.test:8443",
                ..proof()
            },
            Presentation {
                origin: "https://login.example.test",
                ..proof()
            },
            Presentation {
                origin: "https://login.example.test:8443/",
                ..proof()
            },
            Presentation {
                origin: "https://name@login.example.test:8443",
                ..proof()
            },
            Presentation {
                origin: &"x".repeat(MAX_ORIGIN_BYTES + 1),
                ..proof()
            },
        ] {
            let result = guard.consume_for(actor(), live(&key), bad, 39);
            assert_eq!(format!("{result:?}"), "Err(InvalidBinding)");
        }
        assert_eq!(guard.consume_for(actor(), live(&key), proof(), 11), Ok(()));
        for now in [11, -1, 40] {
            assert_eq!(
                guard.consume_for(actor(), live(&key), proof(), now),
                Err(Denial::Consumed)
            );
        }
    }

    #[test]
    fn terminal_observation_precedes_actor_clock_pins_and_nonterminal_state() {
        let key = binding();
        let guest = Actor {
            guest: true,
            ..actor()
        };
        let bad = Presentation {
            origin: "",
            ..proof()
        };
        for (status, reason) in [
            (Status::Consumed, Denial::Consumed),
            (Status::Replayed, Denial::Replayed),
            (Status::Expired, Denial::Expired),
            (Status::Revoked, Denial::Revoked),
        ] {
            let mut guard = issued();
            let evidence = Live {
                binding: &key,
                status,
            };
            assert_eq!(guard.consume_for(guest, evidence, bad, -1), Err(reason));
            for status in [
                Status::Disabled,
                Status::Revoked,
                Status::Replayed,
                Status::Pending,
            ] {
                let later = Live {
                    binding: &key,
                    status,
                };
                assert_eq!(guard.observe(later), Err(reason));
                assert_eq!(guard.consume_for(actor(), later, proof(), -1), Err(reason));
            }
            assert_eq!(
                guard.consume_for(actor(), live(&key), proof(), 11),
                Err(reason)
            );
            let mut independent = issued();
            assert_eq!(independent.observe(evidence), Err(reason));
            assert_eq!(independent.observe(live(&key)), Err(reason));
        }
    }

    #[test]
    fn every_binding_component_precedes_reading_or_writing_a_latch() {
        let mut guard = issued();
        let key = binding();
        for foreign in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                user_id: ActorId::new(4).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(5),
                ..binding()
            },
            Binding {
                purpose: Purpose::Management,
                ..binding()
            },
            Binding {
                challenge_sha256: Hash::new([1; 32].into()),
                ..binding()
            },
        ] {
            let evidence = Live {
                binding: &foreign,
                status: Status::Revoked,
            };
            assert_eq!(guard.observe(evidence), Err(Denial::InvalidBinding));
            assert_eq!(guard.observe(live(&key)), Ok(()));
            let mut closed = issued();
            closed
                .consume_for(actor(), live(&key), proof(), 10)
                .unwrap();
            assert_eq!(
                closed.consume_for(actor(), evidence, proof(), -1),
                Err(Denial::InvalidBinding)
            );
        }
    }

    #[test]
    fn only_direct_owner_at_current_generation_can_issue_or_consume() {
        let mut guard = Guard::new(7, POLICY).unwrap();
        let key = binding();
        let mut pending = issued();
        for invalid in [
            Actor {
                tenant_id: None,
                ..actor()
            },
            Actor {
                tenant_id: Some(8),
                ..actor()
            },
            Actor {
                user_id: ActorId::new(4).unwrap(),
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
            Actor {
                generation: Generation(5),
                ..actor()
            },
            Actor {
                guest: true,
                ..actor()
            },
            Actor {
                impersonated: true,
                ..actor()
            },
            Actor {
                agent: true,
                ..actor()
            },
        ] {
            assert_eq!(
                guard.issue_for(invalid, binding(), 20),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                pending.consume_for(invalid, live(&key), proof(), 20),
                Err(Denial::Forbidden)
            );
        }
        let disabled = Live {
            binding: &key,
            status: Status::Disabled,
        };
        assert_eq!(
            pending.consume_for(actor(), disabled, proof(), 20),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.issue_for(actor(), binding(), 0), Ok(()));
        assert_eq!(
            pending.consume_for(actor(), live(&key), proof(), 10),
            Ok(())
        );
    }

    #[test]
    fn checked_deadline_is_exclusive_and_expiration_survives_rollback() {
        let mut guard = Guard::new(7, POLICY).unwrap();
        let key = binding();
        for now in [-1, i64::MAX - POLICY.ttl_secs + 1] {
            assert_eq!(
                guard.issue_for(actor(), binding(), now),
                Err(Denial::InvalidClock)
            );
        }
        guard
            .issue_for(actor(), binding(), i64::MAX - POLICY.ttl_secs)
            .unwrap();
        assert_eq!(
            guard.consume_for(actor(), live(&key), proof(), i64::MAX - 1),
            Ok(())
        );
        let mut guard = issued();
        for now in [-1, 9] {
            assert_eq!(
                guard.consume_for(actor(), live(&key), proof(), now),
                Err(Denial::InvalidClock)
            );
        }
        let disabled = Live {
            binding: &key,
            status: Status::Disabled,
        };
        assert_eq!(
            guard.consume_for(actor(), disabled, proof(), 40),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.consume_for(actor(), live(&key), proof(), 39),
            Err(Denial::Expired)
        );
        assert_eq!(
            issued().consume_for(actor(), live(&key), proof(), 39),
            Ok(())
        );
    }

    #[test]
    fn expiration_fences_clock_rollback_across_pending_ceremonies() {
        let mut guard = issued();
        let second = Binding {
            challenge_sha256: Hash::new(Sha256::digest([8; 32])),
            ..binding()
        };
        let second_proof = Presentation {
            challenge: &[8; 32],
            ..proof()
        };
        guard.issue_for(actor(), second.clone(), 20).unwrap();
        assert_eq!(
            guard.consume_for(actor(), live(&binding()), proof(), 40),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.consume_for(actor(), live(&second), second_proof, 39),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            guard.consume_for(actor(), live(&second), second_proof, 40),
            Ok(())
        );
    }

    #[test]
    fn duplicate_digest_cannot_rebind_or_evict_spent_records() {
        let mut guard = issued();
        let key = binding();
        let other = Binding {
            purpose: Purpose::Registration,
            ..binding()
        };
        assert_eq!(
            guard.issue_for(actor(), other, 20),
            Err(Denial::InvalidBinding)
        );
        guard.consume_for(actor(), live(&key), proof(), 11).unwrap();
        assert_eq!(
            guard.issue_for(actor(), binding(), 12),
            Err(Denial::InvalidBinding)
        );
        let second = Binding {
            challenge_sha256: Hash::new([2; 32].into()),
            ..binding()
        };
        guard.issue_for(actor(), second.clone(), 12).unwrap();
        let third = Binding {
            challenge_sha256: Hash::new([3; 32].into()),
            ..binding()
        };
        assert_eq!(
            guard.issue_for(actor(), third, 100),
            Err(Denial::AtCapacity)
        );
        assert_eq!(guard.observe(live(&key)), Err(Denial::Consumed));
        assert_eq!(guard.observe(live(&second)), Ok(()));
    }
}
